package main

import (
	"encoding/hex"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"mcvpn/internal/mcrypto"
	"mcvpn/internal/protocol"
)

type Client struct {
	serverAddr  *net.UDPAddr
	serverConn  *net.UDPConn
	localConn   *net.UDPConn
	cipher      *mcrypto.Cipher
	localAddr   *net.UDPAddr
	clientAddr  *net.UDPAddr
	addrMu      sync.Mutex
}

func NewClient(serverHost string, serverPort int, localPort int, sharedKey []byte) (*Client, error) {
	serverAddr, err := net.ResolveUDPAddr("udp", fmt.Sprintf("%s:%d", serverHost, serverPort))
	if err != nil {
		return nil, err
	}

	serverConn, err := net.DialUDP("udp", nil, serverAddr)
	if err != nil {
		return nil, err
	}

	localAddr, err := net.ResolveUDPAddr("udp", fmt.Sprintf("127.0.0.1:%d", localPort))
	if err != nil {
		return nil, err
	}

	localConn, err := net.ListenUDP("udp", localAddr)
	if err != nil {
		return nil, err
	}

	cipher, err := mcrypto.NewCipher(sharedKey)
	if err != nil {
		return nil, err
	}

	return &Client{
		serverAddr: serverAddr,
		serverConn: serverConn,
		localConn:  localConn,
		localAddr:  localAddr,
		cipher:     cipher,
	}, nil
}

func (c *Client) Handshake() error {
	log.Println("Sending handshake to server...")

	for i := 0; i < 5; i++ {
		c.serverConn.Write(protocol.BuildHandshake())
		c.serverConn.SetReadDeadline(time.Now().Add(2 * time.Second))

		buf := make([]byte, 1024)
		n, err := c.serverConn.Read(buf)
		if err != nil {
			log.Printf("Handshake attempt %d failed: %v", i+1, err)
			time.Sleep(1 * time.Second)
			continue
		}

		pkt, err := protocol.ParsePacket(buf[:n])
		if err != nil {
			continue
		}

		if pkt.Type == protocol.MsgHandshakeAck {
			log.Println("Handshake successful!")
			return nil
		}
	}

	return fmt.Errorf("handshake failed after 5 attempts")
}

func (c *Client) Run() error {
	if err := c.Handshake(); err != nil {
		return err
	}

	log.Printf("Connected to VPN server at %s", c.serverAddr)
	log.Printf("Local proxy listening on 127.0.0.1:%d", c.localAddr.Port)
	log.Println("Point your Minecraft client to localhost:", c.localAddr.Port)

	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		c.readFromLocal()
	}()

	go func() {
		defer wg.Done()
		c.readFromServer()
	}()

	wg.Wait()
	return nil
}

func (c *Client) readFromLocal() {
	buf := make([]byte, 2048)
	for {
		n, remoteAddr, err := c.localConn.ReadFromUDP(buf)
		if err != nil {
			if opErr, ok := err.(*net.OpError); ok && opErr.Timeout() {
				continue
			}
			return
		}

		c.addrMu.Lock()
		c.clientAddr = remoteAddr
		c.addrMu.Unlock()

		encrypted, err := c.cipher.Encrypt(buf[:n])
		if err != nil {
			log.Printf("Encrypt error: %v", err)
			continue
		}

		packet := protocol.BuildDataPacket(encrypted)
		c.serverConn.Write(packet)
	}
}

func (c *Client) readFromServer() {
	buf := make([]byte, 2048)
	for {
		c.serverConn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		n, err := c.serverConn.Read(buf)
		if err != nil {
			continue
		}

		pkt, err := protocol.ParsePacket(buf[:n])
		if err != nil {
			continue
		}

		switch pkt.Type {
		case protocol.MsgData:
			decrypted, err := c.cipher.Decrypt(pkt.Payload)
			if err != nil {
				continue
			}
			c.addrMu.Lock()
			addr := c.clientAddr
			c.addrMu.Unlock()
			if addr != nil {
				c.localConn.WriteToUDP(decrypted, addr)
			}
		case protocol.MsgPing:
			c.serverConn.Write(protocol.BuildPong())
		}
	}
}

func main() {
	serverHost := flag.String("server", "127.0.0.1", "VPN server address")
	serverPort := flag.Int("port", 25566, "VPN server port")
	localPort := flag.Int("local-port", 25567, "Local proxy port (connect Minecraft here)")
	keyStr := flag.String("key", "", "Shared secret key (hex, 32 bytes / 64 hex chars)")
	flag.Parse()

	if *keyStr == "" {
		log.Fatal("Key is required! Use -key flag with the key from the server.")
	}

	sharedKey, err := hex.DecodeString(*keyStr)
	if err != nil || len(sharedKey) != mcrypto.KeySize {
		log.Fatalf("Invalid key: must be 64 hex characters (32 bytes)")
	}

	client, err := NewClient(*serverHost, *serverPort, *localPort, sharedKey)
	if err != nil {
		log.Fatalf("Failed to create client: %v", err)
	}

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)

	go func() {
		<-sigChan
		log.Println("Disconnecting...")
		os.Exit(0)
	}()

	if err := client.Run(); err != nil {
		log.Fatalf("Client error: %v", err)
	}
}
