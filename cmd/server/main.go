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

	"mcvpn/internal/mcrypto"
	"mcvpn/internal/protocol"
)

type ClientSession struct {
	Addr       *net.UDPAddr
	Cipher     *mcrypto.Cipher
	MCConn     *net.UDPConn
	ID         string
}

type Server struct {
	conn       *net.UDPConn
	targetHost string
	targetPort int
	clients    map[string]*ClientSession
	mu         sync.RWMutex
	sharedKey  []byte
	listenPort int
}

func NewServer(listenPort int, targetHost string, targetPort int, sharedKey []byte) (*Server, error) {
	addr, err := net.ResolveUDPAddr("udp", fmt.Sprintf(":%d", listenPort))
	if err != nil {
		return nil, err
	}

	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		return nil, err
	}

	return &Server{
		conn:       conn,
		targetHost: targetHost,
		targetPort: targetPort,
		clients:    make(map[string]*ClientSession),
		sharedKey:  sharedKey,
		listenPort: listenPort,
	}, nil
}

func (s *Server) Run() error {
	defer s.conn.Close()

	log.Printf("MCVPN Server started on port %d", s.listenPort)
	log.Printf("Forwarding to Minecraft server at %s:%d", s.targetHost, s.targetPort)
	log.Printf("Shared key: %s...", hex.EncodeToString(s.sharedKey[:8]))
	log.Println("Give this key to your friends so they can connect!")

	buf := make([]byte, 2048)

	for {
		n, remoteAddr, err := s.conn.ReadFromUDP(buf)
		if err != nil {
			if opErr, ok := err.(*net.OpError); ok && opErr.Timeout() {
				continue
			}
			return fmt.Errorf("read error: %w", err)
		}

		go s.handlePacket(buf[:n], remoteAddr)
	}
}

func (s *Server) handlePacket(data []byte, remoteAddr *net.UDPAddr) {
	pkt, err := protocol.ParsePacket(data)
	if err != nil {
		return
	}

	switch pkt.Type {
	case protocol.MsgHandshake:
		s.handleHandshake(remoteAddr)
	case protocol.MsgData:
		s.handleData(pkt.Payload, remoteAddr)
	case protocol.MsgPing:
		s.conn.WriteToUDP(protocol.BuildPong(), remoteAddr)
	}
}

func (s *Server) handleHandshake(addr *net.UDPAddr) {
	s.mu.Lock()
	defer s.mu.Unlock()

	clientID := addr.String()
	if _, exists := s.clients[clientID]; exists {
		return
	}

	mcAddr, err := net.ResolveUDPAddr("udp", fmt.Sprintf("%s:%d", s.targetHost, s.targetPort))
	if err != nil {
		log.Printf("Failed to resolve Minecraft address: %v", err)
		return
	}

	mcConn, err := net.DialUDP("udp", nil, mcAddr)
	if err != nil {
		log.Printf("Failed to connect to Minecraft: %v", err)
		return
	}

	cipher, err := mcrypto.NewCipher(s.sharedKey)
	if err != nil {
		mcConn.Close()
		log.Printf("Cipher error: %v", err)
		return
	}

	s.clients[clientID] = &ClientSession{
		Addr:   addr,
		Cipher: cipher,
		MCConn: mcConn,
		ID:     clientID,
	}

	s.conn.WriteToUDP(protocol.BuildHandshakeAck(), addr)
	log.Printf("Client connected: %s (total: %d)", clientID, len(s.clients))

	go s.readFromMinecraft(s.clients[clientID])
}

func (s *Server) handleData(payload []byte, remoteAddr *net.UDPAddr) {
	s.mu.RLock()
	session, exists := s.clients[remoteAddr.String()]
	s.mu.RUnlock()

	if !exists {
		return
	}

	decrypted, err := session.Cipher.Decrypt(payload)
	if err != nil {
		return
	}

	session.MCConn.Write(decrypted)
}

func (s *Server) readFromMinecraft(session *ClientSession) {
	defer func() {
		session.MCConn.Close()
		s.mu.Lock()
		delete(s.clients, session.ID)
		s.mu.Unlock()
		log.Printf("Client disconnected: %s", session.ID)
	}()

	buf := make([]byte, 2048)
	for {
		n, err := session.MCConn.Read(buf)
		if err != nil {
			return
		}

		encrypted, err := session.Cipher.Encrypt(buf[:n])
		if err != nil {
			continue
		}

		packet := protocol.BuildDataPacket(encrypted)
		s.conn.WriteToUDP(packet, session.Addr)
	}
}

func main() {
	listenPort := flag.Int("port", 25566, "VPN server listen port")
	targetHost := flag.String("target", "127.0.0.1", "Minecraft server host")
	targetPort := flag.Int("target-port", 25565, "Minecraft server port")
	keyStr := flag.String("key", "", "Shared secret key (hex, 32 bytes / 64 hex chars)")
	flag.Parse()

	var sharedKey []byte
	if *keyStr == "" {
		sharedKey = mcrypto.GenerateKey()
		fmt.Printf("Generated new key: %s\n", hex.EncodeToString(sharedKey))
		fmt.Println("Save this key! Your friends need it to connect.")
	} else {
		var err error
		sharedKey, err = hex.DecodeString(*keyStr)
		if err != nil || len(sharedKey) != mcrypto.KeySize {
			log.Fatalf("Invalid key: must be 64 hex characters (32 bytes)")
		}
	}

	server, err := NewServer(*listenPort, *targetHost, *targetPort, sharedKey)
	if err != nil {
		log.Fatalf("Failed to create server: %v", err)
	}

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)

	go func() {
		<-sigChan
		log.Println("Shutting down...")
		os.Exit(0)
	}()

	if err := server.Run(); err != nil {
		log.Fatalf("Server error: %v", err)
	}
}
