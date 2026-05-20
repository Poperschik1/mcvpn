package mcrypto

import (
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"sync"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

const (
	NonceSize   = 12
	KeySize     = 32
	MaxPacketSize = 1500
)

type Cipher struct {
	aead  cipher.AEAD
	nonce uint64
	mu    sync.Mutex
}

func GenerateKey() []byte {
	key := make([]byte, KeySize)
	rand.Read(key)
	return key
}

func DeriveKey(secret, info []byte) []byte {
	r := hkdf.New(sha256.New, secret, nil, info)
	key := make([]byte, KeySize)
	r.Read(key)
	return key
}

func NewCipher(key []byte) (*Cipher, error) {
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, err
	}
	return &Cipher{aead: aead}, nil
}

func (c *Cipher) Encrypt(plaintext []byte) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	nonce := make([]byte, NonceSize)
	binary.LittleEndian.PutUint64(nonce, c.nonce)
	c.nonce++

	return c.aead.Seal(nil, nonce, plaintext, nil), nil
}

func (c *Cipher) Decrypt(ciphertext []byte) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if len(ciphertext) < c.aead.NonceSize() {
		return nil, errors.New("ciphertext too short")
	}

	nonce := make([]byte, NonceSize)
	binary.LittleEndian.PutUint64(nonce, c.nonce)
	c.nonce++

	return c.aead.Open(nil, nonce, ciphertext, nil)
}

func (c *Cipher) ResetNonce() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.nonce = 0
}
