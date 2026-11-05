package cryptography

import (
	"crypto/rand"
	"fmt"
)

const (
	KeySize = 32
)

func GenerateKey() ([]byte, error) {
	key := make([]byte, KeySize)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("generate encryption key: %w", err)
	}
	return key, nil
}
