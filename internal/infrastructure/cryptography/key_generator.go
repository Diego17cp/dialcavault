package cryptography

import (
	"crypto/rand"
	"fmt"
	"github.com/Diego17cp/dialcavault/internal/application/vault"
)

const (
	KeySize = 32
)

var _ vault.DataKeyGenerator = (*RandomKeyGenerator)(nil)

type RandomKeyGenerator struct{}

func NewRandomKeyGenerator() *RandomKeyGenerator {
	return &RandomKeyGenerator{}
}

func (g *RandomKeyGenerator) Generate() ([]byte, error) {
	return GenerateKey()
}

func GenerateKey() ([]byte, error) {
	key := make([]byte, KeySize)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("generate encryption key: %w", err)
	}
	return key, nil
}
