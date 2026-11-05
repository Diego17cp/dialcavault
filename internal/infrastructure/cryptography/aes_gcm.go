package cryptography

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"fmt"

	"github.com/Diego17cp/dialcavault/internal/application/vault"
)

const (
	AlgorithmAES256GCM = "AES-256-GCM"
	EncryptionVersion  = uint32(1)
	NonceSize          = 12
)

type AESGCM struct{}

var _ vault.SecretCipher = (*AESGCM)(nil)

func NewAESGCM() *AESGCM {
	return &AESGCM{}
}

func (c *AESGCM) Encrypt(
	ctx context.Context,
	key []byte,
	plaintext []byte,
	additionalData []byte,
) (vault.EncryptedValue, error) {
	var result vault.EncryptedValue

	if err := ctx.Err(); err != nil {
		return result, err
	}

	if len(key) != KeySize {
		return result, ErrInvalidKeySize
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return result, fmt.Errorf("create AES cipher: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return result, fmt.Errorf("create GCM mode: %w", err)
	}

	nonce := make([]byte, gcm.NonceSize())

	if _, err := rand.Read(nonce); err != nil {
		return result, fmt.Errorf("generate nonce: %w", err)
	}

	ciphertext := gcm.Seal(
		nil,
		nonce,
		plaintext,
		additionalData,
	)

	return vault.EncryptedValue{
		Algorithm:  AlgorithmAES256GCM,
		Nonce:      nonce,
		Ciphertext: ciphertext,
		Version:    EncryptionVersion,
	}, nil
}

func (c *AESGCM) Decrypt(
	ctx context.Context,
	key []byte,
	encrypted vault.EncryptedValue,
	additionalData []byte,
) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if len(key) != KeySize {
		return nil, ErrInvalidKeySize
	}

	if encrypted.Algorithm != AlgorithmAES256GCM {
		return nil, ErrUnsupportedAlgorithm
	}

	if encrypted.Version != EncryptionVersion {
		return nil, ErrUnsupportedVersion
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("create AES cipher: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create GCM mode: %w", err)
	}

	if len(encrypted.Nonce) != gcm.NonceSize() {
		return nil, ErrInvalidNonceSize
	}

	if len(encrypted.Ciphertext) < gcm.Overhead() {
		return nil, ErrInvalidCiphertext
	}

	plaintext, err := gcm.Open(
		nil,
		encrypted.Nonce,
		encrypted.Ciphertext,
		additionalData,
	)
	if err != nil {
		return nil, ErrInvalidCiphertext
	}

	return plaintext, nil
}
