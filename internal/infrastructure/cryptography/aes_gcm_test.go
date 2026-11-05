package cryptography

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/Diego17cp/dialcavault/internal/application/vault"
)

func TestAESGCMEncryptDecrypt(t *testing.T) {
	cipher := NewAESGCM()
	ctx := context.Background()

	key, err := GenerateKey()
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	plaintext := []byte("my-secret-value")
	aad := []byte("vault-123:entry-456:version-1")

	encrypted, err := cipher.Encrypt(ctx, key, plaintext, aad)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}

	decrypted, err := cipher.Decrypt(ctx, key, encrypted, aad)
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}

	if !bytes.Equal(decrypted, plaintext) {
		t.Fatalf("unexpected plaintext: got %q, want %q",
			decrypted, plaintext)
	}
}

func TestAESGCMUsesDifferentNonces(t *testing.T) {
	cipher := NewAESGCM()
	ctx := context.Background()

	key, err := GenerateKey()
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	first, err := cipher.Encrypt(ctx, key, []byte("secret"), nil)
	if err != nil {
		t.Fatalf("first encryption: %v", err)
	}

	second, err := cipher.Encrypt(ctx, key, []byte("secret"), nil)
	if err != nil {
		t.Fatalf("second encryption: %v", err)
	}

	if bytes.Equal(first.Nonce, second.Nonce) {
		t.Fatal("nonce collision detected")
	}

	if bytes.Equal(first.Ciphertext, second.Ciphertext) {
		t.Fatal("ciphertext should differ when nonce differs")
	}
}

func TestAESGCMRejectsModifiedCiphertext(t *testing.T) {
	cipher := NewAESGCM()
	ctx := context.Background()

	key, err := GenerateKey()
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	encrypted, err := cipher.Encrypt(
		ctx,
		key,
		[]byte("secret"),
		nil,
	)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}

	encrypted.Ciphertext[0] ^= 0x01

	_, err = cipher.Decrypt(ctx, key, encrypted, nil)

	if !errors.Is(err, ErrInvalidCiphertext) {
		t.Fatalf("expected ErrInvalidCiphertext, got %v", err)
	}
}

func TestAESGCMRejectsWrongKey(t *testing.T) {
	cipher := NewAESGCM()
	ctx := context.Background()

	key, err := GenerateKey()
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	wrongKey, err := GenerateKey()
	if err != nil {
		t.Fatalf("generate wrong key: %v", err)
	}

	encrypted, err := cipher.Encrypt(
		ctx,
		key,
		[]byte("secret"),
		nil,
	)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}

	_, err = cipher.Decrypt(ctx, wrongKey, encrypted, nil)

	if !errors.Is(err, ErrInvalidCiphertext) {
		t.Fatalf("expected ErrInvalidCiphertext, got %v", err)
	}
}

func TestAESGCMRejectsWrongAAD(t *testing.T) {
	cipher := NewAESGCM()
	ctx := context.Background()

	key, err := GenerateKey()
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	encrypted, err := cipher.Encrypt(
		ctx,
		key,
		[]byte("secret"),
		[]byte("entry-123"),
	)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}

	_, err = cipher.Decrypt(
		ctx,
		key,
		encrypted,
		[]byte("entry-999"),
	)

	if !errors.Is(err, ErrInvalidCiphertext) {
		t.Fatalf("expected ErrInvalidCiphertext, got %v", err)
	}
}

func TestAESGCMRejectsInvalidKeySize(t *testing.T) {
	cipher := NewAESGCM()

	_, err := cipher.Encrypt(
		context.Background(),
		make([]byte, 16),
		[]byte("secret"),
		nil,
	)

	if !errors.Is(err, ErrInvalidKeySize) {
		t.Fatalf("expected ErrInvalidKeySize, got %v", err)
	}
}

func TestAESGCMRejectsUnsupportedMetadata(t *testing.T) {
	cipher := NewAESGCM()
	key, err := GenerateKey()
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	tests := []struct {
		name      string
		encrypted vault.EncryptedValue
		wantErr   error
	}{
		{
			name: "unsupported algorithm",
			encrypted: vault.EncryptedValue{
				Algorithm: "AES-128-GCM",
				Version:   EncryptionVersion,
			},
			wantErr: ErrUnsupportedAlgorithm,
		},
		{
			name: "unsupported version",
			encrypted: vault.EncryptedValue{
				Algorithm: AlgorithmAES256GCM,
				Version:   99,
			},
			wantErr: ErrUnsupportedVersion,
		},
		{
			name: "invalid nonce",
			encrypted: vault.EncryptedValue{
				Algorithm:  AlgorithmAES256GCM,
				Version:    EncryptionVersion,
				Nonce:      []byte("invalid"),
				Ciphertext: make([]byte, 16),
			},
			wantErr: ErrInvalidNonceSize,
		},
		{
			name: "truncated ciphertext",
			encrypted: vault.EncryptedValue{
				Algorithm:  AlgorithmAES256GCM,
				Version:    EncryptionVersion,
				Nonce:      make([]byte, NonceSize),
				Ciphertext: []byte{1, 2, 3},
			},
			wantErr: ErrInvalidCiphertext,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := cipher.Decrypt(
				context.Background(),
				key,
				tt.encrypted,
				nil,
			)

			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("expected %v, got %v", tt.wantErr, err)
			}
		})
	}
}
