//go:build windows

package dpapi

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/Diego17cp/dialcavault/internal/application/vault"
)

func TestDPAPIProtectUnprotect(t *testing.T) {
	protector := NewDPAPIKeyProtector()
	ctx := context.Background()

	originalKey := bytes.Repeat([]byte{0x42}, vaultDataKeySize)

	protected, err := protector.Protect(ctx, "vault-123", originalKey)
	if err != nil {
		t.Fatalf("protect key: %v", err)
	}

	if protected.Provider != ProviderName {
		t.Fatalf("unexpected provider: %s", protected.Provider)
	}

	if protected.Version != ProviderVersion {
		t.Fatalf("unexpected version: %d", protected.Version)
	}

	recoveredKey, err := protector.Unprotect(ctx, "vault-123", protected)
	if err != nil {
		t.Fatalf("unprotect key: %v", err)
	}

	if !bytes.Equal(originalKey, recoveredKey) {
		t.Fatal("recovered key does not match original key")
	}
}

func TestDPAPIRejectsDifferentVaultID(t *testing.T) {
	protector := NewDPAPIKeyProtector()
	ctx := context.Background()

	key := bytes.Repeat([]byte{0x42}, vaultDataKeySize)

	protected, err := protector.Protect(ctx, "vault-123", key)
	if err != nil {
		t.Fatalf("protect key: %v", err)
	}

	_, err = protector.Unprotect(ctx, "vault-999", protected)
	if err == nil {
		t.Fatal("expected error when using a different vault ID")
	}
}

func TestDPAPIRejectsInvalidKeySize(t *testing.T) {
	protector := NewDPAPIKeyProtector()

	_, err := protector.Protect(
		context.Background(),
		"vault-123",
		[]byte("short-key"),
	)

	if !errors.Is(err, ErrInvalidKeySize) {
		t.Fatalf("expected ErrInvalidKeySize, got %v", err)
	}
}

func TestDPAPIRejectsInvalidProvider(t *testing.T) {
	protector := NewDPAPIKeyProtector()

	_, err := protector.Unprotect(
		context.Background(),
		"vault-123",
		vault.ProtectedKey{
			Provider: "unknown-provider",
			Version:  1,
			Payload:  []byte{1, 2, 3},
		},
	)

	if !errors.Is(err, ErrInvalidProtectedKey) {
		t.Fatalf("expected ErrInvalidProtectedKey, got %v", err)
	}
}

func TestDPAPIRejectsCanceledContext(t *testing.T) {
	protector := NewDPAPIKeyProtector()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := protector.Protect(
		ctx,
		"vault-123",
		bytes.Repeat([]byte{0x42}, vaultDataKeySize),
	)

	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
}
