package session

import (
	"context"
	"errors"
	"testing"

	appvault "github.com/Diego17cp/dialcavault/internal/application/vault"
	domainvault "github.com/Diego17cp/dialcavault/internal/domain/vault"
)

func TestStoreAndUseKey(t *testing.T) {
	sessions := NewMemoryVaultSessions()
	id := domainvault.ID("vault-123")
	key := make([]byte, 32)
	key[0] = 42

	if err := sessions.Store(id, key); err != nil {
		t.Fatalf("store: %v", err)
	}

	if !sessions.IsUnlocked(id) {
		t.Fatal("vault should be unlocked")
	}

	err := sessions.WithKey(context.Background(), id, func(temporary []byte) error {
		if temporary[0] != 42 {
			t.Fatal("unexpected key value")
		}

		temporary[0] = 99
		return nil
	})

	if err != nil {
		t.Fatalf("use key: %v", err)
	}

	err = sessions.WithKey(context.Background(), id, func(temporary []byte) error {
		if temporary[0] != 42 {
			t.Fatal("stored key was modified")
		}
		return nil
	})

	if err != nil {
		t.Fatalf("use key again: %v", err)
	}
}

func TestStoreRejectsDuplicateSession(t *testing.T) {
	sessions := NewMemoryVaultSessions()
	id := domainvault.ID("vault-123")
	key := make([]byte, 32)

	if err := sessions.Store(id, key); err != nil {
		t.Fatal(err)
	}

	err := sessions.Store(id, key)

	if !errors.Is(err, appvault.ErrVaultAlreadyUnlocked) {
		t.Fatalf("expected ErrVaultAlreadyUnlocked, got %v", err)
	}
}

func TestLockRemovesSession(t *testing.T) {
	sessions := NewMemoryVaultSessions()
	id := domainvault.ID("vault-123")
	key := make([]byte, 32)

	if err := sessions.Store(id, key); err != nil {
		t.Fatal(err)
	}

	if err := sessions.Lock(context.Background(), id); err != nil {
		t.Fatal(err)
	}

	if sessions.IsUnlocked(id) {
		t.Fatal("vault should be locked")
	}

	err := sessions.WithKey(context.Background(), id, func([]byte) error {
		return nil
	})

	if !errors.Is(err, appvault.ErrVaultLocked) {
		t.Fatalf("expected ErrVaultLocked, got %v", err)
	}
}

func TestLockIsIdempotent(t *testing.T) {
	sessions := NewMemoryVaultSessions()
	id := domainvault.ID("vault-123")

	if err := sessions.Lock(context.Background(), id); err != nil {
		t.Fatalf("first lock: %v", err)
	}

	if err := sessions.Lock(context.Background(), id); err != nil {
		t.Fatalf("second lock: %v", err)
	}
}

func TestStoreRejectsInvalidKeySize(t *testing.T) {
	sessions := NewMemoryVaultSessions()

	err := sessions.Store(
		domainvault.ID("vault-123"),
		[]byte("invalid"),
	)

	if !errors.Is(err, appvault.ErrInvalidDataKey) {
		t.Fatalf("expected ErrInvalidDataKey, got %v", err)
	}
}

func TestMemoryVaultSessionsStoreCopiesKey(t *testing.T) {
	sessions := NewMemoryVaultSessions()
	id := domainvault.ID("vault-copy-test")
	originalKey := make([]byte, 32)
	originalKey[0] = 42
	expectedKey := append([]byte(nil), originalKey...)

	if err := sessions.Store(id, originalKey); err != nil {
		t.Fatalf("store session: %v", err)
	}

	for i := range originalKey {
		originalKey[i] = 0
	}

	err := sessions.WithKey(context.Background(), id, func(key []byte) error {
		if len(key) != len(expectedKey) {
			t.Fatalf("expected key length %d, got %d", len(expectedKey), len(key))
		}

		for i := range expectedKey {
			if key[i] != expectedKey[i] {
				t.Fatalf("stored key changed at index %d", i)
			}
		}

		return nil
	})
	if err != nil {
		t.Fatalf("read stored key: %v", err)
	}
}

func TestMemoryVaultSessionsLockWipesStoredKey(t *testing.T) {
	sessions := NewMemoryVaultSessions()
	id := domainvault.ID("vault-lock-test")

	key := make([]byte, 32)
	key[0] = 42

	if err := sessions.Store(id, key); err != nil {
		t.Fatalf("store session: %v", err)
	}

	var storedKey []byte

	err := sessions.WithKey(context.Background(), id, func(sessionKey []byte) error {
		storedKey = sessionKey
		return nil
	})
	if err != nil {
		t.Fatalf("read stored key: %v", err)
	}

	if err := sessions.Lock(context.Background(), id); err != nil {
		t.Fatalf("lock session: %v", err)
	}

	if sessions.IsUnlocked(id) {
		t.Fatal("session should be locked")
	}

	for i, b := range storedKey {
		if b != 0 {
			t.Fatalf("expected stored key to be wiped at index %d, got %d", i, b)
		}
	}
}
