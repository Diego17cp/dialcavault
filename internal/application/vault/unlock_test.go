package vault

import (
	"context"
	"errors"
	"testing"

	domainvault "github.com/Diego17cp/dialcavault/internal/domain/vault"
)

func newUnlockFixture(
	t *testing.T,
) (
	*UnlockVault,
	*testVaultRepository,
	*testKeyProtector,
	*testVaultSessionStore,
	domainvault.ID,
) {
	t.Helper()

	id := testVaultID()
	key := testDataKey()

	repository := newTestVaultRepository()
	protector := newTestKeyProtector()
	cipher := &testSecretCipher{}
	sessions := newTestVaultSessionStore()

	record := testReadyVaultRecord(t, id, key)
	repository.records[id] = record
	protector.keys[string(id)] = append([]byte(nil), key...)

	uc := NewUnlockVault(
		repository,
		protector,
		cipher,
		sessions,
	)

	return uc, repository, protector, sessions, id
}

func TestUnlockVaultSuccess(t *testing.T) {
	uc, _, _, sessions, id := newUnlockFixture(t)

	if err := uc.Execute(context.Background(), id); err != nil {
		t.Fatalf("unlock vault: %v", err)
	}

	if !sessions.IsUnlocked(id) {
		t.Fatal("vault should be unlocked")
	}

	err := sessions.WithKey(context.Background(), id, func(key []byte) error {
		if string(key) != string(testDataKey()) {
			t.Fatal("stored key does not match original data key")
		}
		return nil
	})
	if err != nil {
		t.Fatalf("read unlocked key: %v", err)
	}
}

func TestUnlockVaultNotFound(t *testing.T) {
	repository := newTestVaultRepository()
	protector := newTestKeyProtector()
	sessions := newTestVaultSessionStore()

	uc := NewUnlockVault(
		repository,
		protector,
		&testSecretCipher{},
		sessions,
	)

	err := uc.Execute(context.Background(), testVaultID())

	if !errors.Is(err, ErrVaultNotFound) {
		t.Fatalf("expected ErrVaultNotFound, got %v", err)
	}

	if protector.unprotectCalls != 0 {
		t.Fatal("protector must not be called for a missing vault")
	}
}

func TestUnlockVaultRejectsProvisioningVault(t *testing.T) {
	uc, repository, protector, sessions, id := newUnlockFixture(t)

	v, err := domainvault.New(
		id,
		"Pending Vault",
		testReadyVaultRecord(t, id, testDataKey()).Vault.CreatedAt(),
	)
	if err != nil {
		t.Fatalf("create provisioning vault: %v", err)
	}

	repository.records[id] = VaultRecord{
		Vault: v,
	}

	err = uc.Execute(context.Background(), id)

	if !errors.Is(err, ErrVaultNotReady) {
		t.Fatalf("expected ErrVaultNotReady, got %v", err)
	}

	if protector.unprotectCalls != 0 {
		t.Fatal("protector must not be called for a provisioning vault")
	}

	if sessions.IsUnlocked(id) {
		t.Fatal("provisioning vault must not be unlocked")
	}
}

func TestUnlockVaultRejectsAlreadyUnlockedVault(t *testing.T) {
	uc, _, protector, sessions, id := newUnlockFixture(t)

	if err := sessions.Store(id, testDataKey()); err != nil {
		t.Fatalf("store session key: %v", err)
	}

	err := uc.Execute(context.Background(), id)

	if !errors.Is(err, ErrVaultAlreadyUnlocked) {
		t.Fatalf("expected ErrVaultAlreadyUnlocked, got %v", err)
	}

	if protector.unprotectCalls != 0 {
		t.Fatal("protector must not be called for an already unlocked vault")
	}
}

func TestUnlockVaultKeyRecoveryFailure(t *testing.T) {
	uc, _, protector, sessions, id := newUnlockFixture(t)

	recoveryErr := errors.New("operating system key store unavailable")
	protector.unprotectErr = recoveryErr

	err := uc.Execute(context.Background(), id)

	if !errors.Is(err, ErrKeyRecoveryFailed) {
		t.Fatalf("expected ErrKeyRecoveryFailed, got %v", err)
	}

	if !errors.Is(err, recoveryErr) {
		t.Fatalf("expected underlying recovery error, got %v", err)
	}

	if sessions.IsUnlocked(id) {
		t.Fatal("vault must remain locked after key recovery failure")
	}
}

func TestUnlockVaultRejectsInvalidDataKeySize(t *testing.T) {
	uc, _, protector, sessions, id := newUnlockFixture(t)

	protector.keys[string(id)] = []byte("short-key")

	err := uc.Execute(context.Background(), id)

	if !errors.Is(err, ErrInvalidDataKey) {
		t.Fatalf("expected ErrInvalidDataKey, got %v", err)
	}

	if sessions.IsUnlocked(id) {
		t.Fatal("vault must remain locked after invalid key recovery")
	}
}

func TestUnlockVaultKeyVerificationFailure(t *testing.T) {
	uc, _, _, sessions, id := newUnlockFixture(t)

	cipher := &testSecretCipher{
		decryptErr: errors.New("authentication failed"),
	}

	uc.cipher = cipher

	err := uc.Execute(context.Background(), id)

	if !errors.Is(err, ErrKeyVerificationFailed) {
		t.Fatalf("expected ErrKeyVerificationFailed, got %v", err)
	}

	if sessions.IsUnlocked(id) {
		t.Fatal("vault must remain locked after key verification failure")
	}
}

func TestUnlockVaultRejectsIncorrectKeyCheckPlaintext(t *testing.T) {
	uc, repository, _, sessions, id := newUnlockFixture(t)

	record := repository.records[id]
	record.KeyCheck.Ciphertext = []byte("incorrect-key-check")
	repository.records[id] = record

	err := uc.Execute(context.Background(), id)

	if !errors.Is(err, ErrKeyVerificationFailed) {
		t.Fatalf("expected ErrKeyVerificationFailed, got %v", err)
	}

	if sessions.IsUnlocked(id) {
		t.Fatal("vault must remain locked when key check plaintext is invalid")
	}
}

func TestUnlockVaultSessionStoreFailure(t *testing.T) {
	uc, _, _, sessions, id := newUnlockFixture(t)

	storeErr := errors.New("session storage failed")
	sessions.storeErr = storeErr

	err := uc.Execute(context.Background(), id)

	if !errors.Is(err, storeErr) {
		t.Fatalf("expected session storage error, got %v", err)
	}

	if sessions.IsUnlocked(id) {
		t.Fatal("vault must remain locked when session storage fails")
	}
}

func TestUnlockVaultRejectsCanceledContext(t *testing.T) {
	uc, _, protector, sessions, id := newUnlockFixture(t)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	err := uc.Execute(ctx, id)

	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}

	if protector.unprotectCalls != 0 {
		t.Fatal("protector must not be called with a canceled context")
	}

	if sessions.IsUnlocked(id) {
		t.Fatal("vault must remain locked")
	}
}

func TestUnlockVaultWipesRecoveredKey(t *testing.T) {
	uc, _, protector, _, id := newUnlockFixture(t)

	if err := uc.Execute(context.Background(), id); err != nil {
		t.Fatalf("unlock vault: %v", err)
	}

	if protector.unprotectedKey == nil {
		t.Fatal("expected Unprotect to return a key buffer")
	}

	assertWipedKey(t, protector.unprotectedKey)
}

func TestUnlockVaultWipesKeyWhenVerificationFails(t *testing.T) {
	uc, _, protector, sessions, id := newUnlockFixture(t)

	uc.cipher = &testSecretCipher{
		decryptErr: errors.New("authentication failed"),
	}

	err := uc.Execute(context.Background(), id)

	if !errors.Is(err, ErrKeyVerificationFailed) {
		t.Fatalf("expected ErrKeyVerificationFailed, got %v", err)
	}

	if protector.unprotectedKey == nil {
		t.Fatal("expected Unprotect to return a key buffer")
	}

	assertWipedKey(t, protector.unprotectedKey)

	if sessions.IsUnlocked(id) {
		t.Fatal("vault must remain locked after verification failure")
	}
}

func TestUnlockVaultWipesKeyWhenSessionStoreFails(t *testing.T) {
	uc, _, protector, sessions, id := newUnlockFixture(t)

	sessions.storeErr = errors.New("session storage failed")

	err := uc.Execute(context.Background(), id)

	if !errors.Is(err, sessions.storeErr) {
		t.Fatalf("expected session storage error, got %v", err)
	}

	if protector.unprotectedKey == nil {
		t.Fatal("expected Unprotect to return a key buffer")
	}

	assertWipedKey(t, protector.unprotectedKey)

	if sessions.IsUnlocked(id) {
		t.Fatal("vault must remain locked after session storage failure")
	}
}

func assertWipedKey(t *testing.T, key []byte) {
	t.Helper()

	for i, b := range key {
		if b != 0 {
			t.Fatalf("expected key to be wiped at index %d, got %d", i, b)
		}
	}
}
