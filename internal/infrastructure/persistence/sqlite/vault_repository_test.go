package sqlite

import (
	"context"
	"errors"
	"testing"
	"time"

	appvault "github.com/Diego17cp/dialcavault/internal/application/vault"
	domainvault "github.com/Diego17cp/dialcavault/internal/domain/vault"
	sqlitemigrations "github.com/Diego17cp/dialcavault/migrations/sqlite"
)

func setupVaultRepository(t *testing.T) (*VaultRepository, context.Context) {
	t.Helper()

	ctx := context.Background()

	db, err := Open(ctx, ":memory:")
	if err != nil {
		t.Fatalf("open database: %v", err)
	}

	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})

	migrator := NewMigrator(db.SQL(), sqlitemigrations.FS)

	if err := migrator.Run(ctx); err != nil {
		t.Fatalf("run migrations: %v", err)
	}

	return NewVaultRepository(db.SQL()), ctx
}

func newProvisioningVault(t *testing.T) *domainvault.Vault {
	t.Helper()

	v, err := domainvault.New(
		domainvault.ID("vault-test-001"),
		"Test Vault",
		time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC),
	)
	if err != nil {
		t.Fatalf("create vault: %v", err)
	}

	return v
}

func newReadyRecord(t *testing.T) appvault.VaultRecord {
	t.Helper()

	v := newProvisioningVault(t)

	if err := v.Activate(); err != nil {
		t.Fatalf("activate vault: %v", err)
	}

	return appvault.VaultRecord{
		Vault: v,
		ProtectedKey: appvault.ProtectedKey{
			Provider:  "test-provider",
			Version:   1,
			Payload:   []byte("protected-data-key"),
			Reference: "test-reference",
		},
		KeyCheck: appvault.EncryptedValue{
			Algorithm:  "AES-256-GCM",
			Nonce:      []byte("123456789012"),
			Ciphertext: []byte("encrypted-key-check"),
			Version:    1,
		},
	}
}

func TestBeginInitialization(t *testing.T) {
	repo, ctx := setupVaultRepository(t)
	v := newProvisioningVault(t)

	if err := repo.BeginInitialization(ctx, v); err != nil {
		t.Fatalf("begin initialization: %v", err)
	}

	record, err := repo.GetByID(ctx, v.ID())
	if err != nil {
		t.Fatalf("get provisioning vault: %v", err)
	}

	if record.Vault.Status() != domainvault.StatusProvisioning {
		t.Fatalf("expected provisioning, got %q", record.Vault.Status())
	}

	if record.ProtectedKey.Payload != nil {
		t.Fatal("provisioning vault must not contain a protected key")
	}
}

func TestCompleteInitialization(t *testing.T) {
	repo, ctx := setupVaultRepository(t)
	record := newReadyRecord(t)

	if err := repo.BeginInitialization(ctx, newProvisioningVault(t)); err != nil {
		t.Fatalf("begin initialization: %v", err)
	}

	if err := repo.CompleteInitialization(ctx, record); err != nil {
		t.Fatalf("complete initialization: %v", err)
	}

	stored, err := repo.GetByID(ctx, record.Vault.ID())
	if err != nil {
		t.Fatalf("get completed vault: %v", err)
	}

	if stored.Vault.Status() != domainvault.StatusReady {
		t.Fatalf("expected ready, got %q", stored.Vault.Status())
	}

	if stored.ProtectedKey.Provider != record.ProtectedKey.Provider {
		t.Fatal("protected key provider was not persisted")
	}

	if string(stored.ProtectedKey.Payload) != string(record.ProtectedKey.Payload) {
		t.Fatal("protected key payload was not persisted")
	}

	if stored.KeyCheck.Algorithm != record.KeyCheck.Algorithm {
		t.Fatal("key check algorithm was not persisted")
	}

	if string(stored.KeyCheck.Nonce) != string(record.KeyCheck.Nonce) {
		t.Fatal("key check nonce was not persisted")
	}

	if string(stored.KeyCheck.Ciphertext) != string(record.KeyCheck.Ciphertext) {
		t.Fatal("key check ciphertext was not persisted")
	}
}

func TestCompleteInitializationRejectsSecondCompletion(t *testing.T) {
	repo, ctx := setupVaultRepository(t)
	record := newReadyRecord(t)

	if err := repo.BeginInitialization(ctx, newProvisioningVault(t)); err != nil {
		t.Fatalf("begin initialization: %v", err)
	}

	if err := repo.CompleteInitialization(ctx, record); err != nil {
		t.Fatalf("first completion: %v", err)
	}

	err := repo.CompleteInitialization(ctx, record)
	if !errors.Is(err, appvault.ErrVaultConflict) {
		t.Fatalf("expected ErrVaultConflict, got %v", err)
	}
}

func TestDeleteProvisioning(t *testing.T) {
	repo, ctx := setupVaultRepository(t)
	v := newProvisioningVault(t)

	if err := repo.BeginInitialization(ctx, v); err != nil {
		t.Fatalf("begin initialization: %v", err)
	}

	if err := repo.DeleteProvisioning(ctx, v.ID()); err != nil {
		t.Fatalf("delete provisioning vault: %v", err)
	}

	_, err := repo.GetByID(ctx, v.ID())
	if err != appvault.ErrVaultNotFound {
		t.Fatalf("expected ErrVaultNotFound, got %v", err)
	}
}

func TestDeleteProvisioningIsIdempotent(t *testing.T) {
	repo, ctx := setupVaultRepository(t)
	v := newProvisioningVault(t)

	if err := repo.DeleteProvisioning(ctx, v.ID()); err != nil {
		t.Fatalf("delete missing vault: %v", err)
	}

	if err := repo.DeleteProvisioning(ctx, v.ID()); err != nil {
		t.Fatalf("repeat delete: %v", err)
	}
}

func TestDeleteProvisioningCannotDeleteReadyVault(t *testing.T) {
	repo, ctx := setupVaultRepository(t)
	record := newReadyRecord(t)

	if err := repo.BeginInitialization(ctx, newProvisioningVault(t)); err != nil {
		t.Fatalf("begin initialization: %v", err)
	}

	if err := repo.CompleteInitialization(ctx, record); err != nil {
		t.Fatalf("complete initialization: %v", err)
	}

	err := repo.DeleteProvisioning(ctx, record.Vault.ID())
	if err != ErrVaultNotProvisioning {
		t.Fatalf("expected ErrVaultNotProvisioning, got %v", err)
	}

	stored, err := repo.GetByID(ctx, record.Vault.ID())
	if err != nil {
		t.Fatalf("get ready vault: %v", err)
	}

	if stored.Vault.Status() != domainvault.StatusReady {
		t.Fatal("ready vault was unexpectedly deleted or modified")
	}
}

func TestCompleteInitializationRollsBackOnFailure(t *testing.T) {
	repo, ctx := setupVaultRepository(t)
	record := newReadyRecord(t)

	if err := repo.BeginInitialization(ctx, newProvisioningVault(t)); err != nil {
		t.Fatalf("begin initialization: %v", err)
	}

	_, err := repo.db.ExecContext(ctx, `
		CREATE TRIGGER reject_vault_activation
		BEFORE UPDATE OF status ON vaults
		WHEN NEW.status = 'ready'
		BEGIN
			SELECT RAISE(ABORT, 'simulated activation failure');
		END;
	`)
	if err != nil {
		t.Fatalf("create failure trigger: %v", err)
	}

	err = repo.CompleteInitialization(ctx, record)
	if err == nil {
		t.Fatal("expected completion to fail")
	}

	stored, err := repo.GetByID(ctx, record.Vault.ID())
	if err != nil {
		t.Fatalf("get vault after rollback: %v", err)
	}

	if stored.Vault.Status() != domainvault.StatusProvisioning {
		t.Fatalf("expected provisioning after rollback, got %q", stored.Vault.Status())
	}

	if len(stored.ProtectedKey.Payload) != 0 {
		t.Fatal("protected key was persisted despite transaction failure")
	}

	if len(stored.KeyCheck.Ciphertext) != 0 {
		t.Fatal("key check was persisted despite transaction failure")
	}
}
