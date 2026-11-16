package vault

import (
	"context"
	"errors"
	"testing"

	domainvault "github.com/Diego17cp/dialcavault/internal/domain/vault"
)

func TestRecoverInitializationsSuccess(t *testing.T) {
	repository := newTestVaultRepository()
	protector := newTestKeyProtector()

	id1 := domainvault.ID("pending-vault-001")
	id2 := domainvault.ID("pending-vault-002")

	addProvisioningVault(t, repository, id1)
	addProvisioningVault(t, repository, id2)

	protector.keys[string(id1)] = testDataKey()
	protector.keys[string(id2)] = testDataKey()

	uc := NewRecoverInitializations(repository, protector)

	if err := uc.Execute(context.Background()); err != nil {
		t.Fatalf("recover initializations: %v", err)
	}

	if len(repository.records) != 0 {
		t.Fatalf("expected no pending records, got %d",
			len(repository.records))
	}

	if len(protector.keys) != 0 {
		t.Fatalf("expected no protected keys, got %d",
			len(protector.keys))
	}

	if protector.deleteCalls != 2 {
		t.Fatalf("expected two key deletions, got %d",
			protector.deleteCalls)
	}

	if repository.deleteCalls != 2 {
		t.Fatalf("expected two record deletions, got %d",
			repository.deleteCalls)
	}
}

func TestRecoverInitializationsListFailure(t *testing.T) {
	repository := newTestVaultRepository()
	protector := newTestKeyProtector()

	listErr := errors.New("database unavailable")
	repository.listErr = listErr

	uc := NewRecoverInitializations(repository, protector)

	err := uc.Execute(context.Background())

	if !errors.Is(err, listErr) {
		t.Fatalf("expected list error, got %v", err)
	}

	if protector.deleteCalls != 0 {
		t.Fatal("protector must not be called when listing fails")
	}

	if repository.deleteCalls != 0 {
		t.Fatal("records must not be deleted when listing fails")
	}
}

func TestRecoverInitializationsStopsWhenKeyDeletionFails(t *testing.T) {
	repository := newTestVaultRepository()
	protector := newTestKeyProtector()

	id := domainvault.ID("pending-vault-001")
	addProvisioningVault(t, repository, id)

	deleteErr := errors.New("key store unavailable")
	protector.deleteErr = deleteErr

	uc := NewRecoverInitializations(repository, protector)

	err := uc.Execute(context.Background())

	if !errors.Is(err, deleteErr) {
		t.Fatalf("expected key deletion error, got %v", err)
	}

	if _, exists := repository.records[id]; !exists {
		t.Fatal("provisioning record must remain when key deletion fails")
	}

	if repository.deleteCalls != 0 {
		t.Fatal("provisioning record must not be deleted after key deletion failure")
	}
}

func TestRecoverInitializationsReportsRecordDeletionFailure(t *testing.T) {
	repository := newTestVaultRepository()
	protector := newTestKeyProtector()

	id := domainvault.ID("pending-vault-001")
	addProvisioningVault(t, repository, id)

	protector.keys[string(id)] = testDataKey()

	deleteErr := errors.New("database deletion failed")
	repository.deleteErr = deleteErr

	uc := NewRecoverInitializations(repository, protector)

	err := uc.Execute(context.Background())

	if !errors.Is(err, deleteErr) {
		t.Fatalf("expected record deletion error, got %v", err)
	}

	if _, exists := protector.keys[string(id)]; exists {
		t.Fatal("protected key should already have been deleted")
	}

	if _, exists := repository.records[id]; !exists {
		t.Fatal("provisioning record must remain when its deletion fails")
	}
}

func TestRecoverInitializationsRejectsCanceledContext(t *testing.T) {
	repository := newTestVaultRepository()
	protector := newTestKeyProtector()

	id := domainvault.ID("pending-vault-001")
	addProvisioningVault(t, repository, id)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	uc := NewRecoverInitializations(repository, protector)

	err := uc.Execute(ctx)

	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}

	if protector.deleteCalls != 0 {
		t.Fatal("protector must not be called with a canceled context")
	}

	if _, exists := repository.records[id]; !exists {
		t.Fatal("pending record must remain")
	}
}
