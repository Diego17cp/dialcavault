package vault

import (
	"context"
	"errors"
	"testing"
	"time"

	domainvault "github.com/Diego17cp/dialcavault/internal/domain/vault"
)

var (
	errPartialProtect = errors.New("partial key protection failure")
	errKeyDelete      = errors.New("key deletion failure")
)

type partialFailureProtector struct {
	stored       bool
	deleteErr    error
	deleteCalls  int
	deleteCtxErr error

	cancelOnProtect context.CancelFunc
}

func (p *partialFailureProtector) Protect(
	_ context.Context,
	_ string,
	_ []byte,
) (ProtectedKey, error) {
	p.stored = true

	if p.cancelOnProtect != nil {
		p.cancelOnProtect()
	}

	return ProtectedKey{}, errPartialProtect
}

func (p *partialFailureProtector) Unprotect(
	context.Context,
	string,
	ProtectedKey,
) ([]byte, error) {
	return nil, errors.New("not implemented")
}

func (p *partialFailureProtector) Delete(
	ctx context.Context,
	_ string,
) error {
	p.deleteCalls++
	p.deleteCtxErr = ctx.Err()

	if p.deleteErr != nil {
		return p.deleteErr
	}

	p.stored = false
	return nil
}

type partialFailureRepository struct {
	records map[domainvault.ID]VaultRecord
}

func newPartialFailureRepository() *partialFailureRepository {
	return &partialFailureRepository{
		records: make(map[domainvault.ID]VaultRecord),
	}
}

func (r *partialFailureRepository) BeginInitialization(
	_ context.Context,
	v *domainvault.Vault,
) error {
	if _, exists := r.records[v.ID()]; exists {
		return ErrVaultAlreadyExists
	}

	snapshot, err := domainvault.Reconstitute(
		v.ID(),
		v.Name(),
		v.CreatedAt(),
		v.UpdatedAt(),
		v.FormatVersion(),
		v.Status(),
	)
	if err != nil {
		return err
	}

	r.records[v.ID()] = VaultRecord{
		Vault: snapshot,
	}

	return nil
}

func (r *partialFailureRepository) CompleteInitialization(
	_ context.Context,
	record VaultRecord,
) error {
	current, exists := r.records[record.Vault.ID()]
	if !exists {
		return ErrVaultNotFound
	}

	if current.Vault.Status() != domainvault.StatusProvisioning {
		return ErrVaultConflict
	}

	r.records[record.Vault.ID()] = record
	return nil
}

func (r *partialFailureRepository) GetByID(
	_ context.Context,
	id domainvault.ID,
) (VaultRecord, error) {
	record, exists := r.records[id]
	if !exists {
		return VaultRecord{}, ErrVaultNotFound
	}

	return record, nil
}

func (r *partialFailureRepository) ListProvisioning(
	_ context.Context,
) ([]domainvault.ID, error) {
	var ids []domainvault.ID

	for id, record := range r.records {
		if record.Vault.Status() == domainvault.StatusProvisioning {
			ids = append(ids, id)
		}
	}

	return ids, nil
}

func (r *partialFailureRepository) DeleteProvisioning(
	_ context.Context,
	id domainvault.ID,
) error {
	record, exists := r.records[id]
	if !exists {
		return nil
	}

	if record.Vault.Status() != domainvault.StatusProvisioning {
		return ErrVaultConflict
	}

	delete(r.records, id)
	return nil
}

type partialFailureCipher struct{}

func (partialFailureCipher) Encrypt(
	_ context.Context,
	_ []byte,
	plaintext []byte,
	_ []byte,
) (EncryptedValue, error) {
	return EncryptedValue{
		Algorithm:  "test",
		Nonce:      []byte("nonce"),
		Ciphertext: append([]byte(nil), plaintext...),
		Version:    1,
	}, nil
}

func (partialFailureCipher) Decrypt(
	context.Context,
	[]byte,
	EncryptedValue,
	[]byte,
) ([]byte, error) {
	return nil, errors.New("not implemented")
}

type partialFailureKeyGenerator struct{}

func (partialFailureKeyGenerator) Generate() ([]byte, error) {
	return make([]byte, 32), nil
}

func newPartialFailureUseCase(
	repository *partialFailureRepository,
	protector *partialFailureProtector,
) *InitializeVault {
	return NewInitializeVault(
		repository,
		protector,
		partialFailureCipher{},
		partialFailureKeyGenerator{},
	)
}

func executePartialFailureInitialization(
	ctx context.Context,
	uc *InitializeVault,
) error {
	return uc.Execute(ctx, InitializeVaultInput{
		ID:   domainvault.ID("partial-failure-test"),
		Name: "Partial Failure Test",
	})
}

func TestInitializeVaultProtectFailureCleansPartialKey(t *testing.T) {
	repository := newPartialFailureRepository()
	protector := &partialFailureProtector{}
	uc := newPartialFailureUseCase(repository, protector)

	err := executePartialFailureInitialization(
		context.Background(),
		uc,
	)

	if !errors.Is(err, ErrKeyProtectionFailed) {
		t.Fatalf("expected ErrKeyProtectionFailed, got %v", err)
	}

	if protector.deleteCalls != 1 {
		t.Fatalf("expected one key deletion, got %d", protector.deleteCalls)
	}

	if protector.stored {
		t.Fatal("expected partially stored key to be deleted")
	}

	if _, exists := repository.records["partial-failure-test"]; exists {
		t.Fatal("expected provisioning record to be deleted")
	}
}

func TestInitializeVaultProtectFailureRetainsRecordWhenDeleteFails(t *testing.T) {
	repository := newPartialFailureRepository()
	protector := &partialFailureProtector{
		deleteErr: errKeyDelete,
	}
	uc := newPartialFailureUseCase(repository, protector)

	err := executePartialFailureInitialization(
		context.Background(),
		uc,
	)

	if !errors.Is(err, ErrKeyProtectionFailed) {
		t.Fatalf("expected ErrKeyProtectionFailed, got %v", err)
	}

	if !errors.Is(err, errKeyDelete) {
		t.Fatalf("expected key deletion error to be wrapped, got %v", err)
	}

	if protector.deleteCalls != 1 {
		t.Fatalf("expected one key deletion attempt, got %d", protector.deleteCalls)
	}

	if !protector.stored {
		t.Fatal("expected partially stored key to remain after deletion failure")
	}

	record, exists := repository.records["partial-failure-test"]
	if !exists {
		t.Fatal("expected provisioning record to be retained")
	}

	if record.Vault.Status() != domainvault.StatusProvisioning {
		t.Fatalf(
			"expected provisioning status, got %q",
			record.Vault.Status(),
		)
	}
}

func TestInitializeVaultCleanupUsesIndependentContext(t *testing.T) {
	repository := newPartialFailureRepository()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	protector := &partialFailureProtector{
		cancelOnProtect: cancel,
	}

	uc := newPartialFailureUseCase(repository, protector)

	err := executePartialFailureInitialization(ctx, uc)

	if !errors.Is(err, ErrKeyProtectionFailed) {
		t.Fatalf("expected ErrKeyProtectionFailed, got %v", err)
	}

	if protector.deleteCalls != 1 {
		t.Fatalf("expected one key deletion, got %d", protector.deleteCalls)
	}

	if protector.deleteCtxErr != nil {
		t.Fatalf(
			"expected cleanup context not to be canceled, got %v",
			protector.deleteCtxErr,
		)
	}

	if protector.stored {
		t.Fatal("expected partially stored key to be deleted")
	}

	if _, exists := repository.records["partial-failure-test"]; exists {
		t.Fatal("expected provisioning record to be deleted")
	}
}

var (
	_ KeyProtector     = (*partialFailureProtector)(nil)
	_ VaultRepository  = (*partialFailureRepository)(nil)
	_ SecretCipher     = partialFailureCipher{}
	_ DataKeyGenerator = partialFailureKeyGenerator{}
)

func TestPartialFailureTestFixtureUsesUTC(t *testing.T) {
	now := time.Now()
	v, err := domainvault.New(
		domainvault.ID("fixture"),
		"Fixture",
		now,
	)
	if err != nil {
		t.Fatal(err)
	}

	if v.CreatedAt().Location() != time.UTC {
		t.Fatalf("expected UTC timestamp, got %v", v.CreatedAt().Location())
	}
}
