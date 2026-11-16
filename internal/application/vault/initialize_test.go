package vault

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	domainvault "github.com/Diego17cp/dialcavault/internal/domain/vault"
)

type testVaultRepository struct {
	records map[domainvault.ID]VaultRecord

	beginErr    error
	completeErr error
	getErr      error
	listErr     error
	deleteErr   error

	completeCalls int
	deleteCalls   int
}

var _ VaultRepository = (*testVaultRepository)(nil)

func newTestVaultRepository() *testVaultRepository {
	return &testVaultRepository{
		records: make(map[domainvault.ID]VaultRecord),
	}
}

func cloneTestVault(
	t *testing.T,
	original *domainvault.Vault,
) *domainvault.Vault {
	t.Helper()

	cloned, err := domainvault.Reconstitute(
		original.ID(),
		original.Name(),
		original.CreatedAt(),
		original.UpdatedAt(),
		original.FormatVersion(),
		original.Status(),
	)
	if err != nil {
		t.Fatalf("clone vault: %v", err)
	}

	return cloned
}

func cloneTestVaultForRepository(
	original *domainvault.Vault,
) *domainvault.Vault {
	cloned, err := domainvault.Reconstitute(
		original.ID(),
		original.Name(),
		original.CreatedAt(),
		original.UpdatedAt(),
		original.FormatVersion(),
		original.Status(),
	)
	if err != nil {
		panic(fmt.Sprintf("clone test vault: %v", err))
	}

	return cloned
}

func (r *testVaultRepository) BeginInitialization(
	ctx context.Context,
	v *domainvault.Vault,
) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	if r.beginErr != nil {
		return r.beginErr
	}

	r.records[v.ID()] = VaultRecord{
		Vault: cloneTestVaultForRepository(v),
	}

	return nil
}
func (r *testVaultRepository) CompleteInitialization(
	ctx context.Context,
	record VaultRecord,
) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	r.completeCalls++

	if r.completeErr != nil {
		return r.completeErr
	}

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

func (r *testVaultRepository) GetByID(
	ctx context.Context,
	id domainvault.ID,
) (VaultRecord, error) {
	if err := ctx.Err(); err != nil {
		return VaultRecord{}, err
	}
	if r.getErr != nil {
		return VaultRecord{}, r.getErr
	}

	record, exists := r.records[id]
	if !exists {
		return VaultRecord{}, ErrVaultNotFound
	}

	return record, nil
}

func (r *testVaultRepository) ListProvisioning(
	ctx context.Context,
) ([]domainvault.ID, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if r.listErr != nil {
		return nil, r.listErr
	}

	var ids []domainvault.ID

	for id, record := range r.records {
		if record.Vault.Status() == domainvault.StatusProvisioning {
			ids = append(ids, id)
		}
	}

	return ids, nil
}

func (r *testVaultRepository) DeleteProvisioning(
	ctx context.Context,
	id domainvault.ID,
) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	r.deleteCalls++

	if r.deleteErr != nil {
		return r.deleteErr
	}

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

type testKeyProtector struct {
	keys           map[string][]byte
	unprotectedKey []byte

	protectErr   error
	unprotectErr error
	deleteErr    error

	protectCalls   int
	unprotectCalls int
	deleteCalls    int
}

var _ KeyProtector = (*testKeyProtector)(nil)

func newTestKeyProtector() *testKeyProtector {
	return &testKeyProtector{
		keys: make(map[string][]byte),
	}
}

func (p *testKeyProtector) Protect(
	ctx context.Context,
	vaultID string,
	key []byte,
) (ProtectedKey, error) {
	if err := ctx.Err(); err != nil {
		return ProtectedKey{}, err
	}

	p.protectCalls++

	if p.protectErr != nil {
		return ProtectedKey{}, p.protectErr
	}

	p.keys[vaultID] = append([]byte(nil), key...)

	return ProtectedKey{
		Provider:  "test-provider",
		Version:   1,
		Payload:   []byte("test-protected-key"),
		Reference: vaultID,
	}, nil
}

func (p *testKeyProtector) Unprotect(
	ctx context.Context,
	vaultID string,
	protected ProtectedKey,
) ([]byte, error) {
	p.unprotectCalls++

	if p.unprotectErr != nil {
		return nil, p.unprotectErr
	}

	key, exists := p.keys[vaultID]
	if !exists {
		return nil, errors.New("key not found")
	}

	recovered := append([]byte(nil), key...)

	p.unprotectedKey = recovered

	return recovered, nil
}

func (p *testKeyProtector) Delete(
	ctx context.Context,
	vaultID string,
) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	p.deleteCalls++

	if p.deleteErr != nil {
		return p.deleteErr
	}

	if key, exists := p.keys[vaultID]; exists {
		wipe(key)
		delete(p.keys, vaultID)
	}

	return nil
}

type testSecretCipher struct {
	encryptErr error
	decryptErr error
}

var _ SecretCipher = (*testSecretCipher)(nil)

func (c *testSecretCipher) Encrypt(
	ctx context.Context,
	key []byte,
	plaintext []byte,
	additionalData []byte,
) (EncryptedValue, error) {
	if err := ctx.Err(); err != nil {
		return EncryptedValue{}, err
	}

	if c.encryptErr != nil {
		return EncryptedValue{}, c.encryptErr
	}

	return EncryptedValue{
		Algorithm:  "test-algorithm",
		Nonce:      []byte("test-nonce"),
		Ciphertext: append([]byte(nil), plaintext...),
		Version:    1,
	}, nil
}

func (c *testSecretCipher) Decrypt(
	ctx context.Context,
	key []byte,
	encrypted EncryptedValue,
	additionalData []byte,
) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if c.decryptErr != nil {
		return nil, c.decryptErr
	}

	if encrypted.Algorithm != "test-algorithm" || encrypted.Version != 1 {
		return nil, errors.New("invalid test ciphertext metadata")
	}

	return append([]byte(nil), encrypted.Ciphertext...), nil
}

type testDataKeyGenerator struct {
	key []byte
	err error
}

var _ DataKeyGenerator = (*testDataKeyGenerator)(nil)

func (g *testDataKeyGenerator) Generate() ([]byte, error) {
	if g.err != nil {
		return nil, g.err
	}

	return append([]byte(nil), g.key...), nil
}

type testVaultSessionStore struct {
	keys map[domainvault.ID][]byte

	storeErr error
}

var _ VaultSessionStore = (*testVaultSessionStore)(nil)

func newTestVaultSessionStore() *testVaultSessionStore {
	return &testVaultSessionStore{
		keys: make(map[domainvault.ID][]byte),
	}
}

func (s *testVaultSessionStore) Store(
	id domainvault.ID,
	key []byte,
) error {
	if s.storeErr != nil {
		return s.storeErr
	}

	s.keys[id] = append([]byte(nil), key...)
	return nil
}

func (s *testVaultSessionStore) WithKey(
	ctx context.Context,
	id domainvault.ID,
	operation func([]byte) error,
) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	key, exists := s.keys[id]
	if !exists {
		return ErrVaultLocked
	}

	return operation(key)
}

func (s *testVaultSessionStore) Lock(
	ctx context.Context,
	id domainvault.ID,
) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	if key, exists := s.keys[id]; exists {
		wipe(key)
		delete(s.keys, id)
	}

	return nil
}

func (s *testVaultSessionStore) IsUnlocked(
	id domainvault.ID,
) bool {
	_, exists := s.keys[id]
	return exists
}

func (s *testVaultSessionStore) LockAll() {
	for id, key := range s.keys {
		wipe(key)
		delete(s.keys, id)
	}
}

func testVaultID() domainvault.ID {
	return domainvault.ID("vault-test-001")
}

func testDataKey() []byte {
	return []byte("0123456789abcdef0123456789abcdef")
}

func testReadyVaultRecord(
	t *testing.T,
	id domainvault.ID,
	key []byte,
) VaultRecord {
	t.Helper()

	v, err := domainvault.New(
		id,
		"Test Vault",
		time.Date(2026, 11, 16, 12, 0, 0, 0, time.UTC),
	)
	if err != nil {
		t.Fatalf("create vault: %v", err)
	}

	if err := v.Activate(); err != nil {
		t.Fatalf("activate vault: %v", err)
	}

	cipher := &testSecretCipher{}

	keyCheck, err := cipher.Encrypt(
		context.Background(),
		key,
		[]byte(keyCheckPlaintext),
		keyCheckAAD(id),
	)
	if err != nil {
		t.Fatalf("create key check: %v", err)
	}

	return VaultRecord{
		Vault: v,
		ProtectedKey: ProtectedKey{
			Provider:  "test-provider",
			Version:   1,
			Payload:   []byte("test-protected-key"),
			Reference: string(id),
		},
		KeyCheck: keyCheck,
	}
}

func addProvisioningVault(
	t *testing.T,
	repository *testVaultRepository,
	id domainvault.ID,
) {
	t.Helper()

	v, err := domainvault.New(
		id,
		"Pending Vault",
		time.Now().UTC(),
	)
	if err != nil {
		t.Fatalf("create provisioning vault: %v", err)
	}

	repository.records[id] = VaultRecord{
		Vault: v,
	}
}

func TestInitializeVaultSuccess(t *testing.T) {
	repository := newTestVaultRepository()
	protector := newTestKeyProtector()
	cipher := &testSecretCipher{}
	generator := &testDataKeyGenerator{key: testDataKey()}

	uc := NewInitializeVault(repository, protector, cipher, generator)

	err := uc.Execute(context.Background(), InitializeVaultInput{
		ID:   testVaultID(),
		Name: "Test Vault",
	})
	if err != nil {
		t.Fatalf("initialize vault: %v", err)
	}

	record, err := repository.GetByID(context.Background(), testVaultID())
	if err != nil {
		t.Fatalf("get initialized vault: %v", err)
	}

	if record.Vault.Status() != domainvault.StatusReady {
		t.Fatalf("expected ready, got %q", record.Vault.Status())
	}

	if record.ProtectedKey.Provider != "test-provider" {
		t.Fatal("protected key was not persisted")
	}

	if len(record.KeyCheck.Ciphertext) == 0 {
		t.Fatal("key check was not persisted")
	}

	if _, exists := protector.keys[string(testVaultID())]; !exists {
		t.Fatal("protected key was not stored")
	}
}

func TestInitializeVaultBeginFailure(t *testing.T) {
	repository := newTestVaultRepository()
	beginErr := errors.New("database unavailable")
	repository.beginErr = beginErr

	protector := newTestKeyProtector()
	generator := &testDataKeyGenerator{key: testDataKey()}

	uc := NewInitializeVault(
		repository,
		protector,
		&testSecretCipher{},
		generator,
	)

	err := uc.Execute(context.Background(), InitializeVaultInput{
		ID:   testVaultID(),
		Name: "Test Vault",
	})

	if !errors.Is(err, beginErr) {
		t.Fatalf("expected begin error, got %v", err)
	}

	if protector.protectCalls != 0 {
		t.Fatal("protector must not be called when initialization cannot begin")
	}
}

func TestInitializeVaultKeyGenerationFailureCleansPendingRecord(t *testing.T) {
	repository := newTestVaultRepository()
	protector := newTestKeyProtector()
	generatorErr := errors.New("random source unavailable")

	uc := NewInitializeVault(
		repository,
		protector,
		&testSecretCipher{},
		&testDataKeyGenerator{err: generatorErr},
	)

	err := uc.Execute(context.Background(), InitializeVaultInput{
		ID:   testVaultID(),
		Name: "Test Vault",
	})

	if !errors.Is(err, generatorErr) {
		t.Fatalf("expected generator error, got %v", err)
	}

	if _, exists := repository.records[testVaultID()]; exists {
		t.Fatal("pending record should have been deleted")
	}

	if protector.protectCalls != 0 || protector.deleteCalls != 0 {
		t.Fatal("protector should not have been called")
	}
}

func TestInitializeVaultProtectionFailureCleansPendingRecord(t *testing.T) {
	repository := newTestVaultRepository()
	protector := newTestKeyProtector()
	protectErr := errors.New("operating system key store unavailable")
	protector.protectErr = protectErr

	uc := NewInitializeVault(
		repository,
		protector,
		&testSecretCipher{},
		&testDataKeyGenerator{key: testDataKey()},
	)

	err := uc.Execute(context.Background(), InitializeVaultInput{
		ID:   testVaultID(),
		Name: "Test Vault",
	})

	if !errors.Is(err, ErrKeyProtectionFailed) {
		t.Fatalf("expected ErrKeyProtectionFailed, got %v", err)
	}

	if !errors.Is(err, protectErr) {
		t.Fatalf("expected underlying protection error, got %v", err)
	}

	if _, exists := repository.records[testVaultID()]; exists {
		t.Fatal("pending record should have been deleted")
	}
}

func TestInitializeVaultEncryptionFailureCompensates(t *testing.T) {
	repository := newTestVaultRepository()
	protector := newTestKeyProtector()
	encryptErr := errors.New("encryption failed")

	uc := NewInitializeVault(
		repository,
		protector,
		&testSecretCipher{encryptErr: encryptErr},
		&testDataKeyGenerator{key: testDataKey()},
	)

	err := uc.Execute(context.Background(), InitializeVaultInput{
		ID:   testVaultID(),
		Name: "Test Vault",
	})

	if !errors.Is(err, encryptErr) {
		t.Fatalf("expected encryption error, got %v", err)
	}

	if protector.deleteCalls != 1 {
		t.Fatalf("expected one protected-key deletion, got %d",
			protector.deleteCalls)
	}

	if _, exists := protector.keys[string(testVaultID())]; exists {
		t.Fatal("protected key should have been deleted")
	}

	if _, exists := repository.records[testVaultID()]; exists {
		t.Fatal("provisioning record should have been deleted")
	}
}

func TestInitializeVaultCompletionFailureCompensates(t *testing.T) {
	repository := newTestVaultRepository()
	completeErr := errors.New("database completion failed")
	repository.completeErr = completeErr

	protector := newTestKeyProtector()

	uc := NewInitializeVault(
		repository,
		protector,
		&testSecretCipher{},
		&testDataKeyGenerator{key: testDataKey()},
	)

	err := uc.Execute(context.Background(), InitializeVaultInput{
		ID:   testVaultID(),
		Name: "Test Vault",
	})

	if !errors.Is(err, completeErr) {
		t.Fatalf("expected completion error, got %v", err)
	}

	if protector.deleteCalls != 1 {
		t.Fatalf("expected one key deletion, got %d", protector.deleteCalls)
	}

	if _, exists := repository.records[testVaultID()]; exists {
		t.Fatal("provisioning record should have been deleted")
	}
}

func TestInitializeVaultRetainsRecordWhenKeyDeletionFails(t *testing.T) {
	repository := newTestVaultRepository()
	protector := newTestKeyProtector()

	deleteErr := errors.New("key store unavailable during cleanup")
	protector.deleteErr = deleteErr

	encryptErr := errors.New("encryption failed")

	uc := NewInitializeVault(
		repository,
		protector,
		&testSecretCipher{encryptErr: encryptErr},
		&testDataKeyGenerator{key: testDataKey()},
	)

	err := uc.Execute(context.Background(), InitializeVaultInput{
		ID:   testVaultID(),
		Name: "Test Vault",
	})

	if !errors.Is(err, encryptErr) {
		t.Fatalf("expected original encryption error, got %v", err)
	}

	if !errors.Is(err, deleteErr) {
		t.Fatalf("expected cleanup error, got %v", err)
	}

	if _, exists := repository.records[testVaultID()]; !exists {
		t.Fatal("provisioning record must be retained when key deletion fails")
	}
}

func TestInitializeVaultReportsRecordCleanupFailure(t *testing.T) {
	repository := newTestVaultRepository()
	protector := newTestKeyProtector()

	repository.deleteErr = errors.New("database cleanup failed")
	encryptErr := errors.New("encryption failed")

	uc := NewInitializeVault(
		repository,
		protector,
		&testSecretCipher{encryptErr: encryptErr},
		&testDataKeyGenerator{key: testDataKey()},
	)

	err := uc.Execute(context.Background(), InitializeVaultInput{
		ID:   testVaultID(),
		Name: "Test Vault",
	})

	if !errors.Is(err, encryptErr) {
		t.Fatalf("expected original encryption error, got %v", err)
	}

	if !errors.Is(err, repository.deleteErr) {
		t.Fatalf("expected repository cleanup error, got %v", err)
	}

	if _, exists := protector.keys[string(testVaultID())]; exists {
		t.Fatal("protected key should have been deleted")
	}

	if _, exists := repository.records[testVaultID()]; !exists {
		t.Fatal("provisioning record should remain when its deletion fails")
	}
}

func TestInitializeVaultDoesNotCompensateWhenPersistedStateIsUnknown(t *testing.T) {
	repository := newTestVaultRepository()
	protector := newTestKeyProtector()

	completeErr := errors.New("completion result unknown")
	inspectionErr := errors.New("database inspection failed")

	repository.completeErr = completeErr
	repository.getErr = inspectionErr

	uc := NewInitializeVault(
		repository,
		protector,
		&testSecretCipher{},
		&testDataKeyGenerator{key: testDataKey()},
	)

	err := uc.Execute(context.Background(), InitializeVaultInput{
		ID:   testVaultID(),
		Name: "Test Vault",
	})

	if !errors.Is(err, completeErr) {
		t.Fatalf("expected completion error, got %v", err)
	}

	if !errors.Is(err, inspectionErr) {
		t.Fatalf("expected inspection error, got %v", err)
	}

	if protector.deleteCalls != 0 {
		t.Fatal("must not delete protected key when persisted state is unknown")
	}

	if _, exists := repository.records[testVaultID()]; !exists {
		t.Fatal("provisioning record must be retained")
	}
}

func TestInitializeVaultRejectsCanceledContext(t *testing.T) {
	repository := newTestVaultRepository()
	protector := newTestKeyProtector()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	uc := NewInitializeVault(
		repository,
		protector,
		&testSecretCipher{},
		&testDataKeyGenerator{key: testDataKey()},
	)

	err := uc.Execute(ctx, InitializeVaultInput{
		ID:   testVaultID(),
		Name: "Test Vault",
	})

	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}

	if len(repository.records) != 0 {
		t.Fatal("no record should be created with a canceled context")
	}
}
