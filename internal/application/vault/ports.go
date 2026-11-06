package vault

import (
	"context"
	domainvault "github.com/Diego17cp/dialcavault/internal/domain/vault"
)

type SecretCipher interface {
	Encrypt(
		ctx context.Context,
		key []byte,
		plaintext []byte,
		additionalData []byte,
	) (EncryptedValue, error)

	Decrypt(
		ctx context.Context,
		key []byte,
		encrypted EncryptedValue,
		additionalData []byte,
	) ([]byte, error)
}

type KeyProtector interface {
	Protect(
		ctx context.Context,
		vaultID string,
		key []byte,
	) (ProtectedKey, error)
	Unprotect(
		ctx context.Context,
		vaultID string,
		protected ProtectedKey,
	) ([]byte, error)
	Delete(
		ctx context.Context,
		vaultID string,
	) error
}

type DataKeyGenerator interface {
	Generate() ([]byte, error)
}

type VaultRepository interface {
	BeginInitialization(ctx context.Context, vault *domainvault.Vault) error

	CompleteInitialization(ctx context.Context, record VaultRecord) error

	GetByID(ctx context.Context, id domainvault.ID) (VaultRecord, error)

	ListProvisioning(ctx context.Context) ([]domainvault.ID, error)

	DeleteProvisioning(ctx context.Context, id domainvault.ID) error
}

type VaultSessionStore interface {
	Store(id domainvault.ID, key []byte) error

	WithKey(
		ctx context.Context,
		id domainvault.ID,
		operation func(key []byte) error,
	) error

	Lock(ctx context.Context, id domainvault.ID) error

	IsUnlocked(id domainvault.ID) bool

	LockAll()
}
