package entry

import (
	"context"
	"time"

	appvault "github.com/Diego17cp/dialcavault/internal/application/vault"
	domainentry "github.com/Diego17cp/dialcavault/internal/domain/entry"
	domainvault "github.com/Diego17cp/dialcavault/internal/domain/vault"
)

type EntryRepository interface {
	Create(ctx context.Context, record EntryRecord) error
	GetByID(
		ctx context.Context,
		vaultID domainvault.ID,
		entryID domainentry.ID,
	) (EntryRecord, error)
	Update(
		ctx context.Context,
		record EntryRecord,
		expectedUpdatedAt time.Time,
	) error
	Delete(
		ctx context.Context,
		vaultID domainvault.ID,
		entryID domainentry.ID,
	) error
	ListByVault(
		ctx context.Context,
		vaultID domainvault.ID,
	) ([]EntryRecord, error)
}

type SecretCipher = appvault.SecretCipher
type VaultSessionStore = appvault.VaultSessionStore
