package vault

import (
	"context"

	domainvault "github.com/Diego17cp/dialcavault/internal/domain/vault"
)

type LockVault struct {
	sessions VaultSessionStore
}

func NewLockVault(
	sessions VaultSessionStore,
) *LockVault {
	return &LockVault{
		sessions: sessions,
	}
}

func (uc *LockVault) Execute(
	ctx context.Context,
	id domainvault.ID,
) error {
	return uc.sessions.Lock(ctx, id)
}
