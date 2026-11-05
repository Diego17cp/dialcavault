//go:build !darwin && !linux

package system_keyring

import (
	"context"

	"github.com/Diego17cp/dialcavault/internal/application/vault"
)

type SystemKeyringProtector struct{}

func NewSystemKeyringProtector() *SystemKeyringProtector {
	return &SystemKeyringProtector{}
}

func (p *SystemKeyringProtector) Protect(
	ctx context.Context,
	vaultID string,
	key []byte,
) (vault.ProtectedKey, error) {
	return vault.ProtectedKey{}, ErrUnsupportedPlatform
}

func (p *SystemKeyringProtector) Unprotect(
	ctx context.Context,
	vaultID string,
	protected vault.ProtectedKey,
) ([]byte, error) {
	return nil, ErrUnsupportedPlatform
}
