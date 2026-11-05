//go:build !windows

package dpapi

import (
	"context"

	"github.com/Diego17cp/dialcavault/internal/application/vault"
)

type DPAPIKeyProtector struct{}

func NewDPAPIKeyProtector() *DPAPIKeyProtector {
	return &DPAPIKeyProtector{}
}

func (p *DPAPIKeyProtector) Protect(
	ctx context.Context,
	vaultID string,
	key []byte,
) (vault.ProtectedKey, error) {
	return vault.ProtectedKey{}, ErrUnsupportedPlatform
}

func (p *DPAPIKeyProtector) Unprotect(
	ctx context.Context,
	vaultID string,
	protected vault.ProtectedKey,
) ([]byte, error) {
	return nil, ErrUnsupportedPlatform
}
