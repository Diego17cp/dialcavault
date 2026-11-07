//go:build !windows && !darwin && !linux

package keyprotection

import "github.com/Diego17cp/dialcavault/internal/application/vault"

func NewDefaultKeyProtector() (vault.KeyProtector, error) {
	return nil, ErrUnsupportedPlatform
}
