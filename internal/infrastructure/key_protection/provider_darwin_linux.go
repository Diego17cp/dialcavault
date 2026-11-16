//go:build darwin || linux

package keyprotection

import (
	"github.com/Diego17cp/dialcavault/internal/application/vault"
	"github.com/Diego17cp/dialcavault/internal/infrastructure/key_protection/system_keyring"
)

func NewDefaultKeyProtector() (vault.KeyProtector, error) {
	return system_keyring.NewSystemKeyringProtector(), nil
}
