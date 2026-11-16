//go:build windows

package keyprotection

import (
	"github.com/Diego17cp/dialcavault/internal/application/vault"
	"github.com/Diego17cp/dialcavault/internal/infrastructure/key_protection/dpapi"
)

func NewDefaultKeyProtector() (vault.KeyProtector, error) {
	return dpapi.NewDPAPIKeyProtector(), nil
}
