//go:build darwin || linux

package system_keyring

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"

	nativekeyring "github.com/go-keyring/keyring"

	"github.com/Diego17cp/dialcavault/internal/application/vault"
)

const (
	ProviderName    = "system-keyring"
	ProviderVersion = uint32(1)

	serviceName      = "com.dialcadev.dialcavault.vdk"
	vaultDataKeySize = 32
)

type SystemKeyringProtector struct{}

var _ vault.KeyProtector = (*SystemKeyringProtector)(nil)

func NewSystemKeyringProtector() *SystemKeyringProtector {
	return &SystemKeyringProtector{}
}

func (p *SystemKeyringProtector) Protect(
	ctx context.Context,
	vaultID string,
	key []byte,
) (vault.ProtectedKey, error) {
	var result vault.ProtectedKey

	if err := ctx.Err(); err != nil {
		return result, err
	}

	if vaultID == "" {
		return result, ErrInvalidVaultID
	}

	if len(key) != vaultDataKeySize {
		return result, ErrInvalidKeySize
	}

	if !nativekeyring.Available() {
		return result, ErrUnavailable
	}

	account := accountForVault(vaultID)

	existingKey, err := nativekeyring.Get(serviceName, account)

	if err == nil {
		if !bytes.Equal(existingKey, key) {
			return result, ErrKeyAlreadyExists
		}

		return protectedKeyReference(account), nil
	}

	if !errors.Is(err, nativekeyring.ErrNotFound) {
		return result, fmt.Errorf("read existing vault key: %w", err)
	}

	if err := nativekeyring.Set(
		serviceName,
		account,
		append([]byte(nil), key...),
	); err != nil {
		if !nativekeyring.Available() {
			return result, ErrUnavailable
		}
		return result, fmt.Errorf("store vault data key: %w", err)
	}

	return protectedKeyReference(account), nil
}

func (p *SystemKeyringProtector) Unprotect(
	ctx context.Context,
	vaultID string,
	protected vault.ProtectedKey,
) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if vaultID == "" {
		return nil, ErrInvalidVaultID
	}

	if protected.Provider != ProviderName || protected.Version != ProviderVersion {
		return nil, ErrInvalidProtectedKey
	}

	expectedAccount := accountForVault(vaultID)

	if protected.Reference != expectedAccount {
		return nil, ErrInvalidProtectedKey
	}

	if len(protected.Payload) != 0 {
		return nil, ErrInvalidProtectedKey
	}

	if !nativekeyring.Available() {
		return nil, ErrUnavailable
	}

	key, err := nativekeyring.Get(serviceName, expectedAccount)

	if err != nil {
		if errors.Is(err, nativekeyring.ErrNotFound) {
			return nil, ErrInvalidProtectedKey
		}

		return nil, fmt.Errorf("retrieve vault data key: %w", err)
	}

	if len(key) != vaultDataKeySize {
		return nil, ErrInvalidKeySize
	}

	return append([]byte(nil), key...), nil
}

func (p *SystemKeyringProtector) Delete(
	ctx context.Context,
	vaultID string,
) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if vaultID == "" {
		return ErrInvalidVaultID
	}

	if !nativekeyring.Available() {
		return ErrUnavailable
	}

	account := accountForVault(vaultID)

	err := nativekeyring.Delete(serviceName, account)
	if err != nil {
		if errors.Is(err, nativekeyring.ErrNotFound) {
			return nil
		}

		if errors.Is(err, nativekeyring.ErrUnavailable) {
			return ErrUnavailable
		}

		return fmt.Errorf("delete vault data key: %w", err)
	}

	return nil
}

func accountForVault(vaultID string) string {
	sum := sha256.Sum256([]byte("dialcavault:system-keyring:v1:" + vaultID))
	return hex.EncodeToString(sum[:])
}

func protectedKeyReference(account string) vault.ProtectedKey {
	return vault.ProtectedKey{
		Provider:  ProviderName,
		Version:   ProviderVersion,
		Payload:   nil,
		Reference: account,
	}
}
