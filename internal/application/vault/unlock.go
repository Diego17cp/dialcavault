package vault

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"

	domainvault "github.com/Diego17cp/dialcavault/internal/domain/vault"
)

type UnlockVault struct {
	repository VaultRepository
	protector  KeyProtector
	cipher     SecretCipher
	sessions   VaultSessionStore
}

func NewUnlockVault(
	repository VaultRepository,
	protector KeyProtector,
	cipher SecretCipher,
	sessions VaultSessionStore,
) *UnlockVault {
	return &UnlockVault{
		repository: repository,
		protector:  protector,
		cipher:     cipher,
		sessions:   sessions,
	}
}

func (uc *UnlockVault) Execute(
	ctx context.Context,
	id domainvault.ID,
) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	if uc.sessions.IsUnlocked(id) {
		return ErrVaultAlreadyUnlocked
	}

	record, err := uc.repository.GetByID(ctx, id)
	if err != nil {
		if errors.Is(err, ErrVaultNotFound) {
			return ErrVaultNotFound
		}
		return fmt.Errorf("load vault: %w", err)
	}

	if record.Vault.Status() != domainvault.StatusReady {
		return ErrVaultNotReady
	}

	key, err := uc.protector.Unprotect(
		ctx,
		string(id),
		record.ProtectedKey,
	)
	if err != nil {
		wipe(key)
		return fmt.Errorf("%w: %w", ErrKeyRecoveryFailed, err)
	}

	defer wipe(key)

	if len(key) != 32 {
		return ErrInvalidDataKey
	}

	if err := ctx.Err(); err != nil {
		return err
	}

	plaintext, err := uc.cipher.Decrypt(
		ctx,
		key,
		record.KeyCheck,
		keyCheckAAD(id),
	)
	if err != nil {
		wipe(plaintext)
		return fmt.Errorf("%w: %w", ErrKeyVerificationFailed, err)
	}

	valid := subtle.ConstantTimeCompare(
		plaintext,
		[]byte(keyCheckPlaintext),
	) == 1

	defer wipe(plaintext)

	if !valid {
		return ErrKeyVerificationFailed
	}

	if err := ctx.Err(); err != nil {
		return err
	}

	if err := uc.sessions.Store(id, key); err != nil {
		return err
	}

	return nil
}
