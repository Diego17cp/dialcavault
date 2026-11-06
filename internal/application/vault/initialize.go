package vault

import (
	"context"
	"fmt"
	"time"

	domainvault "github.com/Diego17cp/dialcavault/internal/domain/vault"
)

const keyCheckPlaintext = "dialcavault:vault-key-check:v1"

type InitializeVaultInput struct {
	ID   domainvault.ID
	Name string
}

type InitializeVault struct {
	repository   VaultRepository
	protector    KeyProtector
	cipher       SecretCipher
	keyGenerator DataKeyGenerator
}

func NewInitializeVault(
	repository VaultRepository,
	protector KeyProtector,
	cipher SecretCipher,
	keyGenerator DataKeyGenerator,
) *InitializeVault {
	return &InitializeVault{
		repository:   repository,
		protector:    protector,
		cipher:       cipher,
		keyGenerator: keyGenerator,
	}
}

func (uc *InitializeVault) Execute(
	ctx context.Context,
	input InitializeVaultInput,
) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	vaultAggregate, err := domainvault.New(
		input.ID,
		input.Name,
		time.Now(),
	)
	if err != nil {
		return fmt.Errorf("create vault aggregate: %w", err)
	}

	if err := uc.repository.BeginInitialization(ctx, vaultAggregate); err != nil {
		return fmt.Errorf("begin vault initialization: %w", err)
	}

	cleanupPending := func(cause error) error {
		if err := uc.repository.DeleteProvisioning(ctx, input.ID); err != nil {
			return fmt.Errorf(
				"%w; additionally, failed, to remove pending vault: %v",
				cause,
				err,
			)
		}

		return cause
	}

	key, err := uc.keyGenerator.Generate()
	if err != nil {
		return cleanupPending(
			fmt.Errorf("generate vault data key: %w", err),
		)
	}

	defer wipe(key)

	if err := ctx.Err(); err != nil {
		return cleanupPending(err)
	}

	protectedKey, err := uc.protector.Protect(
		ctx,
		string(input.ID),
		key,
	)
	if err != nil {
		return cleanupPending(
			fmt.Errorf("%w: %v", ErrKeyProtectionFailed, err),
		)
	}

	compensate := func(cause error) error {
		if err := uc.protector.Delete(ctx, string(input.ID)); err != nil {
			return fmt.Errorf(
				"%w; key cleanup failed and provisioning record was retained %v",
				cause,
				err,
			)
		}

		if err := uc.repository.DeleteProvisioning(ctx, input.ID); err != nil {
			return fmt.Errorf(
				"%w; key was deleted but provisioning record cleanup failed: %v",
				cause,
				err,
			)
		}

		return cause
	}

	if err := ctx.Err(); err != nil {
		return compensate(err)
	}

	keyCheck, err := uc.cipher.Encrypt(
		ctx,
		key,
		[]byte(keyCheckPlaintext),
		keyCheckAAD(input.ID),
	)
	if err != nil {
		return compensate(
			fmt.Errorf("create vault key verifier: %w", err),
		)
	}

	if err := vaultAggregate.Activate(); err != nil {
		return compensate(
			fmt.Errorf("activate vault: %w", err),
		)
	}

	record := VaultRecord{
		Vault:        vaultAggregate,
		ProtectedKey: protectedKey,
		KeyCheck:     keyCheck,
	}

	if err := uc.repository.CompleteInitialization(ctx, record); err != nil {
		current, readErr := uc.repository.GetByID(ctx, input.ID)

		if readErr == nil && current.Vault.Status() == domainvault.StatusReady {
			return fmt.Errorf(
				"vault may have been initialized despite completion error: %w",
				err,
			)
		}

		if readErr != nil && readErr != ErrVaultNotFound {
			return fmt.Errorf(
				"complete initialization failed and persisted state is unknown: %w; inspection failed: %v",
				err,
				readErr,
			)
		}

		return compensate(
			fmt.Errorf("persist initialized vault: %w", err),
		)
	}

	return nil
}

func keyCheckAAD(id domainvault.ID) []byte {
	return []byte("dialcavault:vault-key-check:v1:" + string(id))
}

func wipe(data []byte) {
	for i := range data {
		data[i] = 0
	}
}
