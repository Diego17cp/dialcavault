package entry

import (
	"context"
	"fmt"
	"time"

	appvault "github.com/Diego17cp/dialcavault/internal/application/vault"
	domainentry "github.com/Diego17cp/dialcavault/internal/domain/entry"
	domainvault "github.com/Diego17cp/dialcavault/internal/domain/vault"
)

type UpdateEntryInput struct {
	ID      domainentry.ID
	VaultID domainvault.ID
	Key     string
	Value   string
	Type    domainentry.Type
}

type UpdateEntry struct {
	repository EntryRepository
	cipher     appvault.SecretCipher
	sessions   appvault.VaultSessionStore
}

func NewUpdateEntry(
	repository EntryRepository,
	cipher appvault.SecretCipher,
	sessions appvault.VaultSessionStore,
) *UpdateEntry {
	return &UpdateEntry{
		repository: repository,
		cipher:     cipher,
		sessions:   sessions,
	}
}

func (uc *UpdateEntry) Execute(
	ctx context.Context,
	input UpdateEntryInput,
) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	record, err := uc.repository.GetByID(
		ctx,
		input.VaultID,
		input.ID,
	)
	expectedUpdatedAt := record.UpdatedAt
	if err != nil {
		return fmt.Errorf("load entry for update: %w", err)
	}

	if record.ID != input.ID || record.VaultID != input.VaultID {
		return ErrInvalidEntryRecord
	}

	if err := validateEntryRecord(record); err != nil {
		return err
	}

	entity, err := domainentry.Reconstitute(
		record.ID,
		record.VaultID,
		record.Key,
		"",
		record.Type,
		record.CreatedAt,
		record.UpdatedAt,
	)
	if err != nil {
		return fmt.Errorf("reconstitute entry: %w", err)
	}

	if err := entity.Update(
		input.Key,
		input.Value,
		input.Type,
		time.Now().UTC(),
	); err != nil {
		return err
	}

	updated := EntryRecord{
		ID:        entity.ID(),
		VaultID:   entity.VaultID(),
		Key:       entity.Key(),
		Type:      entity.Type(),
		CreatedAt: entity.CreatedAt(),
		UpdatedAt: entity.UpdatedAt(),
	}

	switch entity.Type() {
	case domainentry.TypeNormal:
		updated.PlainValue = entity.Value()

	case domainentry.TypeSecret:
		err := uc.sessions.WithKey(ctx, entity.VaultID(), func(key []byte) error {
			if err := ctx.Err(); err != nil {
				return err
			}

			plaintext := []byte(entity.Value())
			defer wipeEntryValue(plaintext)

			encrypted, err := uc.cipher.Encrypt(
				ctx,
				key,
				plaintext,
				entryAAD(entity.VaultID(), entity.ID()),
			)
			if err != nil {
				return fmt.Errorf("encrypt updated entry value: %w", err)
			}

			updated.EncryptedValue = &encrypted
			return nil
		})
		if err != nil {
			return fmt.Errorf("access vault session: %w", err)
		}

	default:
		return ErrInvalidEntryRecord
	}

	if err := ctx.Err(); err != nil {
		return err
	}

	if err := validateEntryRecord(updated); err != nil {
		return err
	}

	if err := uc.repository.Update(ctx, updated, expectedUpdatedAt); err != nil {
		return fmt.Errorf("update entry: %w", err)
	}

	return nil
}
