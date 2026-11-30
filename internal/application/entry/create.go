package entry

import (
	"context"
	"fmt"
	"time"

	appvault "github.com/Diego17cp/dialcavault/internal/application/vault"
	domainentry "github.com/Diego17cp/dialcavault/internal/domain/entry"
	domainvault "github.com/Diego17cp/dialcavault/internal/domain/vault"
)

type CreateEntryInput struct {
	ID      domainentry.ID
	VaultID domainvault.ID
	Key     string
	Value   string
	Type    domainentry.Type
}

type CreateEntry struct {
	repository EntryRepository
	cipher     appvault.SecretCipher
	sessions   appvault.VaultSessionStore
}

func NewCreateEntry(
	repository EntryRepository,
	cipher appvault.SecretCipher,
	sessions appvault.VaultSessionStore,
) *CreateEntry {
	return &CreateEntry{
		repository: repository,
		cipher:     cipher,
		sessions:   sessions,
	}
}

func (uc *CreateEntry) Execute(
	ctx context.Context,
	input CreateEntryInput,
) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	now := time.Now().UTC()

	entity, err := domainentry.New(
		input.ID,
		input.VaultID,
		input.Key,
		input.Value,
		input.Type,
		now,
	)
	if err != nil {
		return err
	}

	record := EntryRecord{
		ID:        entity.ID(),
		VaultID:   entity.VaultID(),
		Key:       entity.Key(),
		Type:      entity.Type(),
		CreatedAt: entity.CreatedAt(),
		UpdatedAt: entity.UpdatedAt(),
	}

	switch entity.Type() {
	case domainentry.TypeNormal:
		record.PlainValue = entity.Value()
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
				return fmt.Errorf("encrypt entry value: %w", err)
			}

			record.EncryptedValue = &encrypted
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
	if err := validateEntryRecord(record); err != nil {
		return err
	}

	if err := uc.repository.Create(ctx, record); err != nil {
		return fmt.Errorf("create entry: %w", err)
	}

	return nil
}
