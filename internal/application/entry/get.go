package entry

import (
	"context"
	"fmt"

	appvault "github.com/Diego17cp/dialcavault/internal/application/vault"
	domainentry "github.com/Diego17cp/dialcavault/internal/domain/entry"
	domainvault "github.com/Diego17cp/dialcavault/internal/domain/vault"
)

type GetEntry struct {
	repository EntryRepository
	cipher     appvault.SecretCipher
	sessions   appvault.VaultSessionStore
}

func NewGetEntry(
	repository EntryRepository,
	cipher appvault.SecretCipher,
	sessions appvault.VaultSessionStore,
) *GetEntry {
	return &GetEntry{
		repository: repository,
		cipher:     cipher,
		sessions:   sessions,
	}
}

func (uc *GetEntry) Execute(
	ctx context.Context,
	vaultID domainvault.ID,
	entryID domainentry.ID,
) (*domainentry.Entry, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	record, err := uc.repository.GetByID(ctx, vaultID, entryID)

	if err != nil {
		return nil, fmt.Errorf("get entry: %w", err)
	}

	if record.ID != entryID || record.VaultID != vaultID {
		return nil, ErrInvalidEntryRecord
	}

	if err := validateEntryRecord(record); err != nil {
		return nil, err
	}

	var value string

	switch record.Type {
	case domainentry.TypeNormal:
		value = record.PlainValue

	case domainentry.TypeSecret:
		err := uc.sessions.WithKey(ctx, vaultID, func(key []byte) error {
			if err := ctx.Err(); err != nil {
				return err
			}

			plaintext, err := uc.cipher.Decrypt(
				ctx,
				key,
				*record.EncryptedValue,
				entryAAD(vaultID, entryID),
			)
			if err != nil {
				return fmt.Errorf("decrypt entry value: %w", err)
			}

			defer wipeEntryValue(plaintext)

			value = string(plaintext)
			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("access vault session: %w", err)
		}

	default:
		return nil, ErrInvalidEntryRecord
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	entity, err := domainentry.Reconstitute(
		record.ID,
		record.VaultID,
		record.Key,
		value,
		record.Type,
		record.CreatedAt,
		record.UpdatedAt,
	)
	if err != nil {
		return nil, fmt.Errorf("reconstitute entry: %w", err)
	}

	return entity, nil
}

func wipeEntryValue(value []byte) {
	for i := range value {
		value[i] = 0
	}
}
