package entry

import (
	"context"
	"errors"
	"fmt"

	appvault "github.com/Diego17cp/dialcavault/internal/application/vault"
	domainentry "github.com/Diego17cp/dialcavault/internal/domain/entry"
	domainvault "github.com/Diego17cp/dialcavault/internal/domain/vault"
)

type ListEntries struct {
	repository EntryRepository
	cipher     appvault.SecretCipher
	sessions   appvault.VaultSessionStore
}

func NewListEntries(
	repository EntryRepository,
	cipher appvault.SecretCipher,
	sessions appvault.VaultSessionStore,
) *ListEntries {
	return &ListEntries{
		repository: repository,
		cipher:     cipher,
		sessions:   sessions,
	}
}

func (uc *ListEntries) Execute(
	ctx context.Context,
	vaultID domainvault.ID,
) ([]EntryView, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	records, err := uc.repository.ListByVault(ctx, vaultID)
	if err != nil {
		return nil, fmt.Errorf("list entries: %w", err)
	}

	views := make([]EntryView, 0, len(records))

	for _, record := range records {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		if record.VaultID != vaultID {
			return nil, ErrInvalidEntryRecord
		}

		if err := validateEntryRecord(record); err != nil {
			return nil, err
		}

		view := EntryView{
			ID:        record.ID,
			VaultID:   record.VaultID,
			Key:       record.Key,
			Type:      record.Type,
			CreatedAt: record.CreatedAt,
			UpdatedAt: record.UpdatedAt,
		}

		switch record.Type {
		case domainentry.TypeNormal:
			value := record.PlainValue
			view.Value = &value

		case domainentry.TypeSecret:
			value, err := uc.decryptSecret(ctx, vaultID, record)
			if err != nil {
				return nil, fmt.Errorf(
					"decrypt entry %q: %w",
					record.ID,
					err,
				)
			}

			view.Value = value
		}

		views = append(views, view)
	}

	return views, nil
}

func (uc *ListEntries) decryptSecret(
	ctx context.Context,
	vaultID domainvault.ID,
	record EntryRecord,
) (*string, error) {
	var value *string

	err := uc.sessions.WithKey(
		ctx,
		vaultID,
		func(key []byte) error {
			plaintext, err := uc.cipher.Decrypt(
				ctx,
				key,
				*record.EncryptedValue,
				entryAAD(vaultID, record.ID),
			)
			if err != nil {
				return fmt.Errorf("decrypt secret: %w", err)
			}

			defer wipeEntryValue(plaintext)

			decoded := string(plaintext)
			value = &decoded

			return nil
		},
	)

	if err != nil {
		if errors.Is(err, appvault.ErrVaultLocked) {
			return nil, nil
		}

		return nil, err
	}

	return value, nil
}
