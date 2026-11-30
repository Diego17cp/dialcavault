package entry

import (
	"time"

	appvault "github.com/Diego17cp/dialcavault/internal/application/vault"
	domainentry "github.com/Diego17cp/dialcavault/internal/domain/entry"
	domainvault "github.com/Diego17cp/dialcavault/internal/domain/vault"
)

type EntryRecord struct {
	ID             domainentry.ID
	VaultID        domainvault.ID
	Key            string
	Type           domainentry.Type
	PlainValue     string
	EncryptedValue *appvault.EncryptedValue
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

type EntryView struct {
	ID        domainentry.ID
	VaultID   domainvault.ID
	Key       string
	Type      domainentry.Type
	Value     *string
	CreatedAt time.Time
	UpdatedAt time.Time
}

func validateEntryRecord(record EntryRecord) error {
	if _, err := domainentry.Reconstitute(
		record.ID,
		record.VaultID,
		record.Key,
		"",
		record.Type,
		record.CreatedAt,
		record.UpdatedAt,
	); err != nil {
		return ErrInvalidEntryRecord
	}

	switch record.Type {
	case domainentry.TypeNormal:
		if record.EncryptedValue != nil {
			return ErrInvalidEntryRecord
		}

	case domainentry.TypeSecret:
		if record.PlainValue != "" || record.EncryptedValue == nil {
			return ErrInvalidEntryRecord
		}

		encrypted := record.EncryptedValue

		if encrypted.Algorithm == "" ||
			len(encrypted.Nonce) == 0 ||
			len(encrypted.Ciphertext) == 0 ||
			encrypted.Version == 0 {
			return ErrInvalidEntryRecord
		}

	default:
		return ErrInvalidEntryRecord
	}

	return nil
}
