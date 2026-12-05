package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	appentry "github.com/Diego17cp/dialcavault/internal/application/entry"
	appvault "github.com/Diego17cp/dialcavault/internal/application/vault"
	domainentry "github.com/Diego17cp/dialcavault/internal/domain/entry"
	domainvault "github.com/Diego17cp/dialcavault/internal/domain/vault"
)

var _ appentry.EntryRepository = (*EntryRepository)(nil)

type EntryRepository struct {
	db *sql.DB
}

func NewEntryRepository(db *sql.DB) *EntryRepository {
	return &EntryRepository{db: db}
}

const entryColumns = `
	id,
	vault_id,
	entry_key,
	entry_type,
	plain_value,
	encryption_algorithm,
	encryption_nonce,
	encryption_ciphertext,
	encryption_version,
	created_at,
	updated_at
`

func (r *EntryRepository) Create(
	ctx context.Context,
	record appentry.EntryRecord,
) error {
	_, err := r.db.ExecContext(
		ctx,
		`
		INSERT INTO entries (
			id,
			vault_id,
			entry_key,
			entry_type,
			plain_value,
			encryption_algorithm,
			encryption_nonce,
			encryption_ciphertext,
			encryption_version,
			created_at,
			updated_at
		)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		`,
		string(record.ID),
		string(record.VaultID),
		record.Key,
		string(record.Type),
		record.PlainValue,
		encryptedAlgorithm(record),
		encryptedNonce(record),
		encryptedCiphertext(record),
		encryptedVersion(record),
		formatTime(record.CreatedAt),
		formatTime(record.UpdatedAt),
	)
	if err != nil {
		if isSQLiteUniqueConstraint(err) {
			return appentry.ErrEntryAlreadyExists
		}

		return fmt.Errorf("insert entry: %w", err)
	}

	return nil
}

func (r *EntryRepository) GetByID(
	ctx context.Context,
	vaultID domainvault.ID,
	entryID domainentry.ID,
) (appentry.EntryRecord, error) {
	row := r.db.QueryRowContext(
		ctx,
		`
		SELECT `+entryColumns+`
		FROM entries
		WHERE vault_id = ? AND id = ?
		`,
		string(vaultID),
		string(entryID),
	)

	record, err := scanEntryRecord(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return appentry.EntryRecord{}, appentry.ErrEntryNotFound
		}

		return appentry.EntryRecord{}, fmt.Errorf("get entry: %w", err)
	}

	return record, nil
}

func (r *EntryRepository) Update(
	ctx context.Context,
	record appentry.EntryRecord,
	expectedUpdatedAt time.Time,
) error {
	result, err := r.db.ExecContext(
		ctx,
		`
		UPDATE entries
		SET
			entry_key = ?,
			entry_type = ?,
			plain_value = ?,
			encryption_algorithm = ?,
			encryption_nonce = ?,
			encryption_ciphertext = ?,
			encryption_version = ?,
			updated_at = ?
		WHERE
			vault_id = ?
			AND id = ?
			AND updated_at = ?
		`,
		record.Key,
		string(record.Type),
		record.PlainValue,
		encryptedAlgorithm(record),
		encryptedNonce(record),
		encryptedCiphertext(record),
		encryptedVersion(record),
		formatTime(record.UpdatedAt),
		string(record.VaultID),
		string(record.ID),
		formatTime(expectedUpdatedAt),
	)
	if err != nil {
		if isSQLiteUniqueConstraint(err) {
			return appentry.ErrEntryAlreadyExists
		}

		return fmt.Errorf("update entry: %w", err)
	}

	rows, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("get updated entry rows affected: %w", err)
	}

	if rows == 0 {
		return r.classifyUpdateFailure(ctx, record.VaultID, record.ID)
	}

	return nil
}

func (r *EntryRepository) classifyUpdateFailure(
	ctx context.Context,
	vaultID domainvault.ID,
	entryID domainentry.ID,
) error {
	var exists int

	err := r.db.QueryRowContext(
		ctx,
		`
		SELECT EXISTS (
			SELECT 1
			FROM entries
			WHERE vault_id = ? AND id = ?
		)
		`,
		string(vaultID),
		string(entryID),
	).Scan(&exists)
	if err != nil {
		return fmt.Errorf("classify entry update failure: %w", err)
	}

	if exists == 0 {
		return appentry.ErrEntryNotFound
	}

	return appentry.ErrEntryConflict
}

func (r *EntryRepository) Delete(
	ctx context.Context,
	vaultID domainvault.ID,
	entryID domainentry.ID,
) error {
	result, err := r.db.ExecContext(
		ctx,
		`
		DELETE FROM entries
		WHERE vault_id = ? AND id = ?
		`,
		string(vaultID),
		string(entryID),
	)
	if err != nil {
		return fmt.Errorf("delete entry: %w", err)
	}

	rows, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("get deleted entry rows affected: %w", err)
	}

	if rows == 0 {
		return appentry.ErrEntryNotFound
	}

	return nil
}

func (r *EntryRepository) ListByVault(
	ctx context.Context,
	vaultID domainvault.ID,
) ([]appentry.EntryRecord, error) {
	rows, err := r.db.QueryContext(
		ctx,
		`
		SELECT `+entryColumns+`
		FROM entries
		WHERE vault_id = ?
		ORDER BY entry_key ASC, id ASC
		`,
		string(vaultID),
	)
	if err != nil {
		return nil, fmt.Errorf("query entries: %w", err)
	}
	defer rows.Close()

	records := make([]appentry.EntryRecord, 0)

	for rows.Next() {
		record, err := scanEntryRecord(rows)
		if err != nil {
			return nil, fmt.Errorf("scan entry: %w", err)
		}

		records = append(records, record)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate entries: %w", err)
	}

	return records, nil
}

type entryScanner interface {
	Scan(dest ...any) error
}

func scanEntryRecord(scanner entryScanner) (appentry.EntryRecord, error) {
	var (
		record        appentry.EntryRecord
		id            string
		vaultID       string
		entryType     string
		algorithm     sql.NullString
		nonce         []byte
		ciphertext    []byte
		encryptionVer sql.NullInt64
		createdAt     string
		updatedAt     string
	)

	err := scanner.Scan(
		&id,
		&vaultID,
		&record.Key,
		&entryType,
		&record.PlainValue,
		&algorithm,
		&nonce,
		&ciphertext,
		&encryptionVer,
		&createdAt,
		&updatedAt,
	)
	if err != nil {
		return appentry.EntryRecord{}, err
	}

	record.ID = domainentry.ID(id)
	record.VaultID = domainvault.ID(vaultID)
	record.Type = domainentry.Type(entryType)

	record.CreatedAt, err = time.Parse(time.RFC3339Nano, createdAt)
	if err != nil {
		return appentry.EntryRecord{}, fmt.Errorf("parse entry created_at: %w", err)
	}

	record.UpdatedAt, err = time.Parse(time.RFC3339Nano, updatedAt)
	if err != nil {
		return appentry.EntryRecord{}, fmt.Errorf("parse entry updated_at: %w", err)
	}

	hasEncryptionMetadata :=
		algorithm.Valid ||
			nonce != nil ||
			ciphertext != nil ||
			encryptionVer.Valid

	if hasEncryptionMetadata {
		if !algorithm.Valid ||
			algorithm.String == "" ||
			nonce == nil ||
			len(nonce) == 0 ||
			ciphertext == nil ||
			len(ciphertext) == 0 ||
			!encryptionVer.Valid {
			return appentry.EntryRecord{}, appentry.ErrInvalidEntryRecord
		}

		if encryptionVer.Int64 <= 0 ||
			encryptionVer.Int64 > int64(^uint32(0)) {
			return appentry.EntryRecord{}, appentry.ErrInvalidEntryRecord
		}

		record.EncryptedValue = &appvault.EncryptedValue{
			Algorithm:  algorithm.String,
			Nonce:      nonce,
			Ciphertext: ciphertext,
			Version:    uint32(encryptionVer.Int64),
		}
	}

	return record, nil
}

func encryptedAlgorithm(record appentry.EntryRecord) any {
	if record.EncryptedValue == nil {
		return nil
	}

	return record.EncryptedValue.Algorithm
}

func encryptedNonce(record appentry.EntryRecord) any {
	if record.EncryptedValue == nil {
		return nil
	}

	return record.EncryptedValue.Nonce
}

func encryptedCiphertext(record appentry.EntryRecord) any {
	if record.EncryptedValue == nil {
		return nil
	}

	return record.EncryptedValue.Ciphertext
}

func encryptedVersion(record appentry.EntryRecord) any {
	if record.EncryptedValue == nil {
		return nil
	}

	return int64(record.EncryptedValue.Version)
}

func isSQLiteUniqueConstraint(err error) bool {
	var sqliteErr interface {
		Code() int
	}

	if !errors.As(err, &sqliteErr) {
		return false
	}

	switch sqliteErr.Code() {
	case 1555,
		2067:
		return true
	default:
		return false
	}
}
