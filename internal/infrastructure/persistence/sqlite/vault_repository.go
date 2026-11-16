package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	appvault "github.com/Diego17cp/dialcavault/internal/application/vault"
	domainvault "github.com/Diego17cp/dialcavault/internal/domain/vault"
)

type VaultRepository struct {
	db *sql.DB
}

func NewVaultRepository(db *sql.DB) *VaultRepository {
	return &VaultRepository{db: db}
}

var _ appvault.VaultRepository = (*VaultRepository)(nil)

func (r *VaultRepository) BeginInitialization(
	ctx context.Context,
	v *domainvault.Vault,
) error {
	if v == nil || v.Status() != domainvault.StatusProvisioning {
		return ErrInvalidRecord
	}

	result, err := r.db.ExecContext(ctx, `
		INSERT INTO vaults (
			id,
			name,
			status,
			format_version,
			created_at,
			updated_at
		)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO NOTHING
	`,
		string(v.ID()),
		v.Name(),
		string(v.Status()),
		v.FormatVersion(),
		formatTime(v.CreatedAt()),
		formatTime(v.UpdatedAt()),
	)

	if err != nil {
		return fmt.Errorf("begin vault initialization: %w", err)
	}

	rows, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("check vault initialization result: %w", err)
	}

	if rows == 0 {
		return appvault.ErrVaultAlreadyExists
	}

	return nil
}

func (r *VaultRepository) CompleteInitialization(
	ctx context.Context,
	record appvault.VaultRecord,
) error {
	if err := validateReadyRecord(record); err != nil {
		return err
	}

	v := record.Vault

	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin vault completion transaction: %w", err)
	}
	defer tx.Rollback()

	result, err := tx.ExecContext(ctx, `
		UPDATE vaults
		SET
			name = ?,
			status = ?,
			format_version = ?,
			updated_at = ?,

			key_provider = ?,
			key_version = ?,
			key_payload = ?,
			key_reference = ?,

			key_check_algorithm = ?,
			key_check_nonce = ?,
			key_check_ciphertext = ?,
			key_check_version = ?
		
		WHERE id = ?
			AND status = ?
	`,
		v.Name(),
		string(domainvault.StatusReady),
		v.FormatVersion(),
		formatTime(v.UpdatedAt()),

		record.ProtectedKey.Provider,
		record.ProtectedKey.Version,
		record.ProtectedKey.Payload,
		nullableString(record.ProtectedKey.Reference),

		record.KeyCheck.Algorithm,
		record.KeyCheck.Nonce,
		record.KeyCheck.Ciphertext,
		record.KeyCheck.Version,

		string(v.ID()),
		string(domainvault.StatusProvisioning),
	)
	if err != nil {
		return fmt.Errorf("complete vault initialization: %w", err)
	}

	rows, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("check vault completion result: %w", err)
	}

	if rows != 1 {
		return r.classifyCompletionFailure(ctx, tx, v.ID())
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit vault initialization: %w", err)
	}

	return nil
}

func (r *VaultRepository) GetByID(
	ctx context.Context,
	id domainvault.ID,
) (appvault.VaultRecord, error) {
	var record appvault.VaultRecord

	var (
		name          string
		status        string
		formatVersion int64
		createdAt     string
		updatedAt     string

		provider   sql.NullString
		keyVersion sql.NullInt64
		payload    []byte
		reference  sql.NullString

		checkAlgorithm  sql.NullString
		checkNonce      []byte
		checkCiphertext []byte
		checkVersion    sql.NullInt64
	)

	err := r.db.QueryRowContext(ctx, `
		SELECT
			name,
			status,
			format_version,
			created_at,
			updated_at,

			key_provider,
			key_version,
			key_payload,
			key_reference,
			
			key_check_algorithm,
			key_check_nonce,
			key_check_ciphertext,
			key_check_version

		FROM vaults
		WHERE id = ?
	`, string(id)).Scan(
		&name,
		&status,
		&formatVersion,
		&createdAt,
		&updatedAt,

		&provider,
		&keyVersion,
		&payload,
		&reference,

		&checkAlgorithm,
		&checkNonce,
		&checkCiphertext,
		&checkVersion,
	)

	if errors.Is(err, sql.ErrNoRows) {
		return record, appvault.ErrVaultNotFound
	}
	if err != nil {
		return record, fmt.Errorf("get vault by ID: %w", err)
	}

	created, err := time.Parse(time.RFC3339Nano, createdAt)
	if err != nil {
		return record, fmt.Errorf("parse vault creation timestamp: %w", err)
	}

	updated, err := time.Parse(time.RFC3339Nano, updatedAt)
	if err != nil {
		return record, fmt.Errorf("parse vault update timestamp: %w", err)
	}

	version, err := toUint32(formatVersion)
	if err != nil {
		return record, fmt.Errorf("invalid vault format version: %w", err)
	}

	v, err := domainvault.Reconstitute(
		id,
		name,
		created,
		updated,
		version,
		domainvault.Status(status),
	)
	if err != nil {
		return record, fmt.Errorf("reconstitute vault: %w", err)
	}

	record.Vault = v

	if v.Status() == domainvault.StatusProvisioning {
		return record, nil
	}

	keyVer, err := toUint32(keyVersion.Int64)
	if !provider.Valid || !keyVersion.Valid || err != nil {
		return record, ErrInvalidRecord
	}

	checkVer, err := toUint32(checkVersion.Int64)
	if !checkAlgorithm.Valid || !checkVersion.Valid || err != nil {
		return record, ErrInvalidRecord
	}

	if len(payload) == 0 ||
		len(checkNonce) == 0 ||
		len(checkCiphertext) == 0 {
		return record, ErrInvalidRecord
	}

	record.ProtectedKey = appvault.ProtectedKey{
		Provider:  provider.String,
		Version:   keyVer,
		Payload:   payload,
		Reference: reference.String,
	}
	record.KeyCheck = appvault.EncryptedValue{
		Algorithm:  checkAlgorithm.String,
		Nonce:      checkNonce,
		Ciphertext: checkCiphertext,
		Version:    checkVer,
	}

	return record, nil
}

func (r *VaultRepository) ListProvisioning(
	ctx context.Context,
) ([]domainvault.ID, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT id
		FROM vaults
		WHERE status = ?
		ORDER BY created_at ASC
	`, string(domainvault.StatusProvisioning))

	if err != nil {
		return nil, fmt.Errorf("list provisioning vaults: %w", err)
	}
	defer rows.Close()

	ids := make([]domainvault.ID, 0)

	for rows.Next() {
		var id string

		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("scan provisioning vault ID: %w", err)
		}

		ids = append(ids, domainvault.ID(id))
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate provisioning vaults: %w", err)
	}

	return ids, nil
}

func (r *VaultRepository) DeleteProvisioning(
	ctx context.Context,
	id domainvault.ID,
) error {
	result, err := r.db.ExecContext(ctx, `
		DELETE FROM vaults
		WHERE id = ?
			AND status = ?
	`,
		string(id),
		string(domainvault.StatusProvisioning),
	)

	if err != nil {
		return fmt.Errorf("delete provisioning vault: %w", err)
	}

	rows, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("check provisioning deletion result: %w", err)
	}

	if rows == 1 {
		return nil
	}

	var status string

	err = r.db.QueryRowContext(ctx, `
		SELECT status
		FROM vaults
		WHERE id = ?
	`, string(id)).Scan(&status)

	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("check vault before deletion: %w", err)
	}

	return ErrVaultNotProvisioning
}

func (r *VaultRepository) classifyCompletionFailure(
	ctx context.Context,
	tx *sql.Tx,
	id domainvault.ID,
) error {
	var status string

	err := tx.QueryRowContext(ctx, `
		SELECT status
		FROM vaults
		WHERE id = ?
	`, string(id)).Scan(&status)

	if errors.Is(err, sql.ErrNoRows) {
		return appvault.ErrVaultNotFound
	}
	if err != nil {
		return fmt.Errorf("classify vault completion failure: %w", err)
	}

	return appvault.ErrVaultConflict
}

func validateReadyRecord(record appvault.VaultRecord) error {
	if record.Vault == nil ||
		record.Vault.Status() != domainvault.StatusReady {
		return ErrInvalidRecord
	}

	if record.ProtectedKey.Provider == "" ||
		record.ProtectedKey.Version == 0 ||
		len(record.ProtectedKey.Payload) == 0 {
		return ErrInvalidRecord
	}

	if record.KeyCheck.Algorithm == "" ||
		record.KeyCheck.Version == 0 ||
		len(record.KeyCheck.Nonce) == 0 ||
		len(record.KeyCheck.Ciphertext) == 0 {
		return ErrInvalidRecord
	}
	return nil
}

func formatTime(value time.Time) string {
	return value.UTC().Format(time.RFC3339Nano)
}

func nullableString(value string) any {
	if value == "" {
		return nil
	}
	return value
}

func toUint32(value int64) (uint32, error) {
	if value <= 0 || value > int64(^uint32(0)) {
		return 0, ErrInvalidRecord
	}
	return uint32(value), nil
}
