package sqlite

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"io/fs"
	"sort"
	"strconv"
	"strings"
	"time"
)

type Migration struct {
	Version  int64
	Name     string
	Filename string
	Checksum string
	SQL      string
}

type Migrator struct {
	db         *sql.DB
	migrations fs.FS
}

func NewMigrator(db *sql.DB, migrations fs.FS) *Migrator {
	return &Migrator{
		db:         db,
		migrations: migrations,
	}
}

func (m *Migrator) Run(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	if err := m.createMigrationTable(ctx); err != nil {
		return err
	}

	migrations, err := m.loadMigrations()
	if err != nil {
		return err
	}

	applied, err := m.loadAppliedMigrations(ctx)
	if err != nil {
		return err
	}

	if err := validateAppliedMigrations(applied, migrations); err != nil {
		return err
	}

	for _, migration := range migrations {
		if err := ctx.Err(); err != nil {
			return err
		}

		if _, exists := applied[migration.Version]; exists {
			continue
		}

		if err := m.applyMigration(ctx, migration); err != nil {
			return fmt.Errorf(
				"apply migration %s: %w",
				migration.Filename,
				err,
			)
		}
	}

	return nil
}

func (m *Migrator) createMigrationTable(ctx context.Context) error {
	_, err := m.db.ExecContext(ctx, `
		CREATE TABLE IF NOT EXISTS schema_migrations (
			version INTEGER PRIMARY KEY,
			name TEXT NOT NULL,
			checksum TEXT NOT NULL,
			applied_at TEXT NOT NULL
		)
	`)
	if err != nil {
		return fmt.Errorf("create schema migrations table: %w", err)
	}

	return nil
}

func (m *Migrator) loadMigrations() ([]Migration, error) {
	entries, err := fs.ReadDir(m.migrations, ".")
	if err != nil {
		return nil, fmt.Errorf("read migration directory: %w", err)
	}

	migrations := make([]Migration, 0, len(entries))
	versions := make(map[int64]struct{})

	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}

		filename := entry.Name()

		if !strings.HasSuffix(filename, ".up.sql") {
			continue
		}

		version, name, err := parseMigrationFilename(filename)
		if err != nil {
			return nil, err
		}

		if _, exists := versions[version]; exists {
			return nil, fmt.Errorf(
				"duplicate migration version: %d",
				version,
			)
		}

		versions[version] = struct{}{}

		content, err := fs.ReadFile(m.migrations, filename)
		if err != nil {
			return nil, fmt.Errorf(
				"read migration %s: %w",
				filename,
				err,
			)
		}

		hash := sha256.Sum256(content)

		migrations = append(migrations, Migration{
			Version:  version,
			Name:     name,
			Filename: filename,
			Checksum: hex.EncodeToString(hash[:]),
			SQL:      string(content),
		})
	}

	sort.Slice(migrations, func(i, j int) bool {
		return migrations[i].Version < migrations[j].Version
	})

	return migrations, nil
}

func parseMigrationFilename(filename string) (int64, string, error) {
	if !strings.HasSuffix(filename, ".up.sql") {
		return 0, "", fmt.Errorf(
			"invalid migration filename: %s",
			filename,
		)
	}

	base := strings.TrimSuffix(filename, ".up.sql")
	parts := strings.SplitN(base, "_", 2)

	if len(parts) != 2 || parts[1] == "" {
		return 0, "", fmt.Errorf(
			"invalid migration filename: %s",
			filename,
		)
	}

	version, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil || version <= 0 {
		return 0, "", fmt.Errorf(
			"invalid migration version: %s",
			filename,
		)
	}

	return version, parts[1], nil
}

func (m *Migrator) loadAppliedMigrations(
	ctx context.Context,
) (map[int64]Migration, error) {
	rows, err := m.db.QueryContext(ctx, `
		SELECT version, name, checksum
		FROM schema_migrations
		ORDER BY version ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("load applied migrations: %w", err)
	}
	defer rows.Close()

	applied := make(map[int64]Migration)

	for rows.Next() {
		var migration Migration
		if err := rows.Scan(
			&migration.Version,
			&migration.Name,
			&migration.Checksum,
		); err != nil {
			return nil, fmt.Errorf("scan applied migration: %w", err)
		}

		applied[migration.Version] = migration
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate applied migrations: %w", err)
	}

	return applied, nil
}

func validateAppliedMigrations(
	applied map[int64]Migration,
	available []Migration,
) error {
	availableByVersion := make(map[int64]Migration, len(available))

	var maxApplied int64

	for version := range applied {
		if version > maxApplied {
			maxApplied = version
		}
	}

	for _, migration := range available {
		availableByVersion[migration.Version] = migration
	}

	for version, previous := range applied {
		current, exists := availableByVersion[version]
		if !exists {
			return fmt.Errorf(
				"applied migration %d is missing from the binary",
				version,
			)
		}

		if previous.Name != current.Name ||
			previous.Checksum != current.Checksum {
			return fmt.Errorf(
				"migration %d was modified after being applied",
				version,
			)
		}
	}

	for _, migration := range available {
		if migration.Version <= maxApplied {
			if _, exists := applied[migration.Version]; !exists {
				return fmt.Errorf(
					"migration %d is pending but predeces the latest applied migration %d",
					migration.Version,
					maxApplied,
				)
			}
		}
	}

	return nil
}

func (m *Migrator) applyMigration(
	ctx context.Context,
	migration Migration,
) error {
	tx, err := m.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin migration transaction: %w", err)
	}
	defer tx.Rollback()

	if _, err := tx.ExecContext(ctx, migration.SQL); err != nil {
		return fmt.Errorf("execute SQL: %w", err)
	}

	_, err = tx.ExecContext(ctx, `
		INSERT INTO schema_migrations (
			version,
			name,
			checksum,
			applied_at
		)
		VALUES (?, ?, ?, ?)
	`,
		migration.Version,
		migration.Name,
		migration.Checksum,
		time.Now().UTC().Format(time.RFC3339Nano),
	)
	if err != nil {
		return fmt.Errorf("register migration: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit migration: %w", err)
	}

	return nil
}
