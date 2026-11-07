package sqlite

import (
	"context"
	"database/sql"
	"testing"
	"testing/fstest"

	_ "modernc.org/sqlite"
)

func setupMigratorTest(t *testing.T) (*sql.DB, context.Context) {
	t.Helper()

	ctx := context.Background()

	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}

	db.SetMaxOpenConns(1)

	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Errorf("close sqlite: %v", err)
		}
	})

	return db, ctx
}

func TestMigratorAppliesMigrations(t *testing.T) {
	db, ctx := setupMigratorTest(t)

	files := fstest.MapFS{
		"000001_create_users.up.sql": &fstest.MapFile{
			Data: []byte(`
				CREATE TABLE users (
					id INTEGER PRIMARY KEY,
					name TEXT NOT NULL
				);
			`),
		},
		"000002_create_projects.up.sql": &fstest.MapFile{
			Data: []byte(`
				CREATE TABLE projects (
					id INTEGER PRIMARY KEY,
					name TEXT NOT NULL
				);
			`),
		},
	}

	migrator := NewMigrator(db, files)

	if err := migrator.Run(ctx); err != nil {
		t.Fatalf("run migrations: %v", err)
	}

	var count int

	err := db.QueryRowContext(ctx, `
		SELECT COUNT(*)
		FROM schema_migrations
	`).Scan(&count)
	if err != nil {
		t.Fatalf("count migrations: %v", err)
	}

	if count != 2 {
		t.Fatalf("expected 2 migrations, got %d", count)
	}
}

func TestMigratorIsIdempotent(t *testing.T) {
	db, ctx := setupMigratorTest(t)

	files := fstest.MapFS{
		"000001_create_users.up.sql": &fstest.MapFile{
			Data: []byte(`
				CREATE TABLE users (
					id INTEGER PRIMARY KEY
				);
			`),
		},
	}

	migrator := NewMigrator(db, files)

	if err := migrator.Run(ctx); err != nil {
		t.Fatalf("first run: %v", err)
	}

	if err := migrator.Run(ctx); err != nil {
		t.Fatalf("second run: %v", err)
	}

	var count int

	if err := db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM schema_migrations
	`).Scan(&count); err != nil {
		t.Fatalf("count migrations: %v", err)
	}

	if count != 1 {
		t.Fatalf("expected 1 migration, got %d", count)
	}
}

func TestMigratorDetectsModifiedMigration(t *testing.T) {
	db, ctx := setupMigratorTest(t)

	original := fstest.MapFS{
		"000001_create_users.up.sql": &fstest.MapFile{
			Data: []byte("CREATE TABLE users (id INTEGER PRIMARY KEY);"),
		},
	}

	if err := NewMigrator(db, original).Run(ctx); err != nil {
		t.Fatalf("apply original migration: %v", err)
	}

	modified := fstest.MapFS{
		"000001_create_users.up.sql": &fstest.MapFile{
			Data: []byte("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT);"),
		},
	}

	err := NewMigrator(db, modified).Run(ctx)
	if err == nil {
		t.Fatal("expected modified migration to be rejected")
	}
}

func TestMigratorDetectsMissingMigration(t *testing.T) {
	db, ctx := setupMigratorTest(t)

	original := fstest.MapFS{
		"000001_create_users.up.sql": &fstest.MapFile{
			Data: []byte("CREATE TABLE users (id INTEGER PRIMARY KEY);"),
		},
	}

	if err := NewMigrator(db, original).Run(ctx); err != nil {
		t.Fatalf("apply migration: %v", err)
	}

	err := NewMigrator(db, fstest.MapFS{}).Run(ctx)
	if err == nil {
		t.Fatal("expected missing migration to be detected")
	}
}

func TestMigratorRollsBackFailedMigration(t *testing.T) {
	db, ctx := setupMigratorTest(t)

	files := fstest.MapFS{
		"000001_broken_migration.up.sql": &fstest.MapFile{
			Data: []byte(`
				CREATE TABLE temporary_table (
					id INTEGER PRIMARY KEY
				);

				INSERT INTO nonexistent_table (id) VALUES (1);
			`),
		},
	}

	err := NewMigrator(db, files).Run(ctx)
	if err == nil {
		t.Fatal("expected migration to fail")
	}

	var count int

	err = db.QueryRowContext(ctx, `
		SELECT COUNT(*)
		FROM sqlite_master
		WHERE type = 'table'
		  AND name = 'temporary_table'
	`).Scan(&count)
	if err != nil {
		t.Fatalf("check temporary table: %v", err)
	}

	if count != 0 {
		t.Fatal("failed migration left a partially created table")
	}

	err = db.QueryRowContext(ctx, `
		SELECT COUNT(*)
		FROM schema_migrations
	`).Scan(&count)
	if err != nil {
		t.Fatalf("check migration registry: %v", err)
	}

	if count != 0 {
		t.Fatal("failed migration was registered as applied")
	}
}

func TestMigratorRejectsDuplicateVersions(t *testing.T) {
	db, ctx := setupMigratorTest(t)

	files := fstest.MapFS{
		"000001_create_users.up.sql": &fstest.MapFile{
			Data: []byte("CREATE TABLE users (id INTEGER PRIMARY KEY);"),
		},
		"000001_create_projects.up.sql": &fstest.MapFile{
			Data: []byte("CREATE TABLE projects (id INTEGER PRIMARY KEY);"),
		},
	}

	err := NewMigrator(db, files).Run(ctx)
	if err == nil {
		t.Fatal("expected duplicate migration versions to be rejected")
	}
}

func TestMigratorRespectsVersionOrder(t *testing.T) {
	db, ctx := setupMigratorTest(t)

	files := fstest.MapFS{
		"000002_add_name.up.sql": &fstest.MapFile{
			Data: []byte(`
				ALTER TABLE users ADD COLUMN name TEXT;
			`),
		},
		"000001_create_users.up.sql": &fstest.MapFile{
			Data: []byte(`
				CREATE TABLE users (
					id INTEGER PRIMARY KEY
				);
			`),
		},
	}

	if err := NewMigrator(db, files).Run(ctx); err != nil {
		t.Fatalf("run migrations: %v", err)
	}

	var name string

	err := db.QueryRowContext(ctx, `
		SELECT name
		FROM schema_migrations
		WHERE version = 2
	`).Scan(&name)
	if err != nil {
		t.Fatalf("check second migration: %v", err)
	}

	if name != "add_name" {
		t.Fatalf("expected add_name, got %q", name)
	}
}

func TestMigratorRejectsOutOfOrderMigration(t *testing.T) {
	db, ctx := setupMigratorTest(t)

	original := fstest.MapFS{
		"000002_create_projects.up.sql": &fstest.MapFile{
			Data: []byte(
				"CREATE TABLE projects (id INTEGER PRIMARY KEY);",
			),
		},
	}

	if err := NewMigrator(db, original).Run(ctx); err != nil {
		t.Fatalf("apply original migration: %v", err)
	}

	updated := fstest.MapFS{
		"000001_create_users.up.sql": &fstest.MapFile{
			Data: []byte(
				"CREATE TABLE users (id INTEGER PRIMARY KEY);",
			),
		},
		"000002_create_projects.up.sql": &fstest.MapFile{
			Data: []byte(
				"CREATE TABLE projects (id INTEGER PRIMARY KEY);",
			),
		},
	}

	err := NewMigrator(db, updated).Run(ctx)
	if err == nil {
		t.Fatal("expected out-of-order migration to be rejected")
	}

	var count int

	if err := db.QueryRowContext(ctx, `
		SELECT COUNT(*)
		FROM sqlite_master
		WHERE type = 'table'
		  AND name = 'users'
	`).Scan(&count); err != nil {
		t.Fatalf("check users table: %v", err)
	}

	if count != 0 {
		t.Fatal("out-of-order migration was unexpectedly applied")
	}
}
