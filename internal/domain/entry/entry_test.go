package entry

import (
	"errors"
	"testing"
	"time"

	domainvault "github.com/Diego17cp/dialcavault/internal/domain/vault"
)

func TestNewSuccess(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.FixedZone("UTC-5", -5*60*60))

	got, err := New(
		ID("entry-123"),
		domainvault.ID("vault-123"),
		"DATABASE_URL",
		"postgres://localhost:5432/app",
		TypeSecret,
		now,
	)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	if got.ID() != ID("entry-123") {
		t.Errorf("ID() = %q", got.ID())
	}

	if got.VaultID() != domainvault.ID("vault-123") {
		t.Errorf("VaultID() = %q", got.VaultID())
	}

	if got.Key() != "DATABASE_URL" {
		t.Errorf("Key() = %q", got.Key())
	}

	if got.Value() != "postgres://localhost:5432/app" {
		t.Errorf("Value() = %q", got.Value())
	}

	if got.Type() != TypeSecret {
		t.Errorf("Type() = %q", got.Type())
	}

	if got.CreatedAt().Location() != time.UTC {
		t.Errorf("CreatedAt() location = %v, want UTC", got.CreatedAt().Location())
	}

	if !got.CreatedAt().Equal(now) {
		t.Errorf("CreatedAt() = %v, want %v", got.CreatedAt(), now)
	}

	if !got.UpdatedAt().Equal(now) {
		t.Errorf("UpdatedAt() = %v, want %v", got.UpdatedAt(), now)
	}
}

func TestNewAllowsEmptyValue(t *testing.T) {
	_, err := New(
		ID("entry-123"),
		domainvault.ID("vault-123"),
		"OPTIONAL_VALUE",
		"",
		TypeNormal,
		time.Now(),
	)

	if err != nil {
		t.Fatalf("New() should allow empty values, got %v", err)
	}
}

func TestNewRejectsInvalidFields(t *testing.T) {
	now := time.Now()

	tests := []struct {
		name     string
		id       ID
		vaultID  domainvault.ID
		key      string
		value    string
		typ      Type
		now      time.Time
		expected error
	}{
		{
			name:     "empty ID",
			id:       "",
			vaultID:  "vault-123",
			key:      "PORT",
			value:    "3000",
			typ:      TypeNormal,
			now:      now,
			expected: ErrInvalidID,
		},
		{
			name:     "whitespace ID",
			id:       " entry-123 ",
			vaultID:  "vault-123",
			key:      "PORT",
			value:    "3000",
			typ:      TypeNormal,
			now:      now,
			expected: ErrInvalidID,
		},
		{
			name:     "empty vault ID",
			id:       "entry-123",
			vaultID:  "",
			key:      "PORT",
			value:    "3000",
			typ:      TypeNormal,
			now:      now,
			expected: ErrInvalidVaultID,
		},
		{
			name:     "invalid key with whitespace",
			id:       "entry-123",
			vaultID:  "vault-123",
			key:      "DATABASE URL",
			value:    "value",
			typ:      TypeNormal,
			now:      now,
			expected: ErrInvalidKey,
		},
		{
			name:     "invalid key starting with number",
			id:       "entry-123",
			vaultID:  "vault-123",
			key:      "1PORT",
			value:    "3000",
			typ:      TypeNormal,
			now:      now,
			expected: ErrInvalidKey,
		},
		{
			name:     "invalid type",
			id:       "entry-123",
			vaultID:  "vault-123",
			key:      "PORT",
			value:    "3000",
			typ:      "unknown",
			now:      now,
			expected: ErrInvalidType,
		},
		{
			name:     "zero timestamp",
			id:       "entry-123",
			vaultID:  "vault-123",
			key:      "PORT",
			value:    "3000",
			typ:      TypeNormal,
			now:      time.Time{},
			expected: ErrInvalidTimestamp,
		},
		{
			name:     "null byte in value",
			id:       "entry-123",
			vaultID:  "vault-123",
			key:      "PORT",
			value:    "3000\x00",
			typ:      TypeNormal,
			now:      now,
			expected: ErrInvalidValue,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := New(
				tt.id,
				tt.vaultID,
				tt.key,
				tt.value,
				tt.typ,
				tt.now,
			)

			if !errors.Is(err, tt.expected) {
				t.Fatalf("New() error = %v, want %v", err, tt.expected)
			}
		})
	}
}

func TestReconstituteSuccess(t *testing.T) {
	createdAt := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	updatedAt := createdAt.Add(time.Hour)

	got, err := Reconstitute(
		ID("entry-123"),
		domainvault.ID("vault-123"),
		"PORT",
		"8080",
		TypeNormal,
		createdAt,
		updatedAt,
	)
	if err != nil {
		t.Fatalf("Reconstitute() error = %v", err)
	}

	if !got.CreatedAt().Equal(createdAt) {
		t.Errorf("CreatedAt() = %v, want %v", got.CreatedAt(), createdAt)
	}

	if !got.UpdatedAt().Equal(updatedAt) {
		t.Errorf("UpdatedAt() = %v, want %v", got.UpdatedAt(), updatedAt)
	}
}

func TestReconstituteRejectsUpdatedAtBeforeCreatedAt(t *testing.T) {
	createdAt := time.Now().UTC()
	updatedAt := createdAt.Add(-time.Second)

	_, err := Reconstitute(
		ID("entry-123"),
		domainvault.ID("vault-123"),
		"PORT",
		"8080",
		TypeNormal,
		createdAt,
		updatedAt,
	)

	if !errors.Is(err, ErrInvalidTimestamp) {
		t.Fatalf("Reconstitute() error = %v, want %v", err, ErrInvalidTimestamp)
	}
}

func TestUpdateSuccess(t *testing.T) {
	createdAt := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)

	entry, err := New(
		ID("entry-123"),
		domainvault.ID("vault-123"),
		"PORT",
		"3000",
		TypeNormal,
		createdAt,
	)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	updatedAt := createdAt.Add(time.Minute)

	err = entry.Update(
		"DATABASE_URL",
		"postgres://localhost/app",
		TypeSecret,
		updatedAt,
	)
	if err != nil {
		t.Fatalf("Update() error = %v", err)
	}

	if entry.Key() != "DATABASE_URL" {
		t.Errorf("Key() = %q", entry.Key())
	}

	if entry.Value() != "postgres://localhost/app" {
		t.Errorf("Value() = %q", entry.Value())
	}

	if entry.Type() != TypeSecret {
		t.Errorf("Type() = %q", entry.Type())
	}

	if !entry.CreatedAt().Equal(createdAt) {
		t.Errorf("CreatedAt() changed unexpectedly")
	}

	if !entry.UpdatedAt().Equal(updatedAt) {
		t.Errorf("UpdatedAt() = %v, want %v", entry.UpdatedAt(), updatedAt)
	}
}

func TestUpdateRejectsInvalidDataWithoutMutatingEntry(t *testing.T) {
	now := time.Now().UTC()

	entry, err := New(
		ID("entry-123"),
		domainvault.ID("vault-123"),
		"PORT",
		"3000",
		TypeNormal,
		now,
	)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	tests := []struct {
		name     string
		key      string
		value    string
		typ      Type
		at       time.Time
		expected error
	}{
		{
			name:     "invalid key",
			key:      "DATABASE URL",
			value:    "value",
			typ:      TypeNormal,
			at:       now.Add(time.Minute),
			expected: ErrInvalidKey,
		},
		{
			name:     "invalid type",
			key:      "DATABASE_URL",
			value:    "value",
			typ:      "invalid",
			at:       now.Add(time.Minute),
			expected: ErrInvalidType,
		},
		{
			name:     "null byte",
			key:      "DATABASE_URL",
			value:    "value\x00",
			typ:      TypeSecret,
			at:       now.Add(time.Minute),
			expected: ErrInvalidValue,
		},
		{
			name:     "zero timestamp",
			key:      "DATABASE_URL",
			value:    "value",
			typ:      TypeSecret,
			at:       time.Time{},
			expected: ErrInvalidTimestamp,
		},
		{
			name:     "timestamp before previous update",
			key:      "DATABASE_URL",
			value:    "value",
			typ:      TypeSecret,
			at:       now.Add(-time.Second),
			expected: ErrInvalidTimestamp,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := entry.Update(tt.key, tt.value, tt.typ, tt.at)

			if !errors.Is(err, tt.expected) {
				t.Fatalf("Update() error = %v, want %v", err, tt.expected)
			}

			if entry.Key() != "PORT" {
				t.Errorf("Key() changed after failed update: %q", entry.Key())
			}

			if entry.Value() != "3000" {
				t.Errorf("Value() changed after failed update: %q", entry.Value())
			}

			if entry.Type() != TypeNormal {
				t.Errorf("Type() changed after failed update: %q", entry.Type())
			}

			if !entry.UpdatedAt().Equal(now) {
				t.Errorf("UpdatedAt() changed after failed update")
			}
		})
	}
}
