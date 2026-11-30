package entry

import (
	"regexp"
	"strings"
	"time"

	domainvault "github.com/Diego17cp/dialcavault/internal/domain/vault"
)

type ID string

type Type string

const (
	TypeNormal Type = "normal"
	TypeSecret Type = "secret"
)

var environmentKeyPattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

type Entry struct {
	id        ID
	vaultID   domainvault.ID
	key       string
	value     string
	entryType Type
	createdAt time.Time
	updatedAt time.Time
}

func New(
	id ID,
	vaultID domainvault.ID,
	key string,
	value string,
	entryType Type,
	now time.Time,
) (*Entry, error) {
	if err := validateID(id); err != nil {
		return nil, err
	}

	if err := validateVaultID(vaultID); err != nil {
		return nil, err
	}

	if err := validateKey(key); err != nil {
		return nil, err
	}

	if err := validateValue(value); err != nil {
		return nil, err
	}

	if err := validateType(entryType); err != nil {
		return nil, err
	}

	if now.IsZero() {
		return nil, ErrInvalidTimestamp
	}

	now = now.UTC()

	return &Entry{
		id:        id,
		vaultID:   vaultID,
		key:       key,
		value:     value,
		entryType: entryType,
		createdAt: now,
		updatedAt: now,
	}, nil
}

func Reconstitute(
	id ID,
	vaultID domainvault.ID,
	key string,
	value string,
	entryType Type,
	createdAt time.Time,
	updatedAt time.Time,
) (*Entry, error) {
	if err := validateID(id); err != nil {
		return nil, err
	}

	if err := validateVaultID(vaultID); err != nil {
		return nil, err
	}

	if err := validateKey(key); err != nil {
		return nil, err
	}

	if err := validateValue(value); err != nil {
		return nil, err
	}

	if err := validateType(entryType); err != nil {
		return nil, err
	}

	if createdAt.IsZero() || updatedAt.IsZero() {
		return nil, ErrInvalidTimestamp
	}

	createdAt = createdAt.UTC()
	updatedAt = updatedAt.UTC()

	if updatedAt.Before(createdAt) {
		return nil, ErrInvalidTimestamp
	}

	return &Entry{
		id:        id,
		vaultID:   vaultID,
		key:       key,
		value:     value,
		entryType: entryType,
		createdAt: createdAt,
		updatedAt: updatedAt,
	}, nil
}

func (e *Entry) Update(
	key string,
	value string,
	entryType Type,
	now time.Time,
) error {
	if err := validateKey(key); err != nil {
		return err
	}

	if err := validateValue(value); err != nil {
		return err
	}

	if err := validateType(entryType); err != nil {
		return err
	}

	if now.IsZero() {
		return ErrInvalidTimestamp
	}

	now = now.UTC()

	if now.Before(e.updatedAt) {
		return ErrInvalidTimestamp
	}

	e.key = key
	e.value = value
	e.entryType = entryType
	e.updatedAt = now

	return nil
}

func validateID(id ID) error {
	if strings.TrimSpace(string(id)) == "" ||
		string(id) != strings.TrimSpace(string(id)) {
		return ErrInvalidID
	}
	return nil
}

func validateVaultID(id domainvault.ID) error {
	value := string(id)

	if strings.TrimSpace(value) == "" ||
		value != strings.TrimSpace(value) {
		return ErrInvalidVaultID
	}

	return nil
}

func validateKey(key string) error {
	if !environmentKeyPattern.MatchString(key) {
		return ErrInvalidKey
	}

	return nil
}

func validateValue(value string) error {
	if strings.ContainsRune(value, '\x00') {
		return ErrInvalidValue
	}

	return nil
}

func validateType(entryType Type) error {
	switch entryType {
	case TypeNormal, TypeSecret:
		return nil
	default:
		return ErrInvalidType
	}
}

func (e *Entry) ID() ID {
	return e.id
}

func (e *Entry) VaultID() domainvault.ID {
	return e.vaultID
}

func (e *Entry) Key() string {
	return e.key
}

func (e *Entry) Value() string {
	return e.value
}

func (e *Entry) Type() Type {
	return e.entryType
}

func (e *Entry) CreatedAt() time.Time {
	return e.createdAt
}

func (e *Entry) UpdatedAt() time.Time {
	return e.updatedAt
}
