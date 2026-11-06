package vault

import (
	"strings"
	"time"
)

const CurrentFormatVersion uint32 = 1

type ID string

type Status string

const (
	StatusProvisioning Status = "provisioning"
	StatusReady        Status = "ready"
)

type Vault struct {
	id            ID
	name          string
	createdAt     time.Time
	updatedAt     time.Time
	formatVersion uint32
	status        Status
}

func New(
	id ID,
	name string,
	now time.Time,
) (*Vault, error) {
	if strings.TrimSpace(string(id)) == "" {
		return nil, ErrInvalidID
	}

	name = strings.TrimSpace(name)

	if name == "" {
		return nil, ErrInvalidName
	}

	now = now.UTC()

	return &Vault{
		id:            id,
		name:          name,
		createdAt:     now,
		updatedAt:     now,
		formatVersion: CurrentFormatVersion,
		status:        StatusProvisioning,
	}, nil
}

func Reconstitute(
	id ID,
	name string,
	createdAt time.Time,
	updatedAt time.Time,
	formatVersion uint32,
	status Status,
) (*Vault, error) {
	if strings.TrimSpace(string(id)) == "" {
		return nil, ErrInvalidID
	}

	name = strings.TrimSpace(name)

	if name == "" {
		return nil, ErrInvalidName
	}

	if formatVersion == 0 {
		return nil, ErrInvalidFormatVersion
	}

	if updatedAt.Before(createdAt) {
		return nil, ErrInvalidTimestamps
	}

	if status != StatusProvisioning && status != StatusReady {
		return nil, ErrInvalidVaultStatus
	}

	return &Vault{
		id:            id,
		name:          name,
		createdAt:     createdAt.UTC(),
		updatedAt:     updatedAt.UTC(),
		formatVersion: formatVersion,
		status:        status,
	}, nil
}

func (v *Vault) Rename(name string, now time.Time) error {
	name = strings.TrimSpace(name)

	if name == "" {
		return ErrInvalidName
	}

	v.name = name
	v.updatedAt = now.UTC()

	return nil
}

func (v *Vault) ID() ID {
	return v.id
}

func (v *Vault) Name() string {
	return v.name
}

func (v *Vault) CreatedAt() time.Time {
	return v.createdAt
}

func (v *Vault) UpdatedAt() time.Time {
	return v.updatedAt
}

func (v *Vault) FormatVersion() uint32 {
	return v.formatVersion
}

func (v *Vault) Status() Status {
	return v.status
}

func (v *Vault) Activate() error {
	if v.status != StatusProvisioning {
		return ErrInvalidVaultStatus
	}

	v.status = StatusReady
	return nil
}
