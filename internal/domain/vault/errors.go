package vault

import "errors"

var (
	ErrInvalidID            = errors.New("vault ID cannot be empty")
	ErrInvalidName          = errors.New("vault name cannot be empty")
	ErrInvalidFormatVersion = errors.New("invalid vault format version")
	ErrInvalidTimestamps    = errors.New("invalid vault timestamps")
	ErrInvalidVaultStatus   = errors.New("invalid vault status")
)
