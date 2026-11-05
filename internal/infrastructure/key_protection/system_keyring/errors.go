package system_keyring

import "errors"

var (
	ErrInvalidKeySize      = errors.New("invalid vault data key size")
	ErrInvalidVaultID      = errors.New("vault ID cannot be empty")
	ErrInvalidProtectedKey = errors.New("invalid protected key")
	ErrKeyAlreadyExists    = errors.New("a different key is already registered for this vault")
	ErrUnavailable         = errors.New("system keyring is unavailable")
	ErrUnsupportedPlatform = errors.New("system keyring is not supported on this platform")
)
