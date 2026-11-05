package dpapi

import "errors"

var (
	ErrInvalidKeySize      = errors.New("invalid vault data key size")
	ErrInvalidVaultID      = errors.New("vault ID cannot be empty")
	ErrInvalidProtectedKey = errors.New("invalid protected key")
	ErrUnsupportedPlatform = errors.New("DPAPI is only supported on Windows")
)
