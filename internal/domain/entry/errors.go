package entry

import "errors"

var (
	ErrInvalidID        = errors.New("invalid entry ID")
	ErrInvalidVaultID   = errors.New("invalid vault ID")
	ErrInvalidKey       = errors.New("invalid entry key")
	ErrInvalidType      = errors.New("invalid entry type")
	ErrInvalidTimestamp = errors.New("invalid entry timestamp")
	ErrInvalidValue     = errors.New("invalid entry value")
)
