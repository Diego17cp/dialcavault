package entry

import "errors"

var (
	ErrEntryNotFound      = errors.New("entry not found")
	ErrEntryAlreadyExists = errors.New("entry already exists")
	ErrInvalidEntryRecord = errors.New("invalid entry record")
	ErrEntryConflict      = errors.New("entry update conflict")
)
