package locking

import "errors"

var (
	ErrInstanceAlreadyRunning = errors.New(
		"another DialcaVault instance is already running",
	)
	ErrInvalidDatabasePath = errors.New(
		"invalid database path",
	)
)
