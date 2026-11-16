package vault

import "errors"

var (
	ErrVaultNotFound        = errors.New("vault not found")
	ErrVaultAlreadyExists   = errors.New("vault already exists")
	ErrVaultNotReady        = errors.New("vault is not ready")
	ErrVaultLocked          = errors.New("vault is locked")
	ErrVaultAlreadyUnlocked = errors.New("vault is already unlocked")

	ErrKeyProtectionFailed   = errors.New("failed to protect vault data key")
	ErrKeyRecoveryFailed     = errors.New("failed to recover vault data key")
	ErrKeyVerificationFailed = errors.New("vault data key verification failed")

	ErrInitializationFailed = errors.New("vault initialization failed")
	ErrInvalidDataKey       = errors.New("invalid vault data key")

	ErrVaultConflict = errors.New("vault state conflict")
)
