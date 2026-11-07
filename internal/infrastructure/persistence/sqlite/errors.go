package sqlite

import "errors"

var (
	ErrInvalidRecord        = errors.New("invalid vault record")
	ErrVaultNotFound        = errors.New("vault not found")
	ErrVaultNotProvisioning = errors.New("vault is not provisioning")
)
