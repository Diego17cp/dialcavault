package vault

import "context"

type SecretCipher interface {
	Encrypt(
		ctx context.Context,
		key []byte,
		plaintext []byte,
		additionalData []byte,
	) (EncryptedValue, error)

	Decrypt(
		ctx context.Context,
		key []byte,
		encrypted EncryptedValue,
		additionalData []byte,
	) ([]byte, error)
}

type KeyProtector interface {
	Protect(
		ctx context.Context,
		vaultID string,
		key []byte,
	) (ProtectedKey, error)
	Unprotect(
		ctx context.Context,
		vaultID string,
		protected ProtectedKey,
	) ([]byte, error)
}
