package cryptography

import "errors"

var (
	ErrInvalidKeySize       = errors.New("invalid encryption key size")
	ErrInvalidNonceSize     = errors.New("invalid nonce size")
	ErrInvalidCiphertext    = errors.New("invalid ciphertext")
	ErrUnsupportedVersion   = errors.New("unsupported encryption version")
	ErrUnsupportedAlgorithm = errors.New("unsupported encryption algorithm")
)
