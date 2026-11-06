package vault

import domainvault "github.com/Diego17cp/dialcavault/internal/domain/vault"

type EncryptedValue struct {
	Algorithm  string
	Nonce      []byte
	Ciphertext []byte
	Version    uint32
}

type ProtectedKey struct {
	Provider  string
	Version   uint32
	Payload   []byte
	Reference string
}

type VaultRecord struct {
	Vault        *domainvault.Vault
	ProtectedKey ProtectedKey
	KeyCheck     EncryptedValue
}
