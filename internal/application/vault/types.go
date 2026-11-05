package vault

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
