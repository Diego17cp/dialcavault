package secret

type EncryptedValue struct {
	Algorithm  string
	Nonce      []byte
	Ciphertext []byte
	Version    uint32
}
