//go:build windows

package dpapi

import (
	"context"
	"crypto/sha256"
	"fmt"
	"runtime"
	"unsafe"

	"github.com/Diego17cp/dialcavault/internal/application/vault"
	"golang.org/x/sys/windows"
)

const (
	ProviderName    = "windows-dpapi"
	ProviderVersion = uint32(1)

	vaultDataKeySize        = 32
	cryptProtectUIForbidden = 0x1
)

type DPAPIKeyProtector struct{}

var _ vault.KeyProtector = (*DPAPIKeyProtector)(nil)

func NewDPAPIKeyProtector() *DPAPIKeyProtector {
	return &DPAPIKeyProtector{}
}

func (p *DPAPIKeyProtector) Protect(
	ctx context.Context,
	vaultID string,
	key []byte,
) (vault.ProtectedKey, error) {
	var result vault.ProtectedKey

	if err := ctx.Err(); err != nil {
		return result, err
	}

	if vaultID == "" {
		return result, ErrInvalidVaultID
	}

	if len(key) != vaultDataKeySize {
		return result, ErrInvalidKeySize
	}

	input := toDataBlob(key)
	entropyBytes := deriveEntropy(vaultID)
	entropy := toDataBlob(entropyBytes)

	var output windows.DataBlob

	err := windows.CryptProtectData(
		&input,
		nil,
		&entropy,
		0,
		nil,
		cryptProtectUIForbidden,
		&output,
	)

	runtime.KeepAlive(key)
	runtime.KeepAlive(entropyBytes)

	if err != nil {
		return result, fmt.Errorf("protect vault data key with DPAPI %w", err)
	}

	defer freeDataBlob(&output)

	if output.Size == 0 || output.Data == nil {
		return result, ErrInvalidProtectedKey
	}

	payload := make([]byte, output.Size)
	copy(payload, unsafe.Slice(output.Data, output.Size))

	return vault.ProtectedKey{
		Provider:  ProviderName,
		Version:   ProviderVersion,
		Payload:   payload,
		Reference: "",
	}, nil
}

func (p *DPAPIKeyProtector) Unprotect(
	ctx context.Context,
	vaultID string,
	protected vault.ProtectedKey,
) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if vaultID == "" {
		return nil, ErrInvalidVaultID
	}

	if protected.Provider != ProviderName {
		return nil, ErrInvalidProtectedKey
	}

	if protected.Version != ProviderVersion {
		return nil, ErrInvalidProtectedKey
	}

	if len(protected.Payload) == 0 {
		return nil, ErrInvalidProtectedKey
	}

	input := toDataBlob(protected.Payload)
	entropyBytes := deriveEntropy(vaultID)
	entropy := toDataBlob(entropyBytes)

	var output windows.DataBlob

	err := windows.CryptUnprotectData(
		&input,
		nil,
		&entropy,
		0,
		nil,
		cryptProtectUIForbidden,
		&output,
	)

	runtime.KeepAlive(protected.Payload)
	runtime.KeepAlive(entropyBytes)

	if err != nil {
		return nil, fmt.Errorf("unprotect vault data key with DPAPI: %w", err)
	}

	defer freeDataBlob(&output)

	if output.Size != vaultDataKeySize || output.Data == nil {
		return nil, ErrInvalidKeySize
	}

	key := make([]byte, output.Size)
	copy(key, unsafe.Slice(output.Data, output.Size))

	return key, nil
}

func (p *DPAPIKeyProtector) Delete(
	ctx context.Context,
	vaultID string,
) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if vaultID == "" {
		return ErrInvalidVaultID
	}
	return nil
}

func toDataBlob(data []byte) windows.DataBlob {
	if len(data) == 0 {
		return windows.DataBlob{}
	}

	return windows.DataBlob{
		Size: uint32(len(data)),
		Data: &data[0],
	}
}

func deriveEntropy(vaultID string) []byte {
	sum := sha256.Sum256([]byte("dialcavault:dpapi:v1:" + vaultID))
	return sum[:]

}

func freeDataBlob(blob *windows.DataBlob) {
	if blob.Data != nil {
		windows.LocalFree(windows.Handle(unsafe.Pointer(blob.Data)))
		blob.Data = nil
		blob.Size = 0
	}
}
