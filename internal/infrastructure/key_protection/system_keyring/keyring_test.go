//go:build darwin || linux

package system_keyring

import (
	"testing"

	"github.com/Diego17cp/dialcavault/internal/application/vault"
)

func TestAccountForVaultIsDeterministic(t *testing.T) {
	first := accountForVault("vault-123")
	second := accountForVault("vault-123")

	if first != second {
		t.Fatal("account reference should be deterministic")
	}
}

func TestDifferentVaultsHaveDifferentAccounts(t *testing.T) {
	first := accountForVault("vault-123")
	second := accountForVault("vault-999")

	if first == second {
		t.Fatal("different vaults should have different account references")
	}
}

func TestProtectedKeyReference(t *testing.T) {
	account := accountForVault("vault-123")

	protected := protectedKeyReference(account)

	if protected.Provider != ProviderName {
		t.Fatalf("unexpected provider: %s", protected.Provider)
	}

	if protected.Version != ProviderVersion {
		t.Fatalf("unexpected version: %d", protected.Version)
	}

	if protected.Reference != account {
		t.Fatal("unexpected key reference")
	}

	if len(protected.Payload) != 0 {
		t.Fatal("keyring provider should not store a payload")
	}
}

func TestProtectedKeyMetadata(t *testing.T) {
	protector := NewSystemKeyringProtector()

	if _, ok := interface{}(protector).(vault.KeyProtector); !ok {
		t.Fatal("SystemKeyringProtector must implement KeyProtector")
	}
}
