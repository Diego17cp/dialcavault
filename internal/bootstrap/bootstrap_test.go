package bootstrap

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/Diego17cp/dialcavault/internal/infrastructure/locking"
)

func TestInitializeAcquiresAndReleasesInstanceLock(t *testing.T) {
	databasePath := filepath.Join(t.TempDir(), "dialcavault.db")
	config := Config{
		DatabasePath: databasePath,
	}

	first, err := Initialize(context.Background(), config)
	if err != nil {
		t.Fatalf("initialize first runtime: %v", err)
	}

	second, err := Initialize(context.Background(), config)

	if !errors.Is(err, locking.ErrInstanceAlreadyRunning) {
		if second != nil {
			second.Close()
		}

		first.Close()
		t.Fatalf("expected instance lock error, got: %v", err)
	}

	if err := first.Close(); err != nil {
		t.Fatalf("close first runtime: %v", err)
	}

	third, err := Initialize(context.Background(), config)
	if err != nil {
		t.Fatalf("initialize third runtime: %v", err)
	}

	if err := third.Close(); err != nil {
		t.Fatalf("close third runtime: %v", err)
	}
}

func TestInitializeReleasesLockWhenStartupFails(t *testing.T) {
	databasePath := filepath.Join(t.TempDir(), "dialcavault.db")
	config := Config{
		DatabasePath: databasePath,
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := Initialize(ctx, config)
	if err == nil {
		t.Fatal("expected initialization to fail with canceled context")
	}

	lock, err := locking.AcquireInstanceLock(databasePath)
	if err != nil {
		t.Fatalf("expected lock to be released after startup failure: %v", err)
	}
	defer lock.Close()
}
