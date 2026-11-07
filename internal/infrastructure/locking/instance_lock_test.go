package locking

import (
	"errors"
	"path/filepath"
	"testing"
)

func TestAcquireInstanceLock(t *testing.T) {
	databasePath := filepath.Join(t.TempDir(), "dialcavault.db")

	lock, err := AcquireInstanceLock(databasePath)
	if err != nil {
		t.Fatalf("acquire lock: %v", err)
	}
	defer lock.Close()

	if lock.lock == nil {
		t.Fatal("expected an active lock")
	}
}

func TestRejectsSecondInstance(t *testing.T) {
	databasePath := filepath.Join(t.TempDir(), "dialcavault.db")

	first, err := AcquireInstanceLock(databasePath)
	if err != nil {
		t.Fatalf("acquire first lock: %v", err)
	}
	defer first.Close()

	second, err := AcquireInstanceLock(databasePath)

	if !errors.Is(err, ErrInstanceAlreadyRunning) {
		if second != nil {
			second.Close()
		}

		t.Fatalf("expected ErrInstanceAlreadyRunning, got %v", err)
	}
}

func TestLockCanBeAcquiredAfterRelease(t *testing.T) {
	databasePath := filepath.Join(t.TempDir(), "dialcavault.db")

	first, err := AcquireInstanceLock(databasePath)
	if err != nil {
		t.Fatalf("acquire first lock: %v", err)
	}

	if err := first.Close(); err != nil {
		t.Fatalf("release first lock: %v", err)
	}

	second, err := AcquireInstanceLock(databasePath)
	if err != nil {
		t.Fatalf("acquire second lock: %v", err)
	}
	defer second.Close()
}

func TestRejectsInvalidDatabasePath(t *testing.T) {
	_, err := AcquireInstanceLock(":memory:")

	if !errors.Is(err, ErrInvalidDatabasePath) {
		t.Fatalf("expected ErrInvalidDatabasePath, got %v", err)
	}
}
