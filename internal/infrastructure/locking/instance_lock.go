package locking

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/gofrs/flock"
)

type InstanceLock struct {
	lock *flock.Flock
	once sync.Once
	err  error
}

func AcquireInstanceLock(databasePath string) (*InstanceLock, error) {
	if strings.TrimSpace(databasePath) == "" ||
		databasePath == ":memory:" {
		return nil, ErrInvalidDatabasePath
	}

	absolutePath, err := filepath.Abs(databasePath)

	if err != nil {
		return nil, fmt.Errorf("resolve database path: %w", err)
	}

	directory := filepath.Dir(absolutePath)

	if err := os.MkdirAll(directory, 0700); err != nil {
		return nil, fmt.Errorf("create database directory: %w", err)
	}

	realDirectory, err := filepath.EvalSymlinks(directory)
	if err != nil {
		return nil, fmt.Errorf("resolve database directory: %w", err)
	}

	canonicalPath := filepath.Join(
		realDirectory,
		filepath.Base(absolutePath),
	)

	if realPath, err := filepath.EvalSymlinks(canonicalPath); err == nil {
		canonicalPath = realPath
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("resolve database file: %w", err)
	}

	lockPath := canonicalPath + ".lock"

	file, err := os.OpenFile(
		lockPath,
		os.O_CREATE|os.O_RDWR,
		0600,
	)

	if err != nil {
		return nil, fmt.Errorf("create instance lock file: %w", err)
	}

	if err := file.Close(); err != nil {
		return nil, fmt.Errorf("close instance lock file: %w", err)
	}

	fileLock := flock.New(lockPath)

	locked, err := fileLock.TryLock()
	if err != nil {
		return nil, fmt.Errorf("acquire instance lock: %w", err)
	}

	if !locked {
		return nil, ErrInstanceAlreadyRunning
	}

	return &InstanceLock{
		lock: fileLock,
	}, nil
}

func (l *InstanceLock) Close() error {
	if l == nil || l.lock == nil {
		return nil
	}

	l.once.Do(func() {
		if err := l.lock.Unlock(); err != nil {
			l.err = fmt.Errorf("release instance lock: %w", err)
		}
	})

	return l.err
}
