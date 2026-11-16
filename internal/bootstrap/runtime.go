package bootstrap

import (
	"errors"
	"sync"

	httpadapter "github.com/Diego17cp/dialcavault/internal/adapters/inbound/http"
	appvault "github.com/Diego17cp/dialcavault/internal/application/vault"
	"github.com/Diego17cp/dialcavault/internal/infrastructure/locking"
	sqliteinfra "github.com/Diego17cp/dialcavault/internal/infrastructure/persistence/sqlite"
	"github.com/Diego17cp/dialcavault/internal/infrastructure/session"
)

type Runtime struct {
	database   *sqliteinfra.Database
	httpServer *httpadapter.Server
	lock       *locking.InstanceLock

	sessions *session.MemoryVaultSessions

	initializeVault *appvault.InitializeVault
	unlockVault     *appvault.UnlockVault
	lockVault       *appvault.LockVault

	closeOnce sync.Once
	closeErr  error
}

func (r *Runtime) InitializeVault() *appvault.InitializeVault {
	return r.initializeVault
}

func (r *Runtime) UnlockVault() *appvault.UnlockVault {
	return r.unlockVault
}

func (r *Runtime) LockVault() *appvault.LockVault {
	return r.lockVault
}

func (r *Runtime) Close() error {
	if r == nil {
		return nil
	}

	r.closeOnce.Do(func() {
		var databaseErr error
		var lockErr error

		if r.sessions != nil {
			r.sessions.LockAll()
		}

		if r.database != nil {
			databaseErr = r.database.Close()
		}

		if r.lock != nil {
			lockErr = r.lock.Close()
		}

		r.closeErr = errors.Join(databaseErr, lockErr)
	})

	return r.closeErr
}

func (r *Runtime) HTTPServer() *httpadapter.Server {
	return r.httpServer
}
