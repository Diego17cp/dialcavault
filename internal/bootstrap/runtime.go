package bootstrap

import (
	"errors"
	"sync"

	httpadapter "github.com/Diego17cp/dialcavault/internal/adapters/inbound/http"
	appentry "github.com/Diego17cp/dialcavault/internal/application/entry"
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

	createEntry *appentry.CreateEntry
	getEntry    *appentry.GetEntry
	updateEntry *appentry.UpdateEntry
	deleteEntry *appentry.DeleteEntry
	listEntries *appentry.ListEntries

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

func (r *Runtime) CreateEntry() *appentry.CreateEntry {
	return r.createEntry
}

func (r *Runtime) GetEntry() *appentry.GetEntry {
	return r.getEntry
}

func (r *Runtime) UpdateEntry() *appentry.UpdateEntry {
	return r.updateEntry
}

func (r *Runtime) DeleteEntry() *appentry.DeleteEntry {
	return r.deleteEntry
}

func (r *Runtime) ListEntries() *appentry.ListEntries {
	return r.listEntries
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
