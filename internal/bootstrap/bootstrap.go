package bootstrap

import (
	"context"
	"fmt"

	httpadapter "github.com/Diego17cp/dialcavault/internal/adapters/inbound/http"
	appentry "github.com/Diego17cp/dialcavault/internal/application/entry"
	appvault "github.com/Diego17cp/dialcavault/internal/application/vault"
	"github.com/Diego17cp/dialcavault/internal/infrastructure/cryptography"
	"github.com/Diego17cp/dialcavault/internal/infrastructure/key_protection"
	"github.com/Diego17cp/dialcavault/internal/infrastructure/locking"
	sqliteinfra "github.com/Diego17cp/dialcavault/internal/infrastructure/persistence/sqlite"
	"github.com/Diego17cp/dialcavault/internal/infrastructure/session"
	sqlitemigrations "github.com/Diego17cp/dialcavault/migrations/sqlite"
)

type Config struct {
	DatabasePath string
}

func Initialize(
	ctx context.Context,
	config Config,
) (*Runtime, error) {
	if config.DatabasePath == "" {
		return nil, fmt.Errorf("database path is required")
	}

	instanceLock, err := locking.AcquireInstanceLock(config.DatabasePath)
	if err != nil {
		return nil, fmt.Errorf("acquire instance lock: %w", err)
	}

	var database *sqliteinfra.Database

	cleanup := func() {
		if database != nil {
			_ = database.Close()
		}
		_ = instanceLock.Close()
	}

	database, err = sqliteinfra.Open(ctx, config.DatabasePath)
	if err != nil {
		cleanup()
		return nil, fmt.Errorf("open database: %w", err)
	}

	migrator := sqliteinfra.NewMigrator(
		database.SQL(),
		sqlitemigrations.FS,
	)

	if err := migrator.Run(ctx); err != nil {
		cleanup()
		return nil, fmt.Errorf("run database migrations: %w", err)
	}

	repository := sqliteinfra.NewVaultRepository(database.SQL())

	protector, err := keyprotection.NewDefaultKeyProtector()
	if err != nil {
		cleanup()
		return nil, fmt.Errorf("initialize key protector: %w", err)
	}

	cipher := cryptography.NewAESGCM()
	keyGenerator := cryptography.NewRandomKeyGenerator()
	sessions := session.NewMemoryVaultSessions()

	recovery := appvault.NewRecoverInitializations(
		repository,
		protector,
	)

	if err := recovery.Execute(ctx); err != nil {
		cleanup()
		return nil, fmt.Errorf("recover vault initializations: %w", err)
	}

	initializeVault := appvault.NewInitializeVault(
		repository,
		protector,
		cipher,
		keyGenerator,
	)

	unlockVault := appvault.NewUnlockVault(
		repository,
		protector,
		cipher,
		sessions,
	)

	lockVault := appvault.NewLockVault(sessions)

	entryRepository := sqliteinfra.NewEntryRepository(database.SQL())

	createEntry := appentry.NewCreateEntry(
		entryRepository,
		cipher,
		sessions,
	)

	getEntry := appentry.NewGetEntry(
		entryRepository,
		cipher,
		sessions,
	)

	updateEntry := appentry.NewUpdateEntry(
		entryRepository,
		cipher,
		sessions,
	)

	deleteEntry := appentry.NewDeleteEntry(
		entryRepository,
	)

	listEntries := appentry.NewListEntries(
		entryRepository,
		cipher,
		sessions,
	)

	router := httpadapter.NewRouter(
		initializeVault,
		unlockVault,
		lockVault,
		createEntry,
		getEntry,
		updateEntry,
		deleteEntry,
		listEntries,
	)

	server := httpadapter.NewServer(
		"127.0.0.1:8787",
		router,
	)

	return &Runtime{
		database:        database,
		lock:            instanceLock,
		httpServer:      server,
		sessions:        sessions,
		initializeVault: initializeVault,
		unlockVault:     unlockVault,
		lockVault:       lockVault,
		createEntry:     createEntry,
		getEntry:        getEntry,
		updateEntry:     updateEntry,
		deleteEntry:     deleteEntry,
		listEntries:     listEntries,
	}, nil
}
