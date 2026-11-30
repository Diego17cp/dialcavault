package http

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	appentry "github.com/Diego17cp/dialcavault/internal/application/entry"
	appvault "github.com/Diego17cp/dialcavault/internal/application/vault"
	domainvault "github.com/Diego17cp/dialcavault/internal/domain/vault"
	"github.com/Diego17cp/dialcavault/internal/infrastructure/cryptography"
	sqliteinfra "github.com/Diego17cp/dialcavault/internal/infrastructure/persistence/sqlite"
	"github.com/Diego17cp/dialcavault/internal/infrastructure/session"
	sqlitemigrations "github.com/Diego17cp/dialcavault/migrations/sqlite"
)

type integrationKeyProtector struct {
	mu   sync.Mutex
	keys map[string][]byte
}

var _ appvault.KeyProtector = (*integrationKeyProtector)(nil)

func newIntegrationKeyProtector() *integrationKeyProtector {
	return &integrationKeyProtector{
		keys: make(map[string][]byte),
	}
}

func (p *integrationKeyProtector) Protect(
	ctx context.Context,
	vaultID string,
	key []byte,
) (appvault.ProtectedKey, error) {
	if err := ctx.Err(); err != nil {
		return appvault.ProtectedKey{}, err
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	if _, exists := p.keys[vaultID]; exists {
		return appvault.ProtectedKey{}, fmt.Errorf("key already exists")
	}

	p.keys[vaultID] = append([]byte(nil), key...)

	return appvault.ProtectedKey{
		Provider:  "integration-test",
		Version:   1,
		Payload:   []byte("test-protected-key"),
		Reference: vaultID,
	}, nil
}

func (p *integrationKeyProtector) Unprotect(
	ctx context.Context,
	vaultID string,
	protected appvault.ProtectedKey,
) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if protected.Provider != "integration-test" ||
		protected.Version != 1 ||
		protected.Reference != vaultID {
		return nil, fmt.Errorf("invalid protected key metadata")
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	key, exists := p.keys[vaultID]
	if !exists {
		return nil, fmt.Errorf("protected key not found")
	}

	return append([]byte(nil), key...), nil
}

func (p *integrationKeyProtector) Delete(
	ctx context.Context,
	vaultID string,
) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	key, exists := p.keys[vaultID]
	if exists {
		for i := range key {
			key[i] = 0
		}
		delete(p.keys, vaultID)
	}

	return nil
}

type integrationFixture struct {
	database *sqliteinfra.Database
	handler  http.Handler
	sessions *session.MemoryVaultSessions
}

func newIntegrationFixture(
	t *testing.T,
	databasePath string,
	protector appvault.KeyProtector,
) *integrationFixture {
	t.Helper()

	ctx := context.Background()

	database, err := sqliteinfra.Open(ctx, databasePath)
	if err != nil {
		t.Fatalf("open database: %v", err)
	}

	migrator := sqliteinfra.NewMigrator(
		database.SQL(),
		sqlitemigrations.FS,
	)

	if err := migrator.Run(ctx); err != nil {
		database.Close()
		t.Fatalf("run migrations: %v", err)
	}

	repository := sqliteinfra.NewVaultRepository(database.SQL())
	cipher := cryptography.NewAESGCM()
	keyGenerator := cryptography.NewRandomKeyGenerator()
	sessions := session.NewMemoryVaultSessions()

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

	handler := NewRouter(
		initializeVault,
		unlockVault,
		lockVault,
		createEntry,
		getEntry,
		updateEntry,
		deleteEntry,
		listEntries,
	)

	return &integrationFixture{
		database: database,
		handler:  handler,
		sessions: sessions,
	}
}

func performRequest(
	handler http.Handler,
	method string,
	target string,
	body string,
) *httptest.ResponseRecorder {
	request := httptest.NewRequest(
		method,
		target,
		strings.NewReader(body),
	)

	if body != "" {
		request.Header.Set("Content-Type", "application/json")
	}

	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)

	return recorder
}

func TestVaultHTTPIntegrationLifecycle(t *testing.T) {
	databasePath := filepath.Join(t.TempDir(), "integration.db")
	protector := newIntegrationKeyProtector()

	fixture := newIntegrationFixture(t, databasePath, protector)
	defer fixture.database.Close()

	const vaultID = "integration-vault-001"

	t.Run("health check", func(t *testing.T) {
		response := performRequest(
			fixture.handler,
			http.MethodGet,
			"/health",
			"",
		)

		if response.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d: %s",
				response.Code, response.Body.String())
		}
	})

	t.Run("initialize vault", func(t *testing.T) {
		response := performRequest(
			fixture.handler,
			http.MethodPost,
			"/api/v1/vaults",
			`{"id":"integration-vault-001","name":"Integration Vault"}`,
		)

		if response.Code != http.StatusCreated {
			t.Fatalf("expected 201, got %d: %s",
				response.Code, response.Body.String())
		}
	})

	t.Run("reject duplicate initialization", func(t *testing.T) {
		response := performRequest(
			fixture.handler,
			http.MethodPost,
			"/api/v1/vaults",
			`{"id":"integration-vault-001","name":"Another Vault"}`,
		)

		if response.Code != http.StatusConflict {
			t.Fatalf("expected 409, got %d: %s",
				response.Code, response.Body.String())
		}
	})

	t.Run("unlock vault", func(t *testing.T) {
		response := performRequest(
			fixture.handler,
			http.MethodPost,
			"/api/v1/vaults/"+vaultID+"/unlock",
			"",
		)

		if response.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d: %s",
				response.Code, response.Body.String())
		}

		if !fixture.sessions.IsUnlocked(domainvault.ID(vaultID)) {
			t.Fatal("vault should be unlocked")
		}
	})

	t.Run("reject second unlock", func(t *testing.T) {
		response := performRequest(
			fixture.handler,
			http.MethodPost,
			"/api/v1/vaults/"+vaultID+"/unlock",
			"",
		)

		if response.Code != http.StatusConflict {
			t.Fatalf("expected 409, got %d: %s",
				response.Code, response.Body.String())
		}
	})

	t.Run("lock vault", func(t *testing.T) {
		response := performRequest(
			fixture.handler,
			http.MethodPost,
			"/api/v1/vaults/"+vaultID+"/lock",
			"",
		)

		if response.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d: %s",
				response.Code, response.Body.String())
		}

		if fixture.sessions.IsUnlocked(domainvault.ID(vaultID)) {
			t.Fatal("vault should be locked")
		}
	})

	t.Run("lock already locked vault", func(t *testing.T) {
		response := performRequest(
			fixture.handler,
			http.MethodPost,
			"/api/v1/vaults/"+vaultID+"/lock",
			"",
		)

		if response.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d: %s",
				response.Code, response.Body.String())
		}
	})

	t.Run("unlock again after locking", func(t *testing.T) {
		response := performRequest(
			fixture.handler,
			http.MethodPost,
			"/api/v1/vaults/"+vaultID+"/unlock",
			"",
		)

		if response.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d: %s",
				response.Code, response.Body.String())
		}
	})
}

func TestVaultPersistsAcrossDatabaseReopen(t *testing.T) {
	databasePath := filepath.Join(t.TempDir(), "persistent.db")
	protector := newIntegrationKeyProtector()

	const vaultID = "persistent-vault-001"

	first := newIntegrationFixture(t, databasePath, protector)

	response := performRequest(
		first.handler,
		http.MethodPost,
		"/api/v1/vaults",
		`{"id":"persistent-vault-001","name":"Persistent Vault"}`,
	)

	if response.Code != http.StatusCreated {
		first.database.Close()
		t.Fatalf("initialize vault: expected 201, got %d: %s",
			response.Code, response.Body.String())
	}

	if err := first.database.Close(); err != nil {
		t.Fatalf("close first database: %v", err)
	}

	second := newIntegrationFixture(t, databasePath, protector)
	defer second.database.Close()

	response = performRequest(
		second.handler,
		http.MethodPost,
		"/api/v1/vaults/"+vaultID+"/unlock",
		"",
	)

	if response.Code != http.StatusOK {
		t.Fatalf("unlock persisted vault: expected 200, got %d: %s",
			response.Code, response.Body.String())
	}

	if !second.sessions.IsUnlocked(domainvault.ID(vaultID)) {
		t.Fatal("persisted vault should be unlocked")
	}
}
