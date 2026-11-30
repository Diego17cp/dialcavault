package http

import (
	"context"
	"net/http"

	"github.com/Diego17cp/dialcavault/internal/adapters/inbound/http/handlers"
	"github.com/Diego17cp/dialcavault/internal/adapters/inbound/http/middlewares"
	"github.com/Diego17cp/dialcavault/internal/adapters/inbound/http/response"

	appentry "github.com/Diego17cp/dialcavault/internal/application/entry"
	appvault "github.com/Diego17cp/dialcavault/internal/application/vault"
	domainentry "github.com/Diego17cp/dialcavault/internal/domain/entry"
	domainvault "github.com/Diego17cp/dialcavault/internal/domain/vault"
)

func NewRouter(
	initializer interface {
		Execute(context.Context, appvault.InitializeVaultInput) error
	},
	unlocker interface {
		Execute(context.Context, domainvault.ID) error
	},
	locker interface {
		Execute(context.Context, domainvault.ID) error
	},
	creator interface {
		Execute(context.Context, appentry.CreateEntryInput) error
	},
	getter interface {
		Execute(context.Context, domainvault.ID, domainentry.ID) (*domainentry.Entry, error)
	},
	updater interface {
		Execute(context.Context, appentry.UpdateEntryInput) error
	},
	deleter interface {
		Execute(context.Context, domainvault.ID, domainentry.ID) error
	},
	lister interface {
		Execute(context.Context, domainvault.ID) ([]appentry.EntryView, error)
	},
) http.Handler {
	mux := http.NewServeMux()

	vaultHandler := handlers.NewVaultHandler(
		initializer,
		unlocker,
		locker,
	)

	entryHandler := handlers.NewEntryHandler(
		creator,
		getter,
		updater,
		deleter,
		lister,
	)

	mux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) {
		response.WriteJSON(w, http.StatusOK, map[string]any{
			"status": "ok",
		})
	})

	mux.HandleFunc("POST /api/v1/vaults", vaultHandler.Initialize)
	mux.HandleFunc("POST /api/v1/vaults/{id}/unlock", vaultHandler.Unlock)
	mux.HandleFunc("POST /api/v1/vaults/{id}/lock", vaultHandler.Lock)

	mux.HandleFunc(
		"POST /api/v1/vaults/{vaultID}/entries",
		entryHandler.Create,
	)

	mux.HandleFunc(
		"GET /api/v1/vaults/{vaultID}/entries",
		entryHandler.List,
	)

	mux.HandleFunc(
		"GET /api/v1/vaults/{vaultID}/entries/{entryID}",
		entryHandler.Get,
	)

	mux.HandleFunc(
		"PUT /api/v1/vaults/{vaultID}/entries/{entryID}",
		entryHandler.Update,
	)

	mux.HandleFunc(
		"DELETE /api/v1/vaults/{vaultID}/entries/{entryID}",
		entryHandler.Delete,
	)

	return middlewares.Recovery(
		middlewares.RequestID(mux),
	)
}
