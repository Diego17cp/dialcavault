package http

import (
	"context"
	"net/http"

	"github.com/Diego17cp/dialcavault/internal/adapters/inbound/http/handlers"
	"github.com/Diego17cp/dialcavault/internal/adapters/inbound/http/middlewares"
	"github.com/Diego17cp/dialcavault/internal/adapters/inbound/http/response"

	appvault "github.com/Diego17cp/dialcavault/internal/application/vault"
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
) http.Handler {
	mux := http.NewServeMux()

	vaultHandler := handlers.NewVaultHandler(
		initializer,
		unlocker,
		locker,
	)

	mux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) {
		response.WriteJSON(w, http.StatusOK, map[string]any{
			"status": "ok",
		})
	})

	mux.HandleFunc("POST /api/v1/vaults", vaultHandler.Initialize)
	mux.HandleFunc("POST /api/v1/vaults/{id}/unlock", vaultHandler.Unlock)
	mux.HandleFunc("POST /api/v1/vaults/{id}/lock", vaultHandler.Lock)

	return middlewares.Recovery(
		middlewares.RequestID(mux),
	)
}
