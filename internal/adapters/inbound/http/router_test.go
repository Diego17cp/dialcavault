package http_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	httpadapter "github.com/Diego17cp/dialcavault/internal/adapters/inbound/http"
	appvault "github.com/Diego17cp/dialcavault/internal/application/vault"
	domainvault "github.com/Diego17cp/dialcavault/internal/domain/vault"
)

type routerInitializer struct{}

func (routerInitializer) Execute(
	context.Context,
	appvault.InitializeVaultInput,
) error {
	return nil
}

type routerUnlocker struct{}

func (routerUnlocker) Execute(context.Context, domainvault.ID) error {
	return nil
}

type routerLocker struct{}

func (routerLocker) Execute(context.Context, domainvault.ID) error {
	return nil
}

func newTestRouter() http.Handler {
	return httpadapter.NewRouter(
		routerInitializer{},
		routerUnlocker{},
		routerLocker{},
	)
}

func TestRouter_Routes(t *testing.T) {
	tests := []struct {
		name           string
		method         string
		path           string
		body           string
		contentType    string
		expectedStatus int
	}{
		{
			name:           "health endpoint",
			method:         http.MethodGet,
			path:           "/health",
			expectedStatus: http.StatusOK,
		},
		{
			name:           "initialize vault",
			method:         http.MethodPost,
			path:           "/api/v1/vaults",
			body:           `{"id":"personal","name":"Personal Vault"}`,
			contentType:    "application/json",
			expectedStatus: http.StatusCreated,
		},
		{
			name:           "unlock vault",
			method:         http.MethodPost,
			path:           "/api/v1/vaults/personal/unlock",
			expectedStatus: http.StatusOK,
		},
		{
			name:           "lock vault",
			method:         http.MethodPost,
			path:           "/api/v1/vaults/personal/lock",
			expectedStatus: http.StatusOK,
		},
		{
			name:           "rejects wrong method",
			method:         http.MethodGet,
			path:           "/api/v1/vaults",
			expectedStatus: http.StatusMethodNotAllowed,
		},
		{
			name:           "rejects unknown route",
			method:         http.MethodGet,
			path:           "/api/v1/unknown",
			expectedStatus: http.StatusNotFound,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(
				tt.method,
				tt.path,
				strings.NewReader(tt.body),
			)

			if tt.contentType != "" {
				req.Header.Set("Content-Type", tt.contentType)
			}

			rec := httptest.NewRecorder()

			newTestRouter().ServeHTTP(rec, req)

			if rec.Code != tt.expectedStatus {
				t.Fatalf("expected status %d, got %d: %s",
					tt.expectedStatus, rec.Code, rec.Body.String())
			}

			if rec.Header().Get("X-Request-ID") == "" {
				t.Error("expected X-Request-ID header")
			}
		})
	}
}
