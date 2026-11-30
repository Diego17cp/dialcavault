package http_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	httpadapter "github.com/Diego17cp/dialcavault/internal/adapters/inbound/http"
	appentry "github.com/Diego17cp/dialcavault/internal/application/entry"
	appvault "github.com/Diego17cp/dialcavault/internal/application/vault"
	domainentry "github.com/Diego17cp/dialcavault/internal/domain/entry"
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

type routerCreator struct{}

func (routerCreator) Execute(
	context.Context,
	appentry.CreateEntryInput,
) error {
	return nil
}

type routerGetter struct{}

func (routerGetter) Execute(
	context.Context,
	domainvault.ID,
	domainentry.ID,
) (*domainentry.Entry, error) {
	return nil, nil
}

type routerUpdater struct{}

func (routerUpdater) Execute(
	context.Context,
	appentry.UpdateEntryInput,
) error {
	return nil
}

type routerDeleter struct{}

func (routerDeleter) Execute(
	context.Context,
	domainvault.ID,
	domainentry.ID,
) error {
	return nil
}

type routerLister struct{}

func (routerLister) Execute(
	context.Context,
	domainvault.ID,
) ([]appentry.EntryView, error) {
	return nil, nil
}

func newTestRouter() http.Handler {
	return httpadapter.NewRouter(
		routerInitializer{},
		routerUnlocker{},
		routerLocker{},
		routerCreator{},
		routerGetter{},
		routerUpdater{},
		routerDeleter{},
		routerLister{},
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
