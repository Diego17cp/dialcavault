package handlers_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Diego17cp/dialcavault/internal/adapters/inbound/http/handlers"
	appvault "github.com/Diego17cp/dialcavault/internal/application/vault"
	domainvault "github.com/Diego17cp/dialcavault/internal/domain/vault"
)

type mockInitializer struct {
	calls int
	input appvault.InitializeVaultInput
	err   error
}

func (m *mockInitializer) Execute(
	_ context.Context,
	input appvault.InitializeVaultInput,
) error {
	m.calls++
	m.input = input
	return m.err
}

type mockUnlocker struct {
	calls int
	id    domainvault.ID
	err   error
}

func (m *mockUnlocker) Execute(
	_ context.Context,
	id domainvault.ID,
) error {
	m.calls++
	m.id = id
	return m.err
}

type mockLocker struct {
	calls int
	id    domainvault.ID
	err   error
}

func (m *mockLocker) Execute(
	_ context.Context,
	id domainvault.ID,
) error {
	m.calls++
	m.id = id
	return m.err
}

func newHandler(
	initializer *mockInitializer,
	unlocker *mockUnlocker,
	locker *mockLocker,
) *handlers.VaultHandler {
	return handlers.NewVaultHandler(initializer, unlocker, locker)
}

func TestVaultHandler_Initialize(t *testing.T) {
	tests := []struct {
		name           string
		contentType    string
		body           string
		initializerErr error
		expectedStatus int
		expectedCalls  int
	}{
		{
			name:           "initializes vault successfully",
			contentType:    "application/json",
			body:           `{"id":"personal","name":"Personal Vault"}`,
			expectedStatus: http.StatusCreated,
			expectedCalls:  1,
		},
		{
			name:           "accepts JSON with charset",
			contentType:    "application/json; charset=utf-8",
			body:           `{"id":"personal","name":"Personal Vault"}`,
			expectedStatus: http.StatusCreated,
			expectedCalls:  1,
		},
		{
			name:           "rejects missing content type",
			body:           `{"id":"personal","name":"Personal Vault"}`,
			expectedStatus: http.StatusBadRequest,
		},
		{
			name:           "rejects invalid JSON",
			contentType:    "application/json",
			body:           `{"id":`,
			expectedStatus: http.StatusBadRequest,
		},
		{
			name:           "rejects empty ID",
			contentType:    "application/json",
			body:           `{"id":" ","name":"Personal Vault"}`,
			expectedStatus: http.StatusBadRequest,
		},
		{
			name:           "rejects empty name",
			contentType:    "application/json",
			body:           `{"id":"personal","name":" "}`,
			expectedStatus: http.StatusBadRequest,
		},
		{
			name:           "rejects unknown fields",
			contentType:    "application/json",
			body:           `{"id":"personal","name":"Personal Vault","password":"secret"}`,
			expectedStatus: http.StatusBadRequest,
		},
		{
			name:           "rejects multiple JSON values",
			contentType:    "application/json",
			body:           `{"id":"personal","name":"Personal Vault"} {}`,
			expectedStatus: http.StatusBadRequest,
		},
		{
			name:           "maps invalid domain ID to bad request",
			contentType:    "application/json",
			body:           `{"id":"personal","name":"Personal Vault"}`,
			initializerErr: domainvault.ErrInvalidID,
			expectedStatus: http.StatusBadRequest,
			expectedCalls:  1,
		},
		{
			name:           "maps unexpected application error to internal server error",
			contentType:    "application/json",
			body:           `{"id":"personal","name":"Personal Vault"}`,
			initializerErr: errors.New("database unavailable"),
			expectedStatus: http.StatusInternalServerError,
			expectedCalls:  1,
		},
		{
			name:           "rejects unsupported content type",
			contentType:    "text/plain",
			body:           `{"id":"personal","name":"Personal Vault"}`,
			expectedStatus: http.StatusBadRequest,
		},
		{
			name:           "rejects oversized request body",
			contentType:    "application/json",
			body:           `{"id":"personal","name":"` + strings.Repeat("a", 1<<20) + `"}`,
			expectedStatus: http.StatusBadRequest,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			initializer := &mockInitializer{err: tt.initializerErr}
			handler := newHandler(initializer, &mockUnlocker{}, &mockLocker{})

			req := httptest.NewRequest(
				http.MethodPost,
				"/api/v1/vaults",
				strings.NewReader(tt.body),
			)

			if tt.contentType != "" {
				req.Header.Set("Content-Type", tt.contentType)
			}

			rec := httptest.NewRecorder()

			handler.Initialize(rec, req)

			if rec.Code != tt.expectedStatus {
				t.Fatalf("expected status %d, got %d: %s",
					tt.expectedStatus, rec.Code, rec.Body.String())
			}

			if initializer.calls != tt.expectedCalls {
				t.Fatalf("expected %d initializer calls, got %d",
					tt.expectedCalls, initializer.calls)
			}

			if tt.expectedCalls == 1 {
				if initializer.input.ID != domainvault.ID("personal") {
					t.Errorf("unexpected vault ID: %q", initializer.input.ID)
				}

				if initializer.input.Name != "Personal Vault" {
					t.Errorf("unexpected vault name: %q", initializer.input.Name)
				}
			}

			if rec.Header().Get("Content-Type") != "application/json; charset=utf-8" {
				t.Errorf("unexpected response content type: %q",
					rec.Header().Get("Content-Type"))
			}
		})
	}
}

func TestVaultHandler_Unlock(t *testing.T) {
	tests := []struct {
		name           string
		id             string
		unlockerErr    error
		expectedStatus int
		expectedCalls  int
	}{
		{
			name:           "unlocks vault successfully",
			id:             "personal",
			expectedStatus: http.StatusOK,
			expectedCalls:  1,
		},
		{
			name:           "rejects empty ID",
			id:             "",
			expectedStatus: http.StatusBadRequest,
		},
		{
			name:           "handles application error",
			id:             "personal",
			unlockerErr:    errors.New("vault unavailable"),
			expectedStatus: http.StatusInternalServerError,
			expectedCalls:  1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			unlocker := &mockUnlocker{err: tt.unlockerErr}
			handler := newHandler(&mockInitializer{}, unlocker, &mockLocker{})

			req := httptest.NewRequest(
				http.MethodPost,
				"/api/v1/vaults/"+tt.id+"/unlock",
				nil,
			)
			req.SetPathValue("id", tt.id)

			rec := httptest.NewRecorder()

			handler.Unlock(rec, req)

			if rec.Code != tt.expectedStatus {
				t.Fatalf("expected status %d, got %d: %s",
					tt.expectedStatus, rec.Code, rec.Body.String())
			}

			if unlocker.calls != tt.expectedCalls {
				t.Fatalf("expected %d calls, got %d",
					tt.expectedCalls, unlocker.calls)
			}

			if tt.expectedCalls == 1 && unlocker.id != domainvault.ID(tt.id) {
				t.Errorf("expected ID %q, got %q", tt.id, unlocker.id)
			}
		})
	}
}

func TestVaultHandler_Lock(t *testing.T) {
	tests := []struct {
		name           string
		id             string
		lockerErr      error
		expectedStatus int
		expectedCalls  int
	}{
		{
			name:           "locks vault successfully",
			id:             "personal",
			expectedStatus: http.StatusOK,
			expectedCalls:  1,
		},
		{
			name:           "rejects empty ID",
			id:             "",
			expectedStatus: http.StatusBadRequest,
		},
		{
			name:           "handles application error",
			id:             "personal",
			lockerErr:      errors.New("session unavailable"),
			expectedStatus: http.StatusInternalServerError,
			expectedCalls:  1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			locker := &mockLocker{err: tt.lockerErr}
			handler := newHandler(&mockInitializer{}, &mockUnlocker{}, locker)

			req := httptest.NewRequest(
				http.MethodPost,
				"/api/v1/vaults/"+tt.id+"/lock",
				nil,
			)
			req.SetPathValue("id", tt.id)

			rec := httptest.NewRecorder()

			handler.Lock(rec, req)

			if rec.Code != tt.expectedStatus {
				t.Fatalf("expected status %d, got %d: %s",
					tt.expectedStatus, rec.Code, rec.Body.String())
			}

			if locker.calls != tt.expectedCalls {
				t.Fatalf("expected %d calls, got %d",
					tt.expectedCalls, locker.calls)
			}

			if tt.expectedCalls == 1 && locker.id != domainvault.ID(tt.id) {
				t.Errorf("expected ID %q, got %q", tt.id, locker.id)
			}
		})
	}
}
