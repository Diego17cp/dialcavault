package middlewares_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Diego17cp/dialcavault/internal/adapters/inbound/http/middlewares"
)

func TestRequestID_GeneratesID(t *testing.T) {
	handler := middlewares.RequestID(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("X-Request-ID") == "" {
				t.Error("request ID missing from request")
			}

			w.WriteHeader(http.StatusNoContent)
		},
	))

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204, got %d", rec.Code)
	}

	id := rec.Header().Get("X-Request-ID")

	if id == "" {
		t.Fatal("expected X-Request-ID response header")
	}

	if len(id) != 32 {
		t.Errorf("expected 32-character hexadecimal ID, got %q", id)
	}
}
