package middlewares_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Diego17cp/dialcavault/internal/adapters/inbound/http/middlewares"
)

func TestRecovery_RecoversFromPanic(t *testing.T) {
	handler := middlewares.Recovery(http.HandlerFunc(
		func(http.ResponseWriter, *http.Request) {
			panic("sensitive internal information")
		},
	))

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500, got %d", rec.Code)
	}

	if !strings.Contains(rec.Body.String(), "internal_server_error") {
		t.Errorf("expected generic error response, got %s", rec.Body.String())
	}

	if strings.Contains(rec.Body.String(), "sensitive internal information") {
		t.Error("panic details must not be exposed")
	}
}
