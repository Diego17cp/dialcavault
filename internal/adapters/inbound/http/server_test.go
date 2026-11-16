package http_test

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	httpadapter "github.com/Diego17cp/dialcavault/internal/adapters/inbound/http"
)

func TestServer_ListenAndServeAndShutdown(t *testing.T) {
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	addr := probe.Addr().String()

	if err := probe.Close(); err != nil {
		t.Fatal(err)
	}

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	server := httpadapter.NewServer(addr, handler)

	serverErr := make(chan error, 1)

	go func() {
		serverErr <- server.ListenAndServe()
	}()

	client := &http.Client{
		Timeout: time.Second,
	}

	url := "http://" + addr

	deadline := time.Now().Add(5 * time.Second)

	for {
		resp, requestErr := client.Get(url)

		if requestErr == nil {
			resp.Body.Close()

			if resp.StatusCode != http.StatusOK {
				t.Fatalf("expected 200, got %d", resp.StatusCode)
			}

			break
		}

		if time.Now().After(deadline) {
			t.Fatalf("server did not start: %v", requestErr)
		}

		time.Sleep(10 * time.Millisecond)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	if err := server.Shutdown(ctx); err != nil {
		t.Fatalf("shutdown failed: %v", err)
	}

	select {
	case err := <-serverErr:
		if err != nil {
			t.Fatalf("unexpected server error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("server did not stop")
	}
}

func TestServer_InvalidAddress(t *testing.T) {
	server := httpadapter.NewServer("invalid-address", http.NotFoundHandler())

	err := server.ListenAndServe()

	if err == nil {
		t.Fatal("expected error for invalid address")
	}

	if errors.Is(err, http.ErrServerClosed) {
		t.Fatal("unexpected server closed error")
	}
}

func TestServer_ShutdownBeforeStart(t *testing.T) {
	server := httpadapter.NewServer("127.0.0.1:0", http.NotFoundHandler())

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	if err := server.Shutdown(ctx); err != nil {
		t.Fatalf("shutdown before start should succeed: %v", err)
	}
}

func TestServer_Handler(t *testing.T) {
	rec := httptest.NewRecorder()

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})

	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))

	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204, got %d", rec.Code)
	}
}
