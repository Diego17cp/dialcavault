package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"

	"github.com/Diego17cp/dialcavault/internal/adapters/inbound/http/response"
	appvault "github.com/Diego17cp/dialcavault/internal/application/vault"
	domainvault "github.com/Diego17cp/dialcavault/internal/domain/vault"
)

type VaultInitializer interface {
	Execute(ctx context.Context, input appvault.InitializeVaultInput) error
}

type VaultUnlocker interface {
	Execute(ctx context.Context, id domainvault.ID) error
}

type VaultLocker interface {
	Execute(ctx context.Context, id domainvault.ID) error
}

type VaultHandler struct {
	initializer VaultInitializer
	unlocker    VaultUnlocker
	locker      VaultLocker
}

func NewVaultHandler(
	initializer VaultInitializer,
	unlocker VaultUnlocker,
	locker VaultUnlocker,
) *VaultHandler {
	return &VaultHandler{
		initializer: initializer,
		unlocker:    unlocker,
		locker:      locker,
	}
}

type initializeVaultRequest struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

func (h *VaultHandler) Initialize(w http.ResponseWriter, r *http.Request) {
	var req initializeVaultRequest

	if err := decodeJSON(w, r, &req); err != nil {
		response.WriteError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}

	req.ID = strings.TrimSpace(req.ID)
	req.Name = strings.TrimSpace(req.Name)

	if req.ID == "" || req.Name == "" {
		response.WriteError(
			w,
			http.StatusBadRequest,
			"validation_error",
			"Both id and name are required",
		)
		return
	}

	err := h.initializer.Execute(r.Context(), appvault.InitializeVaultInput{
		ID:   domainvault.ID(req.ID),
		Name: req.Name,
	})
	if err != nil {
		response.WriteApplicationError(w, err)
		return
	}

	response.WriteJSON(w, http.StatusCreated, map[string]any{
		"data": map[string]any{
			"id":     req.ID,
			"name":   req.Name,
			"status": "ready",
		},
	})
}

func (h *VaultHandler) Unlock(w http.ResponseWriter, r *http.Request) {
	id := domainvault.ID(strings.TrimSpace(r.PathValue("id")))

	if id == "" {
		response.WriteError(w, http.StatusBadRequest, "validation_error", "Vault ID is required")
		return
	}

	if err := h.unlocker.Execute(r.Context(), id); err != nil {
		response.WriteApplicationError(w, err)
		return
	}

	response.WriteJSON(w, http.StatusOK, map[string]any{
		"data": map[string]any{
			"id":     string(id),
			"status": "unlocked",
		},
	})
}

func (h *VaultHandler) Lock(w http.ResponseWriter, r *http.Request) {
	id := domainvault.ID(strings.TrimSpace(r.PathValue("id")))

	if id == "" {
		response.WriteError(w, http.StatusBadRequest, "validation_error", "Vault ID is required")
		return
	}

	if err := h.locker.Execute(r.Context(), id); err != nil {
		response.WriteApplicationError(w, err)
		return
	}

	response.WriteJSON(w, http.StatusOK, map[string]any{
		"data": map[string]any{
			"id":     string(id),
			"status": "locked",
		},
	})
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	contentType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))

	if err != nil || contentType != "application/json" {
		return errors.New("Content-Type must be application/json")
	}

	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)

	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()

	if err := decoder.Decode(dst); err != nil {
		return err
	}

	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		if err == nil {
			return errors.New("request must contain a single JSON object")
		}
		return err
	}

	return nil
}
