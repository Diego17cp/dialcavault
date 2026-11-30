package handlers

import (
	"context"
	"net/http"
	"strings"

	"github.com/Diego17cp/dialcavault/internal/adapters/inbound/http/response"
	appentry "github.com/Diego17cp/dialcavault/internal/application/entry"
	domainentry "github.com/Diego17cp/dialcavault/internal/domain/entry"
	domainvault "github.com/Diego17cp/dialcavault/internal/domain/vault"
)

type EntryCreator interface {
	Execute(context.Context, appentry.CreateEntryInput) error
}

type EntryGetter interface {
	Execute(
		context.Context,
		domainvault.ID,
		domainentry.ID,
	) (*domainentry.Entry, error)
}

type EntryUpdater interface {
	Execute(context.Context, appentry.UpdateEntryInput) error
}

type EntryDeleter interface {
	Execute(
		context.Context,
		domainvault.ID,
		domainentry.ID,
	) error
}

type EntryLister interface {
	Execute(
		context.Context,
		domainvault.ID,
	) ([]appentry.EntryView, error)
}

type EntryHandler struct {
	creator EntryCreator
	getter  EntryGetter
	updater EntryUpdater
	deleter EntryDeleter
	lister  EntryLister
}

func NewEntryHandler(
	creator EntryCreator,
	getter EntryGetter,
	updater EntryUpdater,
	deleter EntryDeleter,
	lister EntryLister,
) *EntryHandler {
	return &EntryHandler{
		creator: creator,
		getter:  getter,
		updater: updater,
		deleter: deleter,
		lister:  lister,
	}
}

func (h *EntryHandler) Create(
	w http.ResponseWriter,
	r *http.Request,
) {
	vaultID := domainvault.ID(strings.TrimSpace(r.PathValue("vaultID")))

	if vaultID == "" {
		response.WriteError(
			w,
			http.StatusBadRequest,
			"validation_error",
			"Vault ID is required",
		)
		return
	}

	var req CreateEntryRequest

	if err := decodeJSON(w, r, &req); err != nil {
		response.WriteError(
			w,
			http.StatusBadRequest,
			"invalid_request",
			err.Error(),
		)
		return
	}

	req.ID = strings.TrimSpace(req.ID)

	if req.ID == "" {
		response.WriteError(
			w,
			http.StatusBadRequest,
			"validation_error",
			"Entry ID is required",
		)
		return
	}

	err := h.creator.Execute(r.Context(), appentry.CreateEntryInput{
		ID:      domainentry.ID(req.ID),
		VaultID: vaultID,
		Key:     req.Key,
		Value:   req.Value,
		Type:    domainentry.Type(req.Type),
	})
	if err != nil {
		response.WriteApplicationError(w, err)
		return
	}

	response.WriteJSON(w, http.StatusCreated, map[string]any{
		"data": map[string]any{
			"id":      req.ID,
			"vaultId": string(vaultID),
			"key":     req.Key,
			"type":    req.Type,
		},
	})
}
func (h *EntryHandler) Get(
	w http.ResponseWriter,
	r *http.Request,
) {
	vaultID := domainvault.ID(strings.TrimSpace(r.PathValue("vaultID")))
	entryID := domainentry.ID(strings.TrimSpace(r.PathValue("entryID")))

	if vaultID == "" || entryID == "" {
		response.WriteError(
			w,
			http.StatusBadRequest,
			"validation_error",
			"Vault ID and Entry ID are required",
		)
		return
	}

	entry, err := h.getter.Execute(r.Context(), vaultID, entryID)
	if err != nil {
		response.WriteApplicationError(w, err)
		return
	}

	value := entry.Value()

	result := EntryResponse{
		ID:        string(entry.ID()),
		VaultID:   string(entry.VaultID()),
		Key:       entry.Key(),
		Type:      entry.Type(),
		Value:     &value,
		CreatedAt: entry.CreatedAt(),
		UpdatedAt: entry.UpdatedAt(),
	}

	response.WriteJSON(w, http.StatusOK, map[string]any{
		"data": result,
	})
}
func (h *EntryHandler) List(
	w http.ResponseWriter,
	r *http.Request,
) {
	vaultID := domainvault.ID(strings.TrimSpace(r.PathValue("vaultID")))

	if vaultID == "" {
		response.WriteError(
			w,
			http.StatusBadRequest,
			"validation_error",
			"Vault ID is required",
		)
		return
	}

	entries, err := h.lister.Execute(r.Context(), vaultID)
	if err != nil {
		response.WriteApplicationError(w, err)
		return
	}

	data := make([]EntryResponse, 0, len(entries))

	for _, entry := range entries {
		data = append(data, entryResponseFromView(entry))
	}

	response.WriteJSON(w, http.StatusOK, map[string]any{
		"data": data,
	})
}
func (h *EntryHandler) Update(
	w http.ResponseWriter,
	r *http.Request,
) {
	vaultID := domainvault.ID(strings.TrimSpace(r.PathValue("vaultID")))
	entryID := domainentry.ID(strings.TrimSpace(r.PathValue("entryID")))

	if vaultID == "" || entryID == "" {
		response.WriteError(
			w,
			http.StatusBadRequest,
			"validation_error",
			"Vault ID and Entry ID are required",
		)
		return
	}

	var req UpdateEntryRequest

	if err := decodeJSON(w, r, &req); err != nil {
		response.WriteError(
			w,
			http.StatusBadRequest,
			"invalid_request",
			err.Error(),
		)
		return
	}

	err := h.updater.Execute(r.Context(), appentry.UpdateEntryInput{
		ID:      entryID,
		VaultID: vaultID,
		Key:     req.Key,
		Value:   req.Value,
		Type:    domainentry.Type(req.Type),
	})
	if err != nil {
		response.WriteApplicationError(w, err)
		return
	}

	w.WriteHeader(http.StatusNoContent)
}
func (h *EntryHandler) Delete(
	w http.ResponseWriter,
	r *http.Request,
) {
	vaultID := domainvault.ID(strings.TrimSpace(r.PathValue("vaultID")))
	entryID := domainentry.ID(strings.TrimSpace(r.PathValue("entryID")))

	if vaultID == "" || entryID == "" {
		response.WriteError(
			w,
			http.StatusBadRequest,
			"validation_error",
			"Vault ID and Entry ID are required",
		)
		return
	}

	if err := h.deleter.Execute(r.Context(), vaultID, entryID); err != nil {
		response.WriteApplicationError(w, err)
		return
	}

	w.WriteHeader(http.StatusNoContent)
}
