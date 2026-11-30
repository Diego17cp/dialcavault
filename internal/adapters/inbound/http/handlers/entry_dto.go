package handlers

import (
	"time"

	appentry "github.com/Diego17cp/dialcavault/internal/application/entry"
	domainentry "github.com/Diego17cp/dialcavault/internal/domain/entry"
)

type CreateEntryRequest struct {
	ID    string `json:"id"`
	Key   string `json:"key"`
	Value string `json:"value"`
	Type  string `json:"type"`
}

type UpdateEntryRequest struct {
	Key   string `json:"key"`
	Value string `json:"value"`
	Type  string `json:"type"`
}

type EntryResponse struct {
	ID        string           `json:"id"`
	VaultID   string           `json:"vaultId"`
	Key       string           `json:"key"`
	Type      domainentry.Type `json:"type"`
	Value     *string          `json:"value"`
	CreatedAt time.Time        `json:"createdAt"`
	UpdatedAt time.Time        `json:"updatedAt"`
}

func entryResponseFromView(view appentry.EntryView) EntryResponse {
	return EntryResponse{
		ID:        string(view.ID),
		VaultID:   string(view.VaultID),
		Key:       view.Key,
		Type:      view.Type,
		Value:     view.Value,
		CreatedAt: view.CreatedAt,
		UpdatedAt: view.UpdatedAt,
	}
}
