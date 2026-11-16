package response

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"

	appvault "github.com/Diego17cp/dialcavault/internal/application/vault"
	domainvault "github.com/Diego17cp/dialcavault/internal/domain/vault"
)

type ErrorBody struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func WriteJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)

	_ = json.NewEncoder(w).Encode(body)
}

func WriteError(
	w http.ResponseWriter,
	status int,
	code string,
	message string,
) {
	WriteJSON(w, status, map[string]any{
		"error": ErrorBody{
			Code:    code,
			Message: message,
		},
	})
}

func WriteApplicationError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, appvault.ErrVaultNotFound):
		WriteError(w, http.StatusNotFound,
			"vault_not_found", "Vault not found")

	case errors.Is(err, appvault.ErrVaultAlreadyExists):
		WriteError(w, http.StatusConflict,
			"vault_already_exists", "A vault with this ID already exists")

	case errors.Is(err, appvault.ErrVaultAlreadyUnlocked):
		WriteError(w, http.StatusConflict,
			"vault_already_unlocked", "Vault is already unlocked")

	case errors.Is(err, appvault.ErrVaultNotReady),
		errors.Is(err, appvault.ErrVaultConflict):
		WriteError(w, http.StatusConflict,
			"vault_conflict", "Vault state does not allow this operation")

	case errors.Is(err, domainvault.ErrInvalidID),
		errors.Is(err, domainvault.ErrInvalidName):
		WriteError(w, http.StatusBadRequest,
			"invalid_vault_input", "Vault data is invalid")

	case errors.Is(err, context.DeadlineExceeded):
		WriteError(w, http.StatusGatewayTimeout,
			"operation_timeout", "The operation timed out")

	case errors.Is(err, context.Canceled):
		WriteError(w, http.StatusRequestTimeout,
			"request_cancelled", "The request was cancelled")

	default:
		WriteError(w, http.StatusInternalServerError,
			"internal_server_error", "An unexpected error occurred")
	}
}
