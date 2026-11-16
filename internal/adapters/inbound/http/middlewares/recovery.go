package middlewares

import (
	"net/http"

	"github.com/Diego17cp/dialcavault/internal/adapters/inbound/http/response"
)

func Recovery(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if recover() != nil {
				response.WriteError(
					w,
					http.StatusInternalServerError,
					"internal_server_error",
					"An unexpected error occured",
				)
			}
		}()

		next.ServeHTTP(w, r)
	})
}
