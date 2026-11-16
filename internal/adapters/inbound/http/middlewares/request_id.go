package middlewares

import (
	"crypto/rand"
	"encoding/hex"
	"net/http"
)

func RequestID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var id [16]byte

		if _, err := rand.Read(id[:]); err == nil {
			requestID := hex.EncodeToString(id[:])
			w.Header().Set("X-Request-ID", requestID)
			r.Header.Set("X-Request-ID", requestID)
		}

		next.ServeHTTP(w, r)
	})
}
