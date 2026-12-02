package managementapi

import (
	"context"
	"net/http"
	"strings"

	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/identity"
)

type principalKey struct{}

// BearerHandler exposes the shared operation routes on the private listener.
func BearerHandler(service *identity.ManagementService, installation *config.Loaded, verify func(context.Context, string) (identity.Principal, error)) http.Handler {
	routes := http.NewServeMux()
	Register(routes, service, installation, func(r *http.Request) identity.Principal {
		return r.Context().Value(principalKey{}).(identity.Principal)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		scheme, token, ok := strings.Cut(r.Header.Get("Authorization"), " ")
		if !ok || !strings.EqualFold(scheme, "Bearer") || token == "" || len(r.Header.Values("Authorization")) != 1 {
			w.Header().Set("WWW-Authenticate", `Bearer realm="MemberID management"`)
			Problem(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		principal, err := verify(r.Context(), token)
		if err != nil {
			w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
			Problem(w, http.StatusUnauthorized, "invalid_token")
			return
		}
		if r.Header.Get("Origin") != "" {
			Problem(w, http.StatusForbidden, "browser_access_denied")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 32<<10)
		routes.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), principalKey{}, principal)))
	})
}
