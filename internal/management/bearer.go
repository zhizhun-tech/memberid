package management

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/zhizhun-tech/memberid/internal/contracts"
	"github.com/zhizhun-tech/memberid/internal/identity"
)

type principalKey struct{}

func RequestPrincipal(r *http.Request) identity.Principal {
	p, _ := r.Context().Value(principalKey{}).(identity.Principal)
	return p.WithImpactConfirmation(r.Header.Get(ImpactHeader))
}

const ImpactHeader = "MemberID-Confirm-Impact"

// Authenticate identifies the caller before dispatching any private route.
func Authenticate(next http.Handler, verify func(context.Context, string) (identity.Principal, error)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		scheme, token, ok := strings.Cut(r.Header.Get("Authorization"), " ")
		if !ok || !strings.EqualFold(scheme, "Bearer") || token == "" || len(r.Header.Values("Authorization")) != 1 {
			w.Header().Set("WWW-Authenticate", `Bearer realm="MemberID management"`)
			problem(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		principal, err := verify(r.Context(), token)
		if errors.Is(err, identity.ErrManagementVerificationUnavailable) {
			problem(w, http.StatusServiceUnavailable, "temporarily_unavailable")
			return
		}
		if err != nil {
			w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
			problem(w, http.StatusUnauthorized, "invalid_token")
			return
		}
		if response, ok := w.(*v1Writer); ok {
			if len(r.Header.Values("Cookie")) != 0 {
				problem(w, http.StatusForbidden, "browser_access_denied")
				return
			}
			principal = principal.WithRequestID(response.requestID)
		}
		if len(r.Header.Values("Origin")) != 0 {
			problem(w, http.StatusForbidden, "browser_access_denied")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, contracts.ManagementBodyLimit(r))
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), principalKey{}, principal)))
	})
}
