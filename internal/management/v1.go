package management

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/google/uuid"

	"github.com/zhizhun-tech/memberid/internal/identity"
)

const RequestIDHeader = "X-Request-ID"

// NewV1 authenticates the whole namespace, including unsupported requests.
func NewV1(routes *http.ServeMux, verify func(context.Context, string) (identity.Principal, error)) http.Handler {
	return withV1Responses(Authenticate(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead {
			problem(w, http.StatusMethodNotAllowed, "method_not_allowed")
			return
		}
		if handler, pattern := routes.Handler(r); pattern == "" {
			// Retain ServeMux's method selection and Allow header, translating
			// only its unmatched-route errors into the wire format.
			handler.ServeHTTP(routeError{w}, r)
			return
		}
		routes.ServeHTTP(w, r)
	}), verify))
}

// RegisterV1 is shared by the live listener and the contract coverage test.
// Keep the original request for exact JSON, paging and confirmation checks.
func RegisterV1(routes RouteMux, service *identity.ManagementService, issuer string) {
	h := &Handler{service: service, routes: routes}
	h.registerApplicationsV1()
	h.registerDirectoryGrants()
	h.registerPeopleV1()
	h.dingTalkRoutes("/api/v1")
	routes.HandleFunc("GET /api/v1/me", h.currentAdministrator)
	routes.HandleFunc("GET /api/v1/me/identities", h.eligibleIdentities)
	routes.HandleFunc("POST /api/v1/me/identity-switch-checks", func(w http.ResponseWriter, r *http.Request) {
		if !noQuery(w, r) {
			return
		}
		var input struct {
			SourceGrantID  string `json:"sourceGrantId"`
			TargetMemberID string `json:"targetMemberId"`
		}
		if !decode(w, r, &input) {
			return
		}
		err := service.CheckIdentitySwitch(r.Context(), RequestPrincipal(r), issuer, input.SourceGrantID, input.TargetMemberID)
		respondAuthority(w, http.StatusNoContent, nil, err)
	})
}

// WriteProblem preserves the machine code of a shared operation.
func WriteProblem(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/json")
	problem(w, status, code)
}

// RespondV1 lets shared handlers retain the canonical bearer error semantics.
func RespondV1(w http.ResponseWriter, value any, err error) bool {
	if _, ok := w.(*v1Writer); !ok {
		return false
	}
	respond(w, http.StatusOK, value, err)
	return true
}

func noQuery(w http.ResponseWriter, r *http.Request) bool {
	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		problem(w, http.StatusBadRequest, "invalid_request")
		return false
	}
	return true
}

func (h *Handler) currentAdministrator(w http.ResponseWriter, r *http.Request) {
	if !noQuery(w, r) {
		return
	}
	value, err := h.service.CurrentAdministrator(r.Context(), RequestPrincipal(r))
	respondAuthority(w, http.StatusOK, value, err)
}

func (h *Handler) eligibleIdentities(w http.ResponseWriter, r *http.Request) {
	after, limit, ok := pageRequest(w, r)
	if !ok {
		return
	}
	page, err := h.service.ConsoleIdentities(r.Context(), RequestPrincipal(r), after, limit)
	respondAuthority(w, http.StatusOK, page, err)
}

// These read-only checks have only input, permission and live lookup
// failures. A failed lookup after token verification is still an outage.
func respondAuthority(w http.ResponseWriter, status int, value any, err error) {
	if err != nil && !errors.Is(err, identity.ErrForbidden) && !errors.Is(err, identity.ErrInvalid) {
		err = identity.ErrManagementVerificationUnavailable
	}
	respond(w, status, value, err)
}

type routeError struct{ http.ResponseWriter }

func (w routeError) Write(data []byte) (int, error) { return len(data), nil }
func (w routeError) WriteHeader(status int) {
	if status == http.StatusMethodNotAllowed {
		problem(w.ResponseWriter, status, "method_not_allowed")
		return
	}
	problem(w.ResponseWriter, http.StatusNotFound, "not_found")
}

type v1Writer struct {
	http.ResponseWriter
	requestID string
}

func withV1Responses(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		value := r.Header.Get(RequestIDHeader)
		id, err := uuid.Parse(value)
		if len(r.Header.Values(RequestIDHeader)) != 1 || err != nil || id.Version() != 4 || id.Variant() != uuid.RFC4122 || value != id.String() {
			value = uuid.NewString()
		}
		w.Header().Set(RequestIDHeader, value)
		next.ServeHTTP(&v1Writer{w, value}, r)
	})
}

type problemExtensions struct {
	Impact           *identity.AdministratorImpact `json:"impact,omitempty"`
	Operation        string                        `json:"operation,omitempty"`
	RequestReference string                        `json:"requestReference,omitempty"`
}

// WriteDirectoryProblem includes only the provider operation and safe local
// diagnostic reference. Raw upstream errors can contain employee data.
func WriteDirectoryProblem(w http.ResponseWriter, status int, code, operation, reference string) {
	if response, ok := w.(*v1Writer); ok {
		response.writeProblem(status, code, problemExtensions{Operation: operation, RequestReference: reference})
		return
	}
	body := map[string]string{"error": code, "operation": operation}
	if reference != "" {
		body["requestReference"] = reference
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func (w *v1Writer) writeProblem(status int, code string, extensions problemExtensions) {
	body := struct {
		Title     string `json:"title"`
		Status    int    `json:"status"`
		Code      string `json:"code"`
		RequestID string `json:"requestId"`
		problemExtensions
	}{http.StatusText(status), status, code, w.requestID, extensions}
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func (w *v1Writer) failure(err error) {
	switch {
	case errors.Is(err, identity.ErrRecentAuthentication):
		ChallengeRecentAuthentication(w)
	case errors.Is(err, identity.ErrSelfRevocation):
		problem(w, http.StatusForbidden, "self_revocation")
	case errors.Is(err, identity.ErrForbidden), errors.Is(err, identity.ErrIneligible):
		// After successful verification a lost assignment is a permission
		// denial. Refreshing a valid bearer cannot repair the missing role.
		problem(w, http.StatusForbidden, "forbidden")
	case errors.Is(err, identity.ErrInvalid):
		problem(w, http.StatusBadRequest, "invalid_request")
	case errors.Is(err, identity.ErrNotFound):
		problem(w, http.StatusNotFound, "not_found")
	case errors.Is(err, identity.ErrPasswordUsernameTaken):
		problem(w, http.StatusConflict, "username_taken")
	case errors.Is(err, identity.ErrMemberEmailTaken):
		problem(w, http.StatusConflict, "email_taken")
	case errors.Is(err, identity.ErrConflict):
		problem(w, http.StatusConflict, "conflict")
	case errors.Is(err, identity.ErrProviderUnavailable):
		problem(w, http.StatusServiceUnavailable, "provider_unavailable")
	case errors.Is(err, identity.ErrManagementVerificationUnavailable), errors.Is(err, context.DeadlineExceeded):
		problem(w, http.StatusServiceUnavailable, "temporarily_unavailable")
	default:
		problem(w, http.StatusInternalServerError, "internal_error")
	}
}
