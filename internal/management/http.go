// Package management provides the versioned representation of named management operations.
package management

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"reflect"
	"strconv"
	"strings"

	"github.com/zhizhun-tech/memberid/internal/identity"
)

// RouteMux allows inventory checks to observe the same registrations as ServeMux.
type RouteMux interface {
	http.Handler
	Handle(string, http.Handler)
	HandleFunc(string, func(http.ResponseWriter, *http.Request))
}

type Handler struct {
	service *identity.ManagementService
	routes  RouteMux
}

func New(service *identity.ManagementService) *Handler {
	return NewWithMux(service, http.NewServeMux())
}

// NewWithMux attaches the versioned operations to a dedicated router.
func NewWithMux(service *identity.ManagementService, routes RouteMux) *Handler {
	h := &Handler{service: service, routes: routes}
	h.routes.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		respond(w, http.StatusOK, map[string]string{"status": "ok"}, nil)
	})
	h.routes.HandleFunc("POST /v1/organizations", h.createOrganization)
	h.routes.HandleFunc("POST /v1/organization-enrollments", h.enrollOrganization)
	h.routes.HandleFunc("GET /v1/organizations/{organizationId}/enrollment", func(w http.ResponseWriter, r *http.Request) {
		value, err := h.service.Enrollment(r.Context(), RequestPrincipal(r), r.PathValue("organizationId"))
		respond(w, http.StatusOK, value, err)
	})
	h.routes.HandleFunc("GET /v1/organizations", h.organizations)
	h.routes.HandleFunc("GET /v1/organizations/{organizationId}", func(w http.ResponseWriter, r *http.Request) {
		value, err := h.service.Organization(r.Context(), RequestPrincipal(r), r.PathValue("organizationId"))
		respond(w, http.StatusOK, value.Organization, err)
	})
	h.routes.HandleFunc("PATCH /v1/organizations/{organizationId}", h.updateOrganization)
	h.routes.HandleFunc("POST /v1/organizations/{organizationId}/members", h.createMember)
	h.routes.HandleFunc("GET /v1/organizations/{organizationId}/members", h.members)
	h.routes.HandleFunc("GET /v1/organizations/{organizationId}/members/{memberId}", func(w http.ResponseWriter, r *http.Request) {
		value, err := h.service.MemberRecord(r.Context(), RequestPrincipal(r), r.PathValue("organizationId"), r.PathValue("memberId"))
		respond(w, http.StatusOK, value, err)
	})
	h.routes.HandleFunc("PATCH /v1/organizations/{organizationId}/members/{memberId}", h.updateMember)
	h.routes.HandleFunc("GET "+memberUpdateRoute, h.memberUpdate)
	h.routes.HandleFunc("PUT "+memberUpdateRoute, h.putMemberUpdate)
	h.routes.HandleFunc("GET /v1/organizations/{organizationId}/members/{memberId}/bindings", func(w http.ResponseWriter, r *http.Request) {
		value, err := h.service.Bindings(r.Context(), RequestPrincipal(r), r.PathValue("organizationId"), r.PathValue("memberId"))
		respond(w, http.StatusOK, map[string]any{"items": value}, err)
	})
	h.routes.HandleFunc("POST /v1/organizations/{organizationId}/members/{memberId}/bindings", h.bind)
	h.routes.HandleFunc("DELETE /v1/organizations/{organizationId}/members/{memberId}/bindings/{factorId}", func(w http.ResponseWriter, r *http.Request) {
		err := h.service.RevokeBinding(r.Context(), RequestPrincipal(r), r.PathValue("organizationId"), r.PathValue("memberId"), r.PathValue("factorId"))
		respond(w, http.StatusNoContent, nil, err)
	})
	h.routes.HandleFunc("GET /v1/factors/{factorId}", func(w http.ResponseWriter, r *http.Request) {
		value, err := h.service.Factor(r.Context(), RequestPrincipal(r), r.PathValue("factorId"))
		respond(w, http.StatusOK, value, err)
	})
	h.routes.HandleFunc("POST /v1/eligibility", h.eligibility)
	h.routes.HandleFunc("POST /v1/organizations/{organizationId}/member-eligibility", h.memberEligibility)
	h.routes.HandleFunc("POST /v1/organizations/{organizationId}/member-directory/search", h.searchDirectoryMembers)
	h.routes.HandleFunc("GET /v1/organizations/{organizationId}/member-directory/{memberId}", h.directoryMember)
	h.routes.HandleFunc("POST /v1/organizations/{organizationId}/group-directory/search", h.searchDirectoryGroups)
	h.routes.HandleFunc("POST /v1/organizations/{organizationId}/group-directory/lookup", h.lookupDirectoryGroups)
	h.routes.HandleFunc("GET /v1/organizations/{organizationId}/group-directory/{groupId}", h.directoryGroup)
	h.routes.HandleFunc("POST /v1/enrolled-organizations/search", h.searchEnrolledOrganizations)
	h.routes.HandleFunc("GET /v1/enrolled-organizations/{organizationId}", h.enrolledOrganization)
	h.samlRoutes("/v1")
	h.oidcRoutes("/v1")
	h.memberEmailRoutes()
	const lifecycle = "/v1/organizations/{organizationId}/members/{memberId}/lifecycle"
	h.routes.HandleFunc("GET "+lifecycle, func(w http.ResponseWriter, r *http.Request) {
		value, err := h.service.MemberLifecycle(r.Context(), RequestPrincipal(r), r.PathValue("organizationId"), r.PathValue("memberId"))
		respond(w, http.StatusOK, value, err)
	})
	changeLifecycle := func(w http.ResponseWriter, r *http.Request) {
		var input identity.LifecycleChange
		if !DecodeRequest(w, r, &input) {
			return
		}
		value, err := h.service.ChangeLifecycle(r.Context(), RequestPrincipal(r), r.PathValue("organizationId"), r.PathValue("memberId"), input, r.Method == http.MethodPut)
		respond(w, http.StatusOK, value, err)
	}
	h.routes.HandleFunc("POST "+lifecycle+"/preview", changeLifecycle)
	h.routes.HandleFunc("PUT "+lifecycle, changeLifecycle)
	h.dingTalkRoutes()
	return h
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodHead {
		problem(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		if r.Method != http.MethodGet || (r.URL.Path != "/v1/organizations" && !strings.HasSuffix(r.URL.Path, "/members") && !strings.HasSuffix(r.URL.Path, "/saml-service-providers")) {
			problem(w, http.StatusBadRequest, "invalid_request")
			return
		}
	}
	response := &statusWriter{ResponseWriter: w, status: http.StatusOK}
	h.routes.ServeHTTP(response, r)
	if r.Method != http.MethodGet {
		slog.Info("Management request", "principal", RequestPrincipal(r), "method", r.Method, "route", r.Pattern, "status", response.status)
	}
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(status int) {
	w.status = status
	w.ResponseWriter.WriteHeader(status)
}

// ChallengeRecentAuthentication returns the RFC 9470 challenge for direct clients.
func ChallengeRecentAuthentication(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_user_authentication", max_age="`+strconv.Itoa(int(identity.ManagementFreshness.Seconds()))+`"`)
	problem(w, http.StatusUnauthorized, "insufficient_user_authentication")
}

// WriteImpact handles both management transports without exposing the
// confirmation digest in logs or generic error strings.
func WriteImpact(w http.ResponseWriter, err error) bool {
	var impact *identity.AdministratorImpact
	if !errors.As(err, &impact) {
		return false
	}
	if response, ok := w.(*v1Writer); ok {
		response.writeProblem(http.StatusConflict, "administrator_impact_required", impact)
		return true
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusConflict)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": "administrator_impact_required", "impact": impact})
	return true
}

func respond(w http.ResponseWriter, status int, value any, err error) {
	if WriteImpact(w, err) {
		return
	}
	if err != nil {
		if response, ok := w.(*v1Writer); ok {
			response.failure(err)
			return
		}
		switch {
		case errors.Is(err, identity.ErrRecentAuthentication):
			ChallengeRecentAuthentication(w)
		case errors.Is(err, identity.ErrManagementSession):
			w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
			problem(w, http.StatusUnauthorized, "invalid_token")
		case errors.Is(err, identity.ErrInvalid):
			problem(w, http.StatusBadRequest, "invalid_request")
		case errors.Is(err, identity.ErrNotFound):
			problem(w, http.StatusNotFound, "not_found")
		case errors.Is(err, identity.ErrConflict):
			problem(w, http.StatusConflict, "conflict")
		case errors.Is(err, identity.ErrMemberEmailTaken):
			problem(w, http.StatusConflict, "email_taken")
		case errors.Is(err, identity.ErrProviderUnavailable):
			problem(w, http.StatusServiceUnavailable, "provider_unavailable")
		case errors.Is(err, identity.ErrIneligible):
			problem(w, http.StatusForbidden, "ineligible")
		case errors.Is(err, identity.ErrForbidden):
			problem(w, http.StatusForbidden, "forbidden")
		default:
			problem(w, http.StatusInternalServerError, "internal_error")
		}
		return
	}
	w.WriteHeader(status)
	if status != http.StatusNoContent {
		_ = json.NewEncoder(w).Encode(value)
	}
}

func problem(w http.ResponseWriter, status int, code string) {
	if response, ok := w.(*v1Writer); ok {
		response.writeProblem(status, code, nil)
		return
	}
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": code})
}

// Management requests are flat JSON objects with exact, unique field names.
// DecodeRequest shares the strict management JSON boundary with the console.
func DecodeRequest(w http.ResponseWriter, r *http.Request, target any) bool {
	return decode(w, r, target)
}

func decode(w http.ResponseWriter, r *http.Request, target any) bool {
	contentType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || contentType != "application/json" {
		problem(w, http.StatusUnsupportedMediaType, "json_required")
		return false
	}
	decoder := json.NewDecoder(r.Body)
	token, err := decoder.Token()
	if err != nil || token != json.Delim('{') {
		problem(w, http.StatusBadRequest, "invalid_request")
		return false
	}
	fields := map[string]bool{}
	kind := reflect.TypeOf(target).Elem()
	for index := 0; index < kind.NumField(); index++ {
		fields[kind.Field(index).Tag.Get("json")] = true
	}
	values := map[string]json.RawMessage{}
	for decoder.More() {
		token, err = decoder.Token()
		key, ok := token.(string)
		var value json.RawMessage
		if err != nil || !ok || !fields[key] || values[key] != nil || decoder.Decode(&value) != nil || string(value) == "null" {
			problem(w, http.StatusBadRequest, "invalid_request")
			return false
		}
		values[key] = value
	}
	token, err = decoder.Token()
	if err != nil || token != json.Delim('}') || decoder.Decode(new(any)) != io.EOF {
		problem(w, http.StatusBadRequest, "invalid_request")
		return false
	}
	data, err := json.Marshal(values)
	if err != nil || json.Unmarshal(data, target) != nil {
		problem(w, http.StatusBadRequest, "invalid_request")
		return false
	}
	return true
}

func pageRequest(w http.ResponseWriter, r *http.Request) (string, int, bool) {
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		problem(w, http.StatusBadRequest, "invalid_request")
		return "", 0, false
	}
	for key, values := range query {
		if (key != "after" && key != "limit") || len(values) != 1 || values[0] == "" {
			problem(w, http.StatusBadRequest, "invalid_request")
			return "", 0, false
		}
	}
	limit := 50
	if raw := query.Get("limit"); raw != "" {
		limit, err = strconv.Atoi(raw)
		if err != nil || limit < 1 || limit > 100 {
			problem(w, http.StatusBadRequest, "invalid_request")
			return "", 0, false
		}
	}
	return query.Get("after"), limit, true
}

func (h *Handler) createOrganization(w http.ResponseWriter, r *http.Request) {
	var input struct {
		DisplayName string `json:"displayName"`
	}
	if !decode(w, r, &input) {
		return
	}
	value, err := h.service.Manage(r.Context(), RequestPrincipal(r), "organization.create", "", "", identity.ManagementChange{DisplayName: &input.DisplayName})
	respond(w, http.StatusCreated, value, err)
}
func (h *Handler) updateOrganization(w http.ResponseWriter, r *http.Request) {
	var input identity.OrganizationChange
	if !decode(w, r, &input) {
		return
	}
	value, err := h.service.Manage(r.Context(), RequestPrincipal(r), "organization.update", r.PathValue("organizationId"), "", identity.ManagementChange{DisplayName: input.DisplayName, Status: input.Status, AllowSelfServiceUsername: input.AllowSelfServiceUsername})
	respond(w, http.StatusOK, value, err)
}
func (h *Handler) organizations(w http.ResponseWriter, r *http.Request) {
	after, limit, ok := pageRequest(w, r)
	if !ok {
		return
	}
	value, err := h.service.Organizations(r.Context(), RequestPrincipal(r), after, limit)
	respond(w, http.StatusOK, value, err)
}
func (h *Handler) createMember(w http.ResponseWriter, r *http.Request) {
	var input struct {
		DisplayName string `json:"displayName"`
	}
	if !decode(w, r, &input) {
		return
	}
	value, err := h.service.Manage(r.Context(), RequestPrincipal(r), "member.create", r.PathValue("organizationId"), "", identity.ManagementChange{DisplayName: &input.DisplayName})
	respond(w, http.StatusCreated, value, err)
}
func (h *Handler) updateMember(w http.ResponseWriter, r *http.Request) {
	var input identity.MemberChange
	if !decode(w, r, &input) {
		return
	}
	value, err := h.service.Manage(r.Context(), RequestPrincipal(r), "member.update", r.PathValue("organizationId"), r.PathValue("memberId"), identity.ManagementChange{DisplayName: input.DisplayName, ManualBlocked: input.ManualBlocked})
	respond(w, http.StatusOK, value, err)
}
func (h *Handler) members(w http.ResponseWriter, r *http.Request) {
	after, limit, ok := pageRequest(w, r)
	if !ok {
		return
	}
	value, err := h.service.MemberRecords(r.Context(), RequestPrincipal(r), r.PathValue("organizationId"), after, limit)
	respond(w, http.StatusOK, value, err)
}
func (h *Handler) bind(w http.ResponseWriter, r *http.Request) {
	var input struct {
		FactorID string `json:"authenticationFactorId"`
	}
	if !decode(w, r, &input) {
		return
	}
	value, err := h.service.BindFactor(r.Context(), RequestPrincipal(r), r.PathValue("organizationId"), r.PathValue("memberId"), input.FactorID)
	respond(w, http.StatusOK, value, err)
}
func (h *Handler) eligibility(w http.ResponseWriter, r *http.Request) {
	var input struct {
		OrganizationID string `json:"organizationId"`
		MemberID       string `json:"memberId"`
		FactorID       string `json:"authenticationFactorId"`
		FactorType     string `json:"authenticationFactorType"`
	}
	if !decode(w, r, &input) {
		return
	}
	value, err := h.service.Eligibility(r.Context(), RequestPrincipal(r), input.OrganizationID, input.MemberID, input.FactorID, input.FactorType)
	respond(w, http.StatusOK, value, err)
}

func (h *Handler) enrollOrganization(w http.ResponseWriter, r *http.Request) {
	var input identity.OrganizationEnrollment
	if !decode(w, r, &input) {
		return
	}
	value, err := h.service.EnrollOrganization(r.Context(), RequestPrincipal(r), input)
	respond(w, http.StatusOK, value, err)
}
