package oidcprovider

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/zhizhun-tech/memberid/internal/contracts"
	"github.com/zhizhun-tech/memberid/internal/identity"
)

const (
	scimMediaType        = "application/scim+json"
	scimUserSchema       = scimCore + "User"
	scimGroupSchema      = scimCore + "Group"
	scimEnrollmentSchema = "https://github.com/zhizhun-tech/memberid#EnrolledOrganization-2.0"
	scimListSchema       = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
	scimErrorSchema      = "urn:ietf:params:scim:api:messages:2.0:Error"
)

type scimError struct {
	status int
	kind   string
}

func (e *scimError) Error() string { return http.StatusText(e.status) }

type scimPayload struct {
	data    []byte
	nameIDs []pgtype.UUID
}

type scimReader func(*http.Request, pgx.Tx, identity.SCIMAccess, scimPayload) (any, error)

// Register the exact same business routes on the issuer and the contract checker.
func (s *Service) registerSCIM(mux interface {
	Handle(string, http.Handler)
}) {
	register := func(pattern, operation, scope string, read scimReader) {
		mux.Handle(pattern, s.scimHandler(operation, scope, read))
	}
	register("POST /scim/v2/DisplayNameLookup", "lookupDisplayNames", identity.SCIMNameLookup, s.scimDisplayNames)
	register("GET /scim/v2/Users/{id}", "getUser", identity.SCIMMemberLookup, s.scimUser)
	register("GET /scim/v2/Users", "listUsers", identity.SCIMMemberRead, s.scimUsers)
	register("POST /scim/v2/Users/.search", "searchUsers", identity.SCIMMemberRead, s.scimUsers)
	register("GET /scim/v2/Groups/{id}", "getDirectoryGroup", identity.SCIMGroupRead, s.scimGroup)
	register("GET /scim/v2/Groups", "listDirectoryGroups", identity.SCIMGroupRead, s.scimGroups)
	register("POST /scim/v2/Groups/.search", "searchDirectoryGroups", identity.SCIMGroupRead, s.scimGroups)
	register("GET /scim/v2/EnrolledOrganizations/{id}", "getEnrolledOrganization", identity.SCIMEnrollmentRead, s.scimEnrolledOrganization)
	register("GET /scim/v2/EnrolledOrganizations", "listEnrolledOrganizations", identity.SCIMEnrollmentRead, s.scimEnrolledOrganizations)
	register("POST /scim/v2/EnrolledOrganizations/.search", "searchEnrolledOrganizations", identity.SCIMEnrollmentRead, s.scimEnrolledOrganizations)
	register("GET /scim/v2/ServiceProviderConfig", "getServiceProviderConfig", "", s.scimDiscovery)
	register("GET /scim/v2/Schemas", "listSchemas", "", s.scimDiscovery)
	register("GET /scim/v2/Schemas/{schemaId}", "getSchema", "", s.scimDiscovery)
	register("GET /scim/v2/ResourceTypes", "listResourceTypes", "", s.scimDiscovery)
	register("GET /scim/v2/ResourceTypes/{resourceTypeId}", "getResourceType", "", s.scimDiscovery)
}

func (s *Service) initSCIM() error {
	s.scim = http.NewServeMux()
	s.registerSCIM(s.scim)
	// An explicit opt-in publishes the static reference at the issuer only.
	// Discovery and resource reads always have their own bearer check.
	if s.configuration.SCIMDocumentation {
		issuer, err := url.Parse(s.configuration.Issuer)
		if err != nil {
			return err
		}
		return contracts.SCIM.RegisterDocs(s.scim, func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if !strings.EqualFold(r.Host, issuer.Host) {
					http.NotFound(w, r)
					return
				}
				next.ServeHTTP(w, r)
			})
		})
	}
	return nil
}

func (s *Service) serveSCIM(w http.ResponseWriter, r *http.Request) {
	// Don't redirect malformed paths or send automatic HEAD responses for GET.
	escaped := r.URL.EscapedPath()
	_, pattern := s.scim.Handler(r)
	if pattern == "" || r.Method == http.MethodHead || path.Clean(escaped) != strings.TrimSuffix(escaped, "/") {
		scimRespond(w, r, "unsupported", identity.SCIMAccess{}, nil, &scimError{404, ""})
		return
	}
	s.scim.ServeHTTP(w, r)
}

func (s *Service) scimHandler(operation, scope string, read scimReader) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var caller identity.SCIMAccess
		var result any
		scheme, token, _ := strings.Cut(r.Header.Get("Authorization"), " ")
		if len(r.Header.Values("Authorization")) != 1 || !strings.EqualFold(scheme, "Bearer") || token == "" {
			scimRespond(w, r, operation, caller, nil, identity.ErrInvalidSCIMToken)
			return
		}
		data, inputErr := scimInput(w, r)
		err := s.withSCIMToken(r.Context(), token, func(tx pgx.Tx, access identity.SCIMAccess) error {
			caller = access
			if scope != "" && !access.Allows(scope) {
				return identity.ErrForbidden
			}
			payload := scimPayload{data: data}
			cost := 1
			if operation == "lookupDisplayNames" {
				if inputErr != nil {
					return inputErr
				}
				payload.nameIDs = parseDisplayNameIDs(data)
				if len(payload.nameIDs) == 0 || r.URL.RawQuery != "" {
					return &scimError{400, "invalidSyntax"}
				}
				cost = len(payload.nameIDs)
			}
			if retry := s.scimLimits.take(s.now(), access, operation, cost); retry > 0 {
				w.Header().Set("Retry-After", strconv.Itoa(retry))
				return &scimError{429, ""}
			}
			if inputErr != nil {
				return inputErr
			}
			var err error
			result, err = read(r, tx, access, payload)
			return err
		})
		// Send the projection only after the entire read transaction succeeded.
		scimRespond(w, r, operation, caller, result, err)
	}
}

func scimRespond(w http.ResponseWriter, r *http.Request, operation string, caller identity.SCIMAccess, result any, err error) {
	id := uuid.NewString()
	w.Header().Set("X-Request-ID", id)
	w.Header().Set("Content-Type", scimMediaType)
	w.Header().Set("Cache-Control", "no-store")
	status := 200
	if err != nil {
		failure := &scimError{503, ""}
		switch {
		case errors.Is(err, identity.ErrInvalidSCIMToken):
			failure.status = 401
			challenge := `Bearer realm="MemberID"`
			if r.Header.Get("Authorization") != "" {
				challenge += `, error="invalid_token"`
			}
			w.Header().Set("WWW-Authenticate", challenge)
		case errors.Is(err, identity.ErrForbidden):
			failure.status = 403
			w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_scope"`)
		case errors.Is(err, identity.ErrNotFound):
			failure.status = 404
		default:
			if e, ok := errors.AsType[*scimError](err); ok {
				failure = e
			}
		}
		status = failure.status
		if status == http.StatusForbidden && w.Header().Get("WWW-Authenticate") == "" {
			w.Header().Set("WWW-Authenticate", `Bearer realm="MemberID"`)
		}
		result = struct {
			Schemas []string `json:"schemas"`
			Status  string   `json:"status"`
			Detail  string   `json:"detail"`
			Kind    string   `json:"scimType,omitempty"`
		}{[]string{scimErrorSchema}, strconv.Itoa(status), http.StatusText(status), failure.kind}
	} else if resource, ok := result.(scimResource); ok {
		w.Header().Set("Content-Location", resource.location)
		result = resource.fields
	}
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(result)
	slog.InfoContext(r.Context(), "SCIM request", "requestId", id, "operation", operation, "status", status, "organizationId", caller.OrganizationID, "clientId", caller.ClientID)
}

// Each process caps the number of keys as well as work per organization and
// client. A fresh token does not reset either allowance.
type scimLimits struct {
	mu                              sync.Mutex
	reset                           time.Time
	lookups, collections, discovery scimBudget
}
type scimBudget struct {
	total                  int
	organizations, clients map[string]int
}

func (l *scimLimits) take(now time.Time, caller identity.SCIMAccess, operation string, cost int) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !now.Before(l.reset) {
		l.reset = now.Add(time.Minute)
		l.lookups, l.collections, l.discovery = scimBudget{}, scimBudget{}, scimBudget{}
	}
	budget, limit := &l.discovery, 60
	switch operation {
	case "getUser", "getDirectoryGroup", "getEnrolledOrganization", "lookupDisplayNames":
		budget, limit = &l.lookups, 300
	case "listUsers", "searchUsers", "listDirectoryGroups", "searchDirectoryGroups", "listEnrolledOrganizations", "searchEnrolledOrganizations":
		budget = &l.collections
	}
	if budget.total+cost > 100*limit || budget.organizations[caller.OrganizationID]+cost > 5*limit || budget.clients[caller.ClientID]+cost > limit {
		return int((l.reset.Sub(now) + time.Second - 1) / time.Second)
	}
	if budget.total == 0 {
		budget.organizations = make(map[string]int)
		budget.clients = make(map[string]int)
	}
	budget.total += cost
	budget.organizations[caller.OrganizationID] += cost
	budget.clients[caller.ClientID] += cost
	return 0
}
