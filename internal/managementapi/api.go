// Package managementapi registers the routine management operations shared by
// the console and authenticated management API clients.
package managementapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/identity"
	"github.com/zhizhun-tech/memberid/internal/management"
)

type operations struct {
	routes     management.RouteMux
	management *identity.ManagementService
	principal  func(*http.Request) identity.Principal
}

// Register attaches operation handlers to a listener with its own authentication.
func Register(routes management.RouteMux, service *identity.ManagementService, installation *config.Loaded, principal func(*http.Request) identity.Principal) {
	s := &operations{routes: routes, management: service, principal: principal}
	s.applicationIdentities("/api")
	s.registerApplicationGrant("/api", "member-directory-read", service.SetMemberDirectoryRead)
	s.registerApplicationGrant("/api", "group-directory-read", service.SetGroupDirectoryRead)
	s.registerApplicationGrant("/api", "enrollment-read", service.SetEnrollmentRead)
	s.registerDirectoryProvisioning()
	s.registerGroups()
	s.routes.HandleFunc("POST /api/organization-enrollments", func(w http.ResponseWriter, r *http.Request) {
		var input identity.OrganizationEnrollment
		if !management.DecodeRequest(w, r, &input) {
			return
		}
		receipt, err := s.management.EnrollOrganization(r.Context(), s.principal(r), input)
		Respond(w, receipt, err)
	})
	s.routes.HandleFunc("GET /api/organizations/{organizationId}/enrollment", func(w http.ResponseWriter, r *http.Request) {
		receipt, err := s.management.Enrollment(r.Context(), s.principal(r), r.PathValue("organizationId"))
		Respond(w, receipt, err)
	})
	s.routes.HandleFunc("GET /api/organizations", s.organizations)
	s.routes.HandleFunc("POST /api/organizations", s.mutate)
	s.routes.HandleFunc("GET /api/organizations/{organizationId}", func(w http.ResponseWriter, r *http.Request) {
		v, e := s.management.Organization(r.Context(), s.principal(r), r.PathValue("organizationId"))
		Respond(w, v, e)
	})
	s.routes.HandleFunc("PATCH /api/organizations/{organizationId}", s.mutate)
	s.routes.HandleFunc("PUT /api/organizations/{organizationId}/login-slug", s.changeOrganizationSlug)
	s.routes.HandleFunc("GET /api/members", s.allOrganizationMembers)
	s.routes.HandleFunc("GET /api/organizations/{organizationId}/members", s.members)
	s.routes.HandleFunc("POST /api/organizations/{organizationId}/members", s.mutate)
	s.routes.HandleFunc("GET /api/organizations/{organizationId}/members/{memberId}", s.member)
	s.routes.HandleFunc("GET /api/organizations/{organizationId}/members/{memberId}/grants", s.memberGrants)
	s.routes.HandleFunc("GET /api/organizations/{organizationId}/members/{memberId}/grants/{grantId}/api-scopes", s.memberGrantScopes)
	s.routes.HandleFunc("PATCH /api/organizations/{organizationId}/members/{memberId}", s.mutate)
	s.routes.HandleFunc("PUT /api/organizations/{organizationId}/members/{memberId}/email", s.putMemberEmail)
	s.routes.HandleFunc("GET /api/organizations/{organizationId}/members/{memberId}/sign-in-checks", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Has("includeAccess") && (len(q["includeAccess"]) != 1 || q.Get("includeAccess") != "true") {
			Respond(w, nil, identity.ErrInvalid)
			return
		}
		v, err := service.SignInChecks(r.Context(), principal(r), r.PathValue("organizationId"), r.PathValue("memberId"), identity.SignInFilter{
			Query: q.Get("q"), After: q.Get("after"), Result: q.Get("result"), ApplicationID: q.Get("applicationId"),
			IncludeAccess: q.Has("includeAccess"), ResourceAfter: q.Get("resourceAfter"),
		})
		Respond(w, v, err)
	})
	const lifecycle = "/api/organizations/{organizationId}/members/{memberId}/lifecycle"
	changeLifecycle := func(w http.ResponseWriter, r *http.Request) {
		var input identity.LifecycleChange
		if !management.DecodeRequest(w, r, &input) {
			return
		}
		value, err := s.management.ChangeLifecycle(r.Context(), s.principal(r), r.PathValue("organizationId"), r.PathValue("memberId"), input, r.Method == http.MethodPut)
		Respond(w, value, err)
	}
	s.routes.HandleFunc("POST "+lifecycle+"/preview", changeLifecycle)
	s.routes.HandleFunc("PUT "+lifecycle, changeLifecycle)
	s.routes.HandleFunc("PUT /api/organizations/{organizationId}/members/{memberId}/administrator", s.administrator)
	s.routes.HandleFunc("POST /api/organizations/{organizationId}/members/{memberId}/password", s.createMemberPassword)
	s.routes.HandleFunc("PATCH /api/organizations/{organizationId}/members/{memberId}/password", s.changeMemberLoginName)
	s.routes.HandleFunc("PUT /api/organizations/{organizationId}/members/{memberId}/login-name", s.changeMemberLoginName)
	s.routes.HandleFunc("POST /api/organizations/{organizationId}/members/{memberId}/password/reset", s.resetMemberPassword)
	s.routes.HandleFunc("GET /api/events", s.events)
	s.routes.HandleFunc("GET /api/authentication-events", s.authenticationEvents)
	s.routes.HandleFunc("GET /api/authentication-events/{eventId}", s.authenticationEvent)
	s.routes.HandleFunc("GET /api/organizations/{organizationId}/authentication-events", s.authenticationEvents)
	s.routes.HandleFunc("GET /api/organizations/{organizationId}/authentication-events/{eventId}", s.authenticationEvent)
	s.registerProviderRoutes(installation)
	s.registerSAMLRoutes()
	s.registerSAMLIdentityProviderRoute("/api", installation.Issuer)
	s.registerOIDCApplicationRoutes(installation)
	s.registerAPIResourceRoutes("/api", installation.Issuer)
}

func (s *operations) applicationIdentities(prefix string) {
	s.routes.HandleFunc("GET "+prefix+"/organizations/{organizationId}/application-identities/{clientId}", func(w http.ResponseWriter, r *http.Request) {
		result, err := s.management.ApplicationIdentity(r.Context(), s.principal(r), r.PathValue("organizationId"), r.PathValue("clientId"))
		Respond(w, result, err)
	})
	s.registerApplicationGrant(prefix, "administrator", s.management.SetApplicationAdministrator)
	s.registerApplicationGrant(prefix, "directory-provisioning", s.management.SetDirectoryProvisioning)
	s.registerDirectoryAccess(prefix)
}

func (s *operations) registerApplicationGrant(prefix, name string, set func(context.Context, identity.Principal, string, string, bool) (identity.ApplicationIdentity, error)) {
	s.routes.HandleFunc("PUT "+prefix+"/organizations/{organizationId}/application-identities/{clientId}/"+name, func(w http.ResponseWriter, r *http.Request) {
		var input struct {
			Enabled *bool `json:"enabled"`
		}
		if !management.DecodeRequest(w, r, &input) {
			return
		}
		if input.Enabled == nil {
			Problem(w, 400, "invalid_request")
			return
		}
		result, err := set(r.Context(), s.principal(r), r.PathValue("organizationId"), r.PathValue("clientId"), *input.Enabled)
		Respond(w, result, err)
	})
}

func (s *operations) organizations(w http.ResponseWriter, r *http.Request) {
	v, e := s.management.Organizations(r.Context(), s.principal(r), r.URL.Query().Get("after"), 50)
	Respond(w, v, e)
}
func memberDirectoryFilter(q url.Values) identity.MemberDirectoryFilter {
	return identity.MemberDirectoryFilter{
		Query:         q.Get("q"),
		Status:        q.Get("status"),
		Administrator: q.Get("administrator"),
	}
}
func (s *operations) allOrganizationMembers(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	page, err := s.management.MemberDirectory(r.Context(), s.principal(r), q.Get("after"), 50, memberDirectoryFilter(q))
	Respond(w, page, err)
}
func (s *operations) members(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	page, err := s.management.Members(r.Context(), s.principal(r), r.PathValue("organizationId"), q.Get("after"), 50, memberDirectoryFilter(q))
	Respond(w, page, err)
}
func (s *operations) member(w http.ResponseWriter, r *http.Request) {
	detail, err := s.management.Member(r.Context(), s.principal(r), r.PathValue("organizationId"), r.PathValue("memberId"))
	Respond(w, detail, err)
}
func (s *operations) mutate(w http.ResponseWriter, r *http.Request) {
	org, id := r.PathValue("organizationId"), r.PathValue("memberId")
	var change identity.ManagementChange
	// Distinct request shapes prevent silently ignored or privilege-bearing fields.
	action := ""
	switch {
	case org == "":
		var v struct {
			DisplayName *string `json:"displayName"`
		}
		if !management.DecodeRequest(w, r, &v) {
			return
		}
		change.DisplayName = v.DisplayName
		action = "organization.create"
	case id != "":
		var v identity.MemberChange
		if !management.DecodeRequest(w, r, &v) {
			return
		}
		change.DisplayName = v.DisplayName
		change.ManualBlocked = v.ManualBlocked
		action = "member.update"
	case strings.HasSuffix(r.URL.Path, "/members"):
		var v struct {
			DisplayName *string `json:"displayName"`
		}
		if !management.DecodeRequest(w, r, &v) {
			return
		}
		change.DisplayName = v.DisplayName
		action = "member.create"
	default:
		var v identity.OrganizationChange
		if !management.DecodeRequest(w, r, &v) {
			return
		}
		change.DisplayName = v.DisplayName
		change.Status = v.Status
		change.AllowSelfServiceUsername = v.AllowSelfServiceUsername
		action = "organization.update"
	}
	v, e := s.management.Manage(r.Context(), s.principal(r), action, org, id, change)
	Respond(w, v, e)
}
func (s *operations) changeOrganizationSlug(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Expected *string `json:"expectedSlug"`
		Slug     string  `json:"slug"`
	}
	if !management.DecodeRequest(w, r, &input) {
		return
	}
	if input.Expected == nil {
		Problem(w, 400, "invalid_request")
		return
	}
	err := s.management.ChangeOrganizationSlug(r.Context(), s.principal(r), r.PathValue("organizationId"), *input.Expected, input.Slug)
	Respond(w, map[string]string{"slug": identity.CanonicalLoginName(input.Slug)}, err)
}

func (s *operations) administrator(w http.ResponseWriter, r *http.Request) {
	var v struct {
		Enabled *bool `json:"enabled"`
	}
	if !management.DecodeRequest(w, r, &v) {
		return
	}
	if v.Enabled == nil {
		Problem(w, 400, "invalid_request")
		return
	}
	e := s.management.SetAdministrator(r.Context(), s.principal(r), r.PathValue("organizationId"), r.PathValue("memberId"), *v.Enabled)
	Respond(w, map[string]bool{"enabled": *v.Enabled}, e)
}
func (s *operations) createMemberPassword(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Username *string `json:"username"`
	}
	if !management.DecodeRequest(w, r, &input) {
		return
	}
	if input.Username == nil {
		Problem(w, 400, "invalid_request")
		return
	}
	s.generateMemberPassword(w, r, input.Username)
}
func (s *operations) resetMemberPassword(w http.ResponseWriter, r *http.Request) {
	var input struct{}
	if !management.DecodeRequest(w, r, &input) {
		return
	}
	s.generateMemberPassword(w, r, nil)
}
func (s *operations) changeMemberLoginName(w http.ResponseWriter, r *http.Request) {
	var input struct {
		ExpectedUsername *string `json:"expectedUsername"`
		Username         string  `json:"username"`
	}
	if !management.DecodeRequest(w, r, &input) {
		return
	}
	if input.ExpectedUsername == nil || r.Method == http.MethodPatch && *input.ExpectedUsername == "" {
		Problem(w, 400, "invalid_request")
		return
	}
	principal := s.principal(r)
	err := s.management.ChangeMemberLoginName(r.Context(), principal, r.PathValue("organizationId"), r.PathValue("memberId"), *input.ExpectedUsername, input.Username)
	Respond(w, map[string]string{"username": identity.CanonicalLoginName(input.Username)}, err)
}
func (s *operations) generateMemberPassword(w http.ResponseWriter, r *http.Request, username *string) {
	value, err := s.management.GenerateMemberPassword(r.Context(), s.principal(r), r.PathValue("organizationId"), r.PathValue("memberId"), username)
	Respond(w, value, err)
}
func (s *operations) events(w http.ResponseWriter, r *http.Request) {
	principal := s.principal(r)
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		Problem(w, 400, "invalid_request")
		return
	}
	for _, name := range []string{"organizationId", "memberId", "groupId", "action", "before"} {
		if len(q[name]) > 1 {
			Problem(w, 400, "invalid_request")
			return
		}
	}
	org := q.Get("organizationId")
	before := int64(0)
	if q.Get("before") != "" {
		v, e := strconv.ParseInt(q.Get("before"), 10, 64)
		if e != nil || v <= 0 {
			Problem(w, 400, "invalid_request")
			return
		}
		before = v
	}
	items, err := s.management.History(r.Context(), principal, identity.HistoryFilter{OrganizationID: org, MemberID: q.Get("memberId"), GroupID: q.Get("groupId"), Action: q.Get("action"), Before: before})
	Respond(w, map[string]any{"items": items}, err)
}

func (s *operations) putMemberEmail(w http.ResponseWriter, r *http.Request) {
	input, ok := management.DecodeMemberEmail(w, r)
	if !ok {
		return
	}
	value, err := s.management.PutMemberEmail(r.Context(), s.principal(r), r.PathValue("organizationId"), r.PathValue("memberId"), input)
	Respond(w, value, err)
}

func Problem(w http.ResponseWriter, status int, code string) {
	management.WriteProblem(w, status, code)
}
func Respond(w http.ResponseWriter, value any, err error) {
	if management.RespondV1(w, value, err) {
		return
	}
	if management.WriteImpact(w, err) {
		return
	}
	if err != nil {
		switch {
		case errors.Is(err, identity.ErrRecentAuthentication):
			if console, ok := w.(interface{ RequestAuthentication() }); ok {
				console.RequestAuthentication()
			} else {
				management.ChallengeRecentAuthentication(w)
			}
		case errors.Is(err, identity.ErrManagementSession):
			Problem(w, 401, "sign_in_required")
		case errors.Is(err, identity.ErrSelfRevocation):
			Problem(w, 403, "self_revocation")
		case errors.Is(err, identity.ErrForbidden), errors.Is(err, identity.ErrIneligible):
			Problem(w, 403, "forbidden")
		case errors.Is(err, identity.ErrNotFound):
			Problem(w, 404, "not_found")
		case errors.Is(err, identity.ErrProviderUnavailable):
			Problem(w, 503, "provider_unavailable")
		case errors.Is(err, identity.ErrInvalid):
			Problem(w, 400, "invalid_request")
		case errors.Is(err, identity.ErrPasswordUsernameTaken):
			Problem(w, 409, "username_taken")
		case errors.Is(err, identity.ErrMemberEmailTaken):
			Problem(w, 409, "email_taken")
		case errors.Is(err, identity.ErrConflict):
			Problem(w, 409, "conflict")
		default:
			Problem(w, 500, "internal_error")
		}
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(value)
}
