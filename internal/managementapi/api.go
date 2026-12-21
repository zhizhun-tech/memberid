// Package managementapi registers management operations on the bearer listener.
package managementapi

import (
	"context"
	"net/http"
	"net/url"
	"strconv"

	"github.com/zhizhun-tech/memberid/internal/identity"
	"github.com/zhizhun-tech/memberid/internal/management"
)

type operations struct {
	routes     management.RouteMux
	management *identity.ManagementService
}

func (s *operations) applicationIdentities(prefix string) {
	s.routes.HandleFunc("GET "+prefix+"/organizations/{organizationId}/application-identities/{clientId}", func(w http.ResponseWriter, r *http.Request) {
		result, err := s.management.ApplicationIdentity(r.Context(), management.RequestPrincipal(r), r.PathValue("organizationId"), r.PathValue("clientId"))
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
		result, err := set(r.Context(), management.RequestPrincipal(r), r.PathValue("organizationId"), r.PathValue("clientId"), *input.Enabled)
		Respond(w, result, err)
	})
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
	err := s.management.ChangeOrganizationSlug(r.Context(), management.RequestPrincipal(r), r.PathValue("organizationId"), *input.Expected, input.Slug)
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
	e := s.management.SetAdministrator(r.Context(), management.RequestPrincipal(r), r.PathValue("organizationId"), r.PathValue("memberId"), *v.Enabled)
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
func (s *operations) revokeMemberSignIns(w http.ResponseWriter, r *http.Request) {
	var body struct{}
	if !management.DecodeRequest(w, r, &body) {
		return
	}
	org, member := r.PathValue("organizationId"), r.PathValue("memberId")
	err := s.management.RevokeMemberSignIns(r.Context(), management.RequestPrincipal(r), org, member)
	Respond(w, map[string]string{"organizationId": org, "memberId": member}, err)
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
	principal := management.RequestPrincipal(r)
	err := s.management.ChangeMemberLoginName(r.Context(), principal, r.PathValue("organizationId"), r.PathValue("memberId"), *input.ExpectedUsername, input.Username)
	Respond(w, map[string]string{"username": identity.CanonicalLoginName(input.Username)}, err)
}
func (s *operations) generateMemberPassword(w http.ResponseWriter, r *http.Request, username *string) {
	value, err := s.management.GenerateMemberPassword(r.Context(), management.RequestPrincipal(r), r.PathValue("organizationId"), r.PathValue("memberId"), username)
	Respond(w, value, err)
}
func (s *operations) events(w http.ResponseWriter, r *http.Request) {
	principal := management.RequestPrincipal(r)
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

func Problem(w http.ResponseWriter, status int, code string) {
	management.WriteProblem(w, status, code)
}
func Respond(w http.ResponseWriter, value any, err error) {
	management.RespondV1(w, value, err)
}
