package managementapi

import (
	"net/http"

	"github.com/zhizhun-tech/memberid/internal/identity"
	"github.com/zhizhun-tech/memberid/internal/management"
)

// RegisterPeopleV1 registers organization and Member operations.
// Only the verifier can supply a principal on this listener.
func RegisterPeopleV1(routes management.RouteMux, service *identity.ManagementService) {
	s := &operations{routes: routes, management: service}
	const organization = "/api/v1/organizations/{organizationId}"
	const member = organization + "/members/{memberId}"
	s.registerGroups("/api/v1")
	s.registerServiceAccounts("/api/v1")
	routes.HandleFunc("GET /api/v1/events", management.WithQuery(s.events, "organizationId", "memberId", "groupId", "action", "before"))
	for _, path := range []string{"/api/v1/authentication-events", organization + "/authentication-events"} {
		routes.HandleFunc("GET "+path, management.WithQuery(s.authenticationEvents, "type", "outcome", "method", "memberId", "clientId", "grantId", "requestId", "interactionId", "from", "to", "after", "limit"))
		routes.HandleFunc("GET "+path+"/{eventId}", management.WithQuery(s.authenticationEvent))
	}
	routes.HandleFunc("PUT "+organization+"/login-slug", management.WithQuery(s.changeOrganizationSlug))
	routes.HandleFunc("PUT "+member+"/administrator", management.WithQuery(s.administrator))
	routes.HandleFunc("PUT "+member+"/login-name", management.WithQuery(s.changeMemberLoginName))
	routes.HandleFunc("POST "+member+"/password", management.WithQuery(s.createMemberPassword))
	routes.HandleFunc("POST "+member+"/sign-ins/revoke", management.WithQuery(s.revokeMemberSignIns))
	routes.HandleFunc("POST "+member+"/password/reset", management.WithQuery(s.resetMemberPassword))
	routes.HandleFunc("GET "+member+"/sign-in-checks", management.WithQuery(s.signInChecks,
		"q", "after", "result", "applicationId", "includeAccess", "resourceAfter"))
	routes.HandleFunc("GET "+member+"/grants", s.memberGrants)
	routes.HandleFunc("GET "+member+"/grants/{grantId}/api-scopes", management.WithQuery(s.grantScopeReview))
}

func (s *operations) signInChecks(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if q.Has("includeAccess") && (len(q["includeAccess"]) != 1 || q.Get("includeAccess") != "true") {
		Respond(w, nil, identity.ErrInvalid)
		return
	}
	v, err := s.management.SignInChecks(r.Context(), management.RequestPrincipal(r), r.PathValue("organizationId"), r.PathValue("memberId"), identity.SignInFilter{
		Query: q.Get("q"), After: q.Get("after"), Result: q.Get("result"), ApplicationID: q.Get("applicationId"),
		IncludeAccess: q.Has("includeAccess"), ResourceAfter: q.Get("resourceAfter"),
	})
	Respond(w, v, err)
}

// A checked grant has a partition for each resource, possibly none.
// Unavailable evidence must never look like an empty set of permissions.
func (s *operations) grantScopeReview(w http.ResponseWriter, r *http.Request) {
	view, err := s.management.MemberGrantScopes(r.Context(), management.RequestPrincipal(r), r.PathValue("organizationId"), r.PathValue("memberId"), r.PathValue("grantId"))
	if err == nil && view.Status != "checked" {
		Respond(w, map[string]string{"status": view.Status}, nil)
		return
	}
	Respond(w, view, err)
}
