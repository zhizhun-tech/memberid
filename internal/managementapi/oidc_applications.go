package managementapi

import (
	"context"
	"net/http"

	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/identity"
	"github.com/zhizhun-tech/memberid/internal/management"
)

type oidcApplicationResult struct {
	Application  identity.OIDCApplication `json:"application"`
	ClientSecret string                   `json:"clientSecret,omitempty"`
}

func (s *operations) registerOIDCApplicationRoutes(installation *config.Loaded) {
	management.RegisterOIDCSignInPolicies(s.routes, "/api", s.management, s.principal, Respond)
	s.oidcRegistrations("/api", installation)
	const scopedCollection = "/api/organizations/{organizationId}/oidc-applications"
	s.routes.HandleFunc("PUT "+scopedCollection+"/{clientId}/audience", func(w http.ResponseWriter, r *http.Request) {
		var input management.OIDCAudienceInput
		if !management.DecodeRequest(w, r, &input) {
			return
		}
		value, err := s.management.SetOIDCAudience(r.Context(), s.principal(r), r.PathValue("organizationId"), r.PathValue("clientId"), input.Audience, input.ExpectedRevision)
		Respond(w, oidcApplicationResult{Application: value}, err)
	})
	s.routes.HandleFunc("PUT "+scopedCollection+"/{clientId}/enablement", s.sharingHandler("clientId", s.management.SetOIDCEnablement))
}

func (s *operations) oidcRegistrations(prefix string, installation *config.Loaded) {
	// Required lists in the canonical contract are arrays, including when
	// an existing registration predates the account return setting.
	project := func(app identity.OIDCApplication) identity.OIDCApplication {
		if prefix == "/api/v1" && app.AccountReturnURIs == nil {
			app.AccountReturnURIs = []string{}
		}
		return app
	}
	destinations := prefix + "/oidc-private-logout-destinations"
	s.routes.HandleFunc("GET "+destinations, func(w http.ResponseWriter, r *http.Request) {
		items, err := s.management.LogoutDestinations(r.Context(), s.principal(r))
		Respond(w, map[string]any{"items": items}, err)
	})
	saveDestination := func(w http.ResponseWriter, r *http.Request) {
		var in identity.LogoutDestinationChange
		if !management.DecodeRequest(w, r, &in) {
			return
		}
		v, err := s.management.SaveLogoutDestination(r.Context(), s.principal(r), r.PathValue("id"), in)
		Respond(w, v, err)
	}
	s.routes.HandleFunc("POST "+destinations, saveDestination)
	s.routes.HandleFunc("PUT "+destinations+"/{id}", saveDestination)
	s.routes.HandleFunc("DELETE "+destinations+"/{id}", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			ExpectedRevision int64 `json:"expectedRevision"`
		}
		if !management.DecodeRequest(w, r, &in) {
			return
		}
		err := s.management.RemoveLogoutDestination(r.Context(), s.principal(r), r.PathValue("id"), in.ExpectedRevision)
		Respond(w, map[string]bool{"deleted": err == nil}, err)
	})
	collection := prefix + "/oidc-applications"
	scopedCollection := prefix + "/organizations/{organizationId}/oidc-applications"
	list := func(w http.ResponseWriter, r *http.Request) {
		value, err := s.management.OIDCApplications(r.Context(), s.principal(r), r.PathValue("organizationId"))
		for i, app := range value.Items {
			value.Items[i] = project(app)
		}
		Respond(w, struct {
			identity.OIDCApplicationDirectory
			Issuer string `json:"issuer"`
			identity.OIDCURLPolicy
		}{value, installation.Issuer, installation.OIDCURLPolicy()}, err)
	}
	create := func(w http.ResponseWriter, r *http.Request) {
		var input struct {
			BackchannelLogoutURI             string   `json:"backchannelLogoutUri"`
			BackchannelLogoutSessionRequired bool     `json:"backchannelLogoutSessionRequired"`
			GrantIdleMinutes                 int      `json:"grantIdleMinutes"`
			GrantMaxAgeMinutes               int      `json:"grantMaxAgeMinutes"`
			ClientCredentials                bool     `json:"clientCredentials"`
			DisplayName                      string   `json:"displayName"`
			Audience                         string   `json:"audience"`
			RedirectURIs                     []string `json:"redirectUris"`
			PostLogoutRedirectURIs           []string `json:"postLogoutRedirectUris"`
			AccountReturnURIs                []string `json:"accountReturnUris"`
			EvidenceScope                    string   `json:"evidenceScope"`
			EvidenceAudience                 string   `json:"evidenceAudience"`
			Preauthorized                    bool     `json:"preauthorized"`
			Refresh                          bool     `json:"refresh"`
			SessionRefresh                   bool     `json:"sessionRefresh"`
		}
		if !management.DecodeRequest(w, r, &input) {
			return
		}
		secret := config.RandomSecret()
		value, err := s.management.CreateOIDCApplication(r.Context(), s.principal(r), r.PathValue("organizationId"),
			identity.OIDCApplication{
				OIDCGrantLimits:   identity.OIDCGrantLimits{GrantIdleMinutes: input.GrantIdleMinutes, GrantMaxAgeMinutes: input.GrantMaxAgeMinutes},
				ClientCredentials: input.ClientCredentials, DisplayName: input.DisplayName, Audience: input.Audience,
				RedirectURIs: input.RedirectURIs, PostLogoutRedirectURIs: input.PostLogoutRedirectURIs,
				BackchannelLogoutURI: input.BackchannelLogoutURI, BackchannelLogoutSessionRequired: input.BackchannelLogoutSessionRequired,
				Refresh: input.Refresh, SessionRefresh: input.SessionRefresh,
				AccountReturnURIs: input.AccountReturnURIs, Preauthorized: input.Preauthorized,
				EvidenceScope: input.EvidenceScope, EvidenceAudience: input.EvidenceAudience,
			}, config.SecretHash(secret), installation.OIDCURLPolicy())
		Respond(w, oidcApplicationResult{project(value), secret}, err)
	}
	update := func(w http.ResponseWriter, r *http.Request) {
		var input identity.OIDCApplicationChange
		if !management.DecodeRequest(w, r, &input) {
			return
		}
		value, err := s.management.UpdateOIDCApplication(r.Context(), s.principal(r),
			r.PathValue("organizationId"), r.PathValue("clientId"), input, installation.OIDCURLPolicy())
		Respond(w, oidcApplicationResult{Application: project(value)}, err)
	}
	rotate := func(w http.ResponseWriter, r *http.Request) {
		var input struct {
			ExpectedRevision int64 `json:"expectedRevision"`
		}
		if !management.DecodeRequest(w, r, &input) {
			return
		}
		secret := config.RandomSecret()
		value, err := s.management.RotateOIDCApplicationSecret(r.Context(), s.principal(r),
			r.PathValue("organizationId"), r.PathValue("clientId"), input.ExpectedRevision, config.SecretHash(secret))
		Respond(w, oidcApplicationResult{project(value), secret}, err)
	}
	uses := prefix + "/organizations/{organizationId}/oidc-application-uses"
	readUses := func(w http.ResponseWriter, r *http.Request) {
		items, err := s.management.OIDCApplicationUses(r.Context(), s.principal(r), r.PathValue("organizationId"), r.PathValue("clientId"))
		if r.PathValue("clientId") != "" && err == nil {
			Respond(w, items[0], nil)
			return
		}
		Respond(w, map[string]any{"items": items}, err)
	}
	s.routes.HandleFunc("GET "+uses, readUses)
	s.routes.HandleFunc("GET "+uses+"/{clientId}", readUses)
	for _, path := range []string{collection, scopedCollection} {
		item := path + "/{clientId}"
		s.routes.HandleFunc("GET "+path, list)
		s.routes.HandleFunc("POST "+path, create)
		s.routes.HandleFunc("PATCH "+item, update)
		s.routes.HandleFunc("POST "+item+"/rotate-secret", rotate)
	}
}

func (s *operations) sharingHandler(param string, set func(context.Context, identity.Principal, string, string, bool) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var input struct {
			Enabled *bool `json:"enabled"`
		}
		if !management.DecodeRequest(w, r, &input) {
			return
		}
		if input.Enabled == nil {
			Respond(w, nil, identity.ErrInvalid)
			return
		}
		err := set(r.Context(), s.principal(r), r.PathValue("organizationId"), r.PathValue(param), *input.Enabled)
		Respond(w, map[string]bool{"enabled": *input.Enabled}, err)
	}
}
