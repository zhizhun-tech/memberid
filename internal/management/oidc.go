package management

import (
	"net/http"

	"github.com/zhizhun-tech/memberid/internal/identity"
)

type OIDCAudienceInput struct {
	Audience         string `json:"audience"`
	ExpectedRevision int64  `json:"expectedRevision"`
}

type oidcAudience struct {
	ClientID            string `json:"clientId"`
	OwnerOrganizationID string `json:"ownerOrganizationId"`
	Audience            string `json:"audience"`
	Revision            int64  `json:"revision"`
}

func (h *Handler) oidcRoutes() {
	const applications = "/v1/organizations/{organizationId}/oidc-applications/{clientId}"
	service := identity.NewManagementService(h.store, nil, nil, 0)
	principal := identity.InstallationManagerPrincipal()
	RegisterOIDCSignInPolicies(h.routes, "/v1", service, func(*http.Request) identity.Principal { return principal }, func(w http.ResponseWriter, v any, err error) { respond(w, http.StatusOK, v, err) })
	h.routes.HandleFunc("GET "+applications+"/audience", func(w http.ResponseWriter, r *http.Request) {
		reg, err := h.store.OIDCClient(r.Context(), r.PathValue("clientId"))
		app := reg.Application()
		if err == nil && (app.OwnerOrganizationID != r.PathValue("organizationId") || app.Audience == "") {
			err = identity.ErrNotFound
		}
		respond(w, 200, oidcAudience{app.ClientID, app.OwnerOrganizationID, app.Audience, app.Revision}, err)
	})
	h.routes.HandleFunc("PUT "+applications+"/audience", func(w http.ResponseWriter, r *http.Request) {
		var input OIDCAudienceInput
		if !DecodeRequest(w, r, &input) {
			return
		}
		app, err := service.SetOIDCAudience(r.Context(), principal, r.PathValue("organizationId"), r.PathValue("clientId"), input.Audience, input.ExpectedRevision)
		respond(w, 200, oidcAudience{app.ClientID, app.OwnerOrganizationID, app.Audience, app.Revision}, err)
	})
	h.routes.HandleFunc("PUT "+applications+"/status", func(w http.ResponseWriter, r *http.Request) {
		var input struct {
			Enabled          *bool `json:"enabled"`
			ExpectedRevision int64 `json:"expectedRevision"`
		}
		if !DecodeRequest(w, r, &input) {
			return
		}
		if input.Enabled == nil {
			problem(w, 400, "invalid_request")
			return
		}
		app, err := service.UpdateOIDCApplication(r.Context(), principal, r.PathValue("organizationId"), r.PathValue("clientId"), identity.OIDCApplicationChange{Enabled: input.Enabled, ExpectedRevision: input.ExpectedRevision}, false)
		respond(w, 200, map[string]any{"enabled": app.Enabled, "revision": app.Revision}, err)
	})
	h.routes.HandleFunc("PUT "+applications+"/enablement", func(w http.ResponseWriter, r *http.Request) {
		var input struct {
			Enabled *bool `json:"enabled"`
		}
		if !DecodeRequest(w, r, &input) {
			return
		}
		if input.Enabled == nil {
			problem(w, 400, "invalid_request")
			return
		}
		err := service.SetOIDCEnablement(r.Context(), principal, r.PathValue("organizationId"), r.PathValue("clientId"), *input.Enabled)
		respond(w, 200, map[string]bool{"enabled": *input.Enabled}, err)
	})
}
