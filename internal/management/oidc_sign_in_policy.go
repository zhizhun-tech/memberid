package management

import (
	"net/http"

	"github.com/zhizhun-tech/memberid/internal/identity"
)

// RegisterOIDCSignInPolicies serves the same policy contract on the console and
// installation management listeners, using each listener's authenticated principal.
func RegisterOIDCSignInPolicies(routes *http.ServeMux, prefix string, service *identity.ManagementService, principal func(*http.Request) identity.Principal, result func(http.ResponseWriter, any, error)) {
	defaultPath := prefix + "/organizations/{organizationId}/oidc-sign-in-policy"
	appPath := prefix + "/organizations/{organizationId}/oidc-applications/{clientId}/sign-in-policy"
	routes.HandleFunc("GET "+defaultPath, func(w http.ResponseWriter, r *http.Request) {
		allowed, err := service.OIDCSignInDefault(r.Context(), principal(r), r.PathValue("organizationId"))
		result(w, map[string]bool{"allowEnrolledExternal": allowed}, err)
	})
	routes.HandleFunc("PUT "+defaultPath, func(w http.ResponseWriter, r *http.Request) {
		var input struct {
			Allowed *bool `json:"allowEnrolledExternal"`
		}
		if !DecodeRequest(w, r, &input) {
			return
		}
		if input.Allowed == nil {
			result(w, nil, identity.ErrInvalid)
			return
		}
		err := service.SetOIDCSignInDefault(r.Context(), principal(r), r.PathValue("organizationId"), *input.Allowed)
		result(w, input, err)
	})
	routes.HandleFunc("GET "+appPath, func(w http.ResponseWriter, r *http.Request) {
		policy, err := service.OIDCSignInPolicy(r.Context(), principal(r), r.PathValue("organizationId"), r.PathValue("clientId"))
		result(w, policy, err)
	})
	routes.HandleFunc("PUT "+appPath, func(w http.ResponseWriter, r *http.Request) {
		var input struct {
			Policy string `json:"policy"`
		}
		if !DecodeRequest(w, r, &input) {
			return
		}
		err := service.SetOIDCSignInPolicy(r.Context(), principal(r), r.PathValue("organizationId"), r.PathValue("clientId"), input.Policy)
		result(w, input, err)
	})
}
