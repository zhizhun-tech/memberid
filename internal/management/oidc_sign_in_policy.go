package management

import (
	"net/http"

	"github.com/zhizhun-tech/memberid/internal/identity"
)

// RegisterOIDCSignInPolicies serves the same policy contract on the console and
// installation management listeners, using each listener's authenticated principal.
func RegisterOIDCSignInPolicies(routes *http.ServeMux, prefix string, service *identity.ManagementService, principal func(*http.Request) identity.Principal, result func(http.ResponseWriter, any, error)) {
	for _, collection := range []string{"oidc-applications", "saml-service-providers"} {
		path := prefix + "/organizations/{organizationId}/" + collection + "/{applicationId}/authentication-policy"
		handle := func(w http.ResponseWriter, r *http.Request) {
			var input *identity.AuthenticationPolicy
			if r.Method == http.MethodPut {
				var body struct {
					Methods             []string `json:"methods"`
					DingTalkProviderIDs []string `json:"dingTalkProviderIds"`
					FeishuProviderIDs   []string `json:"feishuProviderIds"`
					PublisherMethods    []string `json:"publisherMethods"`
				}
				if !DecodeRequest(w, r, &body) {
					return
				}
				input = &identity.AuthenticationPolicy{Methods: body.Methods, DingTalkProviderIDs: body.DingTalkProviderIDs, FeishuProviderIDs: body.FeishuProviderIDs, PublisherMethods: body.PublisherMethods}
			}
			policy, err := service.ApplicationAuthentication(r.Context(), principal(r), collection == "saml-service-providers", r.PathValue("organizationId"), r.PathValue("applicationId"), input)
			result(w, policy, err)
		}
		routes.HandleFunc("GET "+path, handle)
		routes.HandleFunc("PUT "+path, handle)
		protocol := "oidc"
		if collection == "saml-service-providers" {
			protocol = "saml"
		}
		admission := prefix + "/organizations/{organizationId}/" + collection + "/{applicationId}/member-admission"
		handle = func(w http.ResponseWriter, r *http.Request) {
			var input *identity.AdmissionChange
			if r.Method == http.MethodPut {
				input = new(identity.AdmissionChange)
				if !DecodeRequest(w, r, input) {
					return
				}
			}
			value, err := service.ApplicationAdmission(r.Context(), principal(r), protocol, r.PathValue("organizationId"), r.PathValue("applicationId"), input)
			result(w, value, err)
		}
		routes.HandleFunc("GET "+admission, handle)
		routes.HandleFunc("PUT "+admission, handle)
		routes.HandleFunc("GET "+admission+"/members/{memberId}", func(w http.ResponseWriter, r *http.Request) {
			value, err := service.ApplicationAdmissionMatch(r.Context(), principal(r), protocol, r.PathValue("organizationId"), r.PathValue("applicationId"), r.PathValue("memberId"))
			result(w, value, err)
		})
	}
	visibility := prefix + "/organizations/{organizationId}/oidc-applications/{clientId}/group-visibility"
	handleVisibility := func(w http.ResponseWriter, r *http.Request) {
		var input *identity.GroupVisibilityChange
		if r.Method == http.MethodPut {
			input = new(identity.GroupVisibilityChange)
			if !DecodeRequest(w, r, input) {
				return
			}
		}
		value, err := service.OIDCGroupVisibility(r.Context(), principal(r), r.PathValue("organizationId"), r.PathValue("clientId"), input)
		result(w, value, err)
	}
	routes.HandleFunc("GET "+visibility, handleVisibility)
	routes.HandleFunc("PUT "+visibility, handleVisibility)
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
