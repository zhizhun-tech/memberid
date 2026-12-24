package management

import (
	"net/http"

	"github.com/zhizhun-tech/memberid/internal/identity"
)

func registerOIDCSignInPolicies(routes RouteMux, prefix string, service *identity.ManagementService) {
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
			policy, err := service.ApplicationAuthentication(r.Context(), RequestPrincipal(r), collection == "saml-service-providers", r.PathValue("organizationId"), r.PathValue("applicationId"), input)
			RespondV1(w, policy, err)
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
			value, err := service.ApplicationAdmission(r.Context(), RequestPrincipal(r), protocol, r.PathValue("organizationId"), r.PathValue("applicationId"), input)
			RespondV1(w, value, err)
		}
		routes.HandleFunc("GET "+admission, handle)
		routes.HandleFunc("PUT "+admission, handle)
		routes.HandleFunc("GET "+admission+"/members/{memberId}", func(w http.ResponseWriter, r *http.Request) {
			value, err := service.ApplicationAdmissionMatch(r.Context(), RequestPrincipal(r), protocol, r.PathValue("organizationId"), r.PathValue("applicationId"), r.PathValue("memberId"))
			RespondV1(w, value, err)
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
		value, err := service.OIDCGroupVisibility(r.Context(), RequestPrincipal(r), r.PathValue("organizationId"), r.PathValue("clientId"), input)
		RespondV1(w, value, err)
	}
	routes.HandleFunc("GET "+visibility, handleVisibility)
	routes.HandleFunc("PUT "+visibility, handleVisibility)
	defaultPath := prefix + "/organizations/{organizationId}/oidc-sign-in-policy"
	appPath := prefix + "/organizations/{organizationId}/oidc-applications/{clientId}/sign-in-policy"
	emailPath := prefix + "/organizations/{organizationId}/oidc-applications/{clientId}/email-sharing"
	emailSharing := func(w http.ResponseWriter, r *http.Request) {
		var change *identity.EmailSharing
		if r.Method == http.MethodPut {
			change = new(identity.EmailSharing)
			if !DecodeRequest(w, r, change) {
				return
			}
		}
		result, err := service.OIDCEmailSharing(r.Context(), RequestPrincipal(r), r.PathValue("organizationId"), r.PathValue("clientId"), change)
		RespondV1(w, result, err)
	}
	routes.HandleFunc("GET "+emailPath, emailSharing)
	routes.HandleFunc("PUT "+emailPath, emailSharing)
	routes.HandleFunc("GET "+defaultPath, func(w http.ResponseWriter, r *http.Request) {
		allowed, err := service.OIDCSignInDefault(r.Context(), RequestPrincipal(r), r.PathValue("organizationId"))
		RespondV1(w, map[string]bool{"allowEnrolledExternal": allowed}, err)
	})
	routes.HandleFunc("PUT "+defaultPath, func(w http.ResponseWriter, r *http.Request) {
		var input struct {
			Allowed *bool `json:"allowEnrolledExternal"`
		}
		if !DecodeRequest(w, r, &input) {
			return
		}
		if input.Allowed == nil {
			RespondV1(w, nil, identity.ErrInvalid)
			return
		}
		err := service.SetOIDCSignInDefault(r.Context(), RequestPrincipal(r), r.PathValue("organizationId"), *input.Allowed)
		RespondV1(w, input, err)
	})
	routes.HandleFunc("GET "+appPath, func(w http.ResponseWriter, r *http.Request) {
		policy, err := service.OIDCSignInPolicy(r.Context(), RequestPrincipal(r), r.PathValue("organizationId"), r.PathValue("clientId"))
		RespondV1(w, policy, err)
	})
	routes.HandleFunc("PUT "+appPath, func(w http.ResponseWriter, r *http.Request) {
		var input struct {
			Policy string `json:"policy"`
		}
		if !DecodeRequest(w, r, &input) {
			return
		}
		err := service.SetOIDCSignInPolicy(r.Context(), RequestPrincipal(r), r.PathValue("organizationId"), r.PathValue("clientId"), input.Policy)
		RespondV1(w, input, err)
	})
}
