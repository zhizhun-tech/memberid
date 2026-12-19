package management

import (
	"net/http"

	"github.com/zhizhun-tech/memberid/internal/identity"
)

func (h *Handler) samlRoutes(prefix string) {
	project := func(sp identity.SAMLServiceProvider) identity.SAMLServiceProvider {
		if prefix == "/api/v1" {
			if sp.SigningCertificates == nil {
				sp.SigningCertificates = []string{}
			}
			if sp.Attributes == nil {
				sp.Attributes = []string{}
			}
		}
		return sp
	}
	collection := prefix + "/organizations/{organizationId}/saml-service-providers"
	item := collection + "/{serviceProviderId}"
	h.routes.HandleFunc("GET "+collection, func(w http.ResponseWriter, r *http.Request) {
		after, limit, ok := pageRequest(w, r)
		if !ok {
			return
		}
		value, err := h.service.SAMLServiceProviders(r.Context(), RequestPrincipal(r), r.PathValue("organizationId"), after, limit)
		for i, sp := range value.Items {
			value.Items[i] = project(sp)
		}
		respond(w, http.StatusOK, value, err)
	})
	h.routes.HandleFunc("GET "+item, func(w http.ResponseWriter, r *http.Request) {
		value, err := h.service.SAMLServiceProvider(r.Context(), RequestPrincipal(r), r.PathValue("organizationId"), r.PathValue("serviceProviderId"))
		respond(w, http.StatusOK, project(value), err)
	})
	configure := func(w http.ResponseWriter, r *http.Request) {
		input, ok := DecodeSAMLRegistration(w, r)
		if !ok {
			return
		}
		value, err := h.service.PutSAMLServiceProvider(r.Context(), RequestPrincipal(r), input.Registration(r.PathValue("organizationId")))
		status := http.StatusOK
		if r.Method == http.MethodPost {
			status = http.StatusCreated
		}
		respond(w, status, project(value), err)
	}
	h.routes.HandleFunc("POST "+collection, configure)
	h.routes.HandleFunc("PUT "+item, configure)
	h.routes.HandleFunc("POST "+item+"/retire", func(w http.ResponseWriter, r *http.Request) {
		var input struct {
			Revision int64 `json:"revision"`
		}
		if !decode(w, r, &input) {
			return
		}
		value, err := h.service.RetireSAMLServiceProvider(r.Context(), RequestPrincipal(r), r.PathValue("organizationId"), r.PathValue("serviceProviderId"), input.Revision)
		respond(w, http.StatusOK, project(value), err)
	})
}

// DecodeSAMLRegistration shares the exact request shape between the private
// integration API and console. Callers provide their own authenticated principal.
func DecodeSAMLRegistration(w http.ResponseWriter, r *http.Request) (identity.SAMLServiceProviderInput, bool) {
	var input identity.SAMLServiceProviderInput
	if !decode(w, r, &input) {
		return input, false
	}
	if r.Method == http.MethodPost && input.Revision != 0 || r.Method == http.MethodPut && (input.ID != r.PathValue("serviceProviderId") || input.Revision <= 0) {
		problem(w, http.StatusBadRequest, "invalid_request")
		return input, false
	}
	return input, true
}

// DecodePageRequest provides the same bounded, duplicate-free cursor contract
// to console directories that share a private management collection.
func DecodePageRequest(w http.ResponseWriter, r *http.Request) (string, int, bool) {
	return pageRequest(w, r)
}
