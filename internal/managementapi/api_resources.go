package managementapi

import (
	"net/http"

	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/identity"
	"github.com/zhizhun-tech/memberid/internal/management"
)

func (s *operations) registerAPIResourceRoutes(issuer string) {
	const access = "/api/organizations/{organizationId}/api-access/{clientId}/{resourceId}"
	s.routes.HandleFunc("GET "+access, func(w http.ResponseWriter, r *http.Request) {
		review, err := s.management.APIAccess(r.Context(), s.principal(r), r.PathValue("organizationId"), r.PathValue("clientId"), r.PathValue("resourceId"))
		Respond(w, review, err)
	})
	s.routes.HandleFunc("PUT "+access, func(w http.ResponseWriter, r *http.Request) {
		var input identity.APIAccessChange
		if !management.DecodeRequest(w, r, &input) {
			return
		}
		err := s.management.SetAPIAccess(r.Context(), s.principal(r), r.PathValue("organizationId"), r.PathValue("clientId"), r.PathValue("resourceId"), input)
		Respond(w, map[string]bool{"saved": true}, err)
	})
	const collection = "/api/organizations/{organizationId}/api-resources"
	const item = collection + "/{resourceId}"
	const verifiers = item + "/verifiers"
	s.routes.HandleFunc("GET "+verifiers, func(w http.ResponseWriter, r *http.Request) {
		items, err := s.management.APIVerifiers(r.Context(), s.principal(r), r.PathValue("organizationId"), r.PathValue("resourceId"))
		Respond(w, map[string]any{"items": items}, err)
	})
	s.routes.HandleFunc("POST "+verifiers, func(w http.ResponseWriter, r *http.Request) {
		var in identity.APIVerifierChange
		if !management.DecodeRequest(w, r, &in) {
			return
		}
		var secret, hash string
		if in.Operation == "issue" {
			secret = config.RandomSecret()
			hash = config.SecretHash(secret)
		}
		v, err := s.management.SetAPIVerifier(r.Context(), s.principal(r), r.PathValue("organizationId"), r.PathValue("resourceId"), in, hash)
		w.Header().Set("Cache-Control", "no-store")
		Respond(w, struct {
			identity.APIVerifier
			Secret string `json:"secret,omitempty"`
		}{v, secret}, err)
	})
	s.routes.HandleFunc("GET "+collection, func(w http.ResponseWriter, r *http.Request) {
		resources, err := s.management.APIResources(r.Context(), s.principal(r), r.PathValue("organizationId"))
		Respond(w, map[string]any{"items": resources}, err)
	})
	s.routes.HandleFunc("GET "+item, func(w http.ResponseWriter, r *http.Request) {
		resource, err := s.management.APIResource(r.Context(), s.principal(r), r.PathValue("organizationId"), r.PathValue("resourceId"))
		Respond(w, resource, err)
	})
	s.routes.HandleFunc("POST "+collection, func(w http.ResponseWriter, r *http.Request) {
		var input identity.APIResourceInput
		if !management.DecodeRequest(w, r, &input) {
			return
		}
		resource, err := s.management.CreateAPIResource(r.Context(), s.principal(r), r.PathValue("organizationId"), issuer, input)
		Respond(w, resource, err)
	})
	s.routes.HandleFunc("PATCH "+item, func(w http.ResponseWriter, r *http.Request) {
		var input identity.APIResourceChange
		if !management.DecodeRequest(w, r, &input) {
			return
		}
		resource, err := s.management.UpdateAPIResource(r.Context(), s.principal(r), r.PathValue("organizationId"), r.PathValue("resourceId"), input)
		Respond(w, resource, err)
	})
}
