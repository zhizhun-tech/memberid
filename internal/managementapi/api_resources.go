package managementapi

import (
	"net/http"

	"github.com/zhizhun-tech/memberid/internal/identity"
	"github.com/zhizhun-tech/memberid/internal/management"
)

func (s *operations) registerAPIResourceRoutes(issuer string) {
	const collection = "/api/organizations/{organizationId}/api-resources"
	const item = collection + "/{resourceId}"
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
