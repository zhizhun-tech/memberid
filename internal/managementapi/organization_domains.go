package managementapi

import (
	"net/http"

	"github.com/zhizhun-tech/memberid/internal/management"
)

func (s *operations) registerDomainRoutes() {
	const collection = "/api/v1/organizations/{organizationId}/domains"
	s.routes.HandleFunc("GET "+collection, func(w http.ResponseWriter, r *http.Request) {
		domains, err := s.management.Domains(r.Context(), management.RequestPrincipal(r), r.PathValue("organizationId"))
		Respond(w, map[string]any{"items": domains}, err)
	})
	s.routes.HandleFunc("POST "+collection, func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Name string `json:"name"`
		}
		if !management.DecodeRequest(w, r, &body) {
			return
		}
		domain, err := s.management.StartDomain(r.Context(), management.RequestPrincipal(r), r.PathValue("organizationId"), body.Name)
		Respond(w, domain, err)
	})
	s.routes.HandleFunc("POST "+collection+"/{domainId}", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Operation string `json:"operation"`
		}
		if !management.DecodeRequest(w, r, &body) {
			return
		}
		result, err := s.management.ChangeDomain(r.Context(), management.RequestPrincipal(r), r.PathValue("organizationId"), r.PathValue("domainId"), body.Operation)
		Respond(w, result, err)
	})
}
