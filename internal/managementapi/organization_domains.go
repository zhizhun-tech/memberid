package managementapi

import (
	"net/http"

	"github.com/zhizhun-tech/memberid/internal/identity"
	"github.com/zhizhun-tech/memberid/internal/management"
)

func (s *operations) registerDomainRoutes() {
	for _, kind := range []string{"oidc-applications", "saml-service-providers"} {
		path := "/api/v1/organizations/{organizationId}/" + kind + "/{applicationId}/publisher-domain"
		handle := func(w http.ResponseWriter, r *http.Request) {
			var change *identity.PublisherDomainChange
			if r.Method == http.MethodPut {
				change = new(identity.PublisherDomainChange)
				if !management.DecodeRequest(w, r, change) {
					return
				}
			}
			domain, err := s.management.PublisherDomain(r.Context(), management.RequestPrincipal(r), kind == "saml-service-providers", r.PathValue("organizationId"), r.PathValue("applicationId"), change)
			Respond(w, domain, err)
		}
		s.routes.HandleFunc("GET "+path, handle)
		s.routes.HandleFunc("PUT "+path, handle)
	}
	const collection = "/api/v1/organizations/{organizationId}/domains"
	review := func(w http.ResponseWriter, r *http.Request) {
		var input *identity.DomainDecision
		if r.Method == http.MethodPost {
			input = new(identity.DomainDecision)
			if !management.DecodeRequest(w, r, input) {
				return
			}
		}
		result, err := s.management.ReviewDomain(r.Context(), management.RequestPrincipal(r), r.PathValue("organizationId"), r.PathValue("domainId"), input)
		Respond(w, result, err)
	}
	s.routes.HandleFunc("GET "+collection+"/{domainId}/review", review)
	s.routes.HandleFunc("POST "+collection+"/{domainId}/review", review)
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
