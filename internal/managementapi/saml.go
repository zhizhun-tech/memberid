package managementapi

import (
	"net/http"

	"github.com/zhizhun-tech/memberid/internal/management"
)

func (s *operations) samlUses(prefix string) {
	uses := prefix + "/organizations/{organizationId}/saml-application-uses"
	readUses := func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("serviceProviderId")
		items, err := s.management.SAMLApplicationUses(r.Context(), s.principal(r), r.PathValue("organizationId"), id)
		if id != "" && err == nil {
			Respond(w, items[0], nil)
			return
		}
		Respond(w, map[string]any{"items": items}, err)
	}
	nameID := uses + "/{serviceProviderId}/name-ids/{memberId}"
	s.routes.HandleFunc("GET "+nameID, func(w http.ResponseWriter, r *http.Request) {
		result, err := s.management.InspectSAMLNameID(r.Context(), s.principal(r), r.PathValue("organizationId"), r.PathValue("serviceProviderId"), r.PathValue("memberId"))
		Respond(w, result, err)
	})
	s.routes.HandleFunc("PUT "+nameID, func(w http.ResponseWriter, r *http.Request) {
		if !management.DecodeRequest(w, r, &struct{}{}) {
			return
		}
		result, err := s.management.AllocateSAMLNameID(r.Context(), s.principal(r), r.PathValue("organizationId"), r.PathValue("serviceProviderId"), r.PathValue("memberId"))
		Respond(w, map[string]string{"value": result.Value, "nameIdFormat": result.NameIDFormat}, err)
	})
	s.routes.HandleFunc("GET "+uses, readUses)
	s.routes.HandleFunc("GET "+uses+"/{serviceProviderId}", readUses)
	s.routes.HandleFunc("PUT "+prefix+"/organizations/{organizationId}/saml-service-providers/{serviceProviderId}/enablement", s.sharingHandler("serviceProviderId", s.management.SetSAMLEnablement))
}

func (s *operations) registerSAMLRoutes() {
	s.samlUses("/api")
	const collection = "/api/organizations/{organizationId}/saml-service-providers"
	const item = collection + "/{serviceProviderId}"
	s.routes.HandleFunc("GET "+collection, func(w http.ResponseWriter, r *http.Request) {
		after, limit, ok := management.DecodePageRequest(w, r)
		if !ok {
			return
		}
		value, err := s.management.SAMLServiceProviders(r.Context(), s.principal(r), r.PathValue("organizationId"), after, limit)
		Respond(w, value, err)
	})
	s.routes.HandleFunc("GET "+item, func(w http.ResponseWriter, r *http.Request) {
		value, err := s.management.SAMLServiceProvider(r.Context(), s.principal(r), r.PathValue("organizationId"), r.PathValue("serviceProviderId"))
		Respond(w, value, err)
	})
	configure := func(w http.ResponseWriter, r *http.Request) {
		input, ok := management.DecodeSAMLRegistration(w, r)
		if !ok {
			return
		}
		value, err := s.management.PutSAMLServiceProvider(r.Context(), s.principal(r), input.Registration(r.PathValue("organizationId")))
		Respond(w, value, err)
	}
	s.routes.HandleFunc("POST "+collection, configure)
	s.routes.HandleFunc("PUT "+item, configure)
	s.routes.HandleFunc("POST "+item+"/retire", func(w http.ResponseWriter, r *http.Request) {
		var input struct {
			Revision int64 `json:"revision"`
		}
		if !management.DecodeRequest(w, r, &input) {
			return
		}
		value, err := s.management.RetireSAMLServiceProvider(r.Context(), s.principal(r), r.PathValue("organizationId"), r.PathValue("serviceProviderId"), input.Revision)
		Respond(w, value, err)
	})
}
