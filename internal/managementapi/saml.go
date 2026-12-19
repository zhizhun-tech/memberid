package managementapi

import (
	"net/http"

	"github.com/zhizhun-tech/memberid/internal/management"
)

func (s *operations) samlUses(prefix string) {
	uses := prefix + "/organizations/{organizationId}/saml-application-uses"
	readUses := func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("serviceProviderId")
		items, err := s.management.SAMLApplicationUses(r.Context(), management.RequestPrincipal(r), r.PathValue("organizationId"), id)
		if id != "" && err == nil {
			Respond(w, items[0], nil)
			return
		}
		Respond(w, map[string]any{"items": items}, err)
	}
	nameID := uses + "/{serviceProviderId}/name-ids/{memberId}"
	s.routes.HandleFunc("GET "+nameID, func(w http.ResponseWriter, r *http.Request) {
		result, err := s.management.InspectSAMLNameID(r.Context(), management.RequestPrincipal(r), r.PathValue("organizationId"), r.PathValue("serviceProviderId"), r.PathValue("memberId"))
		Respond(w, result, err)
	})
	s.routes.HandleFunc("PUT "+nameID, func(w http.ResponseWriter, r *http.Request) {
		if !management.DecodeRequest(w, r, &struct{}{}) {
			return
		}
		result, err := s.management.AllocateSAMLNameID(r.Context(), management.RequestPrincipal(r), r.PathValue("organizationId"), r.PathValue("serviceProviderId"), r.PathValue("memberId"))
		Respond(w, map[string]string{"value": result.Value, "nameIdFormat": result.NameIDFormat}, err)
	})
	s.routes.HandleFunc("GET "+uses, readUses)
	s.routes.HandleFunc("GET "+uses+"/{serviceProviderId}", readUses)
	s.routes.HandleFunc("PUT "+prefix+"/organizations/{organizationId}/saml-service-providers/{serviceProviderId}/enablement", s.sharingHandler("serviceProviderId", s.management.SetSAMLEnablement))
}
