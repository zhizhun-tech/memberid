package managementapi

import (
	"net/http"

	"github.com/zhizhun-tech/memberid/internal/identity"
	"github.com/zhizhun-tech/memberid/internal/management"
)

func (s *operations) registerServiceAccounts(prefix string) {
	collection := prefix + "/organizations/{organizationId}/service-accounts"
	item := collection + "/{serviceAccountId}"
	s.routes.HandleFunc("GET "+collection, func(w http.ResponseWriter, r *http.Request) {
		q := groupQuery(w, r, false)
		if q == nil {
			return
		}
		result, err := s.management.ServiceAccounts(r.Context(), management.RequestPrincipal(r), r.PathValue("organizationId"), q.Get("after"), 50)
		Respond(w, result, err)
	})
	s.routes.HandleFunc("GET "+item, func(w http.ResponseWriter, r *http.Request) {
		result, err := s.management.ServiceAccount(r.Context(), management.RequestPrincipal(r), r.PathValue("organizationId"), r.PathValue("serviceAccountId"))
		Respond(w, result, err)
	})
	s.routes.HandleFunc("POST "+collection, func(w http.ResponseWriter, r *http.Request) {
		var input struct {
			DisplayName string `json:"displayName"`
			CreationKey string `json:"creationKey"`
		}
		if !management.DecodeRequest(w, r, &input) {
			return
		}
		result, err := s.management.CreateServiceAccount(r.Context(), management.RequestPrincipal(r), r.PathValue("organizationId"), input.DisplayName, input.CreationKey)
		Respond(w, result, err)
	})
	s.routes.HandleFunc("PATCH "+item, func(w http.ResponseWriter, r *http.Request) {
		var input identity.ServiceAccountChange
		if !management.DecodeRequest(w, r, &input) {
			return
		}
		result, err := s.management.UpdateServiceAccount(r.Context(), management.RequestPrincipal(r), r.PathValue("organizationId"), r.PathValue("serviceAccountId"), input)
		Respond(w, result, err)
	})
}
