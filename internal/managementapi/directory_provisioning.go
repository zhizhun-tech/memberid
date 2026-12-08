package managementapi

import (
	"github.com/zhizhun-tech/memberid/internal/management"
	"net/http"
)

func (s *operations) registerDirectoryProvisioning() {
	s.routes.HandleFunc("GET /api/organizations/{organizationId}/dingtalk-directory/sources", func(w http.ResponseWriter, r *http.Request) {
		items, err := s.management.DingTalkDirectorySources(r.Context(), s.principal(r), r.PathValue("organizationId"))
		Respond(w, map[string]any{"items": items}, err)
	})
	const base = "POST /api/organizations/{organizationId}/dingtalk-directory/"
	s.routes.HandleFunc(base+"search", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			ProviderID string `json:"providerId"`
			Query      string `json:"query"`
			Offset     int    `json:"offset"`
		}
		if !management.DecodeRequest(w, r, &in) {
			return
		}
		v, err := s.management.SearchDingTalkEmployees(r.Context(), s.principal(r), r.PathValue("organizationId"), in.ProviderID, in.Query, in.Offset)
		Respond(w, v, err)
	})
	s.routes.HandleFunc(base+"provision", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			ProviderID string `json:"providerId"`
			Selection  string `json:"selection"`
		}
		if !management.DecodeRequest(w, r, &in) {
			return
		}
		id, err := s.management.ProvisionDingTalkEmployee(r.Context(), s.principal(r), r.PathValue("organizationId"), in.ProviderID, in.Selection)
		Respond(w, map[string]string{"memberId": id}, err)
	})
}
