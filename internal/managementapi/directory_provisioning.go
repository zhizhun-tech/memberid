package managementapi

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/zhizhun-tech/memberid/internal/dingtalk"
	"github.com/zhizhun-tech/memberid/internal/management"
)

func respondDirectory(w http.ResponseWriter, value any, err error) {
	failure, ok := errors.AsType[*dingtalk.DirectoryError](err)
	if !ok {
		Respond(w, value, err)
		return
	}
	status, code := http.StatusServiceUnavailable, "provider_unavailable"
	switch {
	case errors.Is(failure, dingtalk.ErrDirectoryPermission):
		status, code = http.StatusForbidden, "directory_permission_denied"
	case errors.Is(failure, dingtalk.ErrRateLimited):
		status, code = http.StatusTooManyRequests, "provider_rate_limited"
	case errors.Is(failure, dingtalk.ErrAuthorizationDenied):
		status, code = http.StatusForbidden, "provider_authorization_revoked"
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"error":            code,
		"operation":        string(failure.Operation),
		"requestReference": failure.LogFailure(),
	})
}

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
		respondDirectory(w, v, err)
	})
	s.routes.HandleFunc(base+"preview", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			ProviderID string `json:"providerId"`
			Selection  string `json:"selection"`
		}
		if !management.DecodeRequest(w, r, &in) {
			return
		}
		preview, err := s.management.PreviewDingTalkEmployee(r.Context(), s.principal(r), r.PathValue("organizationId"), in.ProviderID, in.Selection)
		respondDirectory(w, preview, err)
	})
	s.routes.HandleFunc(base+"provision", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			ProviderID string `json:"providerId"`
			Selection  string `json:"selection"`
		}
		if !management.DecodeRequest(w, r, &in) {
			return
		}
		result, err := s.management.ProvisionDingTalkEmployee(r.Context(), s.principal(r), r.PathValue("organizationId"), in.ProviderID, in.Selection)
		respondDirectory(w, result, err)
	})
}
