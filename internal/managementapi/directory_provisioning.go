package managementapi

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/zhizhun-tech/memberid/internal/dingtalk"
	"github.com/zhizhun-tech/memberid/internal/feishu"
	"github.com/zhizhun-tech/memberid/internal/management"
)

func respondDirectory(w http.ResponseWriter, value any, err error) {
	if f, ok := errors.AsType[*feishu.DirectoryError](err); ok {
		status, code := 503, "provider_unavailable"
		switch {
		case errors.Is(f, feishu.ErrRateLimited):
			status, code = 429, "provider_rate_limited"
		case errors.Is(f, feishu.ErrPermissionDenied):
			status, code = 403, "directory_permission_denied"
		case errors.Is(f, feishu.ErrMembershipUnknown):
			status, code = 409, "directory_identity_unverified"
		case errors.Is(f, feishu.ErrAuthorizationDenied):
			status, code = 403, "provider_authorization_denied"
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": code, "operation": f.Operation})
		return
	}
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
	const root = "/api/organizations/{organizationId}/"
	for _, method := range []string{"GET", "PUT"} {
		s.routes.HandleFunc(method+" "+root+"application-identities/{clientId}/directory-access/{providerId}", func(w http.ResponseWriter, r *http.Request) {
			var in struct {
				Access string `json:"access"`
			}
			var change *string
			if method == "PUT" {
				if !management.DecodeRequest(w, r, &in) {
					return
				}
				change = &in.Access
			}
			v, err := s.management.DirectoryAccess(r.Context(), s.principal(r), r.PathValue("organizationId"), r.PathValue("clientId"), r.PathValue("providerId"), change)
			Respond(w, v, err)
		})
	}
	for _, kind := range []string{"", "dingtalk", "feishu"} {
		path := "directory/"
		if kind != "" {
			path = kind + "-" + path
		}
		s.routes.HandleFunc("GET "+root+path+"sources", func(w http.ResponseWriter, r *http.Request) {
			items, err := s.management.DirectorySources(r.Context(), s.principal(r), r.PathValue("organizationId"), kind)
			Respond(w, map[string]any{"items": items}, err)
		})
		if kind == "" {
			continue
		}
		search, previewEmployee, provision := s.management.SearchDingTalkEmployees, s.management.PreviewDingTalkEmployee, s.management.ProvisionDingTalkEmployee
		if kind == "feishu" {
			search, previewEmployee, provision = s.management.SearchFeishuEmployees, s.management.PreviewFeishuEmployee, s.management.ProvisionFeishuEmployee
		}
		base := "POST " + root + path
		s.routes.HandleFunc(base+"search", func(w http.ResponseWriter, r *http.Request) {
			var in struct {
				ProviderID string `json:"providerId"`
				Query      string `json:"query"`
				Offset     int    `json:"offset"`
			}
			if !management.DecodeRequest(w, r, &in) {
				return
			}
			v, err := search(r.Context(), s.principal(r), r.PathValue("organizationId"), in.ProviderID, in.Query, in.Offset)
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
			preview, err := previewEmployee(r.Context(), s.principal(r), r.PathValue("organizationId"), in.ProviderID, in.Selection)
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
			result, err := provision(r.Context(), s.principal(r), r.PathValue("organizationId"), in.ProviderID, in.Selection)
			respondDirectory(w, result, err)
		})
	}
}
