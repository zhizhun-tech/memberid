package managementapi

import (
	"errors"
	"net/http"

	"github.com/zhizhun-tech/memberid/internal/dingtalk"
	"github.com/zhizhun-tech/memberid/internal/feishu"
	"github.com/zhizhun-tech/memberid/internal/identity"
	"github.com/zhizhun-tech/memberid/internal/management"
)

func respondDirectory(w http.ResponseWriter, value any, err error) {
	if errors.Is(err, identity.ErrStaleVerification) {
		err = identity.ErrConflict
	}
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
		management.WriteDirectoryProblem(w, status, code, f.Operation, "")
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
	management.WriteDirectoryProblem(w, status, code, string(failure.Operation), failure.LogFailure())
}

func (s *operations) registerDirectoryAccess(prefix string) {
	root := prefix + "/organizations/{organizationId}/"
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
			v, err := s.management.DirectoryAccess(r.Context(), management.RequestPrincipal(r), r.PathValue("organizationId"), r.PathValue("clientId"), r.PathValue("providerId"), change)
			Respond(w, v, err)
		})
	}
}

func (s *operations) registerDirectoryProvisioning(prefix string) {
	root := prefix + "/organizations/{organizationId}/"
	s.providerRoute("POST "+root+"members/{memberId}/directory-bindings", func(w http.ResponseWriter, r *http.Request) {
		var input struct {
			ProviderType string `json:"providerType"`
			ProviderID   string `json:"providerId"`
			Selection    string `json:"selection"`
		}
		if !management.DecodeRequest(w, r, &input) {
			return
		}
		value, err := s.management.BindDirectoryEmployee(r.Context(), management.RequestPrincipal(r), r.PathValue("organizationId"), r.PathValue("memberId"), input.ProviderType, input.ProviderID, input.Selection)
		respondDirectory(w, value, err)
	})
	for _, kind := range []string{"", "dingtalk", "feishu"} {
		path := "directory/"
		if kind != "" {
			path = kind + "-" + path
		}
		s.providerRoute("GET "+root+path+"sources", func(w http.ResponseWriter, r *http.Request) {
			items, err := s.management.DirectorySources(r.Context(), management.RequestPrincipal(r), r.PathValue("organizationId"), kind)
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
		s.providerRoute(base+"search", func(w http.ResponseWriter, r *http.Request) {
			var in struct {
				ProviderID string `json:"providerId"`
				Query      string `json:"query"`
				Offset     int    `json:"offset"`
			}
			if !management.DecodeRequest(w, r, &in) {
				return
			}
			v, err := search(r.Context(), management.RequestPrincipal(r), r.PathValue("organizationId"), in.ProviderID, in.Query, in.Offset)
			respondDirectory(w, v, err)
		})
		s.providerRoute(base+"batch-evidence", func(w http.ResponseWriter, r *http.Request) {
			var in struct {
				ProviderID string `json:"providerId"`
				Selection  string `json:"selection"`
			}
			if !management.DecodeRequest(w, r, &in) {
				return
			}
			token, err := s.management.DirectoryBatchEvidence(r.Context(), management.RequestPrincipal(r), r.PathValue("organizationId"), kind, in.ProviderID, in.Selection)
			respondBatch(w, map[string]string{"evidence": token}, err)
		})
		s.providerRoute(base+"batch-preview", func(w http.ResponseWriter, r *http.Request) {
			var in struct {
				ProviderID string   `json:"providerId"`
				Evidence   []string `json:"evidence"`
			}
			if !management.DecodeRequest(w, r, &in) {
				return
			}
			items, err := s.management.DirectoryBatchPreview(r.Context(), management.RequestPrincipal(r), r.PathValue("organizationId"), kind, in.ProviderID, in.Evidence)
			respondBatch(w, map[string]any{"items": items}, err)
		})
		s.providerRoute(base+"batch-confirm", func(w http.ResponseWriter, r *http.Request) {
			var in struct {
				ProviderID   string `json:"providerId"`
				Selection    string `json:"selection"`
				Confirmation string `json:"confirmation"`
			}
			if !management.DecodeRequest(w, r, &in) {
				return
			}
			result, err := s.management.ConfirmDirectoryRow(r.Context(), management.RequestPrincipal(r), r.PathValue("organizationId"), kind, in.ProviderID, in.Selection, in.Confirmation)
			respondBatch(w, result, err)
		})
		s.providerRoute(base+"preview", func(w http.ResponseWriter, r *http.Request) {
			var in struct {
				ProviderID string `json:"providerId"`
				Selection  string `json:"selection"`
			}
			if !management.DecodeRequest(w, r, &in) {
				return
			}
			preview, err := previewEmployee(r.Context(), management.RequestPrincipal(r), r.PathValue("organizationId"), in.ProviderID, in.Selection)
			respondDirectory(w, preview, err)
		})
		s.providerRoute(base+"provision", func(w http.ResponseWriter, r *http.Request) {
			var in struct {
				ProviderID string `json:"providerId"`
				Selection  string `json:"selection"`
			}
			if !management.DecodeRequest(w, r, &in) {
				return
			}
			result, err := provision(r.Context(), management.RequestPrincipal(r), r.PathValue("organizationId"), in.ProviderID, in.Selection)
			respondDirectory(w, result, err)
		})
	}
}

func respondBatch(w http.ResponseWriter, value any, err error) {
	switch {
	case errors.Is(err, identity.ErrReviewChanged):
		Problem(w, 409, "review_changed")
	case errors.Is(err, identity.ErrIneligible):
		Problem(w, 409, "directory_ineligible")
	default:
		respondDirectory(w, value, err)
	}
}
