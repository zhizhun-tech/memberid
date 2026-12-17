package managementapi

import (
	"net/http"

	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/identity"
	"github.com/zhizhun-tech/memberid/internal/management"
)

func (s *operations) registerProviderRoutes(installation *config.Loaded) {
	const path = "/api/organizations/{organizationId}/providers"
	s.routes.HandleFunc("GET "+path, func(w http.ResponseWriter, r *http.Request) {
		items, err := s.management.Providers(r.Context(), s.principal(r), r.PathValue("organizationId"))
		Respond(w, map[string]any{
			"items":                items,
			"feishuCallback":       installation.Issuer + "/auth/feishu/callback",
			"dingTalkCallback":     installation.Issuer + "/auth/dingtalk/callback",
			"feishuLinkCallback":   installation.Issuer + "/account/feishu/callback",
			"dingTalkLinkCallback": installation.Issuer + "/account/dingtalk/callback",
		}, err)
	})
	configure := func(w http.ResponseWriter, r *http.Request) {
		var input identity.ProviderInput
		if !management.DecodeRequest(w, r, &input) {
			return
		}
		principal := s.principal(r)
		item, err := s.management.ConfigureProvider(r.Context(), principal, r.PathValue("organizationId"), r.PathValue("kind"), r.PathValue("providerId"), input)
		Respond(w, item, err)
	}
	s.routes.HandleFunc("POST "+path+"/{kind}", configure)
	s.routes.HandleFunc("PUT "+path+"/{kind}/{providerId}", configure)
	s.routes.HandleFunc("GET "+path+"/{kind}/{providerId}/deletion-impact", func(w http.ResponseWriter, r *http.Request) {
		principal := s.principal(r)
		impact, err := s.management.PreviewProviderDeletion(r.Context(), principal, r.PathValue("organizationId"), r.PathValue("kind"), r.PathValue("providerId"))
		Respond(w, impact, err)
	})
	s.routes.HandleFunc("DELETE "+path+"/{kind}/{providerId}", func(w http.ResponseWriter, r *http.Request) {
		var input struct {
			ExpectedRevision int64 `json:"expectedRevision"`
			AffectedMembers  *int  `json:"affectedMembers"`
			LosingLastSignIn *int  `json:"losingLastSignIn"`
		}
		if !management.DecodeRequest(w, r, &input) {
			return
		}
		if input.AffectedMembers == nil || input.LosingLastSignIn == nil {
			Respond(w, nil, identity.ErrInvalid)
			return
		}
		principal := s.principal(r)
		err := s.management.DeleteProvider(r.Context(), principal, r.PathValue("organizationId"), r.PathValue("kind"), r.PathValue("providerId"), input.ExpectedRevision, *input.AffectedMembers, *input.LosingLastSignIn)
		Respond(w, map[string]bool{"deleted": true}, err)
	})
	s.routes.HandleFunc("POST "+path+"/{kind}/{providerId}/directory-check", func(w http.ResponseWriter, r *http.Request) {
		var input struct {
			Query string `json:"query"`
		}
		if !management.DecodeRequest(w, r, &input) {
			return
		}
		if r.PathValue("kind") == "feishu" {
			result, err := s.management.CheckFeishuDirectory(r.Context(), s.principal(r), r.PathValue("organizationId"), r.PathValue("providerId"), input.Query)
			Respond(w, result, err)
			return
		}
		if r.PathValue("kind") != "dingtalk" {
			http.NotFound(w, r)
			return
		}
		result, err := s.management.CheckDingTalkDirectory(r.Context(), s.principal(r), r.PathValue("organizationId"), r.PathValue("providerId"), input.Query)
		Respond(w, result, err)
	})
	s.routes.HandleFunc("POST "+path+"/{kind}/{providerId}/check", func(w http.ResponseWriter, r *http.Request) {
		principal := s.principal(r)
		result, err := s.management.CheckProviderCredentials(r.Context(), principal, r.PathValue("organizationId"), r.PathValue("kind"), r.PathValue("providerId"))
		Respond(w, result, err)
	})
}
