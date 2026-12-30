package managementapi

import (
	"net/http"
	"strings"

	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/identity"
	"github.com/zhizhun-tech/memberid/internal/management"
)

func (s *operations) providerRoute(pattern string, next http.HandlerFunc) {
	s.routes.HandleFunc(pattern, management.WithQuery(next))
}

func (s *operations) registerProviderRoutes(prefix string, installation *config.Loaded) {
	path := prefix + "/organizations/{organizationId}/providers"
	s.providerRoute("GET "+path, func(w http.ResponseWriter, r *http.Request) {
		items, err := s.management.Providers(r.Context(), management.RequestPrincipal(r), r.PathValue("organizationId"))
		for i := range items {
			if items[i].Type == "dingtalk" && strings.HasPrefix(installation.Issuer, "https://") {
				items[i].DirectoryCallbackURL = installation.Issuer + identity.DirectoryCallbackPath(items[i].Type, items[i].ID)
			}
		}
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
		principal := management.RequestPrincipal(r)
		item, err := s.management.ConfigureProvider(r.Context(), principal, r.PathValue("organizationId"), r.PathValue("kind"), r.PathValue("providerId"), input)
		Respond(w, item, err)
	}
	s.providerRoute("POST "+path+"/{kind}", configure)
	s.providerRoute("PUT "+path+"/{kind}/{providerId}", configure)
	s.providerRoute("GET "+path+"/{kind}/{providerId}/deletion-impact", func(w http.ResponseWriter, r *http.Request) {
		principal := management.RequestPrincipal(r)
		impact, err := s.management.PreviewProviderDeletion(r.Context(), principal, r.PathValue("organizationId"), r.PathValue("kind"), r.PathValue("providerId"))
		Respond(w, impact, err)
	})
	s.providerRoute("DELETE "+path+"/{kind}/{providerId}", func(w http.ResponseWriter, r *http.Request) {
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
		principal := management.RequestPrincipal(r)
		err := s.management.DeleteProvider(r.Context(), principal, r.PathValue("organizationId"), r.PathValue("kind"), r.PathValue("providerId"), input.ExpectedRevision, *input.AffectedMembers, *input.LosingLastSignIn)
		Respond(w, map[string]bool{"deleted": true}, err)
	})
	s.providerRoute("POST "+path+"/{kind}/{providerId}/directory-check", func(w http.ResponseWriter, r *http.Request) {
		var input struct {
			Query string `json:"query"`
		}
		if !management.DecodeRequest(w, r, &input) {
			return
		}
		if r.PathValue("kind") == "feishu" {
			result, err := s.management.CheckFeishuDirectory(r.Context(), management.RequestPrincipal(r), r.PathValue("organizationId"), r.PathValue("providerId"), input.Query)
			Respond(w, result, err)
			return
		}
		if r.PathValue("kind") != "dingtalk" {
			Problem(w, http.StatusNotFound, "not_found")
			return
		}
		result, err := s.management.CheckDingTalkDirectory(r.Context(), management.RequestPrincipal(r), r.PathValue("organizationId"), r.PathValue("providerId"), input.Query)
		Respond(w, result, err)
	})
	s.providerRoute("POST "+path+"/{kind}/{providerId}/check", func(w http.ResponseWriter, r *http.Request) {
		principal := management.RequestPrincipal(r)
		result, err := s.management.CheckProviderCredentials(r.Context(), principal, r.PathValue("organizationId"), r.PathValue("kind"), r.PathValue("providerId"))
		Respond(w, result, err)
	})
}
