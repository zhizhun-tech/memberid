package console

import (
	"net/http"

	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/identity"
	"github.com/zhizhun-tech/memberid/internal/management"
)

func (s *Service) registerProviderRoutes(installation *config.Loaded) {
	const path = "/api/organizations/{organizationId}/providers"
	s.routes.HandleFunc("GET "+path, func(w http.ResponseWriter, r *http.Request) {
		items, err := s.management.Providers(r.Context(), r.Context().Value(sessionKey{}).(session).principal(), r.PathValue("organizationId"))
		respond(w, map[string]any{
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
		v := r.Context().Value(sessionKey{}).(session)
		item, err := s.management.ConfigureProvider(r.Context(), v.principal(), r.PathValue("organizationId"), r.PathValue("kind"), r.PathValue("providerId"), input)
		respond(w, item, err)
	}
	s.routes.HandleFunc("POST "+path+"/{kind}", configure)
	s.routes.HandleFunc("PUT "+path+"/{kind}/{providerId}", configure)
	s.routes.HandleFunc("GET "+path+"/{kind}/{providerId}/deletion-impact", func(w http.ResponseWriter, r *http.Request) {
		v := r.Context().Value(sessionKey{}).(session)
		impact, err := s.management.PreviewProviderDeletion(r.Context(), v.principal(), r.PathValue("organizationId"), r.PathValue("kind"), r.PathValue("providerId"))
		respond(w, impact, err)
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
			respond(w, nil, identity.ErrInvalid)
			return
		}
		v := r.Context().Value(sessionKey{}).(session)
		err := s.management.DeleteProvider(r.Context(), v.principal(), r.PathValue("organizationId"), r.PathValue("kind"), r.PathValue("providerId"), input.ExpectedRevision, *input.AffectedMembers, *input.LosingLastSignIn)
		respond(w, map[string]bool{"deleted": true}, err)
	})
	s.routes.HandleFunc("POST "+path+"/{kind}/{providerId}/check", func(w http.ResponseWriter, r *http.Request) {
		v := r.Context().Value(sessionKey{}).(session)
		result, err := s.management.CheckProviderCredentials(r.Context(), v.principal(), r.PathValue("organizationId"), r.PathValue("kind"), r.PathValue("providerId"))
		respond(w, result, err)
	})
}
