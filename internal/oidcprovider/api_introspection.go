package oidcprovider

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/identity"
	oidchttp "github.com/zitadel/oidc/v3/pkg/http"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
)

// Leave ordinary confidential clients on the provider's existing path.
func (service *Service) introspectAPI(w http.ResponseWriter, r *http.Request) bool {
	id, secret, _ := r.BasicAuth()
	id, err := url.QueryUnescape(id)
	if err != nil || !strings.HasPrefix(id, identity.VerifierPrefix) {
		return false
	}
	secret, err = url.QueryUnescape(secret)
	if err != nil || len(r.Header.Values("Authorization")) != 1 || r.PostForm.Has("client_id") {
		op.RequestError(w, r, oidc.ErrInvalidClient(), nil)
		return true
	}
	resource, org, err := service.store.AuthenticateAPIVerifier(r.Context(), id, config.SecretHash(secret))
	if err != nil {
		op.RequestError(w, r, oidc.ErrInvalidClient(), nil)
		return true
	}
	raw := r.PostForm.Get("token")
	if raw == "" {
		op.RequestError(w, r, oidc.ErrInvalidRequest().WithDescription("token is required"), nil)
		return true
	}
	c, err := service.activeAPIClaims(r.Context(), raw, resource, org)
	if err != nil {
		oidchttp.MarshalJSON(w, map[string]bool{"active": false})
		return true
	}
	info := map[string]any{
		"active": true, "iss": c.Issuer, "sub": c.Subject, "org_id": org, "client_id": c.ClientID,
		"aud": c.Audience, "scope": c.Scope, "exp": c.Expiration.AsTime().Unix(),
	}
	if c.Actor != nil {
		info["act"] = c.Actor
		info["original_client_id"] = c.OriginalClientID
	}
	oidchttp.MarshalJSON(w, info)
	return true
}

func (service *Service) activeAPIClaims(ctx context.Context, raw string, resource identity.APIResource, org string) (*apiAccessClaims, error) {
	c, err := verifyAPIJWT(raw, service.configuration.Issuer, service.configuration.JWKS(), resource, service.now())
	if err != nil || c.OrganizationID != org {
		return nil, errAPIJWT
	}
	g, err := service.storage.accessGrant(ctx, c.JWTID, c.Subject)
	if err != nil || g.OrganizationID != org ||
		!slices.Equal(g.Audience, c.Audience) || strings.Join(g.Scopes, " ") != c.Scope {
		return nil, errAPIJWT
	}
	if g.Delegated {
		d := g.Delegation
		if d == nil || c.Actor == nil || d.SourceID != c.Actor.Subject || d.TargetID != resource.ID || d.ActorClientID() != c.ClientID || g.ClientID != c.OriginalClientID {
			return nil, errAPIJWT
		}
	} else if c.Actor != nil || g.ClientID != c.ClientID || g.APIAccess[resource.ID].URI != resource.ResourceURI {
		return nil, errAPIJWT
	}
	return c, nil
}
