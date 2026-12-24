package oidcprovider

import (
	"context"
	"errors"
	"net/http"
	"slices"

	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/identity"
	oidchttp "github.com/zitadel/oidc/v3/pkg/http"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
)

// The provider's default handler maps every storage error to active:false.
// Use its client authentication and JWT verification, but preserve outages.
func (service *Service) introspectClient(w http.ResponseWriter, r *http.Request) {
	raw, clientID, err := op.ParseTokenIntrospectionRequest(r, service.protocol)
	if errors.Is(err, oidc.ErrServerError()) {
		op.RequestError(w, r, oidc.ErrServerError(), nil)
		return
	}
	if err != nil {
		op.RequestError(w, r, oidc.ErrInvalidClient(), nil)
		return
	}
	if raw == "" || r.PostForm.Has("memberid_auth_time") {
		op.RequestError(w, r, oidc.ErrInvalidRequest(), nil)
		return
	}
	ctx := op.ContextWithIssuer(r.Context(), service.configuration.Issuer)
	claims, err := op.VerifyAccessToken[*organizationAccessClaims](ctx, raw, service.protocol.AccessTokenVerifier(ctx))
	var info oidc.IntrospectionResponse
	if err == nil && claims.TokenUse == "access" && claims.ClientID == clientID {
		err = service.storage.SetIntrospectionFromToken(ctx, &info, claims.JWTID, claims.Subject, clientID)
		if errors.Is(err, oidc.ErrServerError()) {
			op.RequestError(w, r, err, nil)
			return
		}
	}
	oidchttp.MarshalJSON(w, &info)
}

func (service *Service) introspectAPI(w http.ResponseWriter, r *http.Request, client identity.OAuthClient, secret string) {
	resource, err := service.store.AuthenticateAPIVerifier(r.Context(), client, config.SecretHash(secret))
	if errors.Is(err, identity.ErrNotFound) {
		op.RequestError(w, r, oidc.ErrInvalidClient(), nil)
		return
	}
	if err != nil {
		op.RequestError(w, r, oidc.ErrServerError(), nil)
		return
	}
	raw := r.PostForm.Get("token")
	if raw == "" {
		op.RequestError(w, r, oidc.ErrInvalidRequest().WithDescription("token is required"), nil)
		return
	}
	withTime := r.PostForm.Has("memberid_auth_time")
	if withTime && r.PostForm.Get("memberid_auth_time") != "true" {
		op.RequestError(w, r, oidc.ErrInvalidRequest(), nil)
		return
	}
	c, authTime, err := service.activeAPIClaims(r.Context(), raw, resource)
	if errors.Is(err, oidc.ErrServerError()) {
		op.RequestError(w, r, err, nil)
		return
	}
	if err != nil {
		oidchttp.MarshalJSON(w, map[string]bool{"active": false})
		return
	}
	covered, err := service.store.VerifierCovers(r.Context(), client, c.OrganizationID)
	if err != nil {
		op.RequestError(w, r, oidc.ErrServerError(), nil)
		return
	}
	if !covered {
		oidchttp.MarshalJSON(w, map[string]bool{"active": false})
		return
	}
	oidchttp.MarshalJSON(w, apiIntrospection(c, withTime, authTime))
}

// Only project claims after a current-state check and verifier coverage.
func apiIntrospection(c *apiAccessClaims, withTime bool, authTime int64) map[string]any {
	info := map[string]any{
		"active": true, "iss": c.Issuer, "sub": c.Subject, "org_id": c.OrganizationID, "client_id": c.ClientID,
		"aud": c.Audience, "scope": c.Scope, "exp": c.Expiration.AsTime().Unix(),
	}
	if c.Actor != nil {
		info["act"] = c.Actor
	}
	if c.Presentation != "" {
		info["presentation"] = c.Presentation
	}
	if c.OriginalClientID != "" {
		info["original_client_id"] = c.OriginalClientID
	}
	if c.Service != nil {
		info["service"] = c.Service
		info["tokenUse"] = c.TokenUse
	}
	if withTime && c.TokenUse != "service" && authTime > 0 {
		info["auth_time"] = authTime
	}
	return info
}

func (service *Service) activeAPIClaims(ctx context.Context, raw string, resource identity.APIResource) (*apiAccessClaims, int64, error) {
	c, err := verifyAPIProfile(raw, service.configuration.Issuer, service.configuration.JWKS(), resource, service.now(), true)
	if err != nil || !identity.ParseKey[identity.Organization](c.OrganizationID).Valid() {
		return nil, 0, errAPIJWT
	}
	if c.Service != nil {
		if err := service.checkServiceRecord(ctx, raw, c, resource.ID); err != nil {
			return nil, 0, err
		}
		if c.TokenUse == "service" || c.TokenUse == continuingUse {
			return c, 0, nil
		}
	}
	g, err := service.storage.accessGrant(ctx, c.JWTID, c.Subject)
	if err != nil {
		return nil, 0, err
	}
	audience, scope := g.apiClaims()
	if g.OrganizationID != c.OrganizationID || g.AuthTime.Unix() <= 0 || g.AuthTime.Unix() > c.IssuedAt.AsTime().Unix() ||
		!slices.Equal(audience, c.Audience) || scope != c.Scope {
		return nil, 0, errAPIJWT
	}
	if g.Delegated {
		d := g.Delegation
		if d != nil && ((d.ServiceActor == nil) != (c.Service == nil) || c.Service != nil && (c.Service.Subject != d.ActorSubjectID || c.Service.Kind != d.ActorKind || c.Service.BindingID != d.ServiceActor.BindingID)) {
			return nil, 0, errAPIJWT
		}
		if d == nil || c.Actor == nil || d.SourceID != c.Actor.Subject || d.TargetID != resource.ID || d.ActorClientID() != c.ClientID || g.ClientID != c.OriginalClientID {
			return nil, 0, errAPIJWT
		}
	} else if c.Actor != nil || g.ClientID != c.ClientID || g.APIAccess[resource.ID].URI == "" {
		return nil, 0, errAPIJWT
	}
	return c, g.AuthTime.Unix(), nil
}
