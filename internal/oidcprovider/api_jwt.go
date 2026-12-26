package oidcprovider

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/zhizhun-tech/memberid/internal/identity"
	"github.com/zitadel/oidc/v3/pkg/crypto"
	oidchttp "github.com/zitadel/oidc/v3/pkg/http"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
)

// The provider's default JWT signer uses the same type for ID and access
// tokens. Select the registered API signer after normal request validation,
// before the provider computes the ID Token's access token hash.
func (service *Service) apiTokenProfile(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/oauth/token" {
			next.ServeHTTP(w, r)
			return
		}
		ctx := r.Context()
		provider := service.protocol
		var request op.IDTokenRequest
		var client op.Client
		var code, refresh string
		var err error
		switch r.PostForm.Get("grant_type") {
		case string(oidc.GrantTypeCode):
			input, e := op.ParseAccessTokenRequest(r, provider.Decoder())
			if e != nil {
				op.RequestError(w, r, e, nil)
				return
			}
			if input.Code == "" {
				op.RequestError(w, r, oidc.ErrInvalidRequest().WithDescription("code missing"), nil)
				return
			}
			code = input.Code
			request, client, err = op.ValidateAccessTokenRequest(ctx, input, provider)
		case string(oidc.GrantTypeRefreshToken):
			input, e := op.ParseRefreshTokenRequest(r, provider.Decoder())
			if e != nil {
				op.RequestError(w, r, e, nil)
				return
			}
			refresh = input.RefreshToken
			// Authenticate the client and validate ownership with the provider.
			// Only explicit registered API permissions have an application-wide
			// authorization check in place of its original-scope subset check.
			if !slices.ContainsFunc(input.Scopes, func(s string) bool { return qualifiedName(s) || isAPIScope(s) }) {
				request, client, err = op.ValidateRefreshTokenRequest(ctx, input, provider)
				break
			}
			scopes := input.Scopes
			input.Scopes = nil
			var rt op.RefreshTokenRequest
			rt, client, err = op.ValidateRefreshTokenRequest(ctx, input, provider)
			if err == nil {
				if r, ok := rt.(*refreshRequest); ok && r.applicationRequest(scopes) {
					r.requestedScopes = scopes
					r.applicationAPI = true
				} else if ok && r.ExplicitResources && len(r.APIAccess) != 0 && slices.ContainsFunc(scopes, qualifiedName) {
					// The locked grant checks the subset after resolving URI names.
					r.requestedScopes = scopes
				} else {
					err = op.ValidateRefreshTokenScopes(scopes, rt)
				}
				request = rt
			}
		default:
			next.ServeHTTP(w, r)
			return
		}
		// The provider wraps every refresh lookup error in invalid_grant.
		// Preserve a failed lookup so clients can keep the credential.
		if refresh != "" && errors.Is(err, oidc.ErrServerError()) {
			err = oidc.ErrServerError()
		}
		if err != nil {
			op.RequestError(w, r, err, nil)
			return
		}
		response, err := service.tokenResponse(ctx, request, client, code, refresh)
		if err != nil {
			op.RequestError(w, r, err, nil)
			return
		}
		oidchttp.MarshalJSON(w, response)
	})
}

func (service *Service) tokenResponse(ctx context.Context, request op.IDTokenRequest, client op.Client, code, refresh string) (*oidc.AccessTokenResponse, error) {
	g, err := requestGrant(request)
	if err != nil {
		return nil, err
	}
	var id, rotated string
	var expiry time.Time
	if refresh != "" || slices.Contains(request.GetScopes(), oidc.ScopeOfflineAccess) {
		id, rotated, expiry, err = service.storage.CreateAccessAndRefreshTokens(ctx, request, refresh)
	} else {
		id, expiry, err = service.storage.CreateAccessToken(ctx, request)
	}
	if err != nil {
		return nil, err
	}
	// ZITADEL's response helper adds a duration to the wall clock. Use
	// its claims and signer with the exact timestamps selected under lock.
	now := g.issuedAt
	idExpiry := minimum(now.Add(client.IDTokenLifetime()), g.tokenDeadline)
	if !canIssue(service.now(), minimum(expiry, idExpiry)) {
		return nil, oidc.ErrInvalidGrant()
	}
	key, err := service.storage.SigningKey(ctx)
	if err != nil {
		return nil, err
	}
	signer, err := op.SignerFromKey(key)
	if err != nil {
		return nil, err
	}
	issuer := service.configuration.Issuer
	var access string
	if len(g.APIAccess) > 0 && !slices.Equal(g.Audience, []string{issuer + identity.UserInfoPath}) {
		access, err = service.signAPIJWT(g, id, now, expiry)
	} else {
		claims := oidc.NewAccessTokenClaims(issuer, g.GetSubject(), g.Audience, expiry, id, client.GetID(), 0)
		claims.IssuedAt, claims.NotBefore = oidc.FromTime(now), oidc.FromTime(now)
		claims.Claims, err = service.storage.GetPrivateClaimsFromRequest(ctx, request, g.Scopes)
		if err != nil {
			return nil, err
		}
		access, err = crypto.Sign(claims, signer)
	}
	if err != nil {
		return nil, oidc.ErrServerError()
	}
	var nonce, acr string
	if auth, ok := request.(op.AuthRequest); ok {
		nonce, acr = auth.GetNonce(), auth.GetACR()
	}
	claims := oidc.NewIDTokenClaims(issuer, g.GetSubject(), g.Audience, idExpiry, g.AuthTime, nonce, acr, g.GetAMR(), client.GetID(), 0)
	claims.IssuedAt = oidc.FromTime(now)
	claims.AccessTokenHash, err = oidc.ClaimHash(access, key.SignatureAlgorithm())
	if err != nil {
		return nil, err
	}
	if code != "" {
		claims.CodeHash, err = oidc.ClaimHash(code, key.SignatureAlgorithm())
		if err != nil {
			return nil, err
		}
	}
	// ID tokens carry the session claims. Profile data belongs at UserInfo.
	info := new(oidc.UserInfo)
	if err := service.storage.SetUserinfoFromRequest(ctx, info, request, []string{oidc.ScopeOpenID}); err != nil {
		return nil, err
	}
	claims.SetUserInfo(info)
	idToken, err := crypto.Sign(claims, signer)
	if err != nil {
		return nil, oidc.ErrServerError()
	}
	sent := service.now()
	if !canIssue(sent, minimum(expiry, idExpiry)) {
		return nil, oidc.ErrInvalidGrant()
	}
	return &oidc.AccessTokenResponse{AccessToken: access, IDToken: idToken, RefreshToken: rotated, TokenType: oidc.BearerToken, ExpiresIn: uint64(expiry.Unix() - sent.Unix()), Scope: oidc.SpaceDelimitedArray(g.responseScopes())}, nil
}

type apiAccessClaims struct {
	oidc.TokenClaims
	OrganizationID   string           `json:"org_id"`
	Scope            string           `json:"scope"`
	TokenUse         string           `json:"tokenUse"`
	OriginalClientID string           `json:"original_client_id,omitempty"`
	Service          *apiServiceActor `json:"service,omitempty"`
	Presentation     string           `json:"presentation,omitempty"`
}

var errAPIJWT = errors.New("invalid API access token")

func (service *Service) signAPIJWT(g *grant, id string, now, expiry time.Time) (string, error) {
	if len(g.Audience) != 1 || len(g.Scopes) == 0 || expiry.Unix() <= now.Unix() || !g.AbsoluteExpiry.IsZero() && expiry.After(g.AbsoluteExpiry) {
		return "", errAPIJWT
	}
	for _, scope := range g.Scopes {
		prefix, ok := apiScope(scope)
		if g.Delegated {
			d := g.Delegation
			if d == nil || !ok || prefix != d.TargetID || g.Audience[0] != d.Target.ResourceURI || !hasAPIScope(d.Target, scope) {
				return "", errAPIJWT
			}
			continue
		}
		if !ok || g.APIAccess[prefix].URI != g.Audience[0] {
			return "", errAPIJWT
		}
	}
	config := service.configuration
	audience, scope := g.apiClaims()
	claims := apiAccessClaims{
		TokenClaims:    oidc.TokenClaims{Issuer: config.Issuer, Subject: g.MemberID, Audience: audience, ClientID: g.ClientID, JWTID: id, IssuedAt: oidc.FromTime(now), NotBefore: oidc.FromTime(now), Expiration: oidc.FromTime(expiry)},
		OrganizationID: g.OrganizationID, Scope: scope, TokenUse: "access",
	}
	if g.Delegated {
		claims.Actor = &oidc.ActorClaims{Issuer: config.Issuer, Subject: g.Delegation.SourceID}
		claims.OriginalClientID, claims.ClientID = g.ClientID, g.Delegation.ActorClientID()
		if actor := g.Delegation.ServiceActor; actor != nil {
			claims.TokenUse = "delegated"
			claims.Service = &apiServiceActor{Kind: g.Delegation.ActorKind, Subject: g.Delegation.ActorSubjectID, BindingID: actor.BindingID}
		}
	}
	return service.signAPIClaims(claims)
}

// Every exchange and continuing delegation has an actor. Only MemberID
// enforces the issuance ceiling in addition to the signed time window.
func (c *apiAccessClaims) validLifetime() bool {
	limit := directAccessLifetime
	if c.Actor != nil {
		limit = delegationLifetime
	}
	duration := c.Expiration.AsTime().Sub(c.IssuedAt.AsTime())
	return duration > 0 && duration <= limit
}

func (service *Service) signAPIClaims(claims apiAccessClaims) (string, error) {
	if !claims.validLifetime() {
		return "", errAPIJWT
	}
	config := service.configuration
	options := new(jose.SignerOptions).WithType("at+jwt").WithHeader("kid", config.KeyID)
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: config.SigningKey}, options)
	if err != nil {
		return "", err
	}
	return jwt.Signed(signer).Claims(claims).Serialize()
}

// verifyAPIJWT checks the offline profile using a pinned issuer, its trusted
// public keys and an expected registration. The caller still enforces the
// operation's required permissions and its own organization boundary.
func verifyAPIJWT(raw, issuer string, keys jose.JSONWebKeySet, resource identity.APIResource, now time.Time) (*apiAccessClaims, error) {
	return verifyAPIProfile(raw, issuer, keys, resource, now, false)
}

func verifyAPIProfile(raw, issuer string, keys jose.JSONWebKeySet, resource identity.APIResource, now time.Time, allowServices bool) (*apiAccessClaims, error) {
	parsed, err := jwt.ParseSigned(raw, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil || len(parsed.Headers) != 1 {
		return nil, errAPIJWT
	}
	header := parsed.Headers[0]
	typ := header.ExtraHeaders[jose.HeaderType]
	if header.KeyID == "" || typ != "at+jwt" && typ != "application/at+jwt" {
		return nil, errAPIJWT
	}
	matching := keys.Key(header.KeyID)
	if len(matching) != 1 || !matching[0].IsPublic() || matching[0].Use != "sig" || matching[0].Algorithm != string(jose.RS256) {
		return nil, errAPIJWT
	}
	var c apiAccessClaims
	var payload json.RawMessage
	if parsed.Claims(matching[0].Key, &c, &payload) != nil || !apiClaimShape(payload) {
		return nil, errAPIJWT
	}
	issued, expiry := c.IssuedAt.AsTime(), c.Expiration.AsTime()
	if c.TokenUse == continuingUse {
		// The OIDC decoder also accepts a scalar audience for other profiles.
		var profile struct {
			Audience []string `json:"aud"`
		}
		if json.Unmarshal(payload, &profile) != nil || c.NotBefore.AsTime().Before(issued) {
			return nil, errAPIJWT
		}
	}
	if issuer == "" || c.Issuer != issuer || !validTokenID(c.JWTID) || !validTokenID(c.ClientID) ||
		!identity.ValidID(c.OrganizationID, identity.OrganizationKind) ||
		!resource.Enabled || !identity.ValidID(resource.ID, identity.APIResourceKind) || !slices.Equal(c.Audience, []string{resource.ID}) ||
		issued.Unix() <= 0 || issued.After(now) || c.NotBefore.AsTime().After(now) || !now.Before(expiry) || !c.validLifetime() {
		return nil, errAPIJWT
	}
	if !c.validAPIActor(resource, allowServices) {
		return nil, errAPIJWT
	}
	scopes := strings.Split(c.Scope, " ")
	for i, scope := range scopes {
		if scope == "" || slices.Contains(scopes[:i], scope) || !c.permits(resource, scope) {
			return nil, errAPIJWT
		}
	}
	return &c, nil
}
