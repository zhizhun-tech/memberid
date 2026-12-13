package oidcprovider

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/zhizhun-tech/memberid/internal/authevent"
	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/identity"
	oidchttp "github.com/zitadel/oidc/v3/pkg/http"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
)

const delegationLifetime = 2 * time.Minute

type delegationKey struct{}

func (g *grant) checkDelegation(ctx context.Context, db databaseReader, org string) error {
	d, err := identity.ActiveDelegation(ctx, db, g.Delegation.ID)
	if err != nil {
		return err
	}
	if d.ClientID != g.ClientID || d.OrganizationID != org || d.Revision != g.Delegation.Revision ||
		g.APIAccess[d.SourceID].URI != d.Source.ResourceURI {
		return identity.ErrIneligible
	}
	return nil
}

// The actor is authenticated by its own confidential client credentials.
// The subject token, actor, recipient and permission are never interchangeable.
func (service *Service) exchangeDelegation(w http.ResponseWriter, r *http.Request) {
	response, err := service.exchangeAPI(r)
	if err != nil {
		op.RequestError(w, r, err, nil)
		return
	}
	oidchttp.MarshalJSON(w, response)
}

type delegationResponse struct {
	oidc.AccessTokenResponse
	IssuedTokenType oidc.TokenType `json:"issued_token_type"`
}

func (service *Service) exchangeAPI(r *http.Request) (*delegationResponse, error) {
	ctx := r.Context()
	id, secret, _ := r.BasicAuth()
	id, idErr := url.QueryUnescape(id)
	secret, keyErr := url.QueryUnescape(secret)
	policy, ok := strings.CutPrefix(id, identity.DelegationClientPrefix)
	if !ok || idErr != nil || keyErr != nil || len(r.Header.Values("Authorization")) != 1 {
		return nil, oidc.ErrInvalidClient()
	}
	d, err := identity.ActiveDelegation(ctx, service.store.Database(), policy)
	if err != nil || !d.Authenticate(config.SecretHash(secret)) {
		return nil, oidc.ErrInvalidClient()
	}
	for field := range r.PostForm {
		switch field {
		case "grant_type", "subject_token", "subject_token_type", "resource", "scope", "requested_token_type":
		default:
			return nil, oidc.ErrInvalidRequest()
		}
	}
	var input oidc.TokenExchangeRequest
	if err := service.protocol.Decoder().Decode(&input, r.PostForm); err != nil || input.SubjectToken == "" || input.SubjectTokenType != oidc.AccessTokenType ||
		r.PostForm.Has("requested_token_type") && input.RequestedTokenType != oidc.AccessTokenType {
		return nil, oidc.ErrInvalidRequest()
	}
	if !slices.Equal(r.PostForm["resource"], []string{d.Target.ResourceURI}) {
		return nil, oidc.ErrInvalidTarget()
	}
	if len(input.Scopes) == 0 || len(input.Scopes) > len(d.TargetScopes) || strings.Join(input.Scopes, " ") != r.PostForm.Get("scope") {
		return nil, oidc.ErrInvalidScope()
	}
	for i, s := range input.Scopes {
		if !hasAPIScope(d.Target, s) || slices.Contains(input.Scopes[:i], s) {
			return nil, oidc.ErrInvalidScope()
		}
	}
	source, err := identity.ReadApprovedAPI(ctx, service.store.Database(), d.OrganizationID, d.ClientID, d.SourceID)
	if err != nil {
		return nil, oidc.ErrInvalidRequest()
	}
	claims, err := verifyAPIJWT(input.SubjectToken, service.configuration.Issuer, service.configuration.JWKS(), source.Resource, service.now())
	if err != nil || claims.Actor != nil || claims.ClientID != d.ClientID || claims.OrganizationID != d.OrganizationID ||
		!slices.Contains(strings.Split(claims.Scope, " "), d.Source.ScopeToken(d.SourceScope)) {
		return nil, oidc.ErrInvalidRequest()
	}

	var response delegationResponse
	var event authevent.Event
	err = pgx.BeginFunc(ctx, service.store.Database(), func(tx pgx.Tx) error {
		// Use the ordinary issuance lock order. Withdrawal serializes on the
		// client and cannot revive either a parent or a delegated access record.
		if _, err := identity.LockOIDCClient(ctx, tx, d.ClientID); err != nil {
			return oidc.ErrInvalidRequest()
		}
		var data []byte
		if err := tx.QueryRow(ctx, "SELECT data FROM oidc_access_tokens WHERE id=$1", identity.ParseRuntimeUUID(claims.JWTID)).Scan(&data); err != nil {
			return oidc.ErrInvalidRequest()
		}
		var g grant
		if json.Unmarshal(data, &g) != nil || g.Delegated || g.Delegation == nil || g.Delegation.ID != d.ID ||
			g.MemberID != claims.Subject || g.ClientID != claims.ClientID || g.OrganizationID != claims.OrganizationID ||
			!slices.Equal(g.Audience, claims.Audience) || strings.Join(g.Scopes, " ") != claims.Scope {
			return oidc.ErrInvalidRequest()
		}
		if err := g.lockAPIs(ctx, tx); err != nil {
			return err
		}
		var expiry time.Time
		if err := tx.QueryRow(ctx, `SELECT absolute_expires_at FROM authentication_sessions WHERE id=$1 AND revoked_at IS NULL FOR SHARE`, identity.ParseRuntimeUUID(g.SessionID)).Scan(&expiry); err != nil {
			return oidc.ErrInvalidRequest()
		}
		var limit time.Time
		if err := tx.QueryRow(ctx, `SELECT least(a.expires_at,g.expires_at,g.absolute_expires_at) FROM oidc_grants g JOIN oidc_access_tokens a ON a.grant_id=g.id
   WHERE g.id=$1 AND g.session_id=$2 AND a.id=$3 AND g.revoked_at IS NULL FOR SHARE OF g,a`, identity.ParseRuntimeUUID(g.ID), identity.ParseRuntimeUUID(g.SessionID), identity.ParseRuntimeUUID(claims.JWTID)).Scan(&limit); err != nil {
			return oidc.ErrInvalidRequest()
		}
		if err := service.storage.lockMemberOrganization(ctx, tx, &g); err != nil {
			return oidc.ErrInvalidRequest()
		}
		if err := service.storage.eligible(ctx, tx, &g); err != nil {
			return oidc.ErrInvalidRequest()
		}
		now := service.now()
		expiry = minimum(minimum(expiry, limit), minimum(claims.Expiration.AsTime(), now.Add(delegationLifetime)))
		if expiry.Unix() <= now.Unix() {
			return oidc.ErrInvalidRequest()
		}
		g.Scopes, g.Audience, g.Delegated = grantScopes(input.Scopes), []string{d.Target.ResourceURI}, true
		tokenID := newID()
		signed, err := service.signAPIJWT(&g, tokenID, now, expiry)
		if err != nil {
			return oidc.ErrServerError()
		}
		if err := service.storage.persistTokens(ctx, tx, &g, nil, tokenID, "", expiry); err != nil {
			return err
		}
		response = delegationResponse{oidc.AccessTokenResponse{AccessToken: signed, TokenType: oidc.BearerToken, ExpiresIn: uint64(expiry.Unix() - now.Unix()), Scope: input.Scopes}, oidc.AccessTokenType}
		event = grantEvent(ctx, &g)
		event.Type, event.EventID, event.Outcome = "oidc.token.exchange", tokenID, "succeeded"
		event.Actor = authevent.Actor{Kind: "client", ID: d.SourceID}
		event.DelegationID, event.TargetResourceID = d.ID, d.TargetID
		return nil
	})
	if err != nil {
		if protocol, ok := err.(*oidc.Error); ok {
			return nil, protocol
		}
		return nil, oidc.ErrServerError()
	}
	service.events.Offer(event)
	return &response, nil
}
