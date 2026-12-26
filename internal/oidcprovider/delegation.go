package oidcprovider

import (
	"context"
	"net/http"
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

const delegationLifetime = 5 * time.Minute

type delegationKey struct{}

func (g *grant) checkDelegation(ctx context.Context, db databaseReader, org string) error {
	d, err := identity.ActiveDelegation(ctx, db, g.Delegation.ID)
	if err != nil {
		return err
	}
	if (d.ServiceActor == nil) != (g.Delegation.ServiceActor == nil) || d.ServiceActor != nil && (*d.ServiceActor != *g.Delegation.ServiceActor || d.ActorSubjectID != g.Delegation.ActorSubjectID || d.ActorKind != g.Delegation.ActorKind) {
		return identity.ErrIneligible
	}
	if _, bound := g.APIAccess[d.SourceID]; !bound || d.ClientID != g.ClientID || d.OrganizationID != org || d.Revision != g.Delegation.Revision ||
		d.SourceID != g.Delegation.SourceID || d.TargetID != g.Delegation.TargetID || d.ClientID != g.Delegation.ClientID {
		return identity.ErrIneligible
	}
	return nil
}

// The actor is authenticated by its own confidential client credentials.
// The subject token, actor, recipient and permission are never interchangeable.
func (service *Service) exchangeDelegation(w http.ResponseWriter, r *http.Request, policy, secret string) {
	response, err := service.exchangeAPI(r, policy, secret)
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

func (service *Service) exchangeAPI(r *http.Request, policy, secret string) (*delegationResponse, error) {
	return service.exchangeWithActor(r, policy, secret, nil)
}

func (service *Service) exchangeWithActor(r *http.Request, policy, secret string, actor *serviceRequest) (*delegationResponse, error) {
	ctx := r.Context()
	d, err := identity.ActiveDelegation(ctx, service.store.Database(), policy)
	if actor != nil {
		if err != nil || d.ServiceActor == nil || d.ServiceActor.Path(d.OrganizationID) != actor.path {
			return nil, oidc.ErrInvalidRequest()
		}
	} else if err != nil || d.ServiceActor != nil || !d.Authenticate(config.SecretHash(secret)) {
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
	if len(input.Scopes) == 0 || len(input.Scopes) > len(d.TargetScopes) || strings.Join(input.Scopes, " ") != r.PostForm.Get("scope") {
		return nil, oidc.ErrInvalidScope()
	}
	source, err := identity.ReadApprovedAPI(ctx, service.store.Database(), d.OrganizationID, d.ClientID, d.SourceID)
	if err != nil {
		return nil, oidc.ErrInvalidRequest()
	}
	claims, err := verifyAPIJWT(input.SubjectToken, service.configuration.Issuer, service.configuration.JWKS(), source.Resource, service.now())
	if err != nil || claims.Actor != nil || claims.ClientID != d.ClientID || claims.OrganizationID != d.OrganizationID ||
		!slices.Contains(strings.Split(claims.Scope, " "), d.SourceScope) {
		return nil, oidc.ErrInvalidRequest()
	}

	var response delegationResponse
	var event authevent.Event
	err = pgx.BeginFunc(ctx, service.store.Database(), func(tx pgx.Tx) error {
		var subject identity.ServiceSubject
		if actor != nil {
			if err := actor.client.proof().LockServiceUse(ctx, tx, actor.client.id); err != nil {
				return serviceStateError(err, oidc.ErrInvalidClient())
			}
			var err error
			subject, err = identity.ResolveServiceSubject(ctx, tx, actor.path)
			if err != nil || subject.ID != d.ActorSubjectID {
				return oidc.ErrInvalidRequest()
			}
		}
		// Use the ordinary issuance lock order. Withdrawal serializes on the
		// client and cannot revive either a parent or a delegated access record.
		if _, err := identity.LockOIDCClient(ctx, tx, d.ClientID); err != nil {
			return oidc.ErrInvalidRequest()
		}
		var g grant
		_, err := scanTokenGrant(tx.QueryRow(ctx, accessTokenGrant, identity.ParseRuntimeUUID(claims.JWTID)), &g)
		audience, scope := g.apiClaims()
		if err != nil || g.Delegated || g.Delegation == nil || g.Delegation.ID != d.ID ||
			g.MemberID != claims.Subject || g.ClientID != claims.ClientID || g.OrganizationID != claims.OrganizationID ||
			!slices.Equal(audience, claims.Audience) || scope != claims.Scope {
			return oidc.ErrInvalidRequest()
		}
		if err := g.lockAPIs(ctx, tx); err != nil {
			return err
		}
		selection, err := singleAPIRequest(ctx, tx, r.PostForm["resource"], input.Scopes)
		if err != nil {
			return err
		}
		for _, scope := range selection.Scopes {
			if !hasAPIScope(d.Target, scope) {
				return oidc.ErrInvalidScope()
			}
		}
		var expiry time.Time
		if err := tx.QueryRow(ctx, `SELECT least(absolute_expires_at,$2) FROM authentication_sessions WHERE id=$1 AND revoked_at IS NULL FOR SHARE`, identity.ParseRuntimeUUID(g.SessionID), claims.Expiration.AsTime()).Scan(&expiry); err != nil {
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
		if err := g.checkIssuedScopes(ctx, tx); err != nil {
			return oidc.ErrInvalidRequest()
		}
		now := service.now().Truncate(time.Second)
		expiry = minimum(minimum(expiry, limit), now.Add(delegationLifetime)).Truncate(time.Second)
		if expiry.Unix() <= now.Unix() {
			return oidc.ErrInvalidRequest()
		}
		g.Scopes, g.APIPrefixes = selection.Scopes, selection.APIPrefixes
		g.Audience, g.Delegated = []string{g.Delegation.Target.ResourceURI}, true
		issued := g.responseScopes()
		tokenID := newID()
		signed, err := service.signAPIJWT(&g, tokenID, now, expiry)
		if err != nil {
			return oidc.ErrServerError()
		}
		if err := service.storage.persistTokens(ctx, tx, &g, tokenID, expiry, refreshCredential{}); err != nil {
			return err
		}
		if actor != nil {
			record := issuedServiceToken{request: *actor, tokenID: tokenID, raw: signed, actor: subject.ID, resource: d.TargetID, version: subject.Version,
				member: g.MemberID, original: g.ClientID, source: d.SourceID, delegation: d.ID, scopes: g.Scopes,
				decisions: map[string]any{"delegationRevision": d.Revision, "sourceApproval": g.APIAccess[d.SourceID], "issuedScopes": issued}, issued: now, expiry: expiry}
			if err := record.save(ctx, tx); err != nil {
				return err
			}
		}
		sent := service.now()
		if !canIssue(sent, expiry) {
			return oidc.ErrInvalidRequest()
		}
		response = delegationResponse{oidc.AccessTokenResponse{AccessToken: signed, TokenType: oidc.BearerToken, ExpiresIn: uint64(expiry.Unix() - sent.Unix()), Scope: issued}, oidc.AccessTokenType}
		event = grantEvent(ctx, &g)
		event.Type, event.EventID, event.Outcome = "oidc.token.exchange", tokenID, "succeeded"
		event.Actor = authevent.Actor{Kind: "client", ID: d.SourceID}
		if actor != nil {
			event.Actor.ID = actor.client.id
		}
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
