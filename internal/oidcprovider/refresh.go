package oidcprovider

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/identity"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
)

type refreshRequest struct {
	grant
	tokenID         string
	secretHash      string
	requestedScopes []string
	applicationAPI  bool
}

func (r *refreshRequest) SetCurrentScopes(scopes []string) {
	if r.ExplicitResources {
		r.requestedScopes = scopes
	} else {
		r.grant.SetCurrentScopes(scopes)
	}
}

func (s *storage) TokenRequestByRefreshToken(ctx context.Context, secret string) (op.RefreshTokenRequest, error) {
	if len(secret) != 43 {
		return nil, oidc.ErrInvalidGrant()
	}
	request := &refreshRequest{secretHash: config.SecretHash(secret)}
	id, err := scanTokenGrant(s.service.store.Database().QueryRow(ctx, refreshTokenGrant, request.secretHash), &request.grant)
	if errors.Is(err, pgx.ErrNoRows) || errors.Is(err, oidc.ErrInvalidGrant()) {
		return nil, oidc.ErrInvalidGrant()
	}
	if err != nil {
		return nil, oidc.ErrServerError()
	}
	request.tokenID = id
	return request, nil
}

func (s *storage) CreateAccessAndRefreshTokens(ctx context.Context, input op.TokenRequest, secret string) (string, string, time.Time, error) {
	switch request := input.(type) {
	case *authorizationRequest:
		// Code redemption checks the policy under the client lock.
		if secret != "" {
			return "", "", time.Time{}, oidc.ErrInvalidGrant()
		}
		return s.createCodeTokens(ctx, request, true)
	case *refreshRequest:
		return s.rotateRefresh(ctx, request, secret)
	default:
		return "", "", time.Time{}, oidc.ErrInvalidGrant()
	}
}

type refreshCredential struct {
	secret          string
	data            []byte
	issued, expires time.Time
}

func (s *storage) persistTokens(ctx context.Context, tx pgx.Tx, g *grant, accessID string, expiry time.Time, rt refreshCredential) error {
	data, err := json.Marshal(g)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, "INSERT INTO oidc_access_tokens(id,grant_id,data,expires_at) VALUES($1,$2,$3,$4)", identity.ParseRuntimeUUID(accessID), identity.ParseRuntimeUUID(g.ID), data, expiry); err != nil {
		return err
	}
	if rt.secret != "" {
		_, err = tx.Exec(ctx, "INSERT INTO oidc_refresh_tokens(id,secret_hash,grant_id,data,created_at,expires_at) VALUES($1,$2,$3,$4,$5,$6)", identity.ParseRuntimeUUID(newID()), config.SecretHash(rt.secret), identity.ParseRuntimeUUID(g.ID), rt.data, rt.issued, rt.expires)
	}
	return err
}

func (s *storage) rotateRefresh(ctx context.Context, request *refreshRequest, secret string) (string, string, time.Time, error) {
	if !sameSecret(request.secretHash, config.SecretHash(secret)) {
		return "", "", time.Time{}, oidc.ErrInvalidGrant()
	}
	accessID, nextSecret := newID(), config.RandomSecret()
	var expiry time.Time
	observation, observationErr := s.observeDirectory(ctx, &request.grant)
	var accessGrant grant
	err := pgx.BeginFunc(ctx, s.service.store.Database(), func(tx pgx.Tx) error {
		registered, err := s.issuanceClient(ctx, tx, request.ClientID)
		if err != nil {
			return err
		}
		if !registered.authenticatedRenewal(ctx, &request.grant) {
			return oidc.ErrInvalidClient()
		}
		var extra []identity.APIResourceID
		var scopes []string
		if request.applicationAPI {
			scopes, _, err = resolveAPINames(ctx, tx, request.requestedScopes)
			if err != nil {
				return err
			}
			id, ok := apiScope(scopes[0])
			if !ok {
				return oidc.ErrInvalidScope()
			}
			extra = append(extra, identity.ParseKey[identity.APIResource](id))
		}
		if err := request.lockAPIs(ctx, tx, extra...); err != nil {
			return err
		}
		var sessionID string
		// Lock sessions before grants, matching code issuance and RP-initiated logout.
		var sessionDeadline, absolute *time.Time
		var horizon, tokenExpiry time.Time
		if err := tx.QueryRow(ctx, "SELECT id,nullif(absolute_expires_at,'infinity') FROM authentication_sessions WHERE id=$1 AND revoked_at IS NULL FOR UPDATE", identity.ParseRuntimeUUID(request.SessionID)).Scan(&sessionID, &sessionDeadline); err != nil {
			return grantEligibilityError(err)
		}
		var grantID string
		if err := tx.QueryRow(ctx, "SELECT id,expires_at,nullif(absolute_expires_at,'infinity') FROM oidc_grants WHERE id=$1 AND client_id=$2 AND session_id=$3 AND revoked_at IS NULL AND data->'scopes' ? 'offline_access' FOR UPDATE", identity.ParseRuntimeUUID(request.ID), identity.ParseKey[identity.OIDCApplication](request.ClientID), identity.ParseRuntimeUUID(sessionID)).Scan(&grantID, &horizon, &absolute); err != nil {
			return grantEligibilityError(err)
		}
		for _, limit := range []*time.Time{sessionDeadline, absolute} {
			if limit != nil {
				request.AbsoluteExpiry = request.cap(*limit)
			}
		}
		if err := tx.QueryRow(ctx, "SELECT expires_at FROM oidc_refresh_tokens WHERE id=$1 AND grant_id=$2 AND secret_hash=$3", identity.ParseRuntimeUUID(request.tokenID), identity.ParseRuntimeUUID(grantID), request.secretHash).Scan(&tokenExpiry); err != nil {
			return grantEligibilityError(err)
		}
		now := s.service.now()
		validUntil := request.cap(minimum(horizon, tokenExpiry))
		if !validUntil.After(now) {
			return oidc.ErrInvalidGrant()
		}
		if err := s.validateDirectory(ctx, tx, observation, observationErr); err != nil {
			return err
		}
		if err := s.lockMemberOrganization(ctx, tx, &request.grant); err != nil {
			return err
		}
		if err := s.checkEligibility(ctx, tx, &request.grant, true); err != nil {
			return err
		}
		issuer := s.service.configuration.Issuer
		var effective grant
		if request.applicationAPI {
			effective, err = request.applicationGrant(ctx, tx, registered, scopes)
		} else {
			effective, err = request.effectiveGrant(ctx, tx, issuer)
		}
		if err != nil {
			return err
		}
		accessGrant, err = registered.accessForResource(issuer, effective, requestedResources(ctx), request.requestedScopes)
		if err != nil {
			return err
		}
		// Recheck the presented credential after blocking work. Only a genuine
		// hard limit carries over to the replacement.
		now = s.service.now().Truncate(time.Microsecond)
		deadline := request.cap(now.Add(refreshLifetime))
		if !validUntil.After(now) || !canIssue(now, deadline) {
			return oidc.ErrInvalidGrant()
		}
		// The grant lock serializes issuance and revocation. A replica with a
		// slower clock must not shorten another credential’s lifetime.
		if horizon.Before(deadline) {
			horizon = deadline
		}
		if _, err := tx.Exec(ctx, "UPDATE oidc_grants SET expires_at=$2 WHERE id=$1", identity.ParseRuntimeUUID(grantID), request.cap(horizon)); err != nil {
			return err
		}
		refreshData, err := json.Marshal(&request.grant)
		if err != nil {
			return err
		}
		expiry = accessGrant.prepareTokens(now, deadline, registered)
		if !canIssue(s.service.now(), expiry) {
			return oidc.ErrInvalidGrant()
		}
		return s.persistTokens(ctx, tx, &accessGrant, accessID, expiry, refreshCredential{nextSecret, refreshData, now, deadline})
	})
	if err != nil {
		return "", "", time.Time{}, err
	}
	request.grant = accessGrant
	return accessID, nextSecret, expiry, nil
}

func (r *refreshRequest) applicationRequest(scopes []string) bool {
	if len(scopes) == 0 || r.Delegation != nil || r.Delegated || r.Consent == nil || !r.Consent.Offline {
		return false
	}
	incremental := false
	for _, scope := range scopes {
		if !qualifiedName(scope) && !isAPIScope(scope) {
			return false
		}
		incremental = incremental || !slices.Contains(r.Scopes, scope)
	}
	// An original UUID-qualified subset already has a pinned projection.
	return incremental
}

// Project one explicit exchange. The RT still carries the original grant.
// The saved AT records the exact current definitions and consent boundary,
// so later approvals cannot restore an older token after a gap in coverage.
func (r *refreshRequest) applicationGrant(ctx context.Context, tx pgx.Tx, c client, scopes []string) (grant, error) {
	if !c.localPolicy || r.OrganizationID == "" || !r.applicationRequest(r.requestedScopes) {
		return grant{}, oidc.ErrInvalidScope()
	}
	if _, err := r.consentScopes(ctx, tx, r.Scopes); err != nil {
		return grant{}, err
	}
	id, _ := apiScope(scopes[0])
	approved, err := identity.ReadDelegatedRequest(ctx, tx, r.OrganizationID, r.ClientID, id)
	if errors.Is(err, identity.ErrNotFound) || errors.Is(err, identity.ErrIneligible) || err == nil && !approved.Resource.Enabled {
		return grant{}, oidc.ErrInvalidScope()
	}
	if err != nil {
		return grant{}, err
	}
	g := r.grant
	uri := approved.Resource.ResourceURI
	g.ExplicitResources = true
	g.APIAccess = map[string]apiBinding{id: bindingFor(approved, r.OrganizationID, scopes)}
	g.Audience = []string{uri}
	g.Scopes = scopes
	g.Consent = &consentLimit{Offline: true, Recipients: map[string]string{}}
	for i, s := range scopes {
		if !hasAPIScope(approved.Resource, s) || slices.Contains(scopes[:i], s) {
			return grant{}, oidc.ErrInvalidScope()
		}
		g.Consent.Recipients[s] = uri
	}
	if err := g.bindConsentScopes(); err != nil {
		return grant{}, err
	}
	if err := tx.QueryRow(ctx, "SELECT nextval('authentication_order')").Scan(&g.Consent.Since); err != nil {
		return grant{}, err
	}
	if err := g.checkIssuedScopes(ctx, tx); err != nil {
		if errors.Is(err, oidc.ErrInvalidGrant()) {
			return grant{}, oidc.ErrInvalidScope()
		}
		return grant{}, err
	}
	return g.currentRecipients(ctx, tx)
}

func (s *storage) GetRefreshTokenInfo(ctx context.Context, clientID, secret string) (string, string, error) {
	if len(secret) != 43 {
		return "", "", op.ErrInvalidRefreshToken
	}
	var g grant
	id, err := scanTokenGrant(s.service.store.Database().QueryRow(ctx, refreshTokenGrant+" AND g.client_id=$2", config.SecretHash(secret), identity.ParseKey[identity.OIDCApplication](clientID)), &g)
	if errors.Is(err, pgx.ErrNoRows) || errors.Is(err, oidc.ErrInvalidGrant()) {
		return "", "", op.ErrInvalidRefreshToken
	}
	if err != nil {
		return "", "", err
	}
	return g.GetSubject(), id, nil
}
