package oidcprovider

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/zhizhun-tech/memberid/internal/authevent"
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
	// Retain consumed-token lookup until the family expires. Revocation happens only
	// after the protocol layer has authenticated and matched the owning client.
	id, err := scanTokenGrant(s.service.store.Database().QueryRow(ctx, refreshTokenGrant, request.secretHash), &request.grant)
	if err != nil {
		return nil, oidc.ErrInvalidGrant()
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
	replayed, revoked, commitReady := false, false, false
	var reuse authevent.Event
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
		// An offline family may have downscoped away offline_access. Keep
		// the original renewal mode independent of current token scopes.
		if request.SessionRefresh != registered.registration.SessionRefresh || !request.SessionRefresh && !registered.registration.Refresh {
			return oidc.ErrInvalidGrant()
		}
		if err := request.lockAPIs(ctx, tx); err != nil {
			return err
		}
		var sessionID string
		// Lock sessions before grants, matching code issuance and RP-initiated logout.
		var sessionDeadline, absolute *time.Time
		var signInExpiry, horizon, tokenExpiry time.Time
		if err := tx.QueryRow(ctx, "SELECT id,nullif(absolute_expires_at,'infinity'),expires_at FROM authentication_sessions WHERE id=$1 AND revoked_at IS NULL FOR UPDATE", identity.ParseRuntimeUUID(request.SessionID)).Scan(&sessionID, &sessionDeadline, &signInExpiry); err != nil {
			return grantEligibilityError(err)
		}
		if request.SessionRefresh {
			request.AbsoluteExpiry = request.cap(signInExpiry)
		}
		var grantID string
		if err := tx.QueryRow(ctx, "SELECT id,expires_at,nullif(absolute_expires_at,'infinity') FROM oidc_grants WHERE id=$1 AND client_id=$2 AND session_id=$3 AND revoked_at IS NULL FOR UPDATE", identity.ParseRuntimeUUID(request.ID), identity.ParseKey[identity.OIDCApplication](request.ClientID), identity.ParseRuntimeUUID(sessionID)).Scan(&grantID, &horizon, &absolute); err != nil {
			return grantEligibilityError(err)
		}
		for _, limit := range []*time.Time{sessionDeadline, absolute} {
			if limit != nil {
				request.AbsoluteExpiry = request.cap(*limit)
			}
		}
		var consumed *time.Time
		if err := tx.QueryRow(ctx, "SELECT consumed_at,expires_at FROM oidc_refresh_tokens WHERE id=$1 AND grant_id=$2 AND secret_hash=$3 FOR UPDATE", identity.ParseRuntimeUUID(request.tokenID), identity.ParseRuntimeUUID(grantID), request.secretHash).Scan(&consumed, &tokenExpiry); err != nil {
			return grantEligibilityError(err)
		}
		now := s.service.now()
		validUntil := request.cap(minimum(horizon, tokenExpiry))
		if !validUntil.After(now) {
			return oidc.ErrInvalidGrant()
		}
		if consumed != nil {
			replayed = true
			reuse = grantEvent(ctx, &request.grant)
			reuse.EventID, reuse.Type, reuse.Outcome = authevent.NewID(), "oidc.refreshToken.reuse", "detected"
			reuse.Actor = authevent.Actor{Kind: "client", ID: request.ClientID}
			reuse.OccurredAt = s.service.now().UTC()
			changed, err := tx.Exec(ctx, "UPDATE oidc_grants SET revoked_at=$2 WHERE id=$1 AND revoked_at IS NULL", identity.ParseRuntimeUUID(grantID), now)
			revoked, commitReady = changed.RowsAffected() == 1, err == nil
			return err
		}
		if err := s.validateDirectory(ctx, tx, observation, observationErr); err != nil {
			return err
		}
		if err := s.lockMemberOrganization(ctx, tx, &request.grant); err != nil {
			return err
		}
		if err := s.eligible(ctx, tx, &request.grant); err != nil {
			return err
		}
		// Recheck the presented credential after blocking work. Only a genuine
		// hard limit carries over to the replacement.
		now = s.service.now().Truncate(time.Microsecond)
		deadline := request.cap(now.Add(refreshLifetime))
		if !validUntil.After(now) || !canIssue(now, deadline) {
			return oidc.ErrInvalidGrant()
		}
		if _, err := tx.Exec(ctx, "UPDATE oidc_refresh_tokens SET consumed_at=$2 WHERE id=$1", identity.ParseRuntimeUUID(request.tokenID), now); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "UPDATE oidc_grants SET expires_at=$2 WHERE id=$1", identity.ParseRuntimeUUID(grantID), deadline); err != nil {
			return err
		}
		effective, err := request.effectiveGrant(ctx, tx, s.service.configuration.Issuer)
		if err != nil {
			return err
		}
		accessGrant, err = registered.accessForResource(s.service.configuration.Issuer, effective, requestedResources(ctx), request.requestedScopes)
		if err != nil {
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
	if replayed {
		s.recordReuse(reuse, revoked, err, commitReady)
	}
	if err != nil {
		return "", "", time.Time{}, err
	}
	if replayed {
		return "", "", time.Time{}, oidc.ErrInvalidGrant()
	}
	request.grant = accessGrant
	return accessID, nextSecret, expiry, nil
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
