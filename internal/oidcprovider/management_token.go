package oidcprovider

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/identity"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
)

// ManagementTokenVerifier uses the issuer's public keys and live grant store.
// It identifies a caller. The operation service resolves its current authority.
func ManagementTokenVerifier(installation *config.Loaded, store *identity.Store) func(context.Context, string) (identity.Principal, error) {
	storage := &storage{service: &Service{configuration: installation, store: store, now: time.Now}}
	verifier := op.NewAccessTokenVerifier(installation.Issuer, &op.OpenIDKeySet{Storage: storage}, op.WithSupportedAccessTokenSigningAlgorithms("RS256"))
	audience := []string{installation.Issuer + identity.ManagementResourcePath}
	return func(ctx context.Context, token string) (identity.Principal, error) {
		claims, err := op.VerifyAccessToken[*organizationAccessClaims](ctx, token, verifier)
		if err != nil || claims.TokenUse != "access" || !validTokenID(claims.JWTID) || !slices.Equal(claims.Audience, audience) ||
			!slices.Contains(claims.Scopes, identity.ManagementScope) || claims.NotBefore.AsTime().After(time.Now()) {
			return identity.Principal{}, identity.ErrManagementSession
		}
		source, err := storage.tokenSource(ctx, claims.JWTID)
		if err != nil {
			return identity.Principal{}, identity.ErrManagementVerificationUnavailable
		}
		if source == applicationToken {
			principal, org, err := store.VerifyApplicationToken(ctx, claims.Subject, claims.JWTID, claims.ClientID)
			if err != nil && !errors.Is(err, identity.ErrManagementSession) {
				return identity.Principal{}, identity.ErrManagementVerificationUnavailable
			}
			if err != nil || org != claims.OrganizationID {
				return identity.Principal{}, identity.ErrManagementSession
			}
			return principal, nil
		}
		if source != grantAccessToken {
			return identity.Principal{}, identity.ErrManagementSession
		}
		g, err := storage.accessGrant(ctx, claims.JWTID, claims.Subject)
		if errors.Is(err, oidc.ErrServerError()) {
			return identity.Principal{}, identity.ErrManagementVerificationUnavailable
		}
		if err != nil || !g.ExplicitResources || g.MemberID == "" || g.ClientID != claims.ClientID || g.OrganizationID != claims.OrganizationID ||
			!slices.Equal(g.Audience, audience) || !slices.Contains(g.Scopes, identity.ManagementScope) {
			return identity.Principal{}, identity.ErrManagementSession
		}
		return identity.ManagementBearerPrincipal(g.MemberID, g.ID, g.ClientID), nil
	}
}
