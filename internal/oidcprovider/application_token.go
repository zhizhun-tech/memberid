package oidcprovider

import (
	"context"
	"errors"
	"slices"

	"github.com/jackc/pgx/v5"
	"github.com/zhizhun-tech/memberid/internal/identity"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
)

type applicationOrganizationKey struct{}

type applicationTokenRequest struct {
	identity.ApplicationIdentity
	resource string
	scopes   []string
}

func (r *applicationTokenRequest) GetSubject() string    { return r.ID }
func (r *applicationTokenRequest) GetAudience() []string { return []string{r.resource} }
func (r *applicationTokenRequest) GetScopes() []string   { return r.scopes }

func (s *storage) ClientCredentials(ctx context.Context, id, secret string) (op.Client, error) {
	if inUse, err := s.service.store.UsesServiceKeys(ctx, id); err != nil || inUse {
		return nil, oidc.ErrInvalidClient()
	}
	if err := s.AuthorizeClientIDSecret(ctx, id, secret); err != nil {
		return nil, err
	}
	return s.client(ctx, id)
}

func (s *storage) ClientCredentialsTokenRequest(ctx context.Context, id string, scopes []string) (op.TokenRequest, error) {
	org, _ := ctx.Value(applicationOrganizationKey{}).(string)
	if !identity.ValidID(org, identity.OrganizationKind) {
		return nil, oidc.ErrInvalidRequest().WithDescription("Select an organization using memberid_organization")
	}
	targets := requestedResources(ctx)
	if len(targets) != 1 {
		return nil, oidc.ErrInvalidTarget()
	}
	issuer := s.service.configuration.Issuer
	switch targets[0] {
	case issuer + identity.ManagementResourcePath:
		if !slices.Equal(scopes, []string{identity.ManagementScope}) {
			return nil, oidc.ErrInvalidScope()
		}
	case issuer + identity.SCIMResourcePath:
		if len(scopes) == 0 {
			return nil, oidc.ErrInvalidScope()
		}
		var unique []string
		for _, scope := range scopes {
			if !slices.Contains(identity.SCIMScopes(), scope) {
				return nil, oidc.ErrInvalidScope()
			}
			if !slices.Contains(unique, scope) {
				unique = append(unique, scope)
			}
		}
		scopes = unique
	default:
		return nil, oidc.ErrInvalidTarget()
	}
	resolve := s.service.store.AssignedApplicationIdentity
	if slices.Equal(scopes, []string{identity.SCIMNameLookup}) {
		resolve = s.service.store.OwnerDirectoryIdentity
	}
	assigned, err := resolve(ctx, id, org)
	if errors.Is(err, identity.ErrNotFound) {
		return nil, oidc.ErrUnauthorizedClient()
	}
	if err != nil {
		return nil, oidc.ErrServerError()
	}
	return &applicationTokenRequest{assigned, targets[0], scopes}, nil
}

// withSCIMToken binds the signed access token to its live permissions. Keep
// the authorization, visibility, counts and resource reads in one snapshot.
func (s *Service) withSCIMToken(ctx context.Context, token string, read func(pgx.Tx, identity.SCIMAccess) error) error {
	issuer := s.configuration.Issuer
	ctx = op.ContextWithIssuer(ctx, issuer)
	claims, err := op.VerifyAccessToken[*organizationAccessClaims](ctx, token, s.protocol.AccessTokenVerifier(ctx))
	if err != nil || claims.TokenUse != "access" || !validTokenID(claims.JWTID) ||
		!slices.Equal(claims.Audience, []string{issuer + identity.SCIMResourcePath}) ||
		claims.NotBefore.AsTime().After(s.now()) || claims.Expiration.AsTime().Sub(claims.IssuedAt.AsTime()) > accessLifetime {
		return identity.ErrInvalidSCIMToken
	}
	return pgx.BeginTxFunc(ctx, s.store.Database(), pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		access, err := identity.SCIMTokenAccess(ctx, tx, claims.Subject, claims.JWTID, claims.ClientID)
		if err != nil {
			return err
		}
		if access.OrganizationID != claims.OrganizationID || !slices.Equal(access.IssuedScopes, claims.Scopes) || access.ExpiresAt.Unix() != claims.Expiration.AsTime().Unix() {
			return identity.ErrInvalidSCIMToken
		}
		return read(tx, access)
	})
}
