package oidcprovider

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/identity"
	"github.com/zitadel/oidc/v3/pkg/oidc"
)

// GrantScopeEvaluator inspects the full grant, never a narrowed token. It
// performs the same local checks as issuance without attempting renewal.
func GrantScopeEvaluator(installation *config.Loaded) identity.GrantScopeEvaluator {
	s := &storage{service: &Service{configuration: installation, now: time.Now}}
	return func(ctx context.Context, tx pgx.Tx, id string) ([]string, error) {
		var g grant
		row := tx.QueryRow(ctx, `SELECT g.id,g.data,`+grantBindingColumns+`
 FROM oidc_grants g JOIN authentication_sessions s ON s.id=g.session_id AND s.authentication_factor_id=g.authentication_factor_id
 WHERE g.id=$1`, identity.ParseRuntimeUUID(id))
		if _, err := scanTokenGrant(row, &g); err != nil {
			if errors.Is(err, oidc.ErrInvalidGrant()) || errors.Is(err, pgx.ErrNoRows) {
				return nil, identity.ErrGrantEvidenceUnavailable
			}
			return nil, err
		}
		if len(g.APIAccess) == 0 || g.Delegated {
			return nil, identity.ErrGrantEvidenceUnavailable
		}
		for _, scope := range g.Scopes {
			if resource, ok := apiScope(scope); ok && g.APIAccess[resource].Consumer == "" {
				return nil, identity.ErrGrantEvidenceUnavailable
			}
		}
		if err := s.checkEligibility(ctx, tx, &g, true); err != nil {
			if errors.Is(err, oidc.ErrInvalidGrant()) || errors.Is(err, oidc.ErrInvalidClient()) {
				return nil, identity.ErrIneligible
			}
			return nil, err
		}
		return g.availableScopes(ctx, tx)
	}
}
