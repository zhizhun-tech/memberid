package oidcprovider

import (
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/zhizhun-tech/memberid/internal/identity"
	"github.com/zitadel/oidc/v3/pkg/oidc"
)

type originalScopesKey struct{}

// Keep the approved revisions with the interaction, grant and access token.
// A generic login pins its consumer decision when the organization is chosen.
type apiBinding struct {
	Client         string `json:"client"`
	Consumer       string `json:"consumer,omitempty"`
	OrganizationID string `json:"organizationId,omitempty"`
	URI            string `json:"uri"`
}

func apiScope(scope string) (string, bool) {
	id, _, ok := strings.Cut(scope, "/")
	return id, ok && identity.ValidID(id, identity.APIResourceKind)
}

func (s *storage) bindAPI(ctx context.Context, c client, scopes, targets []string) (map[string]apiBinding, error) {
	var id string
	for _, scope := range scopes {
		if prefix, ok := apiScope(scope); ok {
			if id != "" && prefix != id {
				return nil, oidc.ErrInvalidTarget()
			}
			id = prefix
		}
	}
	if id == "" {
		return nil, nil
	}
	if !c.localPolicy || len(targets) != 1 {
		return nil, oidc.ErrInvalidTarget()
	}
	if original, ok := ctx.Value(originalScopesKey{}).([]string); ok && !slices.Equal(original, scopes) {
		return nil, oidc.ErrInvalidScope()
	}
	org := c.registration.OrganizationID
	if selected, ok := ctx.Value(launchOrganizationKey{}).(string); ok {
		if !identity.ValidID(selected, identity.OrganizationKind) || org != "" && org != selected {
			return nil, oidc.ErrInvalidTarget()
		}
		org = selected
	}
	approved, err := identity.ReadApprovedAPI(ctx, s.service.store.Database(), org, c.GetID(), id)
	if errors.Is(err, identity.ErrNotFound) || errors.Is(err, identity.ErrIneligible) {
		return nil, oidc.ErrInvalidTarget()
	}
	if err != nil {
		return nil, oidc.ErrServerError()
	}
	if targets[0] != approved.Resource.ResourceURI {
		return nil, oidc.ErrInvalidTarget()
	}
	for i, scope := range scopes {
		if scope == "openid" || scope == "offline_access" {
			continue
		}
		if slices.Contains(scopes[:i], scope) || !slices.ContainsFunc(approved.Resource.Scopes, func(v identity.APIScope) bool { return approved.Resource.ScopeToken(v.Name) == scope }) {
			return nil, oidc.ErrInvalidScope()
		}
	}
	return map[string]apiBinding{id: {Client: approved.ClientRevision, Consumer: approved.ConsumerRevision, OrganizationID: org, URI: targets[0]}}, nil
}

func (g *grant) approvedAPI(ctx context.Context, db databaseReader, org, id string) (identity.ApprovedAPI, error) {
	binding := g.APIAccess[id]
	if binding.OrganizationID != "" && binding.OrganizationID != org {
		return identity.ApprovedAPI{}, identity.ErrIneligible
	}
	api, err := identity.ReadApprovedAPI(ctx, db, org, g.ClientID, id)
	if err != nil {
		return identity.ApprovedAPI{}, err
	}
	if binding.URI != api.Resource.ResourceURI || binding.Client != api.ClientRevision || binding.Consumer != "" && binding.Consumer != api.ConsumerRevision {
		return identity.ApprovedAPI{}, identity.ErrIneligible
	}
	for _, scope := range g.Scopes {
		if prefix, ok := apiScope(scope); ok && prefix == id && !slices.ContainsFunc(api.Resource.Scopes, func(s identity.APIScope) bool {
			return api.Resource.ScopeToken(s.Name) == scope
		}) {
			return identity.ApprovedAPI{}, identity.ErrIneligible
		}
	}
	return api, nil
}

func (g *grant) selectAPIConsumer(ctx context.Context, db databaseReader, org string) error {
	for id, b := range g.APIAccess {
		api, err := g.approvedAPI(ctx, db, org, id)
		if err != nil {
			return err
		}
		b.Consumer, b.OrganizationID = api.ConsumerRevision, org
		g.APIAccess[id] = b
	}
	return nil
}

// Lock before the session and grant. Resource changes revoke grants under
// the corresponding exclusive lock. Decision changes lock the client.
func (g *grant) lockAPIs(ctx context.Context, tx pgx.Tx) error {
	if len(g.APIAccess) == 0 {
		return nil
	}
	var ids []string
	for id := range g.APIAccess {
		ids = append(ids, id)
	}
	_, err := tx.Exec(ctx, "SELECT id FROM oauth_api_resources WHERE id=ANY($1) ORDER BY id FOR SHARE", ids)
	return err
}

func (g *grant) checkAPIs(ctx context.Context, db databaseReader) error {
	for id, b := range g.APIAccess {
		if b.Consumer == "" || g.OrganizationID == "" || b.OrganizationID != g.OrganizationID {
			return oidc.ErrInvalidGrant()
		}
		if _, err := g.approvedAPI(ctx, db, g.OrganizationID, id); err != nil {
			return grantEligibilityError(err)
		}
	}
	return nil
}

func (g *grant) APIRequiresOfflineConsent() bool {
	return len(g.APIAccess) > 0 && slices.Contains(g.Scopes, "offline_access")
}

func (g *grant) apiConsent(ctx context.Context, db databaseReader, org string) ([]string, bool, error) {
	descriptions := []string{"stable Member ID and organization ID"}
	preauthorized := org != ""
	for id, b := range g.APIAccess {
		// At organization launch the initial policy lookup precedes selection.
		if org == "" {
			org = b.OrganizationID
		}
		api, err := g.approvedAPI(ctx, db, org, id)
		if err != nil {
			return nil, false, err
		}
		preauthorized = preauthorized && api.Preauthorized && b.Consumer != ""
		descriptions = append(descriptions, api.Resource.DisplayName+" ("+b.URI+", owner "+api.Resource.OwnerOrganizationID+")")
		for _, scope := range api.Resource.Scopes {
			token := api.Resource.ScopeToken(scope.Name)
			if slices.Contains(g.Scopes, token) {
				descriptions = append(descriptions, token+" — "+scope.Description)
			}
		}
	}
	if slices.Contains(g.Scopes, "offline_access") {
		descriptions = append(descriptions, "offline access to renew this grant while you are away")
		preauthorized = false
	}
	return descriptions, preauthorized, nil
}

func (g grant) apiToken(target string, requested []string) (grant, error) {
	var effective grantScopes
	for _, scope := range g.Scopes {
		if id, ok := apiScope(scope); ok && g.APIAccess[id].URI == target {
			effective = append(effective, scope)
		}
	}
	if len(effective) == 0 {
		return grant{}, oidc.ErrInvalidTarget()
	}
	if len(requested) > 0 {
		for i, scope := range requested {
			if !slices.Contains(effective, scope) || slices.Contains(requested[:i], scope) {
				return grant{}, oidc.ErrInvalidScope()
			}
		}
		effective = requested
	}
	g.Audience, g.Scopes = []string{target}, effective
	return g, nil
}
