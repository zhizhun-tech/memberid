package oidcprovider

import (
	"context"
	"errors"
	"maps"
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
	PolicyBound     bool              `json:"policyBound,omitempty"`
	activeURIs      []string          // Populated only under the issuance lock.
	suspended       bool              // Recomputed under the same lock, never persisted.
	adminConsent    map[string]bool   // Administrator-only scope names and current organization coverage.
	ScopeIDs        map[string]string `json:"scopeIds"`
	Client          string            `json:"client"`
	Consumer        string            `json:"consumer,omitempty"`
	OrganizationID  string            `json:"organizationId,omitempty"`
	URI             string            `json:"uri"`
	ClientVersion   int64             `json:"clientVersion,omitempty"`
	ConsumerVersion int64             `json:"consumerVersion,omitempty"`
	ConsentRequired bool              `json:"consentRequired,omitempty"`
}

func apiScope(scope string) (string, bool) {
	id, _, ok := strings.Cut(scope, "/")
	return id, ok && identity.ValidID(id, identity.APIResourceKind)
}

func (s *storage) bindAPI(ctx context.Context, c client, scopes, targets []string, prefixes map[string]string) (map[string]apiBinding, error) {
	userinfo := s.service.configuration.Issuer + identity.UserInfoPath
	permissions := make(map[string][]string)
	for _, scope := range scopes {
		if id, ok := apiScope(scope); ok {
			permissions[id] = append(permissions[id], scope)
		}
	}
	if len(permissions) == 0 && !slices.Contains(targets, userinfo) {
		return nil, nil
	}
	if !c.localPolicy {
		return nil, oidc.ErrInvalidTarget()
	}
	remaining := make(map[string]bool, len(targets))
	for _, uri := range targets {
		if uri == "" || remaining[uri] {
			return nil, oidc.ErrInvalidTarget()
		}
		remaining[uri] = true
	}
	includeIdentity := remaining[userinfo]
	delete(remaining, userinfo)
	if len(remaining) != len(permissions) {
		return nil, oidc.ErrInvalidTarget()
	}
	for i, scope := range scopes {
		if slices.Contains(scopes[:i], scope) {
			return nil, oidc.ErrInvalidScope()
		}
		if _, ok := apiScope(scope); !ok && scope != "openid" && scope != "offline_access" && !(includeIdentity && userInfoScope(scope)) {
			return nil, oidc.ErrInvalidScope()
		}
	}
	org := c.registration.OrganizationID
	if selected, ok := ctx.Value(launchOrganizationKey{}).(string); ok {
		if !identity.ValidID(selected, identity.OrganizationKind) || org != "" && org != selected {
			return nil, oidc.ErrInvalidTarget()
		}
		org = selected
	}
	access := make(map[string]apiBinding, len(permissions))
	for id, names := range permissions {
		approved, err := identity.ReadDelegatedRequest(ctx, s.service.store.Database(), org, c.GetID(), id)
		if errors.Is(err, identity.ErrNotFound) || errors.Is(err, identity.ErrIneligible) || err == nil && !approved.Resource.Enabled {
			return nil, oidc.ErrInvalidTarget()
		}
		if err != nil {
			return nil, oidc.ErrServerError()
		}
		uris, err := registeredURIs(ctx, s.service.store.Database(), id)
		if err != nil {
			return nil, err
		}
		var selected string
		for _, uri := range uris {
			if remaining[uri] {
				selected = uri
				delete(remaining, uri)
				break
			}
		}
		if selected == "" {
			return nil, oidc.ErrInvalidTarget()
		}
		for _, name := range names {
			if p := prefixes[name]; p != "" && !slices.Contains(uris, p) {
				return nil, oidc.ErrInvalidTarget()
			}
			if !hasAPIScope(approved.Resource, name) {
				return nil, oidc.ErrInvalidScope()
			}
		}
		b := bindingFor(approved, org, names)
		b.URI = selected
		access[id] = b
	}
	return access, nil
}

func bindingFor(approved identity.ApprovedAPI, org string, requested []string) apiBinding {
	ids := make(map[string]string, len(requested))
	for _, scope := range approved.Resource.Scopes {
		if slices.Contains(requested, approved.Resource.ScopeToken(scope.Name)) {
			ids[scope.Name] = scope.ID
		}
	}
	return apiBinding{PolicyBound: approved.Policy != "", ScopeIDs: ids, Client: approved.ClientRevision, Consumer: approved.ConsumerRevision, OrganizationID: org, URI: approved.Resource.ResourceURI, ClientVersion: approved.ClientVersion,
		ConsumerVersion: approved.ConsumerVersion, ConsentRequired: org != "" && !approved.Preauthorized}
}

func userInfoScope(scope string) bool {
	switch scope {
	case "openid", "profile", "email", "phone", "groups":
		return true
	}
	return false
}

func hasAPIScope(r identity.APIResource, token string) bool {
	return slices.ContainsFunc(r.Scopes, func(s identity.APIScope) bool { return s.AllowsMember() && r.ScopeToken(s.Name) == token })
}

func (g *grant) approvedAPI(ctx context.Context, db databaseReader, org, id string) (identity.ApprovedAPI, error) {
	api, err := g.checkAPIBinding(ctx, db, org, id)
	if err == nil && !api.Resource.Enabled {
		return identity.ApprovedAPI{}, identity.ErrIneligible
	}
	return api, err
}

func (g *grant) checkAPIBinding(ctx context.Context, db databaseReader, org, id string) (identity.ApprovedAPI, error) {
	binding := g.APIAccess[id]
	if binding.OrganizationID != "" && binding.OrganizationID != org {
		return identity.ApprovedAPI{}, identity.ErrIneligible
	}
	read := identity.ReadStoredAPIApproval
	if binding.PolicyBound || binding.Consumer == "" {
		read = identity.ReadDelegatedRequest
	}
	api, err := read(ctx, db, org, g.ClientID, id)
	if err != nil {
		return identity.ApprovedAPI{}, err
	}
	if binding.Client != api.ClientRevision || binding.Consumer != "" && binding.Consumer != api.ConsumerRevision {
		return identity.ApprovedAPI{}, identity.ErrIneligible
	}
	for _, scope := range g.Scopes {
		prefix, name, qualified := strings.Cut(scope, "/")
		if g.Delegated || !qualified || prefix != id {
			continue
		}
		if !slices.ContainsFunc(api.Resource.Scopes, func(s identity.APIScope) bool {
			return s.Name == name && s.ID != "" && s.ID == binding.ScopeIDs[name]
		}) || binding.ClientVersion < api.ClientScopes[name] || binding.Consumer != "" && binding.ConsumerVersion < api.ConsumerScopes[name] {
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
		if b.Consumer == "" {
			b.PolicyBound = api.Policy != ""
			b.Consumer, b.OrganizationID = api.ConsumerRevision, org
			b.ConsumerVersion, b.ConsentRequired = api.ConsumerVersion, !api.Preauthorized
		}
		g.APIAccess[id] = b
	}
	return nil
}

func (g *grant) apiResourceIDs() []identity.APIResourceID {
	ids := make([]identity.APIResourceID, 0, len(g.APIAccess))
	for id := range g.APIAccess {
		ids = append(ids, identity.ParseKey[identity.APIResource](id))
	}
	return ids
}

// Lock before the session and grant. Resource changes revoke grants under
// the corresponding exclusive lock. Decision changes lock the client.
func (g *grant) lockAPIs(ctx context.Context, tx pgx.Tx, extra ...identity.APIResourceID) error {
	if len(g.APIAccess) == 0 && len(extra) == 0 {
		return nil
	}
	ids := append(g.apiResourceIDs(), extra...)
	if g.Delegation != nil {
		ids = append(ids, identity.ParseKey[identity.APIResource](g.Delegation.TargetID))
	}
	_, err := tx.Exec(ctx, "SELECT id FROM oauth_api_resources WHERE id =ANY($1::uuid[]) ORDER BY id FOR SHARE", ids)
	return err
}

func (g *grant) checkAPIs(ctx context.Context, db databaseReader, projecting bool) error {
	if g.Delegation != nil {
		if err := g.checkDelegation(ctx, db, g.OrganizationID); err != nil {
			return grantEligibilityError(err)
		}
	}
	for id, b := range g.APIAccess {
		if b.Consumer == "" || g.OrganizationID == "" || b.OrganizationID != g.OrganizationID {
			return oidc.ErrInvalidGrant()
		}
		api, err := g.checkAPIBinding(ctx, db, g.OrganizationID, id)
		if err != nil {
			return grantEligibilityError(err)
		}
		if g.Consent == nil {
			// A new decision is limited by the live definition. Existing grants
			// use the continuous intervals checked by consentScopes instead.
			b.adminConsent = nil
			check := *g
			check.Consent = &consentLimit{Recipients: map[string]string{}, Offline: slices.Contains(g.Scopes, "offline_access")}
			for _, scope := range api.Resource.Scopes {
				if scope.ConsentBy == "administrator" || api.Policy == "administrators" || slices.Contains(api.ReuseOnly, scope.Name) {
					if _, requested := b.ScopeIDs[scope.Name]; requested {
						check.Consent.Recipients[api.Resource.ScopeToken(scope.Name)] = b.URI
					}
				}
			}
			if len(check.Consent.Recipients) > 0 {
				// Tightening organization policy preserves valid prior
				// consent. Tightening a definition ends personal coverage.
				current, err := check.covered(ctx, db)
				if err != nil {
					return err
				}
				b.adminConsent = map[string]bool{}
				for token := range check.Consent.Recipients {
					_, name, _ := strings.Cut(token, "/")
					b.adminConsent[name] = current[token]
				}
			}
			g.APIAccess[id] = b
		}
		// An AT can retain the original multi-resource approval map. Only
		// its selected recipient must be available. During code or refresh
		// exchange the selection still follows, under the resource lock.
		if projecting {
			b.suspended = !api.Resource.Enabled
			g.APIAccess[id] = b
		} else if !api.Resource.Enabled && slices.ContainsFunc(g.Scopes, func(s string) bool { return strings.HasPrefix(s, id+"/") }) {
			return oidc.ErrInvalidGrant()
		}
	}
	return nil
}

func (g *grant) apiConsent(ctx context.Context, db databaseReader, org string) ([]string, bool, error) {
	descriptions := []string{"openid"}
	preauthorized := org != ""
	for _, id := range slices.Sorted(maps.Keys(g.APIAccess)) {
		b := g.APIAccess[id]
		// At organization launch the initial policy lookup precedes selection.
		if org == "" {
			org = b.OrganizationID
		}
		api, err := g.approvedAPI(ctx, db, org, id)
		if err != nil {
			return nil, false, err
		}
		preauthorized = preauthorized && api.Preauthorized && b.Consumer != "" && !b.ConsentRequired
		descriptions = append(descriptions, api.Resource.DisplayName+" ("+b.URI+", owner "+api.Resource.OwnerOrganizationID+")")
		for _, scope := range api.Resource.Scopes {
			token := api.Resource.ScopeToken(scope.Name)
			if slices.Contains(g.Scopes, token) {
				who := "Member or administrator consent, subject to organization policy"
				if scope.ConsentBy == "administrator" || api.Policy == "administrators" {
					who = "administrator consent required"
				}
				descriptions = append(descriptions, g.scopeName(token)+" — "+scope.Description+" ("+who+")")
			}
		}
	}
	if d := g.Delegation; d != nil {
		if err := g.checkDelegation(ctx, db, org); err != nil {
			return nil, false, err
		}
		preauthorized = false
		if d.ServiceActor != nil {
			descriptions = append(descriptions, "Service actor "+d.ActorName+" ("+d.ActorKind+" "+d.ActorSubjectID+", client "+d.ServiceActor.ClientID+")")
		}
		descriptions = append(descriptions, "Allow "+d.Source.DisplayName+" ("+d.Source.ResourceURI+") to act on your behalf at "+d.Target.DisplayName+" ("+d.Target.ResourceURI+", owner "+d.Target.OwnerOrganizationID+") using "+d.Source.ScopeToken(d.SourceScope))
		for _, scope := range d.Target.Scopes {
			descriptions = append(descriptions, "Delegated permission "+d.Target.ScopeToken(scope.Name)+" — "+scope.Description)
		}
	}
	if slices.Contains(g.Scopes, "offline_access") {
		preauthorized = false
	}
	return descriptions, preauthorized, nil
}

func (g grant) resourceToken(target, userinfo string, requested []string) (grant, error) {
	var effective grantScopes
	for _, scope := range g.Scopes {
		id, qualified := apiScope(scope)
		if target == userinfo && userInfoScope(scope) || qualified && g.APIAccess[id].URI == target {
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
