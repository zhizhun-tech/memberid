package oidcprovider

import (
	"context"
	"maps"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/zhizhun-tech/memberid/internal/identity"
	"github.com/zitadel/oidc/v3/pkg/oidc"
)

// A snapshot bounds implicit renewal and each issued token. An explicit
// application-level request takes a fresh snapshot after checking approval.
type consentLimit struct {
	Since      int64             `json:"since"`
	Offline    bool              `json:"offline"`
	Recipients map[string]string `json:"recipients"`
	ScopeIDs   map[string]string `json:"scopeIds,omitempty"`

	// Only used to evaluate this request. UserInfo checks continuous coverage.
	emailPreauthorized bool
}

func (s *storage) requestedConsent(ctx context.Context, db databaseReader, r *authorizationRequest, c client) (*consentLimit, error) {
	if r.MemberID == "" || r.ClientID == "" || r.SAML != nil {
		return nil, nil
	}
	issuer := s.service.configuration.Issuer
	userinfo := issuer + identity.UserInfoPath
	cover := &consentLimit{Offline: slices.Contains(r.Scopes, oidc.ScopeOfflineAccess), Recipients: map[string]string{}}
	for _, scope := range r.Scopes {
		if scope == oidc.ScopeOfflineAccess {
			continue
		}
		if id, ok := apiScope(scope); ok {
			cover.Recipients[scope] = r.APIAccess[id].URI
			continue
		}
		// A generic online waiver historically covered no email. Only a
		// request that started under the new disclosure may ask for it.
		if scope == "email" && c.localPolicy && slices.Contains(r.Audience, userinfo) {
			var policy string
			err := db.QueryRow(ctx, `SELECT coalesce((SELECT email_sharing FROM oidc_application_enablements
 WHERE organization_id=$1 AND client_id=$2 AND email_since<=$3),'disabled')`,
				identity.ParseKey[identity.Organization](r.OrganizationID), identity.ParseKey[identity.OIDCApplication](r.ClientID), r.RequestOrder).Scan(&policy)
			if err != nil {
				return nil, err
			}
			if policy != "disabled" {
				cover.emailPreauthorized = policy == "organization" && !cover.Offline
				cover.Recipients[identity.ManagedEmailConsent] = userinfo
				continue
			}
		}
		if c.registration.Preauthorized && !cover.Offline {
			continue
		}
		switch scope {
		case identity.ManagementScope:
			cover.Recipients[scope] = issuer + identity.ManagementResourcePath
		case organizationReadScope:
			cover.Recipients[scope] = issuer + currentOrganizationPath
		case c.registration.EvidenceScope:
			cover.Recipients[scope] = c.registration.EvidenceAudience
		default:
			if slices.Contains(r.Audience, userinfo) {
				cover.Recipients[scope] = userinfo
			}
		}
	}
	// A delegation adds a distinct actor and target. Do not treat consent
	// to the source API as approval of that additional access.
	if d := r.Delegation; d != nil {
		for _, scope := range d.TargetScopes {
			cover.Recipients["delegation/"+d.ID+"/"+d.Target.ScopeToken(scope)] = d.Target.ResourceURI
		}
	}
	if len(cover.Recipients) == 0 {
		return nil, nil
	}
	return cover, nil
}

// Consent covers exactly the definitions bound to the reviewed request.
func (g *grant) bindConsentScopes() error {
	c := g.Consent
	c.ScopeIDs = make(map[string]string)
	for scope := range c.Recipients {
		if resource, ok := apiScope(scope); ok {
			_, name, _ := strings.Cut(scope, "/")
			id := g.APIAccess[resource].ScopeIDs[name]
			if id == "" {
				return oidc.ErrInvalidScope()
			}
			c.ScopeIDs[scope] = id
		}
	}
	return nil
}

// Eligibility, resource approval and scope selection are checked separately.
// An organization decision never creates an individual approval.
func (g *grant) covered(ctx context.Context, db databaseReader) (map[string]bool, error) {
	c := g.Consent
	if c.Since == 0 {
		if err := g.bindConsentScopes(); err != nil {
			return nil, err
		}
	}
	var names []string
	err := db.QueryRow(ctx, `WITH evidence AS (
  SELECT permission,recipient,scope_id,approved_order,withdrawn_order FROM oauth_personal_consents
    WHERE organization_id=$1 AND member_id=$2 AND client_id=$3 AND (NOT $4 OR offline)
  UNION ALL
  SELECT permission,recipient,scope_id,approved_order,withdrawn_order FROM oauth_organization_consents
    WHERE organization_id=$1 AND client_id=$3 AND (NOT $4 OR offline)
 ), covered AS (
   SELECT permission FROM evidence e WHERE
     (scope_id IS NULL AND ($7::jsonb->>permission) IS NULL AND ($5::jsonb->>permission)=recipient)
     OR (scope_id::text=($7::jsonb->>permission) AND EXISTS (
       SELECT FROM oauth_api_scope_identities d WHERE d.id=e.scope_id AND NOT d.retired
         AND d.resource_id::text||'/'||d.name=e.permission))
   GROUP BY permission
   HAVING CASE WHEN $6::bigint=0 THEN bool_or(withdrawn_order IS NULL)
     ELSE range_agg(int8range(approved_order,withdrawn_order)) @> int8range($6,NULL) END
 )
 SELECT ARRAY(SELECT permission FROM covered)`, identity.ParseKey[identity.Organization](g.OrganizationID), identity.ParseKey[identity.Member](g.MemberID), identity.ParseKey[identity.OIDCApplication](g.ClientID), c.Offline, c.Recipients, c.Since, c.ScopeIDs).Scan(&names)
	if err != nil {
		return nil, err
	}
	result := map[string]bool{}
	for _, name := range names {
		result[name] = true
	}
	if c.emailPreauthorized {
		result[identity.ManagedEmailConsent] = true
	}
	return result, nil
}

func (service *Service) consentNeeded(ctx context.Context, r *authorizationRequest, policy loginPolicy, member, org string) (bool, error) {
	if slices.Contains(r.prompts(), "consent") {
		return true, nil
	}
	if r.SAML != nil || r.ClientID == "" || policy.registration.SubjectKind != "member" || member == "" {
		return !policy.registration.Preauthorized, nil
	}
	c, err := service.storage.client(ctx, r.ClientID)
	if err != nil {
		return false, err
	}
	copy := *r
	copy.MemberID, copy.OrganizationID = member, org
	copy.Consent, err = service.storage.requestedConsent(ctx, service.store.Database(), &copy, c)
	if err != nil {
		return false, err
	}
	if copy.Consent == nil {
		return false, nil
	}
	current, err := copy.covered(ctx, service.store.Database())
	return len(current) != len(copy.Consent.Recipients), err
}

// Save the decision in the code transaction. The client lock serializes
// withdrawal with consent, redemption and renewal. A stale form cannot
// silently approve something withdrawn since the interaction began.
func (s *storage) approveConsent(ctx context.Context, tx pgx.Tx, r *authorizationRequest, c client) error {
	consent, err := s.requestedConsent(ctx, tx, r, c)
	if err != nil {
		return err
	}
	r.Consent = consent
	if r.Consent == nil {
		return nil
	}
	if r.RequestOrder == 0 {
		return oidc.ErrInvalidGrant()
	}
	org, member, clientID := identity.ParseKey[identity.Organization](r.OrganizationID), identity.ParseKey[identity.Member](r.MemberID), identity.ParseKey[identity.OIDCApplication](r.ClientID)
	current, err := r.covered(ctx, tx)
	if err != nil {
		return err
	}
	if err := tx.QueryRow(ctx, "SELECT nextval('authentication_order')").Scan(&r.Consent.Since); err != nil {
		return err
	}
	force := slices.Contains(r.prompts(), "consent")
	for _, scope := range slices.Sorted(maps.Keys(r.Consent.Recipients)) {
		id, name, _ := strings.Cut(scope, "/")
		if approved, required := r.APIAccess[id].adminConsent[name]; required {
			// Rechecked under the resource and client locks. Even an explicit
			// prompt cannot create a personal grant for this permission.
			if !approved || !current[scope] {
				return oidc.ErrInvalidGrant()
			}
			continue
		}
		if !force && current[scope] {
			continue
		}
		if !r.Approved {
			return oidc.ErrInvalidGrant()
		}
		recipient := r.Consent.Recipients[scope]
		definition := identity.OptionalKey[identity.APIScope](r.Consent.ScopeIDs[scope])
		offline := c.registration.Refresh && c.registration.CanRenew()
		var stale bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT FROM oauth_personal_consents
    WHERE organization_id=$1 AND member_id=$2 AND client_id=$3 AND scope_id IS NOT DISTINCT FROM $7::uuid AND ($7 IS NOT NULL OR recipient=$4) AND permission=$5 AND withdrawn_order>$6)`,
			org, member, clientID, recipient, scope, r.RequestOrder, definition).Scan(&stale); err != nil {
			return err
		}
		if stale {
			return oidc.ErrInvalidGrant()
		}
		if offline {
			if _, err := tx.Exec(ctx, `UPDATE oauth_personal_consents SET withdrawn_order=$6
     WHERE organization_id=$1 AND member_id=$2 AND client_id=$3 AND scope_id IS NOT DISTINCT FROM $7::uuid AND ($7 IS NOT NULL OR recipient=$4) AND permission=$5 AND NOT offline AND withdrawn_order IS NULL`,
				org, member, clientID, recipient, scope, r.Consent.Since, definition); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `INSERT INTO oauth_personal_consents(organization_id,member_id,client_id,recipient,permission,approved_order,offline,scope_id)
    VALUES($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT DO NOTHING`, org, member, clientID, recipient, scope, r.Consent.Since, offline, definition); err != nil {
			return err
		}
	}
	return nil
}

// Check every non-API permission and project the still-covered API subset.
// A later approval never retroactively changes this snapshot.
func (g grant) consentScopes(ctx context.Context, db databaseReader, requested grantScopes) (grantScopes, error) {
	if g.Consent == nil {
		return requested, nil
	}
	covered, err := g.covered(ctx, db)
	if err != nil {
		return nil, err
	}
	for scope := range g.Consent.Recipients {
		// UserInfo checks optional email disclosure with the current address.
		// Losing it does not invalidate the rest of the token.
		if scope != identity.ManagedEmailConsent && !covered[scope] && (!isAPIScope(scope) || strings.HasPrefix(scope, "delegation/")) {
			return nil, oidc.ErrInvalidGrant()
		}
	}
	return slices.DeleteFunc(slices.Clone(requested), func(scope string) bool { return isAPIScope(scope) && !covered[scope] }), nil
}
