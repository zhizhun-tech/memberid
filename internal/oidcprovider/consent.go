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

// A grant freezes the approved ceiling. Consent can outlive that grant, but
// never add a permission to it. Require uninterrupted coverage since issuance.
type consentLimit struct {
	Since      int64             `json:"since"`
	Offline    bool              `json:"offline"`
	Recipients map[string]string `json:"recipients"`
}

func (s *storage) requestedConsent(r *authorizationRequest, c client) *consentLimit {
	if r.MemberID == "" || r.ClientID == "" || r.SAML != nil {
		return nil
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
		return nil
	}
	return cover
}

// Eligibility, resource approval and scope selection are checked separately.
// An organization decision never creates an individual approval.
func (g *grant) covered(ctx context.Context, db databaseReader) (map[string]bool, error) {
	c := g.Consent
	var names []string
	err := db.QueryRow(ctx, `WITH evidence AS (
  SELECT permission,recipient,approved_order,withdrawn_order FROM oauth_personal_consents
    WHERE organization_id=$1 AND member_id=$2 AND client_id=$3 AND (NOT $4 OR offline)
  UNION ALL
  SELECT permission,recipient,approved_order,withdrawn_order FROM oauth_organization_consents
    WHERE organization_id=$1 AND client_id=$3 AND (NOT $4 OR offline)
 ), covered AS (
   SELECT permission FROM evidence WHERE ($5::jsonb->>permission)=recipient
   GROUP BY permission
   HAVING CASE WHEN $6::bigint=0 THEN bool_or(withdrawn_order IS NULL)
     ELSE range_agg(int8range(approved_order,withdrawn_order)) @> int8range($6,NULL) END
 )
 SELECT ARRAY(SELECT permission FROM covered)`, identity.ParseKey[identity.Organization](g.OrganizationID), identity.ParseKey[identity.Member](g.MemberID), identity.ParseKey[identity.OIDCApplication](g.ClientID), c.Offline, c.Recipients, c.Since).Scan(&names)
	if err != nil {
		return nil, err
	}
	result := map[string]bool{}
	for _, name := range names {
		result[name] = true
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
	copy.Consent = service.storage.requestedConsent(&copy, c)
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
	r.Consent = s.requestedConsent(r, c)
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
		if !force && current[scope] {
			continue
		}
		if !r.Approved {
			return oidc.ErrInvalidGrant()
		}
		recipient := r.Consent.Recipients[scope]
		offline := c.registration.Refresh && c.registration.CanRenew()
		var stale bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT FROM oauth_personal_consents
    WHERE organization_id=$1 AND member_id=$2 AND client_id=$3 AND recipient=$4 AND permission=$5 AND withdrawn_order>$6)`,
			org, member, clientID, recipient, scope, r.RequestOrder).Scan(&stale); err != nil {
			return err
		}
		if stale {
			return oidc.ErrInvalidGrant()
		}
		if offline {
			if _, err := tx.Exec(ctx, `UPDATE oauth_personal_consents SET withdrawn_order=$6
     WHERE organization_id=$1 AND member_id=$2 AND client_id=$3 AND recipient=$4 AND permission=$5 AND NOT offline AND withdrawn_order IS NULL`,
				org, member, clientID, recipient, scope, r.Consent.Since); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `INSERT INTO oauth_personal_consents(organization_id,member_id,client_id,recipient,permission,approved_order,offline)
    VALUES($1,$2,$3,$4,$5,$6,$7) ON CONFLICT DO NOTHING`, org, member, clientID, recipient, scope, r.Consent.Since, offline); err != nil {
			return err
		}
	}
	return nil
}

// Check every non-API permission and project the still-covered API subset.
// A lost permission cannot return to this grant after later reapproval.
func (g grant) consentScopes(ctx context.Context, db databaseReader, requested grantScopes) (grantScopes, error) {
	if g.Consent == nil {
		return requested, nil
	}
	covered, err := g.covered(ctx, db)
	if err != nil {
		return nil, err
	}
	for scope := range g.Consent.Recipients {
		if !covered[scope] && (!isAPIScope(scope) || strings.HasPrefix(scope, "delegation/")) {
			return nil, oidc.ErrInvalidGrant()
		}
	}
	return slices.DeleteFunc(slices.Clone(requested), func(scope string) bool { return isAPIScope(scope) && !covered[scope] }), nil
}
