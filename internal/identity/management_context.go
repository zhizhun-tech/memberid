package identity

import (
	"context"
	"time"
)

// AdministratorContext is a point-in-time view. Neither the grant reference
// nor the display hints can stand in for a verified access token.
type AdministratorContext struct {
	ManagementActor
	OrganizationName       string     `json:"organizationName"`
	SourceGrantID          string     `json:"sourceGrantId"`
	RecentlyAuthenticated  bool       `json:"recentlyAuthenticated"`
	GrantExpiresAt         time.Time  `json:"grantExpiresAt"`
	GrantAbsoluteExpiresAt *time.Time `json:"grantAbsoluteExpiresAt,omitempty"`
}

func (service *ManagementService) CurrentAdministrator(ctx context.Context, p Principal) (AdministratorContext, error) {
	if p.kind != memberPrincipal || !p.clientID.Valid() {
		return AdministratorContext{}, ErrForbidden
	}
	return readMemberAuthority(ctx, service.store.pool, p, true)
}

// CheckIdentitySwitch checks both grants in one snapshot. The target bearer
// authenticates the request. The source reference is only a comparison key.
// Report one result for every mismatch, including unknown or withdrawn grants.
func (service *ManagementService) CheckIdentitySwitch(ctx context.Context, p Principal, issuer, sourceGrantID, targetMemberID string) error {
	if p.kind != memberPrincipal || !p.clientID.Valid() {
		return ErrForbidden
	}
	source := ParseRuntimeUUID(sourceGrantID)
	if !source.Valid || !ResourceUUID(source.Bytes).isUUIDv4() || !ValidID(targetMemberID, MemberKind) {
		return ErrInvalid
	}
	if targetMemberID != p.memberID.String() {
		return ErrForbidden
	}
	const query = `WITH eligible AS (
 SELECT candidate.id,candidate.member_id,candidate.session_id,candidate.authentication_factor_id
 FROM oidc_grants candidate
 WHERE candidate.id IN ($1,$2) AND candidate.client_id=$3
 AND candidate.data->>'explicitResources'='true' AND candidate.data->>'factorType'='phone'
 AND candidate.data->'audience' ? $4 AND candidate.data->'scopes' ? $5
 AND EXISTS (SELECT 1` + eligibleBindings + `
    AND m.id=candidate.member_id AND f.type='phone'
    AND EXISTS (SELECT FROM administrators a WHERE a.member_id=m.id)
    AND EXISTS (SELECT 1` + activeMemberGrant + `
        AND g.id=candidate.id AND s.sign_in_order>=m.sign_in_floor))
)
SELECT EXISTS (SELECT FROM eligible src JOIN eligible dst USING (session_id,authentication_factor_id)
 WHERE src.id=$1 AND dst.id=$2 AND dst.member_id=$6 AND src.member_id<>dst.member_id)`
	var allowed bool
	if err := service.store.pool.QueryRow(ctx, query, source, ParseRuntimeUUID(p.grantID), p.clientID,
		issuer+ManagementResourcePath, ManagementScope, p.memberID).Scan(&allowed); err != nil {
		return err
	}
	if !allowed {
		return ErrForbidden
	}
	return nil
}
