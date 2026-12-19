package identity

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

// EligibleIdentity describes an administrator reachable through the current
// Member grant's verified phone. It carries no authority from another Member.
type EligibleIdentity struct {
	MemberID         string `json:"memberId"`
	OrganizationID   string `json:"organizationId"`
	OrganizationName string `json:"organizationName"`
	DisplayName      string `json:"displayName"`
	Platform         bool   `json:"platform"`
}

func (service *ManagementService) managementPhoneSource(ctx context.Context, principal Principal) (factorID string, err error) {
	if principal.kind != memberPrincipal || !principal.clientID.Valid() {
		return "", ErrForbidden
	}
	if _, err = service.store.managementReadActor(ctx, principal); err != nil {
		return
	}
	err = service.store.pool.QueryRow(ctx, `SELECT authentication_factor_id FROM oidc_grants
 WHERE id=$1 AND data->>'factorType'='phone'`, ParseRuntimeUUID(principal.grantID)).Scan(ScanKey[Factor](&factorID))
	if errors.Is(err, pgx.ErrNoRows) {
		err = nil
	}
	return
}

// EligibleIdentities is a self-service identity view, not an organization
// directory. Even platform administrators see only their verified phone's
// currently eligible, explicitly assigned administrator Members here.
func (service *ManagementService) EligibleIdentities(ctx context.Context, principal Principal, after string, limit int) (Page[EligibleIdentity], error) {
	page := Page[EligibleIdentity]{Items: []EligibleIdentity{}}
	cursor, ok := directoryCursor[Member](after, limit)
	if !ok {
		return page, ErrInvalid
	}
	factorID, err := service.managementPhoneSource(ctx, principal)
	if err != nil || factorID == "" {
		return page, err
	}
	rows, err := service.store.pool.Query(ctx, `SELECT m.id,m.organization_id,o.display_name,m.display_name`+eligibleBindings+`
 AND f.id=$1 AND m.id>COALESCE($2,'00000000-0000-0000-0000-000000000000'::uuid) AND EXISTS(SELECT 1 FROM administrators a WHERE a.member_id=m.id)
 ORDER BY m.id LIMIT $3`, ParseKey[Factor](factorID), cursor, limit+1)
	if err != nil {
		return page, err
	}
	defer rows.Close()
	for rows.Next() {
		var item EligibleIdentity
		if err := rows.Scan(ScanKey[Member](&item.MemberID), ScanKey[Organization](&item.OrganizationID), &item.OrganizationName, &item.DisplayName); err != nil {
			return page, err
		}
		if len(page.Items) == limit {
			page.NextAfter = page.Items[len(page.Items)-1].MemberID
			break
		}
		item.Platform = item.OrganizationID == service.store.systemOrganizationID
		page.Items = append(page.Items, item)
	}
	return page, rows.Err()
}
