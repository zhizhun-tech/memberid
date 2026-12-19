package identity

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

// ConsoleIdentity describes an administrator reachable through the current
// Member grant's verified phone. It carries no authority from another Member.
type ConsoleIdentity struct {
	MemberID         string `json:"memberId"`
	OrganizationID   string `json:"organizationId"`
	OrganizationName string `json:"organizationName"`
	DisplayName      string `json:"displayName"`
	Platform         bool   `json:"platform"`
}

// ConsoleActor checks both the initiating local session and its grant.
func (service *ManagementService) ConsoleActor(ctx context.Context, principal Principal) (ManagementActor, error) {
	if principal.consoleSessionHash == "" {
		return ManagementActor{}, ErrManagementSession
	}
	return service.store.managementReadActor(ctx, principal)
}

func (service *ManagementService) consolePhoneSource(ctx context.Context, principal Principal) (factorID, sessionID string, err error) {
	if principal.kind != memberPrincipal || (principal.consoleSessionHash == "" && !principal.clientID.Valid()) {
		return "", "", ErrForbidden
	}
	if _, err = service.store.managementReadActor(ctx, principal); err != nil {
		return
	}
	err = service.store.pool.QueryRow(ctx, `SELECT authentication_factor_id,session_id FROM oidc_grants
 WHERE id=$1 AND data->>'factorType'='phone'`, ParseRuntimeUUID(principal.grantID)).Scan(ScanKey[Factor](&factorID), &sessionID)
	if errors.Is(err, pgx.ErrNoRows) {
		err = nil
	}
	return
}

// ConsoleIdentities is a self-service identity view, not an organization
// directory. Even platform administrators see only their verified phone's
// currently eligible, explicitly assigned administrator Members here.
func (service *ManagementService) ConsoleIdentities(ctx context.Context, principal Principal, after string, limit int) (Page[ConsoleIdentity], error) {
	page := Page[ConsoleIdentity]{Items: []ConsoleIdentity{}}
	cursor, ok := directoryCursor[Member](after, limit)
	if !ok {
		return page, ErrInvalid
	}
	factorID, _, err := service.consolePhoneSource(ctx, principal)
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
		var item ConsoleIdentity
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

// CheckConsoleIdentity rechecks the source and target at initiation and callback.
// A callback grant must retain the same phone and authentication session; changing
// the issuer's browser identity cannot turn a pending switch into another login.
func (service *ManagementService) CheckConsoleIdentity(ctx context.Context, principal Principal, memberID, grantID string) error {
	if !ValidID(memberID, MemberKind) {
		return ErrInvalid
	}
	factorID, sessionID, err := service.consolePhoneSource(ctx, principal)
	if err != nil {
		return err
	}
	if factorID == "" {
		return ErrForbidden
	}
	var allowed bool
	err = service.store.pool.QueryRow(ctx, "SELECT EXISTS(SELECT 1"+eligibleBindings+`
 AND f.id=$1 AND m.id=$2 AND EXISTS(SELECT 1 FROM administrators a WHERE a.member_id=m.id))`, ParseKey[Factor](factorID), ParseKey[Member](memberID)).Scan(&allowed)
	if err != nil {
		return err
	}
	if !allowed {
		return ErrForbidden
	}
	if grantID == "" {
		return nil
	}
	if _, err := managementActor(ctx, service.store.pool, memberID, grantID); err != nil {
		return err
	}
	err = service.store.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM oidc_grants
 WHERE id=$1 AND session_id=$2 AND authentication_factor_id=$3)`, ParseRuntimeUUID(grantID), ParseRuntimeUUID(sessionID), ParseKey[Factor](factorID)).Scan(&allowed)
	if err != nil {
		return err
	}
	if !allowed {
		return ErrForbidden
	}
	return nil
}
