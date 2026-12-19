package identity

import (
	"context"
	"strings"

	"github.com/jackc/pgx/v5"
)

type EnrolledOrganization struct {
	OrganizationID string `json:"organizationId"`
	DisplayName    string `json:"displayName"`
	Relationship   string `json:"relationship"`
}

func (service *ManagementService) SearchEnrolledOrganizations(ctx context.Context, p Principal, query, after string, limit int) (Page[EnrolledOrganization], error) {
	return service.enrolledOrganizations(ctx, p, query, after, limit, nil)
}

func (service *ManagementService) EnrolledOrganization(ctx context.Context, p Principal, org string) (EnrolledOrganization, error) {
	id := ParseKey[Organization](org)
	if !id.Valid() {
		return EnrolledOrganization{}, ErrInvalid
	}
	page, err := service.enrolledOrganizations(ctx, p, "", "", 1, &id)
	if err != nil {
		return EnrolledOrganization{}, err
	}
	if len(page.Items) == 0 {
		return EnrolledOrganization{}, ErrNotFound
	}
	return page.Items[0], nil
}

func (service *ManagementService) enrolledOrganizations(ctx context.Context, p Principal, query, after string, limit int, exact *OrganizationID) (Page[EnrolledOrganization], error) {
	var page Page[EnrolledOrganization]
	if p.kind != directoryApplicationPrincipal && p.kind != applicationPrincipal {
		return page, ErrForbidden
	}
	cursor, ok := directoryCursor[Organization](after, limit)
	query = strings.TrimSpace(query)
	if !ok || (query != "" && !validText(query, 128)) {
		return page, ErrInvalid
	}
	// Check the owner grant and read its enrollments in one snapshot. The
	// sign-in policy view includes blocked uses, so do not filter on allowed.
	err := pgx.BeginTxFunc(ctx, service.store.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		authority, err := applicationTokenAuthority(ctx, tx, p)
		if err != nil {
			return err
		}
		if !authority.EnrollmentRead {
			return ErrForbidden
		}
		rows, err := tx.Query(ctx, `SELECT o.id::text,o.display_name,
 CASE WHEN o.id=$2 THEN 'owner' ELSE 'consumer' END
 FROM oidc_organization_application_policies u JOIN organizations o ON o.id=u.organization_id
 WHERE u.client_id=$1 AND ($3::uuid IS NULL OR o.id=$3)
 AND ($4::uuid IS NULL OR o.id>$4)
 AND ($5='' OR strpos(lower(o.display_name),lower($5))>0 OR strpos(o.id::text,lower($5))>0)
 ORDER BY o.id LIMIT $6`, p.clientID, keyOf[Organization](authority.OrganizationID), exact, cursor, query, limit+1)
		if err != nil {
			return err
		}
		items, err := pgx.CollectRows(rows, pgx.RowToStructByPos[EnrolledOrganization])
		if err != nil {
			return err
		}
		if len(items) > limit {
			page.NextAfter = items[limit-1].OrganizationID
			items = items[:limit]
		}
		page.Items = items
		return nil
	})
	return page, err
}
