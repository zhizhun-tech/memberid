package identity

import (
	"context"
	"strings"

	"github.com/jackc/pgx/v5"
)

// DirectoryMember is the entire application-facing projection, independent of
// the management Member representation and of current sign-in eligibility.
type DirectoryMember struct {
	MemberID    string `json:"memberId"`
	DisplayName string `json:"displayName"`
}

func (service *ManagementService) authorizeMemberDirectory(ctx context.Context, p Principal, org string) error {
	if !ValidID(org, OrganizationKind) {
		return ErrInvalid
	}
	if org == service.store.systemOrganizationID || (p.kind != directoryApplicationPrincipal && p.kind != applicationPrincipal) {
		return ErrForbidden
	}
	authority, err := applicationTokenAuthority(ctx, service.store.pool, p)
	if err != nil {
		return err
	}
	if authority.OrganizationID != org || !authority.MemberDirectoryRead {
		return ErrForbidden
	}
	return nil
}

func (service *ManagementService) SearchDirectoryMembers(ctx context.Context, p Principal, org, query, after string, limit int) (Page[DirectoryMember], error) {
	var page Page[DirectoryMember]
	if err := service.authorizeMemberDirectory(ctx, p, org); err != nil {
		return page, err
	}
	cursor, ok := directoryCursor[Member](after, limit)
	query = strings.TrimSpace(query)
	if !ok || (query != "" && !validText(query, 128)) {
		return page, ErrInvalid
	}
	rows, err := service.store.pool.Query(ctx, `SELECT id::text,display_name FROM members
		WHERE organization_id=$1 AND id>coalesce($2,'00000000-0000-0000-0000-000000000000'::uuid)
		AND ($3='' OR strpos(lower(display_name),lower($3))>0 OR strpos(id::text,lower($3))>0)
		ORDER BY members.id LIMIT $4`, keyOf[Organization](org), cursor, query, limit+1)
	if err != nil {
		return page, err
	}
	items, err := pgx.CollectRows(rows, pgx.RowToStructByPos[DirectoryMember])
	if err != nil {
		return page, err
	}
	if len(items) > limit {
		page.NextAfter = items[limit-1].MemberID
		items = items[:limit]
	}
	page.Items = items
	return page, nil
}

func (service *ManagementService) DirectoryMember(ctx context.Context, p Principal, org, member string) (DirectoryMember, error) {
	var item DirectoryMember
	if err := service.authorizeMemberDirectory(ctx, p, org); err != nil {
		return item, err
	}
	id := ParseKey[Member](member)
	if !id.Valid() {
		return item, ErrInvalid
	}
	err := service.store.pool.QueryRow(ctx, "SELECT id,display_name FROM members WHERE organization_id=$1 AND id=$2", keyOf[Organization](org), id).
		Scan(ScanKey[Member](&item.MemberID), &item.DisplayName)
	return item, storageError(err)
}
