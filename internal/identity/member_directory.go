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

func (service *ManagementService) withMemberDirectory(ctx context.Context, p Principal, org string, enumerate bool, read func(pgx.Tx) error) error {
	if !ValidID(org, OrganizationKind) {
		return ErrInvalid
	}
	if org == service.store.systemOrganizationID || (p.kind != directoryApplicationPrincipal && p.kind != applicationPrincipal) {
		return ErrForbidden
	}
	return pgx.BeginTxFunc(ctx, service.store.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		authority, err := applicationTokenAuthority(ctx, tx, p)
		if err != nil {
			return err
		}
		if authority.OrganizationID != org || !authority.memberLookup || enumerate && !authority.MemberDirectoryRead {
			return ErrForbidden
		}
		return read(tx)
	})
}

func (service *ManagementService) SearchDirectoryMembers(ctx context.Context, p Principal, org, query, after string, limit int) (Page[DirectoryMember], error) {
	var page Page[DirectoryMember]
	err := service.withMemberDirectory(ctx, p, org, true, func(tx pgx.Tx) error {
		cursor, ok := directoryCursor[Member](after, limit)
		query = strings.TrimSpace(query)
		if !ok || (query != "" && !validText(query, 128)) {
			return ErrInvalid
		}
		rows, err := tx.Query(ctx, `SELECT id::text,display_name FROM members
		WHERE organization_id=$1 AND id>coalesce($2,'00000000-0000-0000-0000-000000000000'::uuid)
		AND ($3='' OR strpos(lower(display_name),lower($3))>0 OR strpos(id::text,lower($3))>0)
		ORDER BY members.id LIMIT $4`, keyOf[Organization](org), cursor, query, limit+1)
		if err != nil {
			return err
		}
		items, err := pgx.CollectRows(rows, pgx.RowToStructByPos[DirectoryMember])
		if err != nil {
			return err
		}
		if len(items) > limit {
			page.NextAfter = items[limit-1].MemberID
			items = items[:limit]
		}
		page.Items = items
		return nil
	})
	return page, err
}

func (service *ManagementService) DirectoryMember(ctx context.Context, p Principal, org, member string) (DirectoryMember, error) {
	var item DirectoryMember
	err := service.withMemberDirectory(ctx, p, org, false, func(tx pgx.Tx) error {
		id := ParseKey[Member](member)
		if !id.Valid() {
			return ErrInvalid
		}
		err := tx.QueryRow(ctx, "SELECT id,display_name FROM members WHERE organization_id=$1 AND id=$2", keyOf[Organization](org), id).
			Scan(ScanKey[Member](&item.MemberID), &item.DisplayName)
		return storageError(err)
	})
	return item, err
}
