package identity

import (
	"context"
	"strings"

	"github.com/jackc/pgx/v5"
)

// DirectoryGroup is the entire application-facing projection. Both fields
// follow the SCIM Group resource, without a roster or management metadata.
type DirectoryGroup struct {
	ID          string `json:"id"`
	DisplayName string `json:"displayName"`
}

func (s *ManagementService) SearchDirectoryGroups(ctx context.Context, p Principal, org, query, after string, limit int) (Page[DirectoryGroup], error) {
	return s.directoryGroups(ctx, p, org, query, after, limit, nil)
}

func (s *ManagementService) LookupDirectoryGroups(ctx context.Context, p Principal, org string, ids []string) (Page[DirectoryGroup], error) {
	if len(ids) == 0 || len(ids) > 100 || !validSelection[MemberGroup](ids) {
		return Page[DirectoryGroup]{}, ErrInvalid
	}
	return s.directoryGroups(ctx, p, org, "", "", len(ids), ParseKeys[MemberGroup](ids))
}

func (s *ManagementService) DirectoryGroup(ctx context.Context, p Principal, org, id string) (DirectoryGroup, error) {
	page, err := s.LookupDirectoryGroups(ctx, p, org, []string{id})
	if err != nil {
		return DirectoryGroup{}, err
	}
	if len(page.Items) == 0 {
		return DirectoryGroup{}, ErrNotFound
	}
	return page.Items[0], nil
}

func (s *ManagementService) directoryGroups(ctx context.Context, p Principal, org, query, after string, limit int, ids []GroupID) (Page[DirectoryGroup], error) {
	var page Page[DirectoryGroup]
	if p.kind != directoryApplicationPrincipal && p.kind != applicationPrincipal || org == s.store.systemOrganizationID {
		return page, ErrForbidden
	}
	organization := ParseKey[Organization](org)
	cursor, ok := directoryCursor[MemberGroup](after, limit)
	query = strings.TrimSpace(query)
	if !organization.Valid() || !ok || (query != "" && !validText(query, 128)) {
		return page, ErrInvalid
	}
	// Bind the grant and the visibility list to the same snapshot. Membership
	// and sign-in policy do not filter the application's directory.
	err := pgx.BeginTxFunc(ctx, s.store.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		authority, err := applicationTokenAuthority(ctx, tx, p)
		if err != nil {
			return err
		}
		if authority.OrganizationID != org || !authority.GroupDirectoryRead {
			return ErrForbidden
		}
		rows, err := tx.Query(ctx, `SELECT g.id::text,g.display_name
 FROM oidc_visible_groups v JOIN member_groups g ON g.organization_id=v.organization_id AND g.id=v.group_id
 WHERE v.organization_id=$1 AND v.client_id=$2 AND ($3::uuid[] IS NULL OR g.id=ANY($3))
 AND ($4::uuid IS NULL OR g.id>$4)
 AND ($5='' OR strpos(lower(g.display_name),lower($5))>0 OR strpos(g.id::text,lower($5))>0)
 ORDER BY g.id LIMIT $6`, organization, p.clientID, ids, cursor, query, limit+1)
		if err != nil {
			return err
		}
		items, err := pgx.CollectRows(rows, pgx.RowToStructByPos[DirectoryGroup])
		if err != nil {
			return err
		}
		if len(items) > limit {
			page.NextAfter = items[limit-1].ID
			items = items[:limit]
		}
		page.Items = items
		return nil
	})
	return page, err
}
