package identity

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// SCIMUser reads only the public directory projection in the authorization
// snapshot. Membership alone determines visibility, independent of login.
func SCIMUser(ctx context.Context, tx pgx.Tx, access SCIMAccess, id string) (DirectoryMember, error) {
	var m DirectoryMember
	if !access.Allows(SCIMMemberLookup) {
		return m, ErrForbidden
	}
	key := ParseKey[Member](id)
	if !key.Valid() {
		return m, ErrNotFound
	}
	err := tx.QueryRow(ctx, "SELECT id::text,display_name FROM members WHERE organization_id=$1 AND id=$2", ParseKey[Organization](access.OrganizationID), key).Scan(&m.MemberID, &m.DisplayName)
	return m, storageError(err)
}

func SCIMUsers(ctx context.Context, tx pgx.Tx, access SCIMAccess, filter SCIMFilter, offset, limit int) ([]DirectoryMember, int, error) {
	if !access.Allows(SCIMMemberRead) {
		return nil, 0, ErrForbidden
	}
	return scimPage[Member, DirectoryMember](ctx, tx, " FROM members d WHERE d.organization_id=@org",
		pgx.NamedArgs{"org": ParseKey[Organization](access.OrganizationID)}, filter, offset, limit)
}

// The same application selection applies to ID reads, counts and pages.
// Neither the roster nor any sign-in decision participates in this join.
const selectedSCIMGroups = ` FROM oidc_visible_groups v
 JOIN member_groups d ON d.organization_id=v.organization_id AND d.id=v.group_id
 WHERE v.organization_id=@org AND v.client_id=@client`

func scimGroupArgs(access SCIMAccess) pgx.NamedArgs {
	return pgx.NamedArgs{"org": ParseKey[Organization](access.OrganizationID), "client": ParseKey[OIDCApplication](access.ClientID)}
}

func SCIMGroup(ctx context.Context, tx pgx.Tx, access SCIMAccess, id string) (DirectoryGroup, error) {
	var group DirectoryGroup
	if !access.Allows(SCIMGroupRead) {
		return group, ErrForbidden
	}
	key := ParseKey[MemberGroup](id)
	if !key.Valid() {
		return group, ErrNotFound
	}
	args := scimGroupArgs(access)
	args["id"] = key
	err := tx.QueryRow(ctx, "SELECT d.id::text,d.display_name"+selectedSCIMGroups+" AND d.id=@id", args).Scan(&group.ID, &group.DisplayName)
	return group, storageError(err)
}

func SCIMGroups(ctx context.Context, tx pgx.Tx, access SCIMAccess, filter SCIMFilter, offset, limit int) ([]DirectoryGroup, int, error) {
	if !access.Allows(SCIMGroupRead) {
		return nil, 0, ErrForbidden
	}
	return scimPage[MemberGroup, DirectoryGroup](ctx, tx, selectedSCIMGroups, scimGroupArgs(access), filter, offset, limit)
}

// SCIMFilter selects identifiers or compares a display name. Its zero value
// selects the full visible set.
type SCIMFilter struct {
	IDs          []string
	NameOp, Name string
}

func scimPage[K resource, T any](ctx context.Context, tx pgx.Tx, where string, args pgx.NamedArgs, filter SCIMFilter, offset, limit int) ([]T, int, error) {
	if filter.IDs != nil {
		var keys []resourceKey[K]
		for _, id := range filter.IDs {
			if key := ParseKey[K](id); key.Valid() {
				keys = append(keys, key)
			}
		}
		if len(keys) == 0 {
			return nil, 0, nil
		}
		where += " AND d.id=ANY(@ids::uuid[])"
		args["ids"] = keys
	}
	switch filter.NameOp {
	case "":
	case "eq", "co", "sw":
		where += map[string]string{
			"eq": " AND lower(d.display_name)=lower(@value)",
			"co": " AND strpos(lower(d.display_name),lower(@value))>0",
			"sw": " AND starts_with(lower(d.display_name),lower(@value))",
		}[filter.NameOp]
		args["value"] = filter.Name
	default:
		return nil, 0, ErrInvalid
	}
	var total int
	if err := tx.QueryRow(ctx, "SELECT count(*)"+where, args).Scan(&total); err != nil || limit == 0 || offset >= total {
		return nil, total, err
	}
	args["limit"], args["offset"] = limit, offset
	rows, err := tx.Query(ctx, "SELECT d.id::text,d.display_name"+where+" ORDER BY d.id LIMIT @limit OFFSET @offset", args)
	if err != nil {
		return nil, 0, err
	}
	items, err := pgx.CollectRows(rows, pgx.RowToStructByPos[T])
	return items, total, err
}
