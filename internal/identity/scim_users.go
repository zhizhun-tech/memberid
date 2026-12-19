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

// SCIMUsers uses a fixed predicate for each supported comparison. Wildcards
// in a display name are ordinary characters, never SQL patterns.
func SCIMUsers(ctx context.Context, tx pgx.Tx, access SCIMAccess, comparison, value string, offset, limit int) ([]DirectoryMember, int, error) {
	if !access.Allows(SCIMMemberRead) {
		return nil, 0, ErrForbidden
	}
	where := " FROM members WHERE organization_id=@org"
	args := pgx.NamedArgs{"org": ParseKey[Organization](access.OrganizationID)}
	switch comparison {
	case "":
	case "id":
		key := ParseKey[Member](value)
		if !key.Valid() {
			return nil, 0, nil
		}
		where += " AND id=@value"
		args["value"] = key
	case "eq", "co", "sw":
		where += map[string]string{
			"eq": " AND lower(display_name)=lower(@value)",
			"co": " AND strpos(lower(display_name),lower(@value))>0",
			"sw": " AND starts_with(lower(display_name),lower(@value))",
		}[comparison]
		args["value"] = value
	default:
		return nil, 0, ErrInvalid
	}
	var total int
	if err := tx.QueryRow(ctx, "SELECT count(*)"+where, args).Scan(&total); err != nil || limit == 0 || offset >= total {
		return nil, total, err
	}
	args["limit"], args["offset"] = limit, offset
	rows, err := tx.Query(ctx, "SELECT id::text,display_name"+where+" ORDER BY members.id LIMIT @limit OFFSET @offset", args)
	if err != nil {
		return nil, 0, err
	}
	members, err := pgx.CollectRows(rows, pgx.RowToStructByPos[DirectoryMember])
	return members, total, err
}
