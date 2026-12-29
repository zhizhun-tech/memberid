package identity

import (
	"context"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

type DirectoryName struct {
	ID          string `json:"id"`
	DisplayName string `json:"displayName"`
}

// Each permanent ID has a single kind. Select names from the owning records
// without turning the registry, a client ID or a hosting path into a directory.
func SCIMDisplayNames(ctx context.Context, tx pgx.Tx, access SCIMAccess, ids []pgtype.UUID) ([]DirectoryName, error) {
	if !access.Allows(SCIMNameLookup) {
		return nil, ErrForbidden
	}
	args := scimClientArgs(access)
	args["owner"] = ParseKey[Organization](access.OwnerOrganizationID)
	args["members"] = access.Allows(SCIMMemberLookup)
	args["groups"] = access.Allows(SCIMGroupRead)
	args["ids"] = ids
	// The token organization selects applications, Members and groups. Only
	// the caller's registration owner can supply local service subjects.
	rows, err := tx.Query(ctx, `WITH names(id, display_name) AS (
 SELECT id,display_name FROM organizations WHERE id=ANY(@ids)
 UNION ALL
 SELECT c.client_id,c.display_name FROM oidc_clients c
 JOIN oidc_organization_application_policies p ON p.client_id=c.client_id
 WHERE p.organization_id=@org AND c.client_id=ANY(@ids)
 UNION ALL
 SELECT id,display_name FROM members WHERE @members AND organization_id=@org AND id=ANY(@ids)
 UNION ALL
 SELECT d.id,d.display_name`+selectedSCIMGroups+` AND @groups AND d.id=ANY(@ids)
 UNION ALL
 SELECT i.id,c.display_name FROM management_application_identities i JOIN oidc_clients c ON c.client_id=i.client_id
 JOIN resource_ids app ON app.id=c.client_id AND NOT app.retired
 WHERE i.organization_id=@owner AND i.id=ANY(@ids)
 UNION ALL
 SELECT id,display_name FROM service_accounts WHERE organization_id=@owner AND status<>'retired' AND id=ANY(@ids)
) SELECT n.id::text,n.display_name FROM names n JOIN resource_ids r ON r.id=n.id
 WHERE NOT r.retired AND n.display_name<>''`, args)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[DirectoryName])
}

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
	return scimPage[Member, DirectoryMember](ctx, tx, scimIDAndName, " FROM members d WHERE d.organization_id=@org",
		pgx.NamedArgs{"org": ParseKey[Organization](access.OrganizationID)}, filter, offset, limit)
}

// The same application selection applies to ID reads, counts and pages.
// Neither the roster nor any sign-in decision participates in this join.
const selectedSCIMGroups = ` FROM oidc_visible_groups v
 JOIN member_groups d ON d.organization_id=v.organization_id AND d.id=v.group_id
 WHERE v.organization_id=@org AND v.client_id=@client`

func scimClientArgs(access SCIMAccess) pgx.NamedArgs {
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
	args := scimClientArgs(access)
	args["id"] = key
	err := tx.QueryRow(ctx, "SELECT d.id::text,d.display_name"+selectedSCIMGroups+" AND d.id=@id", args).Scan(&group.ID, &group.DisplayName)
	return group, storageError(err)
}

func SCIMGroups(ctx context.Context, tx pgx.Tx, access SCIMAccess, filter SCIMFilter, offset, limit int) ([]DirectoryGroup, int, error) {
	if !access.Allows(SCIMGroupRead) {
		return nil, 0, ErrForbidden
	}
	return scimPage[MemberGroup, DirectoryGroup](ctx, tx, scimIDAndName, selectedSCIMGroups, scimClientArgs(access), filter, offset, limit)
}

// SCIMTokenAccess verifies that the token organization still owns this client.
// The policy view includes the owner and current explicit enrollments, even
// when interactive sign-in is blocked. Count each organization only once.
const (
	scimIDAndName        = "d.id::text,d.display_name"
	scimEnrollmentFields = scimIDAndName + ",CASE WHEN d.id=@org THEN 'owner' ELSE 'consumer' END"
	scimEnrollments      = ` FROM organizations d WHERE d.id IN
 (SELECT organization_id FROM oidc_organization_application_policies WHERE client_id=@client)`
)

func SCIMEnrolledOrganization(ctx context.Context, tx pgx.Tx, access SCIMAccess, id string) (EnrolledOrganization, error) {
	var org EnrolledOrganization
	if !access.Allows(SCIMEnrollmentRead) {
		return org, ErrForbidden
	}
	key := ParseKey[Organization](id)
	if !key.Valid() {
		return org, ErrNotFound
	}
	args := scimClientArgs(access)
	args["id"] = key
	err := tx.QueryRow(ctx, "SELECT "+scimEnrollmentFields+scimEnrollments+" AND d.id=@id", args).
		Scan(&org.OrganizationID, &org.DisplayName, &org.Relationship)
	return org, storageError(err)
}

func SCIMEnrolledOrganizations(ctx context.Context, tx pgx.Tx, access SCIMAccess, filter SCIMFilter, offset, limit int) ([]EnrolledOrganization, int, error) {
	if !access.Allows(SCIMEnrollmentRead) {
		return nil, 0, ErrForbidden
	}
	return scimPage[Organization, EnrolledOrganization](ctx, tx, scimEnrollmentFields, scimEnrollments, scimClientArgs(access), filter, offset, limit)
}

// SCIMFilter selects identifiers or compares a display name. Its zero value
// selects the full visible set.
type SCIMFilter struct {
	IDs          []string
	NameOp, Name string
}

func scimPage[K resource, T any](ctx context.Context, tx pgx.Tx, fields, where string, args pgx.NamedArgs, filter SCIMFilter, offset, limit int) ([]T, int, error) {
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
	rows, err := tx.Query(ctx, "SELECT "+fields+where+" ORDER BY d.id LIMIT @limit OFFSET @offset", args)
	if err != nil {
		return nil, 0, err
	}
	items, err := pgx.CollectRows(rows, pgx.RowToStructByPos[T])
	return items, total, err
}
