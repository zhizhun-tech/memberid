package identity

import (
	"context"
	"strings"

	"github.com/jackc/pgx/v5"
)

type Page[T any] struct {
	Items     []T    `json:"items"`
	NextAfter string `json:"nextAfter,omitempty"`
}

// Directory cursors are exclusive UUID boundaries in the requested resource
// kind. They need not identify a current row and carry no creation time.
func directoryCursor[T resource](after string, limit int) (*resourceKey[T], bool) {
	key := OptionalKey[T](after)
	return key, limit >= 1 && limit <= 100 && (key == nil || key.Valid())
}

func (store *Store) Organizations(ctx context.Context, after string, limit int) (Page[Organization], error) {
	return store.organizationPage(ctx, nil, after, limit)
}

func (store *Store) organizationPage(ctx context.Context, scope *OrganizationID, after string, limit int) (Page[Organization], error) {
	page := Page[Organization]{Items: []Organization{}}
	cursor, ok := directoryCursor[Organization](after, limit)
	if !ok {
		return page, ErrInvalid
	}
	rows, err := store.pool.Query(ctx, "SELECT "+organizationColumns()+`,available,local_password,shared_provider FROM organizations`+statusJoin+`
 WHERE ($1::uuid IS NULL OR id=$1) AND id>COALESCE($2,'00000000-0000-0000-0000-000000000000'::uuid)
 ORDER BY id LIMIT $3`, scope, cursor, limit+1)
	if err != nil {
		return page, err
	}
	defer rows.Close()
	for rows.Next() {
		item, err := store.readManagementOrganization(rows)
		if err != nil {
			return page, err
		}
		if len(page.Items) == limit {
			page.NextAfter = page.Items[limit-1].ID
			break
		}
		page.Items = append(page.Items, item)
	}
	return page, rows.Err()
}

type MemberDirectoryFilter struct {
	Query         string
	Status        string
	Administrator string
}

func (store *Store) Members(ctx context.Context, organizationID, after string, limit int) (Page[Member], error) {
	return store.MemberDirectory(ctx, organizationID, after, limit, MemberDirectoryFilter{})
}

func (store *Store) MemberDirectory(ctx context.Context, organizationID, after string, limit int, filter MemberDirectoryFilter) (Page[Member], error) {
	page := Page[Member]{Items: []Member{}}
	if !ValidID(organizationID, OrganizationKind) {
		return page, ErrInvalid
	}
	entries, err := store.memberDirectory(ctx, organizationID, after, limit, filter)
	if err != nil {
		return page, err
	}
	page.NextAfter = entries.NextAfter
	for _, entry := range entries.Items {
		page.Items = append(page.Items, entry.Member)
	}
	return page, nil
}

type MemberDirectoryEntry struct {
	Member
	OrganizationName string `json:"organizationName"`
	Administrator    bool   `json:"administrator"`
}

func (store *Store) AllOrganizationMembers(ctx context.Context, after string, limit int, filter MemberDirectoryFilter) (Page[MemberDirectoryEntry], error) {
	return store.memberDirectory(ctx, "", after, limit, filter)
}

// A complete ID can use UUID equality. Partial ID matches need the public
// spelling in PostgreSQL so filtering still precedes the page limit.
const memberIDMatch = `CASE WHEN $7::uuid IS NOT NULL THEN m.id=$7
 ELSE strpos(m.id::text,lower($4))>0 END`

func (store *Store) memberDirectory(ctx context.Context, organizationID, after string, limit int, filter MemberDirectoryFilter) (Page[MemberDirectoryEntry], error) {
	page := Page[MemberDirectoryEntry]{Items: []MemberDirectoryEntry{}}
	cursor, ok := directoryCursor[Member](after, limit)
	if !ok {
		return page, ErrInvalid
	}
	filter.Query = strings.TrimSpace(filter.Query)
	if filter.Query != "" && !validText(filter.Query, 128) ||
		filter.Status != "" && filter.Status != "active" && filter.Status != "blocked" ||
		filter.Administrator != "" && filter.Administrator != "yes" && filter.Administrator != "no" {
		return page, ErrInvalid
	}
	if organizationID != "" {
		if _, err := store.Organization(ctx, ParseKey[Organization](organizationID)); err != nil {
			return page, err
		}
	}
	var exactID *MemberID
	if id := ParseKey[Member](strings.ToLower(filter.Query)); id.Valid() {
		exactID = &id
	}
	rows, err := store.pool.Query(ctx, `SELECT
 m.id,m.organization_id,m.display_name,m.manual_block,(m.external_departure OR `+feishuDeparture+`),m.created_at,m.updated_at,
 o.display_name,a.member_id IS NOT NULL
 FROM members m JOIN organizations o ON o.id=m.organization_id
 LEFT JOIN administrators a ON a.organization_id=m.organization_id AND a.member_id=m.id
 WHERE ($1::uuid IS NULL OR m.organization_id=$1) AND m.id>COALESCE($2,'00000000-0000-0000-0000-000000000000'::uuid)
 AND ($4='' OR strpos(lower(m.display_name),lower($4))>0 OR `+memberIDMatch+`)
 AND ($5='' OR (m.manual_block OR m.external_departure OR `+feishuDeparture+`)=($5='blocked'))
 AND ($6='' OR (a.member_id IS NOT NULL)=($6='yes'))
 ORDER BY m.id LIMIT $3`, OptionalKey[Organization](organizationID), cursor, limit+1, filter.Query, filter.Status, filter.Administrator, exactID)
	if err != nil {
		return page, err
	}
	defer rows.Close()
	for rows.Next() {
		var item MemberDirectoryEntry
		if err := scanMember(rows, &item.Member, &item.OrganizationName, &item.Administrator); err != nil {
			return page, err
		}
		if len(page.Items) == limit {
			page.NextAfter = page.Items[limit-1].ID
			break
		}
		page.Items = append(page.Items, item)
	}
	return page, rows.Err()
}

type OrganizationChange struct {
	AllowSelfServiceUsername *bool   `json:"allowSelfServiceUsername"`
	DisplayName              *string `json:"displayName"`
	Status                   *string `json:"status"`
}

func (store *Store) UpdateOrganization(ctx context.Context, principal Principal, id string, change OrganizationChange) (Organization, error) {
	if !principal.installation() {
		return Organization{}, ErrForbidden
	}
	requirements, err := organizationUpdateRequirements(id, change)
	if err != nil {
		return Organization{}, err
	}
	var result Organization
	err = pgx.BeginFunc(ctx, store.pool, func(tx pgx.Tx) error {
		if err := managementLock(ctx, tx); err != nil {
			return err
		}
		if err := authorizeAll(ctx, tx, principal, requirements...); err != nil {
			return err
		}
		previous, err := managementPrevious(ctx, tx, id, "", "organization.update")
		if err != nil {
			return err
		}
		result, err = store.updateOrganization(ctx, tx, &principal, id, change)
		if err != nil {
			return err
		}
		return managementEvent(ctx, tx, principal, id, "", "organization.update", change, previous)
	})
	return result, err
}

func (store *Store) updateOrganization(ctx context.Context, database queryer, principal *Principal, id string, change OrganizationChange) (Organization, error) {
	if id == store.systemOrganizationID && change.Status != nil && *change.Status != "enabled" {
		return Organization{}, ErrForbidden
	}
	if !ValidID(id, OrganizationKind) || change.DisplayName == nil && change.Status == nil && change.AllowSelfServiceUsername == nil ||
		change.DisplayName != nil && !validText(*change.DisplayName, 128) || change.Status != nil && *change.Status != "enabled" && *change.Status != "disabled" {
		return Organization{}, ErrInvalid
	}
	if change.Status != nil && *change.Status == "disabled" {
		var enabled bool
		loss := accessLoss{Action: "organization.disable"}
		if err := database.QueryRow(ctx, `SELECT status='enabled', lifecycle_revision FROM organizations WHERE id=$1 FOR UPDATE`, keyOf[Organization](id)).Scan(&enabled, &loss.Revision); err != nil {
			return Organization{}, storageError(err)
		}
		if enabled {
			if err := database.QueryRow(ctx, `SELECT count(*),coalesce(string_agg(id::text,',' ORDER BY id),'') FROM members WHERE organization_id=$1`, keyOf[Organization](id)).Scan(&loss.Affected, &loss.Evidence); err != nil {
				return Organization{}, err
			}
			impact, err := principal.accessImpact(ctx, database, id, loss)
			if err != nil {
				return Organization{}, err
			}
			if err := principal.confirmImpact(impact, principal.management() && loss.Affected > 0); err != nil {
				return Organization{}, err
			}
		}
	}
	return readOrganization(database.QueryRow(ctx, `UPDATE organizations
 SET `+currentFormat.organizationNameColumn()+`=COALESCE($2,`+currentFormat.organizationNameColumn()+`),status=COALESCE($3,status),
 allow_self_service_username=COALESCE($4,allow_self_service_username),
 lifecycle_revision=lifecycle_revision+CASE WHEN $3 IS NOT NULL AND status<>$3 THEN 1 ELSE 0 END,
 updated_at=clock_timestamp() WHERE id=$1 RETURNING `+organizationColumns(), keyOf[Organization](id), change.DisplayName, change.Status, change.AllowSelfServiceUsername))
}

type MemberChange struct {
	DisplayName   *string `json:"displayName"`
	ManualBlocked *bool   `json:"manualBlocked"`
}

func validMemberChange(change MemberChange) bool {
	return (change.DisplayName != nil || change.ManualBlocked != nil) && (change.DisplayName == nil || validText(*change.DisplayName, 128))
}

func (store *Store) UpdateMember(ctx context.Context, principal Principal, organizationID, memberID string, change MemberChange) (Member, error) {
	if !principal.installation() {
		return Member{}, ErrForbidden
	}
	requirements, err := memberUpdateRequirements(organizationID, memberID, change)
	if err != nil {
		return Member{}, err
	}
	var result Member
	err = pgx.BeginFunc(ctx, store.pool, func(tx pgx.Tx) error {
		if err := authorizeAll(ctx, tx, principal, requirements...); err != nil {
			return err
		}
		previous, err := managementPrevious(ctx, tx, organizationID, memberID, "member.update")
		if err != nil {
			return err
		}
		result, err = updateMember(ctx, tx, &principal, organizationID, memberID, change)
		if err != nil {
			return err
		}
		return managementEvent(ctx, tx, principal, organizationID, memberID, "member.update", change, previous)
	})
	return result, err
}

func updateMember(ctx context.Context, database pgx.Tx, principal *Principal, organizationID, memberID string, change MemberChange) (Member, error) {
	if !ValidID(organizationID, OrganizationKind) || !ValidID(memberID, MemberKind) || !validMemberChange(change) {
		return Member{}, ErrInvalid
	}
	if err := managementLock(ctx, database); err != nil {
		return Member{}, err
	}
	blockChanged := false
	if change.ManualBlocked != nil {
		var blocked bool
		var revision int64
		if err := database.QueryRow(ctx, "SELECT manual_block,eligibility_revision FROM members WHERE id=$1 AND organization_id=$2 FOR UPDATE", keyOf[Member](memberID), keyOf[Organization](organizationID)).Scan(&blocked, &revision); err != nil {
			return Member{}, storageError(err)
		}
		blockChanged = blocked != *change.ManualBlocked
		if blockChanged && *change.ManualBlocked {
			if err := principal.reviewMemberLoss(ctx, database, organizationID, accessLoss{Action: "member.block", Member: memberID, Revision: revision}); err != nil {
				return Member{}, err
			}
		}
	}
	// Never revoke the whole sign-in. A shared factor can also authenticate
	// independent Members. Advance the floor on unblock as well so sign-ins
	// made for those Members during the block cannot be reused here.
	if blockChanged {
		if _, err := database.Exec(ctx, `UPDATE oidc_grants SET revoked_at=clock_timestamp()
			WHERE member_id=$1 AND revoked_at IS NULL`, keyOf[Member](memberID)); err != nil {
			return Member{}, err
		}
	}
	member, err := readMember(database.QueryRow(ctx, `UPDATE members SET display_name=COALESCE($3,display_name),
		manual_block=COALESCE($4,manual_block),eligibility_revision=eligibility_revision+CASE WHEN $5 THEN 1 ELSE 0 END,
		sign_in_floor=CASE WHEN $5 THEN nextval('authentication_order') ELSE sign_in_floor END,
		updated_at=clock_timestamp() WHERE id=$1 AND organization_id=$2 RETURNING `+memberColumns,
		keyOf[Member](memberID), keyOf[Organization](organizationID), change.DisplayName, change.ManualBlocked, blockChanged))
	if err != nil {
		return member, err
	}
	return member, nil
}

func (store *Store) Bindings(ctx context.Context, organizationID, memberID string) ([]Binding, error) {
	if _, err := store.Member(ctx, ParseKey[Organization](organizationID), ParseKey[Member](memberID)); err != nil {
		return nil, err
	}
	return store.bindings(ctx, organizationID, memberID)
}

// bindings reads an already resolved Member's binding collection. Callers keep
// the distinction between a missing Member and an existing empty collection.
func (store *Store) bindings(ctx context.Context, organizationID, memberID string) ([]Binding, error) {
	rows, err := store.pool.Query(ctx, "SELECT "+bindingColumns+" FROM member_auth_factor_bindings b WHERE organization_id=$1 AND member_id=$2 AND (factor_type<>'password' OR EXISTS(SELECT 1 FROM password_credentials c WHERE c.authentication_factor_id=b.authentication_factor_id)) ORDER BY factor_type", keyOf[Organization](organizationID), keyOf[Member](memberID))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []Binding{}
	for rows.Next() {
		binding, err := readBinding(rows)
		if err != nil {
			return nil, err
		}
		result = append(result, binding)
	}
	return result, rows.Err()
}
