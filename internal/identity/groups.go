package identity

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/zhizhun-tech/memberid/internal/authorization"
)

type MemberGroup struct {
	ID             string `json:"id"`
	OrganizationID string `json:"organizationId"`
	DisplayName    string `json:"displayName"`
	Description    string `json:"description"`
	Revision       int64  `json:"revision"`
	MemberCount    int    `json:"memberCount"`
}

type GroupMember struct {
	ID          string `json:"id"`
	DisplayName string `json:"displayName"`
}

type GroupApplication struct {
	AdmissionEntry
	Admission  bool               `json:"admission"`
	Visibility bool               `json:"visibility"`
	APIScopes  []GroupScopeImpact `json:"apiScopes,omitempty"`
}

type GroupScopeImpact struct {
	ResourceID    string `json:"resourceId"`
	DisplayName   string `json:"displayName"`
	Scope         string `json:"scope"`
	LosingMembers int    `json:"losingMembers"`
}

type GroupDetail struct {
	MemberGroup
	Members           Page[GroupMember]  `json:"members"`
	Applications      []GroupApplication `json:"applications"`
	ApplicationImpact string             `json:"applicationImpact,omitempty"`
}

// Use one bounded confirmation value even for groups referenced by many
// applications. The list is ordered by permanent ID, including for namesakes.
func groupApplications(ctx context.Context, tx pgx.Tx, org OrganizationID, group GroupID, lock, removingGroup bool) ([]GroupApplication, string, error) {
	sql := `WITH affected AS MATERIALIZED (
 SELECT a.client_id,a.resource_id,r.display_name,a.scope,p.revision,
 ARRAY(SELECT m.member_id FROM member_group_memberships m
  WHERE m.organization_id=$1 AND m.group_id=$2 AND NOT EXISTS (
    SELECT FROM oauth_api_scope_paths path WHERE path.organization_id=$1
      AND path.client_id=a.client_id AND path.resource_id=a.resource_id AND path.scope=a.scope
      AND path.member_id=m.member_id AND path.group_id IS DISTINCT FROM $2)
  ORDER BY m.member_id) AS lost
 FROM oauth_api_scope_groups a JOIN oauth_api_scope_policies p USING (organization_id,client_id,resource_id,scope)
 JOIN oauth_api_resources r ON r.id=a.resource_id WHERE a.organization_id=$1 AND a.group_id=$2 AND $3
 ), api AS (
 SELECT $1::uuid AS organization_id,client_id,$2::uuid AS group_id,
 jsonb_agg(jsonb_build_object('resourceId',resource_id,'displayName',display_name,'scope',scope,
   'losingMembers',cardinality(lost)) ORDER BY resource_id,scope) AS scopes,
 jsonb_agg(jsonb_build_array(revision,sha256(convert_to(lost::text,'UTF8'))) ORDER BY resource_id,scope) AS review
 FROM affected GROUP BY client_id
 )
 SELECT refs.client_id,coalesce(c.display_name,nullif(s.data->>'displayName',''),refs.client_id::text),
 CASE WHEN s.id IS NOT NULL THEN 'saml' ELSE 'oidc' END,refs.admission,refs.visibility,refs.scopes,refs.review
 FROM (SELECT client_id,a.group_id IS NOT NULL AS admission,v.group_id IS NOT NULL AS visibility,api.scopes,api.review
 FROM admission_groups a FULL JOIN oidc_visible_groups v USING(organization_id,client_id,group_id)
 FULL JOIN api USING(organization_id,client_id,group_id)
 WHERE organization_id=$1 AND group_id=$2) refs
 LEFT JOIN oidc_clients c ON refs.client_id=c.client_id
 LEFT JOIN saml_service_providers s ON refs.client_id=s.id
 ORDER BY refs.client_id`
	rows, err := tx.Query(ctx, sql, org, group, removingGroup)
	if err != nil {
		return nil, "", err
	}
	var reviews []string
	apps, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (GroupApplication, error) {
		var app GroupApplication
		var review []byte
		err := row.Scan(ScanKey[OIDCApplication](&app.ID), &app.DisplayName, &app.Protocol, &app.Admission, &app.Visibility, &app.APIScopes, &review)
		if len(review) > 0 {
			reviews = append(reviews, reviewHash(review))
		}
		return app, err
	})
	if err != nil || len(apps) == 0 {
		return apps, "", err
	}
	if lock {
		for _, app := range apps {
			if !app.Admission {
				continue
			}
			if err := lockAdmissionApplication(ctx, tx, ParseKey[OIDCApplication](app.ID), app.Protocol); err != nil {
				return nil, "", err
			}
		}
	}
	if len(reviews) > 0 {
		return apps, reviewKey("group removal", apps, reviews), nil
	}
	data, err := json.Marshal(apps)
	if err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256(data)
	return apps, hex.EncodeToString(sum[:]), nil
}

const groupColumns = `g.id,g.organization_id,g.display_name,g.description,g.revision,
 (SELECT count(*) FROM member_group_memberships gm WHERE gm.organization_id=g.organization_id AND gm.group_id=g.id)`

func readGroup(row pgx.Row) (MemberGroup, error) {
	var g MemberGroup
	err := row.Scan(ScanKey[MemberGroup](&g.ID), ScanKey[Organization](&g.OrganizationID), &g.DisplayName, &g.Description, &g.Revision, &g.MemberCount)
	return g, storageError(err)
}

func (s *ManagementService) Groups(ctx context.Context, p Principal, org, query, after string, limit int) (Page[MemberGroup], error) {
	return s.listGroups(ctx, p, org, "", false, query, after, limit)
}

func (s *ManagementService) GroupsForMember(ctx context.Context, p Principal, org, member string, candidates bool, query, after string, limit int) (Page[MemberGroup], error) {
	if member == "" {
		return Page[MemberGroup]{}, ErrInvalid
	}
	return s.listGroups(ctx, p, org, member, candidates, query, after, limit)
}

func (s *ManagementService) listGroups(ctx context.Context, p Principal, org, member string, candidates bool, query, after string, limit int) (Page[MemberGroup], error) {
	page := Page[MemberGroup]{Items: []MemberGroup{}}
	cursor, ok := directoryCursor[MemberGroup](after, limit)
	query = strings.TrimSpace(query)
	if !ok || query != "" && !validText(query, 128) {
		return page, ErrInvalid
	}
	checks := []authorization.Requirement{groupsResource.require(actionList, org)}
	if member != "" {
		checks = append(checks, memberResource.require(actionGet, org, member))
	}
	if err := s.store.authorizeManagementRead(ctx, p, checks...); err != nil {
		return page, err
	}
	organization := ParseKey[Organization](org)
	var filter string
	args := []any{organization, cursor, query, limit + 1}
	if member != "" {
		id := ParseKey[Member](member)
		if _, err := s.store.Member(ctx, organization, id); err != nil {
			return page, err
		}
		filter = ` AND EXISTS (SELECT FROM member_group_memberships m
 WHERE m.organization_id=g.organization_id AND m.group_id=g.id AND m.member_id=$5) = $6`
		args = append(args, id, !candidates)
	} else if _, err := s.store.Organization(ctx, organization); err != nil {
		return page, err
	}
	rows, err := s.store.pool.Query(ctx, `SELECT `+groupColumns+` FROM member_groups g
 WHERE g.organization_id=$1 AND g.id>COALESCE($2,'00000000-0000-0000-0000-000000000000'::uuid)
 AND ($3='' OR strpos(lower(g.display_name),lower($3))>0 OR strpos(g.id::text,lower($3))>0)
 `+filter+` ORDER BY g.id LIMIT $4`, args...)
	if err != nil {
		return page, err
	}
	defer rows.Close()
	for rows.Next() {
		if len(page.Items) == limit {
			page.NextAfter = page.Items[limit-1].ID
			break
		}
		group, err := readGroup(rows)
		if err != nil {
			return page, err
		}
		page.Items = append(page.Items, group)
	}
	return page, rows.Err()
}

func (s *ManagementService) Group(ctx context.Context, p Principal, org, id, after string, limit int) (GroupDetail, error) {
	return s.groupPage(ctx, p, org, id, after, limit, nil, false)
}

// Filter before pagination so the two pickers never overlap.
func (s *ManagementService) GroupRoster(ctx context.Context, p Principal, org, id, query, after string, limit int, candidates bool) (Page[GroupMember], error) {
	query = strings.TrimSpace(query)
	if query != "" && !validText(query, 128) {
		return Page[GroupMember]{}, ErrInvalid
	}
	detail, err := s.groupPage(ctx, p, org, id, after, limit, &query, candidates)
	return detail.Members, err
}

func (s *ManagementService) groupPage(ctx context.Context, p Principal, org, id, after string, limit int, search *string, candidates bool) (GroupDetail, error) {
	var detail GroupDetail
	cursor, ok := directoryCursor[Member](after, limit)
	if !ok {
		return detail, ErrInvalid
	}
	if err := s.store.authorizeManagementRead(ctx, p, groupResource.require(actionGet, org, id), membersResource.require(actionList, org)); err != nil {
		return detail, err
	}
	organization, group := ParseKey[Organization](org), ParseKey[MemberGroup](id)
	// The roster and the revision used for confirmation must describe the same snapshot.
	err := pgx.BeginTxFunc(ctx, s.store.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		g, err := readGroup(tx.QueryRow(ctx, `SELECT `+groupColumns+` FROM member_groups g WHERE g.organization_id=$1 AND g.id=$2`, organization, group))
		if err != nil {
			return err
		}
		detail.MemberGroup = g
		detail.Members.Items = []GroupMember{}
		var rows pgx.Rows
		if search == nil {
			detail.Applications, detail.ApplicationImpact, err = groupApplications(ctx, tx, organization, group, false, true)
			if err != nil {
				return err
			}
			rows, err = tx.Query(ctx, `SELECT m.id,m.display_name FROM member_group_memberships gm
 JOIN members m ON m.organization_id=gm.organization_id AND m.id=gm.member_id
 WHERE gm.organization_id=$1 AND gm.group_id=$2 AND gm.member_id>COALESCE($3,'00000000-0000-0000-0000-000000000000'::uuid)
 ORDER BY gm.member_id LIMIT $4`, organization, group, cursor, limit+1)
		} else {
			rows, err = tx.Query(ctx, `SELECT m.id,m.display_name FROM members m
 WHERE m.organization_id=$1 AND m.id>COALESCE($3,'00000000-0000-0000-0000-000000000000'::uuid)
 AND EXISTS(SELECT FROM member_group_memberships gm WHERE gm.organization_id=$1 AND gm.group_id=$2 AND gm.member_id=m.id) = $6
 AND ($5='' OR strpos(lower(m.display_name),lower($5))>0 OR strpos(m.id::text,lower($5))>0)
 ORDER BY m.id LIMIT $4`, organization, group, cursor, limit+1, *search, !candidates)
		}
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			if len(detail.Members.Items) == limit {
				detail.Members.NextAfter = detail.Members.Items[limit-1].ID
				break
			}
			var member GroupMember
			if err := rows.Scan(ScanKey[Member](&member.ID), &member.DisplayName); err != nil {
				return err
			}
			detail.Members.Items = append(detail.Members.Items, member)
		}
		return rows.Err()
	})
	return detail, err
}

func validGroup(name, description string) bool {
	return validText(name, 128) && (description == "" || validText(description, 512))
}

func (s *ManagementService) CreateGroup(ctx context.Context, p Principal, org, name, description string) (MemberGroup, error) {
	var result MemberGroup
	if !p.management() {
		return result, ErrForbidden
	}
	if !validGroup(name, description) {
		return result, ErrInvalid
	}
	err := pgx.BeginFunc(ctx, s.store.pool, func(tx pgx.Tx) error {
		if err := managementLock(ctx, tx); err != nil {
			return err
		}
		if err := authorizeAll(ctx, tx, p, groupsResource.require(actionCreate, org)); err != nil {
			return err
		}
		id, err := newResourceKey[MemberGroup]()
		if err != nil {
			return err
		}
		result, err = readGroup(tx.QueryRow(ctx, `INSERT INTO member_groups(id,organization_id,display_name,description)
 SELECT $1,id,$3,$4 FROM organizations WHERE id=$2 RETURNING id,organization_id,display_name,description,revision,0`, id, ParseKey[Organization](org), name, description))
		if err != nil {
			return err
		}
		return managementEvent(ctx, tx, p, org, "", "group.create", result, nil)
	})
	return result, storageError(err)
}

// Every change to a group or its roster shares one revision. A stale confirmation
// cannot delete a group whose membership changed, even if its size is unchanged.
func (s *ManagementService) changeGroup(ctx context.Context, p Principal, org, id string, revision int64, requirements []authorization.Requirement, change func(pgx.Tx, OrganizationID, GroupID, MemberGroup) error) error {
	if !p.management() {
		return ErrForbidden
	}
	if revision < 1 {
		return ErrInvalid
	}
	return storageError(pgx.BeginFunc(ctx, s.store.pool, func(tx pgx.Tx) error {
		if err := managementLock(ctx, tx); err != nil {
			return err
		}
		if err := authorizeAll(ctx, tx, p, requirements...); err != nil {
			return err
		}
		organization, group := ParseKey[Organization](org), ParseKey[MemberGroup](id)
		current, err := readGroup(tx.QueryRow(ctx, `SELECT `+groupColumns+` FROM member_groups g WHERE g.organization_id=$1 AND g.id=$2 FOR UPDATE`, organization, group))
		if err != nil {
			return err
		}
		if current.Revision != revision {
			return ErrConflict
		}
		return change(tx, organization, group, current)
	}))
}

func (s *ManagementService) UpdateGroup(ctx context.Context, p Principal, org, id string, revision int64, name, description string) (MemberGroup, error) {
	var result MemberGroup
	if !validGroup(name, description) {
		return result, ErrInvalid
	}
	err := s.changeGroup(ctx, p, org, id, revision, []authorization.Requirement{groupResource.require(actionUpdate, org, id)}, func(tx pgx.Tx, organization OrganizationID, group GroupID, current MemberGroup) error {
		result = current
		if name == current.DisplayName && description == current.Description {
			return nil
		}
		if _, err := tx.Exec(ctx, `UPDATE member_groups SET display_name=$3,description=$4,revision=revision+1 WHERE organization_id=$1 AND id=$2`, organization, group, name, description); err != nil {
			return err
		}
		result.DisplayName = name
		result.Description = description
		result.Revision++
		return managementEvent(ctx, tx, p, org, "", "group.update", result, map[string]any{"displayName": current.DisplayName, "description": current.Description})
	})
	return result, err
}

func (s *ManagementService) SetGroupMember(ctx context.Context, p Principal, org, id, memberID string, revision int64, include bool) (MemberGroup, error) {
	var add, remove []string
	if include {
		add = []string{memberID}
	} else {
		remove = []string{memberID}
	}
	result, err := s.ChangeGroupMembers(ctx, p, org, id, GroupRosterChange{Revision: revision, Add: add, Remove: remove})
	return result.Group, err
}

type GroupRosterResult struct {
	Group     MemberGroup `json:"group"`
	Added     []string    `json:"added"`
	Removed   []string    `json:"removed"`
	Unchanged []string    `json:"unchanged"`
}

type GroupRosterChange struct {
	Revision      int64    `json:"revision"`
	Add           []string `json:"add"`
	Remove        []string `json:"remove"`
	RemovalReview *string  `json:"removalReview"`
}

func (s *ManagementService) ChangeGroupMembers(ctx context.Context, p Principal, org, id string, change GroupRosterChange) (GroupRosterResult, error) {
	if change.RemovalReview != nil && (*change.RemovalReview == "" || len(change.Remove) == 0) {
		return GroupRosterResult{}, ErrInvalid
	}
	var result GroupRosterResult
	desired := make(map[string]bool)
	var members []MemberID
	var checks []authorization.Requirement
	for _, list := range []struct {
		ids    []string
		action string
	}{{change.Add, actionCreate}, {change.Remove, actionDelete}} {
		for _, member := range list.ids {
			include := list.action == actionCreate
			if previous, ok := desired[member]; ok {
				if previous != include {
					return result, ErrInvalid
				}
				continue
			}
			key := ParseKey[Member](member)
			if !key.Valid() {
				return result, ErrInvalid
			}
			desired[member] = include
			members = append(members, key)
			checks = append(checks, groupMemberResource.require(list.action, org, id, member))
		}
	}
	if len(members) == 0 || len(members) > 50 {
		return result, ErrInvalid
	}
	if change.RemovalReview != nil {
		checks = append(checks, removalReadChecks(org, id)...)
	}
	err := s.changeGroup(ctx, p, org, id, change.Revision, checks, func(tx pgx.Tx, organization OrganizationID, group GroupID, current MemberGroup) error {
		rows, err := tx.Query(ctx, `SELECT m.id,gm.member_id IS NOT NULL FROM members m
 LEFT JOIN member_group_memberships gm ON gm.organization_id=m.organization_id AND gm.member_id=m.id AND gm.group_id=$2
 WHERE m.organization_id=$1 AND m.id=ANY($3::uuid[]) ORDER BY m.id`, organization, group, members)
		if err != nil {
			return err
		}
		defer rows.Close()
		result = GroupRosterResult{Group: current, Added: []string{}, Removed: []string{}, Unchanged: []string{}}
		for rows.Next() {
			var member string
			var present bool
			if err := rows.Scan(ScanKey[Member](&member), &present); err != nil {
				return err
			}
			switch {
			case present == desired[member]:
				result.Unchanged = append(result.Unchanged, member)
			case present:
				result.Removed = append(result.Removed, member)
			default:
				result.Added = append(result.Added, member)
			}
		}
		if err := rows.Err(); err != nil {
			return err
		}
		if len(result.Added)+len(result.Removed)+len(result.Unchanged) != len(members) {
			return ErrNotFound
		}
		if review := change.RemovalReview; review != nil {
			preview, err := groupRemovalPreview(ctx, tx, p, organization, group, change.Revision, uniqueRemovals(change.Remove))
			if err != nil {
				return err
			}
			if *review != preview.Review {
				return ErrConflict
			}
		}
		return applyRoster(ctx, tx, p, organization, group, &result, nil)
	})
	if err != nil {
		return GroupRosterResult{}, err
	}
	return result, nil
}

func applyRoster(ctx context.Context, tx pgx.Tx, p Principal, organization OrganizationID, group GroupID, result *GroupRosterResult, transfer *GroupTransfer) error {
	if len(result.Added)+len(result.Removed) == 0 {
		return nil
	}
	if len(result.Added) > 0 {
		if _, err := tx.Exec(ctx, `INSERT INTO member_group_memberships(organization_id,group_id,member_id)
 SELECT $1,$2,unnest($3::uuid[])`, organization, group, ParseKeys[Member](result.Added)); err != nil {
			return err
		}
	}
	if len(result.Removed) > 0 {
		keys := ParseKeys[Member](result.Removed)
		if err := removeAPIScopeGroup(ctx, tx, organization, group, keys); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM member_group_memberships WHERE organization_id=$1 AND group_id=$2 AND member_id=ANY($3::uuid[])`, organization, group, keys); err != nil {
			return err
		}
		apps, _, err := groupApplications(ctx, tx, organization, group, true, false)
		if err != nil {
			return err
		}
		for _, app := range apps {
			if app.Admission {
				if err := revokeLostAdmissions(ctx, tx, organization, ParseKey[OIDCApplication](app.ID), false, result.Removed, nil); err != nil {
					return err
				}
			}
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE member_groups SET revision=revision+1 WHERE organization_id=$1 AND id=$2`, organization, group); err != nil {
		return err
	}
	result.Group.Revision++
	result.Group.MemberCount += len(result.Added) - len(result.Removed)
	event := struct {
		MemberGroup
		Transfer *GroupTransfer `json:"transfer,omitempty"`
	}{result.Group, transfer}
	for _, member := range result.Added {
		if err := managementEvent(ctx, tx, p, result.Group.OrganizationID, member, "group.member.add", event, nil); err != nil {
			return err
		}
	}
	for _, member := range result.Removed {
		if err := managementEvent(ctx, tx, p, result.Group.OrganizationID, member, "group.member.remove", event, nil); err != nil {
			return err
		}
	}
	return nil
}

func (s *ManagementService) DeleteGroup(ctx context.Context, p Principal, org, id string, revision int64, memberCount int, applicationImpact string) error {
	if memberCount < 0 {
		return ErrInvalid
	}
	return s.changeGroup(ctx, p, org, id, revision, []authorization.Requirement{groupResource.require(actionDelete, org, id)}, func(tx pgx.Tx, organization OrganizationID, group GroupID, current MemberGroup) error {
		if current.MemberCount != memberCount {
			return ErrConflict
		}
		apps, impact, err := groupApplications(ctx, tx, organization, group, true, true)
		if err != nil {
			return err
		}
		if impact != applicationImpact {
			return ErrConflict
		}
		if err := removeAPIScopeGroup(ctx, tx, organization, group, nil); err != nil {
			return err
		}
		// Drop only this path, leaving the roster available to identify which
		// Members need checking until the group itself is deleted.
		if _, err := tx.Exec(ctx, `DELETE FROM admission_groups WHERE organization_id=$1 AND group_id=$2`, organization, group); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "DELETE FROM oidc_visible_groups WHERE organization_id=$1 AND group_id=$2", organization, group); err != nil {
			return err
		}
		for _, app := range apps {
			client := ParseKey[OIDCApplication](app.ID)
			if len(app.APIScopes) > 0 {
				if err := managementEvent(ctx, tx, p, org, "", "oauth.access.groupRemoved", map[string]any{
					"clientId": app.ID, "displayName": app.DisplayName, "groupId": id, "apiScopes": app.APIScopes,
				}, nil); err != nil {
					return err
				}
			}
			if app.Visibility {
				if _, err := tx.Exec(ctx, "UPDATE oidc_group_visibility SET revision=revision+1 WHERE organization_id=$1 AND client_id=$2", organization, client); err != nil {
					return err
				}
				if err := managementEvent(ctx, tx, p, org, "", "oidc.application.groupVisibility.groupRemoved", map[string]any{"clientId": app.ID, "displayName": app.DisplayName, "groupId": id}, nil); err != nil {
					return err
				}
			}
			if !app.Admission {
				continue
			}
			if _, err := tx.Exec(ctx, "UPDATE member_admissions SET revision=revision+1 WHERE organization_id=$1 AND client_id=$2", organization, client); err != nil {
				return err
			}
			if err := revokeLostAdmissions(ctx, tx, organization, client, false, nil, []string{id}); err != nil {
				return err
			}
			if err := managementEvent(ctx, tx, p, org, "", admissionEvent(app.Protocol, "groupRemoved"), map[string]any{admissionIDKey(app.Protocol): app.ID, "displayName": app.DisplayName, "groupId": id}, nil); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `DELETE FROM member_groups WHERE organization_id=$1 AND id=$2`, organization, group); err != nil {
			return err
		}
		return managementEvent(ctx, tx, p, org, "", "group.delete", current, nil)
	})
}
