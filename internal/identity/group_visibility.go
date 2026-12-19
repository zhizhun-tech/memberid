package identity

import (
	"context"
	"slices"

	"github.com/jackc/pgx/v5"
)

const maxVisibleGroups = 500

type GroupVisibility struct {
	Revision                int64            `json:"revision"`
	ActivationID            string           `json:"activationId"`
	Groups                  []AdmissionEntry `json:"groups"`
	GroupDirectoryRead      bool             `json:"groupDirectoryRead"`
	GroupDirectoryAvailable bool             `json:"groupDirectoryAvailable"`
}

type GroupVisibilityChange struct {
	Revision     int64    `json:"revision"`
	ActivationID string   `json:"activationId"`
	GroupIDs     []string `json:"groupIds"`
}

func readGroupVisibility(ctx context.Context, db queryer, org OrganizationID, client ApplicationID) (GroupVisibility, string, error) {
	var result GroupVisibility
	var name string
	// A backend-only client can use the directory without a login callback.
	// Only owned and enrolled uses have an organization-specific list.
	err := db.QueryRow(ctx, `SELECT c.display_name,coalesce(v.revision,1),coalesce(u.activation_id::text,''),
 i.group_directory_read_grant IS NOT NULL, o.id<>system_organization_id() AND `+availableApplication+`,
 coalesce((SELECT jsonb_agg(jsonb_build_object('id',g.id,'displayName',g.display_name) ORDER BY g.id)
 FROM oidc_visible_groups vg JOIN member_groups g ON g.organization_id=vg.organization_id AND g.id=vg.group_id
 WHERE vg.organization_id=$1 AND vg.client_id=$2),'[]')
 FROM oidc_organization_application_policies u
 LEFT JOIN oidc_group_visibility v USING(organization_id,client_id)
 LEFT JOIN management_application_identities i USING(organization_id,client_id)
 JOIN oidc_clients c USING(client_id) JOIN organizations o ON o.id=u.organization_id
 WHERE u.organization_id=$1 AND u.client_id=$2`, org, client).Scan(&name, &result.Revision, &result.ActivationID,
		&result.GroupDirectoryRead, &result.GroupDirectoryAvailable, &result.Groups)
	return result, name, storageError(err)
}

func (s *ManagementService) OIDCGroupVisibility(ctx context.Context, p Principal, orgID, clientID string, input *GroupVisibilityChange) (GroupVisibility, error) {
	org, client := ParseKey[Organization](orgID), ParseKey[OIDCApplication](clientID)
	var result GroupVisibility
	if !org.Valid() || !client.Valid() {
		return result, ErrInvalid
	}
	if input == nil {
		if err := s.store.authorizeManagementRead(ctx, p, organizationOIDCClientsResource.require(actionList, orgID), groupsResource.require(actionList, orgID)); err != nil {
			return result, err
		}
		policy, _, err := readGroupVisibility(ctx, s.store.pool, org, client)
		return policy, err
	}
	if input.Revision < 1 || len(input.GroupIDs) > maxVisibleGroups || !validSelection[MemberGroup](input.GroupIDs) {
		return result, ErrInvalid
	}
	err := pgx.BeginFunc(ctx, s.store.pool, func(tx pgx.Tx) error {
		if err := managementLock(ctx, tx); err != nil {
			return err
		}
		if err := authorizeAll(ctx, tx, p, organizationOIDCClientResource.require(actionSignInPolicyUpdate, orgID, clientID), groupsResource.require(actionList, orgID)); err != nil {
			return err
		}
		if err := lockAdmissionApplication(ctx, tx, client, "oidc"); err != nil {
			return err
		}
		before, name, err := readGroupVisibility(ctx, tx, org, client)
		if err != nil {
			return err
		}
		if before.Revision != input.Revision || before.ActivationID != input.ActivationID {
			return ErrConflict
		}
		old := entryIDs(before.Groups)
		if slices.Equal(old, input.GroupIDs) {
			result = before
			return nil
		}
		if _, err = tx.Exec(ctx, `INSERT INTO oidc_group_visibility(organization_id,client_id,revision) VALUES($1,$2,2)
 ON CONFLICT (organization_id,client_id) DO UPDATE SET revision=oidc_group_visibility.revision+1`, org, client); err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, "DELETE FROM oidc_visible_groups WHERE organization_id=$1 AND client_id=$2", org, client); err != nil {
			return err
		}
		rows, err := tx.Exec(ctx, `INSERT INTO oidc_visible_groups(organization_id,client_id,group_id)
 SELECT $1,$2,id FROM member_groups WHERE organization_id=$1 AND id=ANY($3::uuid[])`, org, client, ParseKeys[MemberGroup](input.GroupIDs))
		if err != nil {
			return err
		}
		if rows.RowsAffected() != int64(len(input.GroupIDs)) {
			return ErrNotFound
		}
		result, _, err = readGroupVisibility(ctx, tx, org, client)
		if err != nil {
			return err
		}
		return managementEvent(ctx, tx, p, orgID, "", "oidc.application.groupVisibility.update",
			map[string]any{"clientId": clientID, "displayName": name, "groupIds": input.GroupIDs, "revision": result.Revision},
			map[string]any{"groupIds": old, "revision": before.Revision})
	})
	return result, err
}

// VisibleGroupIDs returns the complete intersection from a single snapshot.
// ARRAY yields an empty array for a successful lookup without matches.
func (s *Store) VisibleGroupIDs(ctx context.Context, org, client, member string) ([]string, error) {
	var ids []string
	err := s.pool.QueryRow(ctx, `SELECT ARRAY(SELECT v.group_id::text FROM oidc_visible_groups v
 JOIN member_group_memberships m USING(organization_id,group_id)
 WHERE v.organization_id=$1 AND v.client_id=$2 AND m.member_id=$3 ORDER BY v.group_id)`,
		ParseKey[Organization](org), ParseKey[OIDCApplication](client), ParseKey[Member](member)).Scan(&ids)
	return ids, err
}
