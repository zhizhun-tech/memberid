package identity

import (
	"context"
	"slices"

	"github.com/jackc/pgx/v5"
)

// CheckOIDCAdmission is an additional restriction on ordinary Member clients.
// The request revision is captured before any browser interaction. A subsequent
// restoration cannot authorize a request that crossed a loss of eligibility.
func CheckOIDCAdmission(ctx context.Context, db queryer, org, client, member string, revision int64) error {
	var allowed bool
	err := db.QueryRow(ctx, `SELECT
 (NOT EXISTS (SELECT FROM oidc_member_admissions WHERE organization_id=$1 AND client_id=$2 AND selected)
  OR EXISTS (SELECT FROM oidc_admission_paths WHERE organization_id=$1 AND client_id=$2 AND member_id=$3))
 AND NOT EXISTS (SELECT FROM oidc_admission_losses
     WHERE organization_id=$1 AND client_id=$2 AND member_id=$3 AND revision>$4)`,
		ParseKey[Organization](org), ParseKey[OIDCApplication](client), ParseKey[Member](member), revision).Scan(&allowed)
	if err != nil {
		return err
	}
	if !allowed {
		return ErrIneligible
	}
	return nil
}

type AdmissionEntry struct {
	ID          string `json:"id"`
	DisplayName string `json:"displayName"`
}

type OIDCAdmission struct {
	Mode         string           `json:"mode"`
	Revision     int64            `json:"revision"`
	ActivationID string           `json:"activationId"`
	Members      []AdmissionEntry `json:"members"`
	Groups       []AdmissionEntry `json:"groups"`
}

type OIDCAdmissionChange struct {
	Mode         string   `json:"mode"`
	Revision     int64    `json:"revision"`
	ActivationID string   `json:"activationId"`
	MemberIDs    []string `json:"memberIds"`
	GroupIDs     []string `json:"groupIds"`
}

func entryIDs(entries []AdmissionEntry) []string {
	ids := make([]string, len(entries))
	for i, e := range entries {
		ids[i] = e.ID
	}
	return ids
}

func readOIDCAdmission(ctx context.Context, db queryer, org OrganizationID, client ApplicationID) (OIDCAdmission, string, error) {
	var policy OIDCAdmission
	var name string
	err := db.QueryRow(ctx, `SELECT c.display_name,CASE WHEN a.selected THEN 'selected' ELSE 'all' END,
 coalesce(a.revision,1),coalesce(p.activation_id::text,''),
 coalesce((SELECT jsonb_agg(jsonb_build_object('id',m.id,'displayName',m.display_name) ORDER BY m.id)
   FROM oidc_admission_members am JOIN members m ON m.id=am.member_id AND m.organization_id=am.organization_id
   WHERE am.organization_id=$1 AND am.client_id=$2),'[]'),
 coalesce((SELECT jsonb_agg(jsonb_build_object('id',g.id,'displayName',g.display_name) ORDER BY g.id)
   FROM oidc_admission_groups ag JOIN member_groups g ON g.id=ag.group_id AND g.organization_id=ag.organization_id
   WHERE ag.organization_id=$1 AND ag.client_id=$2),'[]')
 FROM oidc_organization_application_policies p JOIN oidc_clients c USING(client_id)
 LEFT JOIN oidc_member_admissions a USING(organization_id,client_id)
 WHERE p.organization_id=$1 AND p.client_id=$2 AND NOT c.system AND c.registration->>'subjectKind'='member'
 AND c.registration->'redirect_uris'->>0 IS NOT NULL`, org, client).
		Scan(&name, &policy.Mode, &policy.Revision, &policy.ActivationID, &policy.Members, &policy.Groups)
	return policy, name, storageError(err)
}

func validSelection[T resource](ids []string) bool {
	if ids == nil {
		return false
	}
	slices.Sort(ids)
	for i, id := range ids {
		if !ParseKey[T](id).Valid() || i > 0 && ids[i-1] == id {
			return false
		}
	}
	return true
}

func (s *ManagementService) OIDCMemberAdmission(ctx context.Context, p Principal, orgID, clientID string, input *OIDCAdmissionChange) (OIDCAdmission, error) {
	org, client := ParseKey[Organization](orgID), ParseKey[OIDCApplication](clientID)
	if !org.Valid() || !client.Valid() {
		return OIDCAdmission{}, ErrInvalid
	}
	if input == nil {
		if err := s.store.authorizeManagementRead(ctx, p, organizationOIDCClientsResource.require(actionList, orgID),
			membersResource.require(actionList, orgID), groupsResource.require(actionList, orgID)); err != nil {
			return OIDCAdmission{}, err
		}
		policy, _, err := readOIDCAdmission(ctx, s.store.pool, org, client)
		return policy, err
	}
	if input.Revision < 1 || (input.Mode != "all" && input.Mode != "selected") ||
		(input.Mode == "all" && len(input.MemberIDs)+len(input.GroupIDs) > 0) ||
		!validSelection[Member](input.MemberIDs) || !validSelection[MemberGroup](input.GroupIDs) {
		return OIDCAdmission{}, ErrInvalid
	}
	var result OIDCAdmission
	err := pgx.BeginFunc(ctx, s.store.pool, func(tx pgx.Tx) error {
		if err := managementLock(ctx, tx); err != nil {
			return err
		}
		if err := authorizeAll(ctx, tx, p, organizationOIDCClientResource.require(actionSignInPolicyUpdate, orgID, clientID),
			membersResource.require(actionList, orgID), groupsResource.require(actionList, orgID)); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "SELECT client_id FROM oidc_clients WHERE client_id=$1 FOR UPDATE", client); err != nil {
			return err
		}
		before, name, err := readOIDCAdmission(ctx, tx, org, client)
		if err != nil {
			return err
		}
		if before.Revision != input.Revision || before.ActivationID != input.ActivationID {
			return ErrConflict
		}
		oldMembers, oldGroups := entryIDs(before.Members), entryIDs(before.Groups)
		if before.Mode == input.Mode && slices.Equal(oldMembers, input.MemberIDs) && slices.Equal(oldGroups, input.GroupIDs) {
			result = before
			return nil
		}
		if _, err := tx.Exec(ctx, `INSERT INTO oidc_member_admissions(organization_id,client_id,selected,revision)
 VALUES($1,$2,$3,2) ON CONFLICT (organization_id,client_id)
 DO UPDATE SET selected=excluded.selected,revision=oidc_member_admissions.revision+1`, org, client, input.Mode == "selected"); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "DELETE FROM oidc_admission_members WHERE organization_id=$1 AND client_id=$2", org, client); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "DELETE FROM oidc_admission_groups WHERE organization_id=$1 AND client_id=$2", org, client); err != nil {
			return err
		}
		members, err := tx.Exec(ctx, `INSERT INTO oidc_admission_members(organization_id,client_id,member_id)
 SELECT $1,$2,m.id FROM members m WHERE m.organization_id=$1 AND m.id=ANY($3::uuid[])`, org, client, ParseKeys[Member](input.MemberIDs))
		if err != nil {
			return err
		}
		groups, err := tx.Exec(ctx, `INSERT INTO oidc_admission_groups(organization_id,client_id,group_id)
 SELECT $1,$2,g.id FROM member_groups g WHERE g.organization_id=$1 AND g.id=ANY($3::uuid[])`, org, client, ParseKeys[MemberGroup](input.GroupIDs))
		if err != nil {
			return err
		}
		if members.RowsAffected() != int64(len(input.MemberIDs)) || groups.RowsAffected() != int64(len(input.GroupIDs)) {
			return ErrNotFound
		}
		if input.Mode == "selected" {
			if err := revokeLostAdmissions(ctx, tx, org, client, before.Mode == "all", oldMembers, oldGroups); err != nil {
				return err
			}
		}
		result, _, err = readOIDCAdmission(ctx, tx, org, client)
		if err != nil {
			return err
		}
		return managementEvent(ctx, tx, p, orgID, "", "oidc.application.admission.update",
			map[string]any{"clientId": clientID, "displayName": name, "mode": result.Mode, "memberIds": input.MemberIDs, "groupIds": input.GroupIDs, "revision": result.Revision},
			map[string]any{"mode": before.Mode, "memberIds": oldMembers, "groupIds": oldGroups, "revision": before.Revision})
	})
	return result, err
}

// OIDCAdmissionMatch explains just the Member filter, independently of the
// organization's sign-in policy, account state and authentication method.
type OIDCAdmissionMatch struct {
	Mode   string           `json:"mode"`
	Direct bool             `json:"direct"`
	Groups []AdmissionEntry `json:"groups"`
}

func (s *ManagementService) OIDCMemberMatch(ctx context.Context, p Principal, orgID, clientID, memberID string) (OIDCAdmissionMatch, error) {
	var result OIDCAdmissionMatch
	org, client, member := ParseKey[Organization](orgID), ParseKey[OIDCApplication](clientID), ParseKey[Member](memberID)
	if !org.Valid() || !client.Valid() || !member.Valid() {
		return result, ErrInvalid
	}
	if err := s.store.authorizeManagementRead(ctx, p, organizationOIDCClientsResource.require(actionList, orgID),
		membersResource.require(actionList, orgID), groupsResource.require(actionList, orgID)); err != nil {
		return result, err
	}
	err := s.store.pool.QueryRow(ctx, `SELECT CASE WHEN a.selected THEN 'selected' ELSE 'all' END,
 EXISTS(SELECT FROM oidc_admission_members WHERE organization_id=$1 AND client_id=$2 AND member_id=$3),
 coalesce((SELECT jsonb_agg(jsonb_build_object('id',g.id,'displayName',g.display_name) ORDER BY g.id)
   FROM oidc_admission_paths ap JOIN member_groups g ON g.id=ap.group_id AND g.organization_id=ap.organization_id
   WHERE ap.organization_id=$1 AND ap.client_id=$2 AND ap.member_id=$3),'[]')
 FROM oidc_organization_application_policies p JOIN oidc_clients c USING(client_id)
 LEFT JOIN oidc_member_admissions a USING(organization_id,client_id)
 WHERE p.organization_id=$1 AND p.client_id=$2 AND NOT c.system AND c.registration->>'subjectKind'='member'
 AND c.registration->'redirect_uris'->>0 IS NOT NULL
 AND EXISTS(SELECT FROM members WHERE organization_id=$1 AND id=$3)`, org, client, member).Scan(&result.Mode, &result.Direct, &result.Groups)
	return result, storageError(err)
}

// The caller holds the client lock used for issuance. Compare the affected
// previous paths with the final roster, including all redundant paths.
func revokeLostAdmissions(ctx context.Context, tx pgx.Tx, org OrganizationID, client ApplicationID, all bool, members, groups []string) error {
	_, err := tx.Exec(ctx, `WITH candidates AS (
 SELECT id FROM members WHERE organization_id=$1 AND $3
 UNION SELECT unnest($4::uuid[])
 UNION SELECT member_id FROM member_group_memberships WHERE organization_id=$1 AND group_id=ANY($5::uuid[])
 ), lost AS (
 SELECT id FROM candidates WHERE NOT EXISTS (
   SELECT FROM oidc_admission_paths WHERE organization_id=$1 AND client_id=$2 AND member_id=candidates.id)
 ), advanced AS (
 UPDATE oidc_clients SET admission_revision=admission_revision+1 WHERE client_id=$2 AND EXISTS (SELECT FROM lost)
 RETURNING admission_revision
 ), recorded AS (
 INSERT INTO oidc_admission_losses(organization_id,client_id,member_id,revision)
 SELECT $1,$2,id,admission_revision FROM lost CROSS JOIN advanced
 ON CONFLICT (organization_id,client_id,member_id) DO UPDATE SET revision=excluded.revision RETURNING member_id
 )
 UPDATE oidc_grants g SET revoked_at=clock_timestamp() FROM recorded r
 WHERE g.organization_id=$1 AND g.client_id=$2 AND g.member_id=r.member_id AND g.revoked_at IS NULL`,
		org, client, all, ParseKeys[Member](members), ParseKeys[MemberGroup](groups))
	return err
}
