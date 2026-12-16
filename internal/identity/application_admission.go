package identity

import (
	"context"
	"slices"

	"github.com/jackc/pgx/v5"
)

// CheckMemberAdmission is an additional restriction on OIDC and SAML applications.
// The request revision is captured before any browser interaction. A subsequent
// restoration cannot authorize a request that crossed a loss of eligibility.
func CheckMemberAdmission(ctx context.Context, db queryer, org, client, member string, revision int64) error {
	var allowed bool
	err := db.QueryRow(ctx, `SELECT
 (NOT EXISTS (SELECT FROM member_admissions WHERE organization_id=$1 AND client_id=$2 AND selected)
  OR EXISTS (SELECT FROM admission_paths WHERE organization_id=$1 AND client_id=$2 AND member_id=$3))
 AND NOT EXISTS (SELECT FROM admission_losses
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

// SAML continuations can predate both Member and organization selection.
// Order them with departures and enrollments even if the final session is new.
func CheckSAMLAdmission(ctx context.Context, db queryer, org, client, member string, order int64) error {
	if err := CheckMemberAdmission(ctx, db, org, client, member, order); err != nil {
		return err
	}
	var current bool
	if err := db.QueryRow(ctx, `SELECT EXISTS (SELECT FROM members m
 LEFT JOIN saml_application_enablements e ON e.service_provider_id=$2 AND e.organization_id=m.organization_id
 WHERE m.organization_id=$1 AND m.id=$3 AND m.sign_in_floor<=$4 AND coalesce(e.enrollment_order,0)<=$4)`,
		ParseKey[Organization](org), ParseKey[SAMLServiceProvider](client), ParseKey[Member](member), order).Scan(&current); err != nil {
		return err
	}
	if !current {
		return ErrIneligible
	}
	return nil
}

type AdmissionEntry struct {
	Protocol    string `json:"protocol,omitempty"`
	ID          string `json:"id"`
	DisplayName string `json:"displayName"`
}

type AdmissionPolicy struct {
	Mode         string           `json:"mode"`
	Revision     int64            `json:"revision"`
	ActivationID string           `json:"activationId"`
	Members      []AdmissionEntry `json:"members"`
	Groups       []AdmissionEntry `json:"groups"`
}

type AdmissionChange struct {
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

func readAdmissionPolicy(ctx context.Context, db queryer, protocol string, org OrganizationID, client ApplicationID) (AdmissionPolicy, string, error) {
	var policy AdmissionPolicy
	var name string
	err := db.QueryRow(ctx, `SELECT p.display_name,CASE WHEN a.selected THEN 'selected' ELSE 'all' END,
 coalesce(a.revision,1),coalesce(p.activation_id::text,''),
 coalesce((SELECT jsonb_agg(jsonb_build_object('id',m.id,'displayName',m.display_name) ORDER BY m.id)
   FROM admission_members am JOIN members m ON m.id=am.member_id AND m.organization_id=am.organization_id
   WHERE am.organization_id=$1 AND am.client_id=$2),'[]'),
 coalesce((SELECT jsonb_agg(jsonb_build_object('id',g.id,'displayName',g.display_name) ORDER BY g.id)
   FROM admission_groups ag JOIN member_groups g ON g.id=ag.group_id AND g.organization_id=ag.organization_id
   WHERE ag.organization_id=$1 AND ag.client_id=$2),'[]')
 FROM admission_uses p
 LEFT JOIN member_admissions a USING(organization_id,client_id)
 WHERE p.organization_id=$1 AND p.client_id=$2 AND p.protocol=$3`, org, client, protocol).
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

func (s *ManagementService) ApplicationAdmission(ctx context.Context, p Principal, protocol string, orgID, clientID string, input *AdmissionChange) (AdmissionPolicy, error) {
	org, client := ParseKey[Organization](orgID), ParseKey[OIDCApplication](clientID)
	if !org.Valid() || !client.Valid() {
		return AdmissionPolicy{}, ErrInvalid
	}
	collection, resource := organizationOIDCClientsResource, organizationOIDCClientResource
	if protocol == "saml" {
		collection, resource = samlServiceProvidersResource, samlServiceProviderResource
	}
	if input == nil {
		if err := s.store.authorizeManagementRead(ctx, p, collection.require(actionList, orgID),
			membersResource.require(actionList, orgID), groupsResource.require(actionList, orgID)); err != nil {
			return AdmissionPolicy{}, err
		}
		policy, _, err := readAdmissionPolicy(ctx, s.store.pool, protocol, org, client)
		return policy, err
	}
	if input.Revision < 1 || (input.Mode != "all" && input.Mode != "selected") ||
		(input.Mode == "all" && len(input.MemberIDs)+len(input.GroupIDs) > 0) ||
		!validSelection[Member](input.MemberIDs) || !validSelection[MemberGroup](input.GroupIDs) {
		return AdmissionPolicy{}, ErrInvalid
	}
	var result AdmissionPolicy
	err := pgx.BeginFunc(ctx, s.store.pool, func(tx pgx.Tx) error {
		if err := managementLock(ctx, tx); err != nil {
			return err
		}
		if err := authorizeAll(ctx, tx, p, resource.require(actionSignInPolicyUpdate, orgID, clientID),
			membersResource.require(actionList, orgID), groupsResource.require(actionList, orgID)); err != nil {
			return err
		}
		if err := lockAdmissionApplication(ctx, tx, client, protocol); err != nil {
			return err
		}
		before, name, err := readAdmissionPolicy(ctx, tx, protocol, org, client)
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
		if _, err := tx.Exec(ctx, `INSERT INTO member_admissions(organization_id,client_id,selected,revision)
 VALUES($1,$2,$3,2) ON CONFLICT (organization_id,client_id)
 DO UPDATE SET selected=excluded.selected,revision=member_admissions.revision+1`, org, client, input.Mode == "selected"); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "DELETE FROM admission_members WHERE organization_id=$1 AND client_id=$2", org, client); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "DELETE FROM admission_groups WHERE organization_id=$1 AND client_id=$2", org, client); err != nil {
			return err
		}
		members, err := tx.Exec(ctx, `INSERT INTO admission_members(organization_id,client_id,member_id)
 SELECT $1,$2,m.id FROM members m WHERE m.organization_id=$1 AND m.id=ANY($3::uuid[])`, org, client, ParseKeys[Member](input.MemberIDs))
		if err != nil {
			return err
		}
		groups, err := tx.Exec(ctx, `INSERT INTO admission_groups(organization_id,client_id,group_id)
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
		result, _, err = readAdmissionPolicy(ctx, tx, protocol, org, client)
		if err != nil {
			return err
		}
		return managementEvent(ctx, tx, p, orgID, "", admissionEvent(protocol, "update"),
			map[string]any{admissionIDKey(protocol): clientID, "displayName": name, "mode": result.Mode, "memberIds": input.MemberIDs, "groupIds": input.GroupIDs, "revision": result.Revision},
			map[string]any{"mode": before.Mode, "memberIds": oldMembers, "groupIds": oldGroups, "revision": before.Revision})
	})
	return result, err
}

// AdmissionMatch explains just the Member filter, independently of the
// organization's sign-in policy, account state and authentication method.
type AdmissionMatch struct {
	Mode   string           `json:"mode"`
	Direct bool             `json:"direct"`
	Groups []AdmissionEntry `json:"groups"`
}

func (s *ManagementService) ApplicationAdmissionMatch(ctx context.Context, p Principal, protocol string, orgID, clientID, memberID string) (AdmissionMatch, error) {
	var result AdmissionMatch
	org, client, member := ParseKey[Organization](orgID), ParseKey[OIDCApplication](clientID), ParseKey[Member](memberID)
	if !org.Valid() || !client.Valid() || !member.Valid() {
		return result, ErrInvalid
	}
	collection := organizationOIDCClientsResource
	if protocol == "saml" {
		collection = samlServiceProvidersResource
	}
	if err := s.store.authorizeManagementRead(ctx, p, collection.require(actionList, orgID),
		membersResource.require(actionList, orgID), groupsResource.require(actionList, orgID)); err != nil {
		return result, err
	}
	err := s.store.pool.QueryRow(ctx, `SELECT CASE WHEN a.selected THEN 'selected' ELSE 'all' END,
 EXISTS(SELECT FROM admission_members WHERE organization_id=$1 AND client_id=$2 AND member_id=$3),
 coalesce((SELECT jsonb_agg(jsonb_build_object('id',g.id,'displayName',g.display_name) ORDER BY g.id)
   FROM admission_paths ap JOIN member_groups g ON g.id=ap.group_id AND g.organization_id=ap.organization_id
   WHERE ap.organization_id=$1 AND ap.client_id=$2 AND ap.member_id=$3),'[]')
 FROM admission_uses p
 LEFT JOIN member_admissions a USING(organization_id,client_id)
 WHERE p.organization_id=$1 AND p.client_id=$2 AND p.protocol=$4
 AND EXISTS(SELECT FROM members WHERE organization_id=$1 AND id=$3)`, org, client, member, protocol).Scan(&result.Mode, &result.Direct, &result.Groups)
	return result, storageError(err)
}

func admissionIDKey(protocol string) string {
	if protocol == "saml" {
		return "id"
	}
	return "clientId"
}

func admissionEvent(protocol, action string) string {
	if protocol == "saml" {
		return "saml.serviceProvider.admission." + action
	}
	return "oidc.application.admission." + action
}

func lockAdmissionApplication(ctx context.Context, tx pgx.Tx, client ApplicationID, protocol string) error {
	query := "SELECT client_id FROM oidc_clients WHERE client_id=$1 FOR UPDATE"
	if protocol == "saml" {
		query = "SELECT id FROM saml_service_providers WHERE id=$1 FOR UPDATE"
	}
	_, err := tx.Exec(ctx, query, client)
	return err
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
   SELECT FROM admission_paths WHERE organization_id=$1 AND client_id=$2 AND member_id=candidates.id)
 ), advanced_oidc AS (
 UPDATE oidc_clients SET admission_revision=admission_revision+1 WHERE client_id=$2 AND EXISTS (SELECT FROM lost)
 RETURNING admission_revision
 ), advanced_saml AS (
 SELECT nextval('authentication_order') AS admission_revision
 WHERE EXISTS (SELECT FROM lost) AND EXISTS (SELECT FROM saml_service_providers WHERE id=$2)
 ), advanced AS (
 SELECT * FROM advanced_oidc UNION ALL SELECT * FROM advanced_saml
 ), recorded AS (
 INSERT INTO admission_losses(organization_id,client_id,member_id,revision)
 SELECT $1,$2,id,admission_revision FROM lost CROSS JOIN advanced
 ON CONFLICT (organization_id,client_id,member_id) DO UPDATE SET revision=excluded.revision RETURNING member_id
 )
 UPDATE oidc_grants g SET revoked_at=clock_timestamp() FROM recorded r
 WHERE g.organization_id=$1 AND g.client_id=$2 AND g.member_id=r.member_id AND g.revoked_at IS NULL`,
		org, client, all, ParseKeys[Member](members), ParseKeys[MemberGroup](groups))
	return err
}
