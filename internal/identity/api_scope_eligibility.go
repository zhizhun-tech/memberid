package identity

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// EligibleAPIScopes filters already approved local scope names. A loss
// marker outlives the policy: rejoining cannot repair an older grant.
func EligibleAPIScopes(ctx context.Context, db queryer, org, client, resource, member string, names []string, revision int64) ([]string, error) {
	var eligible []string
	err := db.QueryRow(ctx, `SELECT ARRAY(
 SELECT i.name FROM oauth_api_scope_identities i WHERE i.resource_id=$3 AND NOT i.retired AND i.name=ANY($5::text[])
 AND NOT EXISTS (SELECT FROM oauth_api_scope_losses WHERE organization_id=$1 AND client_id=$2
     AND resource_id=$3 AND scope_id=i.id AND member_id=$4 AND revision>$6)
 AND (NOT EXISTS (SELECT FROM oauth_api_scope_policies WHERE organization_id=$1 AND client_id=$2
     AND resource_id=$3 AND scope=i.name AND selected)
   OR EXISTS (SELECT FROM oauth_api_scope_paths JOIN oauth_api_scope_policies USING (organization_id,client_id,resource_id,scope)
     WHERE organization_id=$1 AND client_id=$2 AND resource_id=$3 AND scope_id=i.id AND member_id=$4)))`,
		ParseKey[Organization](org), ParseKey[OIDCApplication](client), ParseKey[APIResource](resource), ParseKey[Member](member), names, revision).Scan(&eligible)
	return eligible, err
}

// Both writers hold the management and client locks. End grants that lost
// their last use, accounting for earlier losses as well as this write. A
// registered API grant can also have a separate UserInfo recipient.
const recordScopeLosses = `, advanced AS (
 UPDATE oidc_clients c SET scope_loss_revision=scope_loss_revision+1
 WHERE EXISTS (SELECT FROM lost WHERE client_id=c.client_id)
 RETURNING client_id,scope_loss_revision
 ), recorded AS (
 INSERT INTO oauth_api_scope_losses (organization_id,client_id,resource_id,scope,member_id,revision)
 SELECT $1,client_id,resource_id,scope,member_id,scope_loss_revision FROM lost JOIN advanced USING(client_id)
 ON CONFLICT (organization_id,client_id,resource_id,scope,member_id)
 DO UPDATE SET revision=excluded.revision
 RETURNING client_id,member_id,resource_id,scope
 )
 UPDATE oidc_grants g SET revoked_at=clock_timestamp()
 WHERE g.organization_id=$1 AND g.revoked_at IS NULL AND g.data ? 'apiAccess'
 AND EXISTS (SELECT FROM recorded WHERE client_id=g.client_id AND member_id=g.member_id)
 AND NOT EXISTS (SELECT FROM jsonb_array_elements_text(g.data->'audience') target
   WHERE NOT EXISTS (SELECT FROM jsonb_each(g.data->'apiAccess') api WHERE api.value->>'uri'=target))
 AND NOT EXISTS (SELECT FROM jsonb_array_elements_text(g.data->'scopes') token
   WHERE position('/' in token)>0
   AND NOT EXISTS (SELECT FROM recorded r WHERE r.client_id=g.client_id AND r.member_id=g.member_id
     AND token=r.resource_id::text||'/'||r.scope)
   AND NOT EXISTS (SELECT FROM oauth_api_scope_losses l WHERE l.organization_id=$1
     AND l.client_id=g.client_id AND l.member_id=g.member_id AND token=l.resource_id::text||'/'||l.scope
     AND l.revision>coalesce((g.data->>'scopeLossRevision')::bigint,0)))`

// A nil selection deletes the group. Otherwise check only departing Members.
// Direct selections have a NULL group_id and must survive.
func removeAPIScopeGroup(ctx context.Context, tx pgx.Tx, org OrganizationID, group GroupID, members []MemberID) error {
	// Acquire before the next statement's snapshot so grants issued first
	// are visible even when we had to wait for their transaction.
	if _, err := tx.Exec(ctx, `SELECT client_id FROM oidc_clients WHERE client_id IN
 (SELECT client_id FROM oauth_api_scope_groups WHERE organization_id=$1 AND group_id=$2)
 ORDER BY client_id FOR UPDATE`, org, group); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `WITH lost AS (
 SELECT p.client_id,p.resource_id,p.scope,p.member_id FROM oauth_api_scope_paths p
 WHERE p.organization_id=$1 AND p.group_id=$2 AND ($3::uuid[] IS NULL OR p.member_id=ANY($3))
 AND NOT EXISTS (SELECT FROM oauth_api_scope_paths a WHERE a.organization_id=p.organization_id
   AND a.client_id=p.client_id AND a.resource_id=p.resource_id AND a.scope=p.scope
   AND a.member_id=p.member_id AND a.group_id IS DISTINCT FROM $2)
 )`+recordScopeLosses, org, group, members)
	if err != nil || members != nil {
		return err
	}
	_, err = tx.Exec(ctx, `WITH removed AS (
 DELETE FROM oauth_api_scope_groups WHERE organization_id=$1 AND group_id=$2
 RETURNING client_id,resource_id,scope
 )
 UPDATE oauth_api_scope_policies p SET revision=gen_random_uuid()
 FROM removed r WHERE p.organization_id=$1 AND p.client_id=r.client_id AND p.resource_id=r.resource_id AND p.scope=r.scope`, org, group)
	return err
}

// The caller checks authority, the review and the approval, and holds the
// management and client locks. Compare the old and new sets as a unit so
// switching between two matching paths never interrupts a permission.
func replaceAPIScopePolicy(ctx context.Context, tx pgx.Tx, org OrganizationID, client ApplicationID, resource APIResourceID, scope string, selected bool, members, groups []string) error {
	if !selected && len(members)+len(groups) > 0 || members != nil && !validSelection[Member](members) || groups != nil && !validSelection[MemberGroup](groups) {
		return ErrInvalid
	}
	memberIDs, groupIDs := ParseKeys[Member](members), ParseKeys[MemberGroup](groups)
	if selected {
		_, err := tx.Exec(ctx, `WITH lost AS (
 SELECT $2::uuid AS client_id,$3::uuid AS resource_id,$4::text AS scope,m.id AS member_id
 FROM members m WHERE m.organization_id=$1
 AND (NOT EXISTS (SELECT FROM oauth_api_scope_policies WHERE organization_id=$1 AND client_id=$2 AND resource_id=$3 AND scope=$4 AND selected)
   OR EXISTS (SELECT FROM oauth_api_scope_paths WHERE organization_id=$1 AND client_id=$2 AND resource_id=$3 AND scope=$4 AND member_id=m.id))
 AND m.id<>ALL($5::uuid[]) AND NOT EXISTS (SELECT FROM member_group_memberships
   WHERE organization_id=$1 AND member_id=m.id AND group_id=ANY($6::uuid[]))
 )`+recordScopeLosses, org, client, resource, scope, memberIDs, groupIDs)
		if err != nil {
			return err
		}
		// Editing paths preserves the restricted policy and its departure
		// snapshots. A fresh revision still invalidates outstanding reviews.
		if _, err := tx.Exec(ctx, `WITH removed AS (
 DELETE FROM oauth_api_scope_members WHERE organization_id=$1 AND client_id=$2 AND resource_id=$3 AND scope=$4)
 DELETE FROM oauth_api_scope_groups WHERE organization_id=$1 AND client_id=$2 AND resource_id=$3 AND scope=$4`, org, client, resource, scope); err != nil {
			return err
		}
	} else if _, err := tx.Exec(ctx, `DELETE FROM oauth_api_scope_policies WHERE organization_id=$1 AND client_id=$2 AND resource_id=$3 AND scope=$4`, org, client, resource, scope); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO oauth_api_scope_policies(organization_id,client_id,resource_id,scope,selected) VALUES($1,$2,$3,$4,$5)
 ON CONFLICT (organization_id,client_id,resource_id,scope) DO UPDATE SET selected=excluded.selected,revision=gen_random_uuid()`, org, client, resource, scope, selected); err != nil {
		return err
	}
	m, err := tx.Exec(ctx, `INSERT INTO oauth_api_scope_members(organization_id,client_id,resource_id,scope,member_id)
 SELECT $1,$2,$3,$4,id FROM members WHERE organization_id=$1 AND id=ANY($5::uuid[])`, org, client, resource, scope, memberIDs)
	if err != nil {
		return err
	}
	g, err := tx.Exec(ctx, `INSERT INTO oauth_api_scope_groups(organization_id,client_id,resource_id,scope,group_id)
 SELECT $1,$2,$3,$4,id FROM member_groups WHERE organization_id=$1 AND id=ANY($5::uuid[])`, org, client, resource, scope, groupIDs)
	if err != nil {
		return err
	}
	if m.RowsAffected() != int64(len(members)) || g.RowsAffected() != int64(len(groups)) {
		return ErrNotFound
	}
	return nil
}
