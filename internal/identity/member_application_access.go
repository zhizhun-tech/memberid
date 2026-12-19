package identity

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

type MemberApplicationAccess struct {
	VisibleGroups []AdmissionEntry        `json:"visibleGroups"`
	Resources     Page[MemberAPIResource] `json:"resources"`
}

type MemberAPIResource struct {
	ID          string            `json:"id"`
	DisplayName string            `json:"displayName"`
	Scopes      []MemberScopePath `json:"scopes"`
}

type MemberScopePath struct {
	Scope string `json:"scope"`
	AdmissionMatch
}

// Keep sign-in, UserInfo disclosure and scope paths in the same read snapshot.
// Only report current consumer approvals and paths for this particular Member.
func memberApplicationAccess(ctx context.Context, tx pgx.Tx, p Principal, org, member, client, after string) (*MemberApplicationAccess, error) {
	actor, err := p.currentManagementActor(ctx, tx)
	if err != nil {
		return nil, err
	}
	permissions := managementPermissions(actor)
	if err := checkManagementPermissions(permissions, membersResource.require(actionList, org)); err != nil {
		return nil, err
	}
	out := &MemberApplicationAccess{Resources: Page[MemberAPIResource]{Items: []MemberAPIResource{}}}
	var ids []string
	err = tx.QueryRow(ctx, `SELECT
 COALESCE((SELECT jsonb_agg(jsonb_build_object('id',g.id,'displayName',g.display_name) ORDER BY g.id)
 FROM oidc_visible_groups v JOIN member_group_memberships m USING(organization_id,group_id)
 JOIN member_groups g ON g.organization_id=v.organization_id AND g.id=v.group_id
 WHERE v.organization_id=$1 AND v.client_id=$2 AND m.member_id=$3),'[]'),
 ARRAY(SELECT resource_id::text FROM oauth_api_decisions
 WHERE organization_id=$1 AND client_id=$2 AND authority='consumer' AND cardinality(scopes)>0
 AND ($4::uuid IS NULL OR resource_id>$4) ORDER BY resource_id)`, org, client, member, OptionalKey[APIResource](after)).Scan(&out.VisibleGroups, &ids)
	if err != nil {
		return nil, err
	}
	for _, id := range ids {
		if err := checkManagementPermissions(permissions, apiAccessResource.require(actionGet, org, client, id)); err != nil {
			return nil, err
		}
		approved, err := ReadApprovedAPI(ctx, tx, org, client, id)
		if errors.Is(err, ErrIneligible) || errors.Is(err, ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if len(out.Resources.Items) == 20 {
			out.Resources.NextAfter = out.Resources.Items[19].ID
			break
		}
		r := MemberAPIResource{ID: id, DisplayName: approved.Resource.DisplayName}
		var names []string
		for _, scope := range approved.Resource.Scopes {
			names = append(names, scope.Name)
		}
		r.Scopes, err = memberScopePaths(ctx, tx, org, client, member, id, names)
		if err != nil {
			return nil, err
		}
		out.Resources.Items = append(out.Resources.Items, r)
	}
	return out, nil
}

// Use the issuer's scope paths, including the unrestricted default for
// approvals carried over from before per-Member selection.
func memberScopePaths(ctx context.Context, tx pgx.Tx, org, client, member, resource string, names []string) ([]MemberScopePath, error) {
	rows, err := tx.Query(ctx, `SELECT n.name,CASE WHEN p.selected THEN 'selected' ELSE 'all' END,
 count(a.member_id) FILTER (WHERE a.group_id IS NULL)>0,
 coalesce(jsonb_agg(jsonb_build_object('id',g.id,'displayName',g.display_name) ORDER BY g.id)
 FILTER (WHERE g.id IS NOT NULL),'[]')
 FROM unnest($5::text[]) n(name)
 LEFT JOIN oauth_api_scope_policies p ON p.organization_id=$1 AND p.client_id=$2 AND p.resource_id=$4 AND p.scope=n.name
 LEFT JOIN oauth_api_scope_paths a ON a.organization_id=$1 AND a.client_id=$2 AND a.member_id=$3 AND a.resource_id=$4 AND a.scope=n.name
 LEFT JOIN member_groups g ON g.organization_id=a.organization_id AND g.id=a.group_id
 GROUP BY n.name,p.selected ORDER BY n.name`, org, client, member, resource, names)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (MemberScopePath, error) {
		var path MemberScopePath
		err := row.Scan(&path.Scope, &path.Mode, &path.Direct, &path.Groups)
		return path, err
	})
}
