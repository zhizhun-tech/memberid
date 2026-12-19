package identity

import (
	"context"
	"errors"
	"slices"

	"github.com/jackc/pgx/v5"

	"github.com/zhizhun-tech/memberid/internal/authorization"
)

type GroupRemovalEffect struct {
	MemberID     string           `json:"memberId"`
	Application  AdmissionEntry   `json:"application"`
	Kind         string           `json:"kind"`
	ResourceID   string           `json:"resourceId,omitempty"`
	ResourceName string           `json:"resourceName,omitempty"`
	Scope        string           `json:"scope,omitempty"`
	VisibleGroup string           `json:"visibleGroupId,omitempty"`
	Gained       bool             `json:"gained,omitempty"`
	Direct       bool             `json:"direct"`
	Remaining    []AdmissionEntry `json:"remaining"`
}

type GroupRemovalPreview struct {
	Effects []GroupRemovalEffect `json:"effects"`
	Review  string               `json:"review"`
}

func removalReadChecks(org, id string) []authorization.Requirement {
	return []authorization.Requirement{groupResource.require(actionGet, org, id), membersResource.require(actionList, org), groupsResource.require(actionList, org)}
}

func (s *ManagementService) PreviewGroupRemoval(ctx context.Context, p Principal, org, id string, revision int64, remove []string) (GroupRemovalPreview, error) {
	var out GroupRemovalPreview
	if !p.management() {
		return out, ErrForbidden
	}
	remove = uniqueRemovals(remove)
	if revision < 1 || len(remove) == 0 || len(remove) > 50 || !validSelection[Member](remove) {
		return out, ErrInvalid
	}
	checks := removalReadChecks(org, id)
	for _, member := range remove {
		checks = append(checks, groupMemberResource.require(actionDelete, org, id, member))
	}
	err := pgx.BeginTxFunc(ctx, s.store.pool, pgx.TxOptions{AccessMode: pgx.ReadOnly, IsoLevel: pgx.RepeatableRead}, func(tx pgx.Tx) error {
		if err := authorizeAll(ctx, tx, p, checks...); err != nil {
			return err
		}
		group, organization := ParseKey[MemberGroup](id), ParseKey[Organization](org)
		var current int64
		var count int
		err := tx.QueryRow(ctx, `SELECT revision,(SELECT count(*) FROM members WHERE organization_id=$1 AND id=ANY($3::uuid[]))
 FROM member_groups WHERE organization_id=$1 AND id=$2`, organization, group, ParseKeys[Member](remove)).Scan(&current, &count)
		if err != nil {
			return storageError(err)
		}
		if count != len(remove) {
			return ErrNotFound
		}
		if current != revision {
			return ErrConflict
		}
		out, err = groupRemovalPreview(ctx, tx, p, organization, group, revision, remove)
		return err
	})
	return out, err
}

func uniqueRemovals(ids []string) []string {
	result := slices.Clone(ids)
	slices.Sort(result)
	return slices.Compact(result)
}

// Keep admission and each qualified scope independent. A direct selection
// has a NULL group ID. Visibility describes only a change to UserInfo.
const membershipPaths = `WITH additions AS (
 SELECT member_id,group_id FROM unnest($3::uuid[]) m(member_id) CROSS JOIN unnest($4::uuid[]) g(group_id)
), paths AS (
 SELECT member_id,client_id,'admission' AS kind,NULL::uuid AS resource_id,'' AS scope,group_id
 FROM admission_paths WHERE organization_id=$1 AND member_id=ANY($3::uuid[])
 UNION ALL
 SELECT member_id,client_id,'scope',resource_id,scope,group_id
 FROM oauth_api_scope_paths WHERE organization_id=$1 AND member_id=ANY($3::uuid[])
 UNION ALL
 SELECT member_id,client_id,'admission',NULL,'',group_id
 FROM admission_groups JOIN additions USING(group_id) WHERE organization_id=$1
 UNION ALL
 SELECT member_id,client_id,'scope',resource_id,scope,group_id
 FROM oauth_api_scope_groups JOIN additions USING(group_id) WHERE organization_id=$1
 UNION ALL
 SELECT member_id,client_id,'visibility',NULL,'',group_id
 FROM oidc_visible_groups JOIN (
   SELECT member_id,group_id FROM member_group_memberships
   WHERE organization_id=$1 AND group_id=ANY($2::uuid[]) AND member_id=ANY($3::uuid[])
   UNION ALL SELECT * FROM additions
 ) changed USING(group_id) WHERE organization_id=$1
)
SELECT p.member_id::text,u.client_id::text,u.display_name,u.protocol,p.kind,coalesce(p.resource_id::text,''),p.scope,
 CASE WHEN p.kind='visibility' THEN p.group_id::text ELSE '' END AS visible_group,
 bool_and(coalesce(p.group_id=ANY($4),false)),
 bool_or(p.group_id IS NULL),
 coalesce(jsonb_agg(jsonb_build_object('id',g.id,'displayName',g.display_name) ORDER BY g.id)
 FILTER (WHERE g.id<>ALL($2) AND p.kind<>'visibility'),'[]')
 FROM paths p JOIN admission_uses u ON u.organization_id=$1 AND u.client_id=p.client_id
 LEFT JOIN member_groups g ON g.organization_id=$1 AND g.id=p.group_id
 GROUP BY p.member_id,u.client_id,u.display_name,u.protocol,p.kind,p.resource_id,p.scope,visible_group
 HAVING bool_or(p.group_id=ANY($2) OR p.group_id=ANY($4))
 ORDER BY p.member_id,u.client_id,p.kind,p.resource_id,p.scope,visible_group`

func groupRemovalPreview(ctx context.Context, tx pgx.Tx, p Principal, org OrganizationID, group GroupID, revision int64, remove []string) (GroupRemovalPreview, error) {
	out, err := membershipEffects(ctx, tx, p, org, remove, []string{group.String()}, nil)
	if err == nil {
		out.Review = reviewKey("group membership removal", org.String(), group.String(), revision, remove, out.Effects)
	}
	return out, err
}

func membershipEffects(ctx context.Context, tx pgx.Tx, p Principal, org OrganizationID, members, remove, add []string) (GroupRemovalPreview, error) {
	var out GroupRemovalPreview
	rows, err := tx.Query(ctx, membershipPaths, org, ParseKeys[MemberGroup](remove), ParseKeys[Member](members), ParseKeys[MemberGroup](add))
	if err != nil {
		return out, err
	}
	effects, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (GroupRemovalEffect, error) {
		var e GroupRemovalEffect
		err := row.Scan(&e.MemberID, &e.Application.ID, &e.Application.DisplayName, &e.Application.Protocol, &e.Kind, &e.ResourceID, &e.Scope, &e.VisibleGroup, &e.Gained, &e.Direct, &e.Remaining)
		return e, err
	})
	if err != nil {
		return out, err
	}
	// A persisted selection may outlive its approval. Check each recipient
	// once across the batch and report only current approved permissions.
	apis := make(map[[2]string]APIResource)
	out.Effects = []GroupRemovalEffect{}
	for _, e := range effects {
		if e.Kind == "scope" {
			key := [2]string{e.Application.ID, e.ResourceID}
			api, ok := apis[key]
			if !ok {
				if err := authorizeAll(ctx, tx, p, apiAccessResource.require(actionGet, org.String(), e.Application.ID, e.ResourceID)); err != nil {
					return GroupRemovalPreview{}, err
				}
				a, err := ReadApprovedAPI(ctx, tx, org.String(), e.Application.ID, e.ResourceID)
				if err != nil && !errors.Is(err, ErrIneligible) && !errors.Is(err, ErrNotFound) {
					return GroupRemovalPreview{}, err
				}
				api = a.Resource
				apis[key] = api
			}
			if !slices.ContainsFunc(api.Scopes, func(s APIScope) bool { return s.Name == e.Scope }) {
				continue
			}
			e.ResourceName = api.DisplayName
		}
		out.Effects = append(out.Effects, e)
	}
	return out, nil
}
