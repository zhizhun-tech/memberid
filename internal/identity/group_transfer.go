package identity

import (
	"context"
	"slices"

	"github.com/jackc/pgx/v5"

	"github.com/zhizhun-tech/memberid/internal/authorization"
)

type GroupRevision struct {
	ID       string `json:"id"`
	Revision int64  `json:"revision"`
}

func (g *GroupRevision) UnmarshalJSON(raw []byte) error {
	return decodeAccessFields(raw, map[string]any{"id": &g.ID, "revision": &g.Revision})
}

type GroupTransfer struct {
	Add    []GroupRevision `json:"add"`
	Remove []GroupRevision `json:"remove"`
}

type GroupTransferResult struct {
	Added     []string `json:"added"`
	Removed   []string `json:"removed"`
	Unchanged []string `json:"unchanged"`
	*GroupRemovalPreview
}

func (s *ManagementService) TransferGroups(ctx context.Context, p Principal, org, member string, change GroupTransfer, preview bool, review *string) (GroupTransferResult, error) {
	var out GroupTransferResult
	if !p.management() {
		return out, ErrForbidden
	}
	count := len(change.Add) + len(change.Remove)
	if count < 1 || count > 50 || review != nil && (preview || *review == "") {
		return out, ErrInvalid
	}
	checks := []authorization.Requirement{memberResource.require(actionGet, org, member), groupsResource.require(actionList, org)}
	ids := make([]string, 0, count)
	revisions := make(map[string]int64)
	included := make(map[string]bool)
	for _, list := range []struct {
		groups []GroupRevision
		action string
	}{{change.Add, actionCreate}, {change.Remove, actionDelete}} {
		for _, g := range list.groups {
			if !ParseKey[MemberGroup](g.ID).Valid() || g.Revision < 1 || revisions[g.ID] != 0 {
				return out, ErrInvalid
			}
			ids = append(ids, g.ID)
			revisions[g.ID] = g.Revision
			included[g.ID] = list.action == actionCreate
			checks = append(checks, groupResource.require(actionGet, org, g.ID), groupMemberResource.require(list.action, org, g.ID, member))
		}
	}
	options := pgx.TxOptions{}
	if preview {
		options = pgx.TxOptions{AccessMode: pgx.ReadOnly, IsoLevel: pgx.RepeatableRead}
	}
	err := pgx.BeginTxFunc(ctx, s.store.pool, options, func(tx pgx.Tx) error {
		lock := ""
		if !preview {
			if err := managementLock(ctx, tx); err != nil {
				return err
			}
			lock = " FOR UPDATE OF g"
		}
		if err := authorizeAll(ctx, tx, p, checks...); err != nil {
			return err
		}
		organization := ParseKey[Organization](org)
		rows, err := tx.Query(ctx, `SELECT `+groupColumns+`,gm.member_id IS NOT NULL
 FROM member_groups g JOIN members m ON m.organization_id=g.organization_id AND m.id=$2
 LEFT JOIN member_group_memberships gm ON gm.organization_id=g.organization_id AND gm.member_id=m.id AND gm.group_id=g.id
 WHERE g.organization_id=$1 AND g.id=ANY($3::uuid[]) ORDER BY g.id`+lock, organization, ParseKey[Member](member), ParseKeys[MemberGroup](ids))
		if err != nil {
			return err
		}
		defer rows.Close()
		groups := make(map[string]MemberGroup)
		out = GroupTransferResult{Added: []string{}, Removed: []string{}, Unchanged: []string{}}
		var actual GroupTransfer
		for rows.Next() {
			var g MemberGroup
			var present bool
			if err := rows.Scan(ScanKey[MemberGroup](&g.ID), ScanKey[Organization](&g.OrganizationID), &g.DisplayName, &g.Description, &g.Revision, &g.MemberCount, &present); err != nil {
				return err
			}
			if g.Revision != revisions[g.ID] {
				return ErrConflict
			}
			groups[g.ID] = g
			ref := GroupRevision{g.ID, g.Revision}
			switch {
			case present == included[g.ID]:
				out.Unchanged = append(out.Unchanged, g.ID)
			case present:
				actual.Remove = append(actual.Remove, ref)
				out.Removed = append(out.Removed, g.ID)
			default:
				actual.Add = append(actual.Add, ref)
				out.Added = append(out.Added, g.ID)
			}
		}
		if err := rows.Err(); err != nil {
			return err
		}
		if len(groups) != count {
			return ErrNotFound
		}
		if preview || review != nil {
			impact, err := membershipEffects(ctx, tx, p, organization, []string{member}, out.Removed, out.Added)
			if err != nil {
				return err
			}
			impact.Review = reviewKey("Member group transfer", org, member, revisions, included, impact.Effects)
			if preview {
				out.GroupRemovalPreview = &impact
				return nil
			}
			if impact.Review != *review {
				return ErrConflict
			}
		}
		// Insert every replacement path before checking losses. No reader can
		// observe the union. Only the last departing path can record a loss.
		for _, id := range slices.Concat(out.Added, out.Removed) {
			result := GroupRosterResult{Group: groups[id]}
			if included[id] {
				result.Added = []string{member}
			} else {
				result.Removed = []string{member}
			}
			if err := applyRoster(ctx, tx, p, organization, ParseKey[MemberGroup](id), &result, &actual); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return GroupTransferResult{}, storageError(err)
	}
	return out, nil
}
