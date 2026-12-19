package identity

import (
	"context"
	"errors"
	"slices"

	"github.com/jackc/pgx/v5"
)

// A review identifies one former direct assignment in this departure. It
// conveys no authority and becomes stale with the policy or its approvals.
type RecoveryAPIScope struct {
	ClientID    string `json:"clientId"`
	ClientName  string `json:"clientName"`
	ResourceID  string `json:"resourceId"`
	DisplayName string `json:"displayName"`
	ResourceURI string `json:"resourceUri"`
	Scope       string `json:"scope"`
	Description string `json:"description"`
	Review      string `json:"review"`
}

func lifecycleForActor(ctx context.Context, db queryer, actor Principal, org OrganizationID, member MemberID) (LifecycleState, error) {
	state, err := readLifecycle(ctx, db, org, member)
	if err != nil || state.DepartureID == "" || actor.kind != memberPrincipal {
		return state, err
	}
	// A withdrawn or replaced policy has already lost its snapshot rows.
	// Retain the original count so administrators can see skipped entries.
	var policies []struct {
		ClientID   string            `json:"clientId"`
		ResourceID string            `json:"resourceId"`
		Scopes     map[string]string `json:"scopes"`
	}
	err = db.QueryRow(ctx, `SELECT api_scope_count,coalesce((SELECT jsonb_agg(jsonb_build_object(
 'clientId',client_id,'resourceId',resource_id,'scopes',scopes) ORDER BY client_id,resource_id)
 FROM (SELECT client_id,resource_id,jsonb_object_agg(scope,p.revision) AS scopes
 FROM departed_api_scope_members d JOIN oauth_api_scope_policies p USING (organization_id,client_id,resource_id,scope)
 WHERE d.organization_id=$1 AND d.member_id=$2 AND p.selected
 GROUP BY client_id,resource_id) choices),'[]')
 FROM member_departures WHERE organization_id=$1 AND member_id=$2 AND departure_id=$3`, org, member, state.DepartureID).Scan(&state.SkippedAPIScopes, &policies)
	if err != nil {
		return LifecycleState{}, storageError(err)
	}
	for _, item := range policies {
		if err := authorizeAll(ctx, db, actor, apiAccessResource.require(actionGet, org.String(), item.ClientID, item.ResourceID)); err != nil {
			return LifecycleState{}, err
		}
		p, err := readAPIPolicy(ctx, db, org.String(), item.ClientID, item.ResourceID)
		if errors.Is(err, ErrNotFound) {
			continue
		}
		if err != nil {
			return LifecycleState{}, err
		}
		approval, err := p.approved()
		if errors.Is(err, ErrIneligible) {
			continue
		}
		if err != nil {
			return LifecycleState{}, err
		}
		view, err := p.review()
		if err != nil {
			return LifecycleState{}, err
		}
		for _, scope := range approval.Resource.Scopes {
			revision, ok := item.Scopes[scope.Name]
			if !ok {
				continue
			}
			state.APIScopes = append(state.APIScopes, RecoveryAPIScope{
				ClientID: p.ClientID, ClientName: p.ClientName, ResourceID: p.ResourceID, DisplayName: p.DisplayName,
				ResourceURI: p.ResourceURI, Scope: scope.Name, Description: scope.Description,
				Review: reviewKey("departure selection", state.DepartureID, view.Review, scope.Name, revision),
			})
			state.SkippedAPIScopes--
		}
	}
	return state, nil
}

func (state LifecycleState) selectedAPIScopes(ctx context.Context, tx pgx.Tx, actor Principal, org string, reviews []string) ([]RecoveryAPIScope, error) {
	var selected []RecoveryAPIScope
	slices.Sort(reviews)
	for i, review := range reviews {
		if review == "" || i > 0 && review == reviews[i-1] {
			return nil, ErrInvalid
		}
		index := slices.IndexFunc(state.APIScopes, func(s RecoveryAPIScope) bool { return s.Review == review })
		if index < 0 {
			return nil, ErrConflict
		}
		scope := state.APIScopes[index]
		if err := authorizeAll(ctx, tx, actor, apiAccessResource.require(actionUpdate, org, scope.ClientID, scope.ResourceID),
			membersResource.require(actionList, org), groupsResource.require(actionList, org)); err != nil {
			return nil, err
		}
		selected = append(selected, scope)
	}
	return selected, nil
}

// The lifecycle transaction holds the management and Member locks. Restore
// only the chosen paths. Earlier losses, sessions and grants stay retired.
func restoreAPIScopes(ctx context.Context, tx pgx.Tx, org OrganizationID, member MemberID, selected []RecoveryAPIScope) error {
	for _, choice := range selected {
		tag, err := tx.Exec(ctx, `WITH policy AS (
 UPDATE oauth_api_scope_policies SET revision=gen_random_uuid()
 WHERE organization_id=$1 AND client_id=$3 AND resource_id=$4 AND scope=$5 AND selected
 RETURNING organization_id,client_id,resource_id,scope)
 INSERT INTO oauth_api_scope_members(organization_id,client_id,resource_id,scope,member_id)
 SELECT organization_id,client_id,resource_id,scope,$2 FROM policy`,
			org, member, ParseKey[OIDCApplication](choice.ClientID), ParseKey[APIResource](choice.ResourceID), choice.Scope)
		if err != nil {
			return storageError(err)
		}
		if tag.RowsAffected() != 1 {
			return ErrConflict
		}
	}
	return nil
}
