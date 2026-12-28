package identity

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
)

// LifecycleState is restricted to management interfaces. No provider subject,
// role or evidence is carried in an identity assertion.
type LifecycleState struct {
	Authority           string              `json:"authority"`
	CreationSource      string              `json:"creationSource"`
	CreationProviderID  string              `json:"creationProviderId,omitempty"`
	Revision            int64               `json:"revision"`
	ManualBlock         bool                `json:"manualBlock"`
	Departed            bool                `json:"departed"`
	Sources             []EmploymentSource  `json:"sources"`
	DepartureID         string              `json:"departureId,omitempty"`
	FormerAdministrator bool                `json:"formerAdministrator"`
	Groups              []RecoverySelection `json:"groups"`
	Applications        []RecoverySelection `json:"applications"`
	SkippedGroups       int                 `json:"skippedGroups"`
	SkippedApplications int                 `json:"skippedApplications"`
	APIScopes           []RecoveryAPIScope  `json:"apiScopes,omitempty"`
	SkippedAPIScopes    int                 `json:"skippedApiScopes,omitempty"`
}

type EmploymentSource struct {
	Waiting     string     `json:"waiting,omitempty"`
	BindingID   string     `json:"bindingId"`
	ProviderID  string     `json:"providerId"`
	Type        string     `json:"type"`
	DisplayName string     `json:"displayName"`
	ConfirmedAt *time.Time `json:"confirmedAt"`
	Current     bool       `json:"current"`
	Departed    bool       `json:"departed"`
	Enabled     bool       `json:"enabled"`
}

type RecoverySelection struct {
	AdmissionEntry
	Revision     int64            `json:"revision"`
	Applications []AdmissionEntry `json:"applications,omitempty"`
}

type LifecycleChange struct {
	Action          string   `json:"action"`
	Authority       string   `json:"authority"`
	GroupIDs        []string `json:"groupIds"`
	ClientIDs       []string `json:"clientIds"`
	APIScopeReviews []string `json:"apiScopeReviews"`
	Confirmation    string   `json:"confirmation"`
}

type LifecycleReview struct {
	LifecycleState
	Change         LifecycleChange  `json:"change"`
	AdmissionAfter []AdmissionEntry `json:"admissionAfter"`
	Confirmation   string           `json:"confirmation"`
}

func readLifecycle(ctx context.Context, db queryer, org OrganizationID, id MemberID) (LifecycleState, error) {
	var state LifecycleState
	err := db.QueryRow(ctx, `SELECT coalesce(m.authority_binding_id::text,'local'), m.creation_source,
 coalesce(m.creation_provider_id::text,''),m.eligibility_revision,m.manual_block,m.external_departure,
 coalesce(d.departure_id::text,''),coalesce(d.administrator,false),coalesce(d.group_count,0),coalesce(d.application_count,0),
 coalesce((SELECT jsonb_agg(jsonb_build_object('bindingId',e.binding_id,'providerId',e.provider_id,'type',e.factor_type,
 'displayName',e.display_name,'confirmedAt',e.employment_confirmed_at,'current',e.current_employment AND e.authorization_status='active',
 'waiting',CASE WHEN NOT e.employment_departed THEN fm.waiting END,'departed',e.employment_departed,'enabled',e.enabled) ORDER BY e.binding_id)
 FROM member_employment e JOIN member_auth_factor_bindings b ON b.id=e.binding_id LEFT JOIN feishu_memberships fm ON fm.binding_id=b.id WHERE e.member_id=m.id AND b.status='active'),'[]'),
 coalesce((SELECT jsonb_agg(jsonb_build_object('id',g.id,'displayName',g.display_name,'revision',g.revision,
 'applications',(SELECT jsonb_agg(jsonb_build_object('id',c.client_id,'displayName',c.display_name,'protocol',c.protocol) ORDER BY c.client_id)
 FROM admission_groups ag JOIN admission_uses c USING(organization_id,client_id)
 WHERE ag.group_id=g.id AND ag.organization_id=m.organization_id AND c.enabled AND c.allowed)) ORDER BY g.id)
 FROM departed_group_memberships dg JOIN member_groups g ON g.id=dg.group_id
 WHERE dg.member_id=d.member_id AND NOT EXISTS (SELECT FROM member_group_memberships gm WHERE gm.member_id=m.id AND gm.group_id=g.id)),'[]'),
 coalesce((SELECT jsonb_agg(jsonb_build_object('id',c.client_id,'displayName',c.display_name,'protocol',c.protocol,'revision',a.revision) ORDER BY c.client_id)
 FROM departed_application_admissions da JOIN admission_uses c USING(organization_id,client_id)
 JOIN member_admissions a USING(organization_id,client_id)
 WHERE da.member_id=d.member_id AND c.activation_id IS NOT DISTINCT FROM da.activation_id AND c.enabled AND a.selected AND c.allowed
 AND NOT EXISTS (SELECT FROM admission_members am WHERE am.member_id=m.id AND am.client_id=c.client_id)),'[]')
 FROM members m LEFT JOIN member_departures d ON d.member_id=m.id AND d.binding_id=m.authority_binding_id
 WHERE m.organization_id=$1 AND m.id=$2`, org, id).Scan(&state.Authority, &state.CreationSource, &state.CreationProviderID, &state.Revision,
		&state.ManualBlock, &state.Departed, &state.DepartureID, &state.FormerAdministrator, &state.SkippedGroups, &state.SkippedApplications,
		&state.Sources, &state.Groups, &state.Applications)
	state.SkippedGroups -= len(state.Groups)
	state.SkippedApplications -= len(state.Applications)
	return state, storageError(err)
}

func (s *ManagementService) MemberLifecycle(ctx context.Context, p Principal, org, id string) (LifecycleState, error) {
	if err := s.store.authorizeManagementRead(ctx, p, memberLifecycleResource.require(actionGet, org, id)); err != nil {
		return LifecycleState{}, err
	}
	return lifecycleForActor(ctx, s.store.pool, p, ParseKey[Organization](org), ParseKey[Member](id))
}

func (state LifecycleState) current(binding string) bool {
	return slices.ContainsFunc(state.Sources, func(source EmploymentSource) bool { return source.BindingID == binding && source.Current })
}

func (state LifecycleState) authoritySource() *EmploymentSource {
	for i := range state.Sources {
		if state.Sources[i].BindingID == state.Authority {
			return &state.Sources[i]
		}
	}
	return nil
}

func (state LifecycleState) validate(change LifecycleChange) error {
	if change.Action != "correct" && (change.GroupIDs != nil || change.ClientIDs != nil || change.APIScopeReviews != nil) {
		return ErrInvalid
	}
	switch change.Action {
	case "assign":
		if change.Authority == "" || change.Authority == state.Authority {
			return ErrInvalid
		}
		if state.Departed || change.Authority != "local" && !state.current(change.Authority) {
			return ErrIneligible
		}
	case "rehire", "correct":
		if change.Authority != "" || !state.Departed {
			return ErrConflict
		}
		if source := state.authoritySource(); state.Authority != "local" && (source == nil || !source.Enabled) {
			return ErrIneligible
		}
		if change.Action == "correct" {
			if state.DepartureID == "" {
				return ErrConflict
			}
			if !validSelection[MemberGroup](change.GroupIDs) || !validSelection[OIDCApplication](change.ClientIDs) {
				return ErrInvalid
			}
			for _, pair := range []struct {
				ids     []string
				choices []RecoverySelection
			}{{change.GroupIDs, state.Groups}, {change.ClientIDs, state.Applications}} {
				for _, id := range pair.ids {
					if !slices.ContainsFunc(pair.choices, func(e RecoverySelection) bool { return e.ID == id }) {
						return ErrConflict
					}
				}
			}
		}
	default:
		return ErrInvalid
	}
	return nil
}

// Recompute the review under the same locks as the changes. The digest
// protects the selection and policy snapshot. It never authorizes a caller.
func (s *ManagementService) ChangeLifecycle(ctx context.Context, p Principal, org, id string, input LifecycleChange, apply bool) (LifecycleReview, error) {
	var result LifecycleReview
	if p.kind != memberPrincipal || p.memberID.String() == id {
		return result, ErrForbidden
	}
	organization, member := ParseKey[Organization](org), ParseKey[Member](id)
	if !organization.Valid() || !member.Valid() || apply != (input.Confirmation != "") {
		return result, ErrInvalid
	}
	confirmation := input.Confirmation
	input.Confirmation = ""
	var source *EmploymentSource
	var verified func(pgx.Tx) error
	change := func(tx pgx.Tx) error {
		if err := managementLock(ctx, tx); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "SELECT id FROM organizations WHERE id=$1 FOR UPDATE", organization); err != nil {
			return err
		}
		if err := authorizeAll(ctx, tx, p, memberLifecycleResource.require(actionUpdate, org, id)); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "SELECT id FROM members WHERE organization_id=$1 AND id=$2 FOR UPDATE", organization, member); err != nil {
			return err
		}
		before, err := lifecycleForActor(ctx, tx, p, organization, member)
		if err != nil {
			return err
		}
		if err = before.validate(input); err != nil {
			return err
		}
		restore, err := before.selectedAPIScopes(ctx, tx, p, org, input.APIScopeReviews)
		if err != nil {
			return err
		}
		for _, group := range input.GroupIDs {
			if err = authorizeAll(ctx, tx, p, groupMemberResource.require(actionCreate, org, group, id)); err != nil {
				return err
			}
		}
		for _, client := range input.ClientIDs {
			resource := organizationOIDCClientResource
			if slices.ContainsFunc(before.Applications, func(a RecoverySelection) bool { return a.ID == client && a.Protocol == "saml" }) {
				resource = samlServiceProviderResource
			}
			if err = authorizeAll(ctx, tx, p, resource.require(actionSignInPolicyUpdate, org, client)); err != nil {
				return err
			}
		}
		result = LifecycleReview{LifecycleState: before, Change: input}
		// Include applications open to all Members and paths granted since
		// departure. Method and grant checks still apply at sign-in.
		if err := authorizeAll(ctx, tx, p, organizationOIDCClientsResource.require(actionList, org), samlServiceProvidersResource.require(actionList, org)); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT coalesce(jsonb_agg(jsonb_build_object('id',c.client_id,'displayName',c.display_name,'protocol',c.protocol)
 ORDER BY c.client_id),'[]') FROM admission_uses c
 LEFT JOIN member_admissions a USING(organization_id,client_id)
 WHERE c.organization_id=$1 AND c.allowed AND c.enabled
 AND (a.selected IS NOT TRUE OR c.client_id=ANY($3::uuid[])
 OR EXISTS(SELECT FROM admission_paths path WHERE path.organization_id=c.organization_id AND path.client_id=c.client_id AND path.member_id=$2)
 OR EXISTS(SELECT FROM admission_groups g WHERE g.organization_id=c.organization_id AND g.client_id=c.client_id AND g.group_id=ANY($4::uuid[])))`,
			organization, member, ParseKeys[OIDCApplication](input.ClientIDs), ParseKeys[MemberGroup](input.GroupIDs)).Scan(&result.AdmissionAfter); err != nil {
			return err
		}
		encoded, err := json.Marshal([]any{p.memberID.String(), org, id, result})
		if err != nil {
			return err
		}
		result.Confirmation = fmt.Sprintf("%x", sha256.Sum256(encoded))
		if !apply {
			return nil
		}
		if confirmation != result.Confirmation {
			return ErrConflict
		}
		if input.Action != "assign" && before.Authority != "local" {
			if verified == nil {
				source = before.authoritySource()
				return nil
			}
			if err := verified(tx); err != nil {
				return err
			}
		}
		if input.Action == "assign" {
			var binding *BindingID
			kind := "local"
			// Only this Member's pending DingTalk evidence predates the new authority.
			var providerID, employeeID string
			err = tx.QueryRow(ctx, `SELECT i.provider_id,i.external_member_id FROM dingtalk_identities i
 JOIN member_auth_factor_bindings b USING(member_id,provider_id)
 WHERE i.member_id=$1 AND b.status='active'`, member).Scan(&providerID, &employeeID)
			if err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
			if err == nil {
				if err := invalidateDingTalkVerifications(ctx, tx, providerID, []string{employeeID}); err != nil {
					return err
				}
			}
			if input.Authority != "local" {
				binding = OptionalKey[Binding](input.Authority)
				kind = "external"
			}
			_, err = tx.Exec(ctx, `UPDATE members SET authority_kind=$2,authority_binding_id=$3,
 eligibility_revision=eligibility_revision+1,updated_at=clock_timestamp() WHERE id=$1`, member, kind, binding)
		} else {
			if err = restoreSelections(ctx, tx, organization, member, input); err != nil {
				return err
			}
			if err = restoreAPIScopes(ctx, tx, organization, member, restore); err != nil {
				return err
			}
			if err = closeDeparture(ctx, tx, id); err != nil {
				return err
			}
			_, err = tx.Exec(ctx, `UPDATE members SET external_departure=false,eligibility_revision=eligibility_revision+1,
 updated_at=clock_timestamp() WHERE id=$1`, member)
		}
		if err != nil {
			return err
		}
		return managementEvent(ctx, tx, p, org, id, "member.lifecycle."+input.Action, map[string]any{"authority": input.Authority, "groupIds": input.GroupIDs, "clientIds": input.ClientIDs,
			"apiScopes": restore, "skippedApiScopes": before.SkippedAPIScopes, "unselectedApiScopes": len(before.APIScopes) - len(restore),
			"skippedGroups": before.SkippedGroups, "skippedApplications": before.SkippedApplications}, map[string]any{"authority": before.Authority, "departureId": before.DepartureID, "departed": before.Departed})
	}
	err := pgx.BeginFunc(ctx, s.store.pool, change)
	if err != nil || source == nil {
		return result, err
	}
	// Release all locks for provider I/O. Repeat authorization and the full
	// review under the same lock order before consuming the observation.
	verified, err = s.verifyReturn(ctx, org, id, *source)
	if err != nil {
		return result, err
	}
	err = pgx.BeginFunc(ctx, s.store.pool, change)
	return result, err
}

func restoreSelections(ctx context.Context, tx pgx.Tx, org OrganizationID, member MemberID, input LifecycleChange) error {
	for _, id := range input.GroupIDs {
		group := ParseKey[MemberGroup](id)
		if _, err := tx.Exec(ctx, `INSERT INTO member_group_memberships(organization_id,group_id,member_id) VALUES($1,$2,$3)`, org, group, member); err != nil {
			return storageError(err)
		}
		if _, err := tx.Exec(ctx, `UPDATE member_groups SET revision=revision+1 WHERE id=$1`, group); err != nil {
			return err
		}
	}
	for _, id := range input.ClientIDs {
		client := ParseKey[OIDCApplication](id)
		if _, err := tx.Exec(ctx, `INSERT INTO admission_members(organization_id,client_id,member_id) VALUES($1,$2,$3)`, org, client, member); err != nil {
			return storageError(err)
		}
		if _, err := tx.Exec(ctx, `UPDATE member_admissions SET revision=revision+1 WHERE organization_id=$1 AND client_id=$2`, org, client); err != nil {
			return err
		}
	}
	return nil
}
