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
	Authority          string             `json:"authority"`
	CreationSource     string             `json:"creationSource"`
	CreationProviderID string             `json:"creationProviderId,omitempty"`
	Revision           int64              `json:"revision"`
	ManualBlock        bool               `json:"manualBlock"`
	Departed           bool               `json:"departed"`
	Sources            []EmploymentSource `json:"sources"`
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

type LifecycleChange struct {
	Action       string `json:"action"`
	Authority    string `json:"authority"`
	Confirmation string `json:"confirmation"`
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
 coalesce((SELECT jsonb_agg(jsonb_build_object('bindingId',e.binding_id,'providerId',e.provider_id,'type',e.factor_type,
 'displayName',e.display_name,'confirmedAt',e.employment_confirmed_at,'current',e.current_employment AND e.authorization_status='active',
 'waiting',CASE WHEN NOT e.employment_departed THEN fm.waiting END,'departed',e.employment_departed,'enabled',e.enabled) ORDER BY e.binding_id)
 FROM member_employment e JOIN member_auth_factor_bindings b ON b.id=e.binding_id LEFT JOIN feishu_memberships fm ON fm.binding_id=b.id WHERE e.member_id=m.id AND b.status='active'),'[]')
 FROM members m
 WHERE m.organization_id=$1 AND m.id=$2`, org, id).Scan(&state.Authority, &state.CreationSource, &state.CreationProviderID, &state.Revision,
		&state.ManualBlock, &state.Departed, &state.Sources)
	return state, storageError(err)
}

func (s *ManagementService) MemberLifecycle(ctx context.Context, p Principal, org, id string) (LifecycleState, error) {
	if err := s.store.authorizeManagementRead(ctx, p, memberLifecycleResource.require(actionGet, org, id)); err != nil {
		return LifecycleState{}, err
	}
	return readLifecycle(ctx, s.store.pool, ParseKey[Organization](org), ParseKey[Member](id))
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
	switch change.Action {
	case "assign":
		if change.Authority == "" || change.Authority == state.Authority {
			return ErrInvalid
		}
		if change.Authority != "local" && !state.current(change.Authority) {
			return ErrIneligible
		}
	case "rehire":
		if change.Authority != "" || !state.Departed {
			return ErrConflict
		}
		if source := state.authoritySource(); state.Authority != "local" && (source == nil || !source.Enabled) {
			return ErrIneligible
		}
	default:
		return ErrInvalid
	}
	return nil
}

// Recompute the review under the same locks as the changes. The digest
// covers the reviewed state and application admission. It never authorizes a caller.
func (s *ManagementService) ChangeLifecycle(ctx context.Context, p Principal, org, id string, input LifecycleChange, apply bool) (LifecycleReview, error) {
	var result LifecycleReview
	if p.kind != memberPrincipal {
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
		before, err := readLifecycle(ctx, tx, organization, member)
		if err != nil {
			return err
		}
		if err = before.validate(input); err != nil {
			return err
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
 AND (a.selected IS NOT TRUE OR EXISTS(
 SELECT FROM admission_paths path WHERE path.organization_id=c.organization_id AND path.client_id=c.client_id AND path.member_id=$2))`,
			organization, member).Scan(&result.AdmissionAfter); err != nil {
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
				if _, err := tx.Exec(ctx, "DELETE FROM directory_profile_checks WHERE binding_id=$1", binding); err != nil {
					return err
				}
			}
			_, err = tx.Exec(ctx, `UPDATE members SET authority_kind=$2,authority_binding_id=$3,
 eligibility_revision=eligibility_revision+1,updated_at=clock_timestamp() WHERE id=$1`, member, kind, binding)
		} else {
			_, err = tx.Exec(ctx, `UPDATE members SET external_departure=false,sign_in_floor=nextval('authentication_order'),eligibility_revision=eligibility_revision+1,
 updated_at=clock_timestamp() WHERE id=$1`, member)
		}
		if err != nil {
			return err
		}
		return managementEvent(ctx, tx, p, org, id, "member.lifecycle."+input.Action,
			map[string]any{"authority": input.Authority}, map[string]any{"authority": before.Authority, "departed": before.Departed})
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
