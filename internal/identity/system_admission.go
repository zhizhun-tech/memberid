package identity

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// PrepareSystemDingTalkAdmission is a trusted installation-operator operation.
// It authorizes one binding after fresh provider verification; it creates neither
// a verified factor nor management authority. Empty unionID cancels a pending target.
func (store *Store) PrepareSystemDingTalkAdmission(ctx context.Context, principal Principal, memberID, unionID string) error {
	if principal.kind != operatorPrincipal {
		return ErrForbidden
	}
	return store.PrepareSystemDingTalkAdmissionForSource(ctx, principal, memberID, unionID, "")
}

func (store *Store) PrepareSystemDingTalkAdmissionForSource(ctx context.Context, principal Principal, memberID, unionID, providerID string) error {
	if principal.kind != operatorPrincipal {
		return ErrForbidden
	}
	if !ValidID(memberID, MemberKind) || unionID != "" && !validText(unionID, 512) {
		return ErrInvalid
	}
	return pgx.BeginFunc(ctx, store.pool, func(tx pgx.Tx) error {
		// Match the login transaction's organization-first lock order.
		var id string
		if err := tx.QueryRow(ctx, "SELECT id FROM organizations WHERE id=$1 FOR UPDATE", keyOf[Organization](store.systemOrganizationID)).Scan(ScanKey[Organization](&id)); err != nil {
			return err
		}
		if _, err := readMember(tx.QueryRow(ctx, "SELECT "+memberColumns+" FROM members WHERE id=$1 AND organization_id=$2", keyOf[Member](memberID), keyOf[Organization](store.systemOrganizationID))); err != nil {
			return err
		}
		var previouslyEnabled bool
		if err := tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM system_dingtalk_admissions WHERE member_id=$1 AND expires_at>clock_timestamp())", keyOf[Member](memberID)).Scan(&previouslyEnabled); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "DELETE FROM system_dingtalk_admissions WHERE member_id=$1", keyOf[Member](memberID)); err != nil {
			return err
		}
		if unionID != "" {
			resolvedProviderID, err := dingTalkProviderID(ctx, tx, store.systemOrganizationID, providerID)
			if err != nil {
				return ErrIneligible
			}
			var active bool
			if err := tx.QueryRow(ctx, "SELECT enabled AND authorization_status='active' FROM dingtalk_applications WHERE provider_id=$1 AND organization_id=$2", resolvedProviderID, keyOf[Organization](store.systemOrganizationID)).Scan(&active); err != nil || !active {
				return ErrIneligible
			}
			var bound bool
			if err := tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM member_auth_factor_bindings WHERE member_id=$1 AND factor_type='dingtalk' AND NOT source_deleted)", keyOf[Member](memberID)).Scan(&bound); err != nil {
				return err
			}
			if bound {
				return ErrConflict
			}
			if _, err := tx.Exec(ctx, "INSERT INTO system_dingtalk_admissions(member_id,provider_id,union_id,expires_at) VALUES($1,$2,$3,clock_timestamp()+interval '24 hours')", keyOf[Member](memberID), resolvedProviderID, unionID); err != nil {
				return storageError(err)
			}
		}
		return managementEvent(ctx, tx, principal, store.systemOrganizationID, memberID, "dingtalk.admission", map[string]bool{"enabled": unionID != ""}, map[string]any{"enabled": previouslyEnabled})
	})
}
