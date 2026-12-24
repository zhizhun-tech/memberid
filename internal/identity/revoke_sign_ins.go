package identity

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// RevokeOwnSignIns derives the target from an authenticated account, never
// from a separate submitted Member ID.
func (store *Store) RevokeOwnSignIns(ctx context.Context, p Principal, organizationID string) error {
	return store.changeAccountAccess(ctx, p, organizationID, memberSignInsResource, actionDelete, nil, func(tx pgx.Tx) error {
		return revokeMemberSignIns(ctx, tx, p, organizationID, p.memberID.String())
	})
}

func (store *Store) changeAccountAccess(ctx context.Context, p Principal, organizationID string, resource managementResource, action string, lock, change func(pgx.Tx) error) error {
	if p.kind != accountPrincipal {
		return ErrForbidden
	}
	return pgx.BeginFunc(ctx, store.pool, func(tx pgx.Tx) error {
		if err := managementLock(ctx, tx); err != nil {
			return err
		}
		if lock != nil {
			if err := lock(tx); err != nil {
				return err
			}
		}
		var at time.Time
		err := tx.QueryRow(ctx, `SELECT (verification->>'authenticatedAt')::timestamptz FROM authentication_sessions
   WHERE id=$1 AND account_member_id=$2 FOR SHARE`, ParseRuntimeUUID(p.sessionID), p.memberID).Scan(&at)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrForbidden
		}
		if err != nil {
			return err
		}
		if err := authorizeAll(ctx, tx, p, resource.require(action, organizationID, p.memberID.String())); err != nil {
			return err
		}
		if now := time.Now(); at.After(now) || !at.Add(AccountFreshness).After(now) {
			return ErrIneligible
		}
		return change(tx)
	})
}

// RevokeMemberSignIns applies the current management role and organization
// boundary. Member administrators must also have recent authentication.
func (s *ManagementService) RevokeMemberSignIns(ctx context.Context, p Principal, organizationID, memberID string) error {
	if !p.management() {
		return ErrForbidden
	}
	if !ValidID(organizationID, OrganizationKind) || !ValidID(memberID, MemberKind) {
		return ErrInvalid
	}
	return pgx.BeginFunc(ctx, s.store.pool, func(tx pgx.Tx) error {
		if err := managementLock(ctx, tx); err != nil {
			return err
		}
		if err := authorizeAll(ctx, tx, p, memberSignInsResource.require(actionDelete, organizationID, memberID)); err != nil {
			return err
		}
		return revokeMemberSignIns(ctx, tx, p, organizationID, memberID)
	})
}

// Serialize with code redemption's shared Member lock. The next statement
// sees any grant or logout registration that committed while we waited.
// A concurrent renewal holds the grant lock, so it either loses access or
// commits first and its replacement is covered by the same revocation.
// Never retire the factor or the shared browser row.
func revokeMemberSignIns(ctx context.Context, tx pgx.Tx, p Principal, organizationID, memberID string) error {
	member, org := ParseKey[Member](memberID), ParseKey[Organization](organizationID)
	tag, err := tx.Exec(ctx, `UPDATE members SET sign_in_floor=nextval('authentication_order')
 WHERE id=$1 AND organization_id=$2`, member, org)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrNotFound
	}
	if _, err := tx.Exec(ctx, `UPDATE oidc_logout_sessions SET logged_out_at=statement_timestamp(),next_attempt_at=statement_timestamp()
 WHERE subject=$1 AND logged_out_at IS NULL`, memberID); err != nil {
		return err
	}
	grants, err := tx.Exec(ctx, `UPDATE oidc_grants SET revoked_at=statement_timestamp()
 WHERE member_id=$1 AND organization_id=$2 AND revoked_at IS NULL`, member, org)
	if err != nil {
		return err
	}
	return managementEvent(ctx, tx, p, organizationID, memberID, "member.signIns.revoke", map[string]any{"revokedGrants": grants.RowsAffected()}, nil)
}
