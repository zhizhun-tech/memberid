package identity

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// The caller holds the organization lock and has revalidated the provider,
// identity and observation generation. No network calls are made under locks.
func recordEmployment(ctx context.Context, tx pgx.Tx, binding string, at time.Time, departed, created bool) error {
	var member, org, provider string
	var authority, blocked, auto, previous bool
	err := tx.QueryRow(ctx, `SELECT b.member_id::text,b.organization_id::text,b.provider_id::text,
 coalesce(m.authority_binding_id=b.id,false),m.external_departure,c.auto_reactivate_members,b.employment_departed
 FROM member_auth_factor_bindings b JOIN members m ON m.id=b.member_id
 JOIN lifecycle_connections c ON c.provider_id=b.provider_id AND c.organization_id=b.organization_id
 WHERE b.id=$1 AND b.status='active' AND c.enabled FOR UPDATE OF b,m`, binding).
		Scan(&member, &org, &provider, &authority, &blocked, &auto, &previous)
	if err != nil {
		return storageError(err)
	}
	if created {
		if _, err = tx.Exec(ctx, `UPDATE members SET creation_source='external',creation_provider_id=$2,
 authority_kind='external',authority_binding_id=$3 WHERE id=$1`, member, provider, binding); err != nil {
			return err
		}
		authority = true
	}
	if err = writeEmployment(ctx, tx, binding, at, departed); err != nil {
		return err
	}
	// Member-level eligibility also protects continuing grants. A secondary
	// departure interrupts only this binding and its dependent access.
	if !authority {
		if departed && !previous {
			return retireMemberAccess(ctx, tx, member, binding)
		}
		return nil
	}
	next := blocked
	if departed && !blocked {
		next = true
		if err = retireMemberAccess(ctx, tx, member, ""); err != nil {
			return err
		}
		if err = recordManagementEvent(ctx, tx, managementEventActor{id: "employment"}, org, member, "member.departure", map[string]any{"bindingId": binding}, nil); err != nil {
			return err
		}
	} else if !departed && blocked && auto {
		next = false
		if err = recordManagementEvent(ctx, tx, managementEventActor{id: "employment"}, org, member, "member.rehire", map[string]any{"providerId": provider, "automatic": true}, nil); err != nil {
			return err
		}
	}
	if !departed && !previous && blocked == next {
		return nil
	}
	_, err = tx.Exec(ctx, `UPDATE members SET eligibility_revision=eligibility_revision+1,external_departure=$2,
 sign_in_floor=CASE WHEN external_departure AND NOT $2 THEN nextval('authentication_order') ELSE sign_in_floor END,
 updated_at=CASE WHEN external_departure<>$2 OR $3 THEN clock_timestamp() ELSE updated_at END WHERE id=$1`, member, next, previous != departed)
	return err
}

func writeEmployment(ctx context.Context, tx pgx.Tx, binding string, at time.Time, departed bool) error {
	_, err := tx.Exec(ctx, `UPDATE member_auth_factor_bindings SET employment_revision=employment_revision+1,employment_departed=$2,
 last_departure_revision=CASE WHEN $2 THEN employment_revision+1 ELSE last_departure_revision END,
 employment_confirmed_at=CASE WHEN $2 THEN NULL ELSE $3::timestamptz END WHERE id=$1`, binding, departed, at)
	return err
}

// An empty binding retires all methods for this Member. Phone sessions can
// serve multiple organizations. Scope their retirement to this Member.
func retireMemberAccess(ctx context.Context, tx pgx.Tx, member, binding string) error {
	if binding == "" {
		if _, err := tx.Exec(ctx, "UPDATE members SET sign_in_floor=nextval('authentication_order') WHERE id=$1", member); err != nil {
			return err
		}
	}
	for _, q := range []string{
		`UPDATE authentication_sessions s SET revoked_at=clock_timestamp() FROM member_auth_factor_bindings b
 WHERE b.member_id=$1 AND ($2::uuid IS NULL OR b.id=$2) AND s.authentication_factor_id=b.authentication_factor_id
 AND s.revoked_at IS NULL AND (b.factor_type<>'phone' OR NOT EXISTS (
 SELECT FROM member_auth_factor_bindings other WHERE other.authentication_factor_id=b.authentication_factor_id
 AND other.member_id<>b.member_id AND other.status='active'))`,
		`UPDATE oidc_grants SET revoked_at=clock_timestamp() WHERE member_id=$1 AND revoked_at IS NULL
 AND ($2::uuid IS NULL OR binding_id=$2)`,
		`UPDATE authentication_requests SET consumed_at=clock_timestamp(),revision=revision+1
 WHERE data->>'memberId'=$1::uuid::text AND consumed_at IS NULL AND ($2::uuid IS NULL OR data->>'bindingId'=$2::uuid::text)`,
		`DELETE FROM account_link_requests WHERE member_id=$1 AND ($2::uuid IS NULL OR data->>'bindingId'=$2::uuid::text)`,
	} {
		if _, err := tx.Exec(ctx, q, member, OptionalKey[Binding](binding)); err != nil {
			return err
		}
	}
	return nil
}

func detachAuthorities(ctx context.Context, tx pgx.Tx, org, provider string) error {
	rows, err := tx.Query(ctx, `UPDATE members m SET authority_kind='local',authority_binding_id=NULL,
 manual_block=true,external_departure=false,eligibility_revision=eligibility_revision+1,updated_at=clock_timestamp()
 FROM member_auth_factor_bindings b WHERE m.organization_id=$1 AND m.authority_binding_id=b.id AND b.provider_id=$2
 RETURNING m.id::text`, org, provider)
	if err != nil {
		return err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	for _, id := range ids {
		if err := recordManagementEvent(ctx, tx, managementEventActor{id: "employment"}, org, id, "member.lifecycle.detach", map[string]any{"authority": "local", "manualBlock": true, "providerId": provider}, nil); err != nil {
			return err
		}
		if err := retireMemberAccess(ctx, tx, id, ""); err != nil {
			return err
		}
	}
	return nil
}
