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
	var authority, blocked, auto, previous, sameDeparture bool
	err := tx.QueryRow(ctx, `SELECT b.member_id::text,b.organization_id::text,b.provider_id::text,
 coalesce(m.authority_binding_id=b.id,false),m.external_departure,c.auto_reactivate_members,b.employment_departed,
 EXISTS(SELECT FROM member_departures d WHERE d.member_id=m.id AND d.binding_id=b.id)
 FROM member_auth_factor_bindings b JOIN members m ON m.id=b.member_id
 JOIN lifecycle_connections c ON c.provider_id=b.provider_id AND c.organization_id=b.organization_id
 WHERE b.id=$1 AND b.status='active' AND c.enabled FOR UPDATE OF b,m`, binding).
		Scan(&member, &org, &provider, &authority, &blocked, &auto, &previous, &sameDeparture)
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
	next := blocked
	if authority && departed {
		next = true
		if err = departMember(ctx, tx, member, org, binding); err != nil {
			return err
		}
	} else if authority && blocked && auto && (previous || sameDeparture) {
		next = false
		if err = closeDeparture(ctx, tx, member); err != nil {
			return err
		}
		if err = recordManagementEvent(ctx, tx, managementEventActor{id: "employment"}, org, member, "member.rehire", map[string]any{"providerId": provider, "automatic": true}, nil); err != nil {
			return err
		}
	} else if !authority && departed && !previous {
		if err = retireMemberAccess(ctx, tx, member, binding); err != nil {
			return err
		}
	}
	if !departed && !previous && blocked == next {
		return nil
	}
	_, err = tx.Exec(ctx, `UPDATE members SET eligibility_revision=eligibility_revision+1,external_departure=$2,
 updated_at=CASE WHEN external_departure<>$2 OR $3 THEN clock_timestamp() ELSE updated_at END WHERE id=$1`, member, next, previous != departed)
	return err
}

func writeEmployment(ctx context.Context, tx pgx.Tx, binding string, at time.Time, departed bool) error {
	_, err := tx.Exec(ctx, `UPDATE member_auth_factor_bindings SET employment_revision=employment_revision+1,employment_departed=$2,
 employment_confirmed_at=CASE WHEN $2 THEN NULL ELSE $3::timestamptz END WHERE id=$1`, binding, departed, at)
	return err
}

func closeDeparture(ctx context.Context, tx pgx.Tx, member string) error {
	_, err := tx.Exec(ctx, `WITH retire AS (UPDATE members SET sign_in_floor=nextval('authentication_order') WHERE id=$1)
 DELETE FROM member_departures WHERE member_id=$1`, member)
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

func departMember(ctx context.Context, tx pgx.Tx, member, org, binding string) error {
	tag, err := tx.Exec(ctx, `INSERT INTO member_departures(member_id,organization_id,binding_id,administrator,group_count,application_count,api_scope_count)
 SELECT $1,$2,$3,EXISTS(SELECT FROM administrators WHERE member_id=$1),
 (SELECT count(*) FROM member_group_memberships WHERE member_id=$1),
 (SELECT count(*) FROM admission_members WHERE member_id=$1),
 (SELECT count(*) FROM oauth_api_scope_members WHERE member_id=$1) ON CONFLICT(member_id) DO NOTHING`, member, org, binding)
	if err != nil || tag.RowsAffected() == 0 {
		return err
	}
	if _, err = tx.Exec(ctx, `INSERT INTO departed_api_scope_members(member_id,organization_id,client_id,resource_id,scope)
 SELECT member_id,organization_id,client_id,resource_id,scope FROM oauth_api_scope_members WHERE member_id=$1`, member); err != nil {
		return err
	}
	if err = retireMemberAccess(ctx, tx, member, ""); err != nil {
		return err
	}
	// All grants and pending codes for this Member are already retired.
	// Drop direct API selections as well as group paths, keeping an empty
	// selection restricted. An ordinary rehire must not restore either.
	for _, q := range []string{
		`WITH removed AS (DELETE FROM oauth_api_scope_members WHERE member_id=$1
 RETURNING organization_id,client_id,resource_id,scope)
 UPDATE oauth_api_scope_policies p SET revision=gen_random_uuid()
 FROM removed r WHERE p.organization_id=r.organization_id AND p.client_id=r.client_id
 AND p.resource_id=r.resource_id AND p.scope=r.scope`,
		`WITH removed AS (DELETE FROM member_group_memberships WHERE member_id=$1 RETURNING *)
 INSERT INTO departed_group_memberships(member_id,organization_id,group_id) SELECT member_id,organization_id,group_id FROM removed`,
		`UPDATE member_groups SET revision=revision+1 WHERE id IN (SELECT group_id FROM departed_group_memberships WHERE member_id=$1)`,
		`WITH removed AS (DELETE FROM admission_members WHERE member_id=$1 RETURNING *)
 INSERT INTO departed_application_admissions(member_id,organization_id,client_id,activation_id)
 SELECT member_id,organization_id,client_id,p.activation_id FROM removed JOIN admission_uses p USING(organization_id,client_id)`,
		`UPDATE member_admissions a SET revision=revision+1 FROM departed_application_admissions d
 WHERE d.member_id=$1 AND d.organization_id=a.organization_id AND d.client_id=a.client_id`,
		`DELETE FROM administrators WHERE member_id=$1`,
	} {
		if _, err = tx.Exec(ctx, q, member); err != nil {
			return err
		}
	}
	var evidence map[string]any
	if err = tx.QueryRow(ctx, `SELECT jsonb_build_object('departureId',departure_id,'bindingId',binding_id,'administrator',administrator,
 'groupIds',(SELECT jsonb_agg(group_id ORDER BY group_id) FROM departed_group_memberships WHERE member_id=$1),
 'apiScopes',(SELECT jsonb_agg(jsonb_build_object('clientId',client_id,'resourceId',resource_id,'scope',scope)
 ORDER BY client_id,resource_id,scope) FROM departed_api_scope_members WHERE member_id=$1),
 'clientIds',(SELECT jsonb_agg(client_id ORDER BY client_id) FROM departed_application_admissions WHERE member_id=$1))
 FROM member_departures WHERE member_id=$1`, member).Scan(&evidence); err != nil {
		return err
	}
	return recordManagementEvent(ctx, tx, managementEventActor{id: "employment"}, org, member, "member.departure", evidence, nil)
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
		if err := closeDeparture(ctx, tx, id); err != nil {
			return err
		}
	}
	return nil
}
