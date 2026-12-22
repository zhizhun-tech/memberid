//go:build integration

package identity

import (
	"os"
	"testing"

	"github.com/jackc/pgx/v5"
)

func TestSchema60RenewalPreflight(t *testing.T) {
	ctx := t.Context()
	db := recoveryConnection(t, schema53Database(t))
	defer closeUpgradeFixture(t, db)
	for _, step := range []string{upgrade54, upgrade55, upgrade56, upgrade57, upgrade58, upgrade59, upgrade60} {
		if _, err := db.Exec(ctx, step); err != nil {
			t.Fatal(err)
		}
	}
	// One sign-in shared by applications with different renewal policies.
	if _, err := db.Exec(ctx, `
        INSERT INTO oidc_clients(client_id,display_name,enabled,system,revision,registration,owner_organization_id,login_organization_id)
        SELECT gen_random_uuid(),name,true,false,1,policy::jsonb || '{"subjectKind":"member"}',o.id,o.id
        FROM organizations o CROSS JOIN (VALUES
            ('mixed','{"refresh":true}'),('session','{"sessionRefresh":true}'),
            ('bounded','{"grantIdleMinutes":240}'),('age','{"grantMaxAgeMinutes":1440}')
        ) AS apps(name,policy);
        INSERT INTO authentication_sessions(id,secret_hash,verification,expires_at,absolute_expires_at)
        VALUES(gen_random_uuid(),gen_random_uuid()::text,'{}',now()+interval '1 hour',now()+interval '2 hours');
        INSERT INTO oidc_grants(id,client_id,session_id,data,expires_at,absolute_expires_at,revoked_at)
        SELECT gen_random_uuid(),c.client_id,s.id,jsonb_build_object('case',kind,'scopes',jsonb_build_array('openid'),
            'sessionRefresh',c.display_name='session'),
            CASE WHEN kind='expired' THEN now() ELSE now()+interval '1 hour' END,
            now()+interval '2 hours',CASE WHEN kind='revoked' THEN now() END
        FROM oidc_clients c CROSS JOIN authentication_sessions s
        CROSS JOIN unnest(ARRAY['online','narrowed','expired','revoked']) kind
        WHERE c.display_name='mixed' OR kind='online';
        INSERT INTO oidc_refresh_tokens(id,secret_hash,grant_id,data,created_at,consumed_at)
        SELECT gen_random_uuid(),gen_random_uuid()::text,id,data,now(),CASE WHEN used THEN now() END
        FROM oidc_grants CROSS JOIN unnest(ARRAY[true,false]) used WHERE data->>'case'='narrowed';
        INSERT INTO authentication_requests(id,client_id,data,expires_at,code_hash,consumed_at)
        SELECT gen_random_uuid(),client_id,jsonb_build_object('scopes',jsonb_build_array(scope)),now()+interval '1 minute',
            CASE WHEN state<>'request' THEN gen_random_uuid()::text END,CASE WHEN state='used' THEN now() END
        FROM oidc_clients CROSS JOIN unnest(ARRAY['request','code','used']) state
        CROSS JOIN unnest(ARRAY['openid','offline_access']) scope;`); err != nil {
		t.Fatal(err)
	}
	query, err := os.ReadFile("../../docs/renewal-preflight.sql")
	if err != nil {
		t.Fatal(err)
	}
	// Rehearse on a read-only snapshot, including repeated runs before upgrade.
	tx, err := db.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly, IsoLevel: pgx.RepeatableRead})
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	for range 2 {
		rows, err := tx.Query(ctx, string(query))
		if err != nil {
			t.Fatal(err)
		}
		var mixed, bounded, session int
		for rows.Next() {
			var id string
			var custom, bound bool
			var requests, codes, restart, keep, ended, missing, consumed int
			if err := rows.Scan(&id, &custom, &bound, &requests, &codes, &restart, &keep, &ended, &missing, &consumed); err != nil {
				t.Fatal(err)
			}
			if restart != 1 || missing != 0 {
				t.Fatal("incorrect grant classification", restart, missing)
			}
			if custom || bound {
				if requests != 2 || codes != 2 || keep+ended+consumed != 0 {
					t.Fatal("affected registration did not restart both flows")
				}
				if custom {
					bounded++
				} else {
					session++
				}
			} else {
				if requests != 1 || codes != 1 || keep != 1 || ended != 2 || consumed != 1 {
					t.Fatal("mixed grant or pending code classified incorrectly")
				}
				mixed++
			}
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		if mixed != 1 || bounded != 2 || session != 1 {
			t.Fatal("missing registration", mixed, bounded, session)
		}
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	// An interrupted upgrade leaves the classification evidence intact.
	for _, commit := range []bool{false, true} {
		work, err := db.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := work.Exec(ctx, upgrade61); err != nil {
			t.Fatal(err)
		}
		var ok bool
		if err := work.QueryRow(ctx, `
    SELECT (SELECT count(*) FROM oidc_grants WHERE revoked_at IS NULL AND expires_at>now())=1
    AND EXISTS (SELECT FROM oidc_grants g JOIN oidc_clients c USING(client_id)
      WHERE display_name='mixed' AND g.data->>'case'='online' AND g.revoked_at IS NULL
      AND g.absolute_expires_at-g.expires_at=interval '1 hour')
    AND NOT EXISTS(SELECT FROM oidc_clients WHERE registration ?| ARRAY['grantIdleMinutes','grantMaxAgeMinutes','sessionRefresh'])
    AND NOT EXISTS(SELECT FROM oidc_clients WHERE display_name='session' AND registration ? 'refresh')
    AND (SELECT count(*) FROM oidc_refresh_tokens)=1
    AND NOT EXISTS(SELECT FROM oidc_refresh_tokens WHERE expires_at>clock_timestamp())
    AND (SELECT count(*) FROM authentication_requests WHERE consumed_at IS NULL AND expires_at>clock_timestamp())=2
    AND (SELECT count(*) FROM authentication_requests WHERE consumed_at IS NOT NULL)=8`).Scan(&ok); err != nil || !ok {
			t.Fatal("cutover classification", err)
		}
		if commit {
			err = work.Commit(ctx)
		} else {
			err = work.Rollback(ctx)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
}

func TestSchema60OrganizationConsent(t *testing.T) {
	ctx, dsn := t.Context(), schema53Database(t)
	db := recoveryConnection(t, dsn)
	for _, sql := range []string{upgrade54, upgrade55, upgrade56, upgrade57, upgrade58, upgrade59, upgrade60, `
 WITH api AS (INSERT INTO oauth_api_resources(id,owner_organization_id,resource_uri,display_name,scopes,enabled,revision)
 VALUES(gen_random_uuid(),system_organization_id(),'https://example.test/legacy','Existing','[{"name":"read","description":"Read"}]',true,6)
 RETURNING id,owner_organization_id), app AS (
 INSERT INTO oidc_clients(client_id,display_name,enabled,system,revision,registration,owner_organization_id,login_organization_id)
 VALUES(gen_random_uuid(),'Existing',true,false,8,'{"subjectKind":"member","redirect_uris":["https://client.example.test/cb"]}',system_organization_id(),system_organization_id()) RETURNING client_id)
 INSERT INTO oauth_api_decisions(resource_id,client_id,organization_id,authority,reviewed,scopes,preauthorized)
 SELECT api.id,app.client_id,api.owner_organization_id,'consumer','legacy','{read}',true FROM api CROSS JOIN app`} {
		if _, err := db.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	closeUpgradeFixture(t, db)
	for range 2 {
		if _, err := UpgradeDatabase(ctx, dsn, syntheticBackup); err != nil {
			t.Fatal(err)
		}
	}
	db = recoveryConnection(t, dsn)
	defer closeUpgradeFixture(t, db)
	var original string
	check := func(want int) {
		var current string
		if err := db.QueryRow(ctx, `SELECT d.id FROM oauth_organization_consents c JOIN oauth_api_scope_identities d
 ON d.resource_id=c.resource_id AND d.id=c.scope_id AND d.name='read' AND NOT d.retired
 WHERE c.recipient='https://example.test/legacy'`).Scan(ScanKey[APIScope](&current)); err != nil || current == "" || original != "" && current != original {
			t.Fatal("unstable migrated scope identity", err)
		}
		original = current
		t.Helper()
		var count, active, offline int
		if err := db.QueryRow(ctx, `SELECT count(*),count(*) FILTER(WHERE withdrawn_order IS NULL),count(*) FILTER(WHERE offline)
 FROM oauth_organization_consents WHERE recipient='https://example.test/legacy' AND permission=resource_id::text||'/read'`).Scan(&count, &active, &offline); err != nil || count != 1 || active != want || offline != 0 {
			t.Fatal(count, active, offline, err)
		}
	}
	check(1)
	cleanup, err := os.ReadFile("../../docs/recovery-sessions.sql")
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := db.Exec(ctx, string(cleanup)); err != nil {
			t.Fatal(err)
		}
		check(0)
	}
}
