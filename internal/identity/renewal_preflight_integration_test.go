//go:build integration

package identity

import (
	"errors"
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
 INSERT INTO oauth_api_resources(id,owner_organization_id,resource_uri,display_name,scopes,enabled,revision)
 VALUES(gen_random_uuid(),system_organization_id(),'https://example.test/paused','Paused','[{"name":"read","description":"Read"}]',false,3);
 WITH api AS (INSERT INTO oauth_api_resources(id,owner_organization_id,resource_uri,display_name,scopes,enabled,revision)
 VALUES(gen_random_uuid(),system_organization_id(),'https://example.test/legacy','Existing','[{"name":"read","description":"Read"}]',true,6)
 RETURNING id,owner_organization_id), app AS (
 INSERT INTO oidc_clients(client_id,display_name,enabled,system,revision,registration,owner_organization_id,login_organization_id)
 VALUES(gen_random_uuid(),'Existing',true,false,8,'{"subjectKind":"member","redirect_uris":["https://client.example.test/cb"]}',system_organization_id(),system_organization_id()) RETURNING client_id)
 INSERT INTO oauth_api_decisions(resource_id,client_id,organization_id,authority,reviewed,scopes,preauthorized)
 SELECT api.id,app.client_id,api.owner_organization_id,'consumer','legacy','{read}',true FROM api CROSS JOIN app;
 INSERT INTO oauth_api_decisions(resource_id,client_id,organization_id,authority,reviewed,scopes,preauthorized)
 SELECT resource_id,client_id,organization_id,'resource','withdrawn','{}',false
 FROM oauth_api_decisions WHERE reviewed='legacy';
 INSERT INTO oauth_api_scope_policies(organization_id,client_id,resource_id,scope,selected)
 SELECT organization_id,client_id,resource_id,'read',true FROM oauth_api_decisions WHERE reviewed='legacy';
 WITH team AS (INSERT INTO member_groups(id,organization_id,display_name)
 VALUES(gen_random_uuid(),system_organization_id(),'Readers') RETURNING id)
 INSERT INTO oauth_api_scope_groups(organization_id,client_id,resource_id,scope,group_id)
 SELECT organization_id,client_id,resource_id,scope,team.id FROM oauth_api_scope_policies CROSS JOIN team;
 INSERT INTO service_grants(resource_id,recipient_id,recipient_kind,authority,organization_id,permission,approved)
 SELECT resource_id,client_id,'oidcApplication','client',organization_id,'read',true FROM oauth_api_decisions WHERE reviewed='legacy';
 WITH target AS (INSERT INTO oauth_api_resources(id,owner_organization_id,resource_uri,display_name,scopes,enabled,revision)
 VALUES(gen_random_uuid(),system_organization_id(),'https://example.test/target','Target','[{"name":"read","description":"Read"}]',true,1)
 RETURNING id)
 INSERT INTO oauth_api_delegations(id,organization_id,client_id,source_id,source_scope,target_id,target_scopes,reviewed)
 SELECT gen_random_uuid(),organization_id,client_id,resource_id,'read',target.id,'{read}','legacy'
 FROM oauth_api_decisions CROSS JOIN target WHERE reviewed='legacy';
 INSERT INTO oauth_api_decisions(resource_id,client_id,organization_id,authority,reviewed,scopes,preauthorized)
 SELECT target_id,client_id,organization_id,a,'retained','{read}',false
 FROM oauth_api_delegations CROSS JOIN unnest(ARRAY['client','resource']) a WHERE reviewed='legacy';
 WITH subject AS (INSERT INTO members(id,organization_id,display_name)
 VALUES(gen_random_uuid(),system_organization_id(),'Existing Member') RETURNING id)
 INSERT INTO authentication_requests(id,client_id,data,expires_at,code_hash)
 SELECT gen_random_uuid(),client_id,jsonb_build_object('clientId',client_id,'organizationId',organization_id,
 'memberId',(SELECT id FROM subject),'complete',true,'apiAccess',jsonb_build_object(resource_id::text,'{}'::jsonb),
 'scopes',jsonb_build_array(resource_id::text||'/read')),now()+interval '1 hour',gen_random_uuid()::text
 FROM oauth_api_decisions WHERE reviewed='legacy';
 WITH session AS (
 INSERT INTO authentication_sessions(id,secret_hash,verification,expires_at,absolute_expires_at)
 VALUES(gen_random_uuid(),gen_random_uuid()::text,'{}',now()+interval '1 hour',now()+interval '2 hours') RETURNING id
 ), issued AS (
 INSERT INTO oidc_grants(id,client_id,session_id,data,expires_at,absolute_expires_at)
 SELECT gen_random_uuid(),a.client_id,session.id,a.data,a.expires_at,now()+interval '2 hours'
 FROM authentication_requests a CROSS JOIN session WHERE a.data ? 'apiAccess' RETURNING id,data,expires_at)
 INSERT INTO oidc_access_tokens(id,grant_id,data,expires_at)
 SELECT gen_random_uuid(),id,data,expires_at FROM issued`} {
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
	var bindings bool
	if err := db.QueryRow(ctx, `SELECT count(DISTINCT authority)=2 AND bool_and(
 d.binding_revision=d.revision AND d.scope_ids=ARRAY[(r.scopes->0->>'id')::uuid]
 AND d.scope_ids[1]<>$1 AND d.scopes='{read}' AND NOT d.use_defaults)
 FROM oauth_api_decisions d JOIN oauth_api_resources r ON r.id=d.resource_id
 WHERE d.reviewed='retained' AND r.display_name='Target'`, ParseKey[APIScope](original)).Scan(&bindings); err != nil || !bindings {
		t.Fatal("API offer or application declaration lost its distinct scope", err)
	}
	var unchanged bool
	if err := db.QueryRow(ctx, `SELECT redirect_revisions='{}' AND revision=8 AND login_revision=1 AND recipient_revision=1
 AND registration->'redirect_uris'= '["https://client.example.test/cb"]'::jsonb
 FROM oidc_clients WHERE display_name='Existing'`).Scan(&unchanged); err != nil || !unchanged {
		t.Fatal("upgrade changed existing login or recipient bindings", err)
	}
	var preserved bool
	if err := db.QueryRow(ctx, `SELECT count(*)=2 AND bool_and(recover_until IS NULL AND restore_enabled IS NULL AND purged_at IS NULL
 AND enabled=(display_name='Existing')) FROM oauth_api_resources WHERE display_name IN ('Existing','Paused')`).Scan(&preserved); err != nil || !preserved {
		t.Fatal("upgrade changed resource status", err)
	}
	var emptyDomains bool
	if err := db.QueryRow(ctx, `SELECT NOT EXISTS(SELECT FROM organization_domains)
 AND NOT EXISTS(SELECT FROM oauth_api_domain_bindings)`).Scan(&emptyDomains); err != nil || !emptyDomains {
		t.Fatal("upgrade inferred ownership from an HTTPS identifier", err)
	}
	t.Run("edit an existing registration", func(t *testing.T) {
		s, err := Open(ctx, dsn)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		m := NewManagementService(s, nil, nil, 0)
		admin, owner := OperatorPrincipal(), s.SystemOrganizationID()
		var administratorsOnly bool
		if err := db.QueryRow(ctx, "SELECT bool_and(api_consent_policy='administrators' AND api_consent_revision=1) FROM organizations").Scan(&administratorsOnly); err != nil || !administratorsOnly {
			t.Fatal("upgrade did not require administrators for new consent", err)
		}
		var unselected bool
		if err := db.QueryRow(ctx, `SELECT c.publisher_domain_id IS NULL AND p.name IS NULL
 FROM oauth_api_decisions d JOIN oidc_clients c USING (client_id)
 JOIN application_publishers p ON p.application_id=c.client_id WHERE d.reviewed='legacy'`).Scan(&unselected); err != nil || !unselected {
			t.Fatal("upgrade assigned a publisher domain", err)
		}
		if _, err := m.CreateAPIResource(ctx, admin, owner, apiTestIssuer, apiTestInput("https://example.test/new")); !errors.Is(err, ErrVerifiedDomainRequired) {
			t.Fatal("an existing URI authorized the host", err)
		}
		var legacy string
		if err := db.QueryRow(ctx, "SELECT id FROM oauth_api_resources WHERE resource_uri='https://example.test/legacy'").Scan(ScanKey[APIResource](&legacy)); err != nil {
			t.Fatal(err)
		}
		updated, err := m.UpdateAPIResource(ctx, admin, owner, legacy, apiTestIssuer, APIResourceChange{
			ExpectedRevision: 6, DisplayName: "Renamed", Scopes: []APIScope{{Name: "read", Description: "Read"}},
		})
		if err != nil || updated.ResourceURI != "https://example.test/legacy" || updated.Scopes[0].ID != original ||
			updated.Scopes[0].ConsentBy != "member" || updated.Scopes[0].ClientPolicy != "restricted" {
			t.Fatal("legacy registration did not survive a metadata edit", err)
		}
		updated.Scopes[0].ConsentBy = "administrator"
		updated.Scopes[0].ClientPolicy = "open"
		updated, err = m.UpdateAPIResource(ctx, admin, owner, legacy, apiTestIssuer, APIResourceChange{
			ExpectedRevision: updated.Revision, DisplayName: updated.DisplayName, Scopes: updated.Scopes,
		})
		if err != nil || updated.Scopes[0].ConsentBy != "administrator" {
			t.Fatal("could not tighten a migrated definition", err)
		}
		var client string
		if err := db.QueryRow(ctx, "SELECT client_id FROM oauth_api_decisions WHERE reviewed='withdrawn' AND revision=binding_revision").Scan(ScanKey[OIDCApplication](&client)); err != nil {
			t.Fatal("lost the original owner binding", err)
		}
		p, err := readAPIPolicy(ctx, db, owner, client, legacy)
		if err != nil || p.usesDefaults() || len(p.offered()) != 0 || len(p.defaultOffers()) != 1 {
			t.Fatal("opening the default reset an explicit withdrawal", err)
		}
		seedVerifiedDomain(t, s, owner, "verified.test")
		const next = "https://verified.test/current"
		names := []string{updated.ResourceURI, next}
		for _, uris := range [][]string{names, {next}} {
			updated, err = m.UpdateAPIResource(ctx, admin, owner, legacy, apiTestIssuer, APIResourceChange{ExpectedRevision: updated.Revision, CustomURIs: uris})
			if err != nil || updated.ResourceURI != uris[0] || updated.Scopes[0].ID != original {
				t.Fatal("migration changed the API permission", err)
			}
		}
		if _, err := m.UpdateAPIResource(ctx, admin, owner, legacy, apiTestIssuer, APIResourceChange{ExpectedRevision: updated.Revision, CustomURIs: names}); !errors.Is(err, ErrVerifiedDomainRequired) {
			t.Fatal("reclaimed a legacy URI without verification", err)
		}
	})
	check(1)
	var retained bool
	if err := db.QueryRow(ctx, `SELECT EXISTS (
 SELECT FROM oauth_api_decisions d JOIN oauth_api_resources r ON r.id=d.resource_id
 JOIN oauth_api_scope_policies p USING (resource_id,client_id,organization_id)
 JOIN oauth_api_scope_groups g USING (resource_id,client_id,organization_id,scope)
 JOIN service_grants s ON s.resource_id=r.id AND s.recipient_id=d.client_id
 JOIN oauth_api_delegations e ON e.source_id=r.id AND e.client_id=d.client_id
 JOIN oauth_api_resources target ON target.id=e.target_id
 JOIN authentication_requests a ON a.client_id=d.client_id
 JOIN oidc_grants issued ON issued.client_id=a.client_id AND issued.revoked_at IS NULL
 JOIN oidc_access_tokens t ON t.grant_id=issued.id AND t.expires_at=a.expires_at
 AND t.data=issued.data AND issued.data=a.data
 WHERE d.scope_ids=ARRAY[$1::uuid] AND s.scope_id=$1 AND p.selected AND p.scope_id=$1
 AND r.scopes->0->>'id'=$1::uuid::text AND e.source_scope_id=$1
 AND e.target_scope_ids=ARRAY[(target.scopes->0->>'id')::uuid] AND e.target_scope_ids[1]<>$1
 AND a.data->'apiAccess'->(r.id::text)->'scopeIds'->>'read'=$1::uuid::text AND a.expires_at>now() AND a.consumed_at IS NULL)`,
		ParseKey[APIScope](original)).Scan(&retained); err != nil || !retained {
		t.Fatal("upgrade lost a permission binding or matched across APIs", err)
	}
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
