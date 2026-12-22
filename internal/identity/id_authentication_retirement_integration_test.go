//go:build integration

package identity

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/zhizhun-tech/memberid/internal/testdb"
)

func TestIDAuthenticationRetirement(t *testing.T) {
	ctx, dsn := t.Context(), baselineDatabase(t)
	c := recoveryConnection(t, dsn)
	useSourceFormat(t)
	password := seedRetirementSource(t, c)
	const member = "mbr_00jsckx0jw4bb31md670kvqht67"
	const grant = "00000000-0000-4000-8000-000000000005"
	if _, err := managementActor(ctx, c, member, grant); err != nil {
		t.Fatal("original grant", err)
	}
	before := checkRecoveredState(t, c, false)
	installation := IDManifestInstallation{Issuer: "https://issuer.example.test", ProtocolKey: bytes.Repeat([]byte{1}, 32)}
	plan, _, err := PlanIDReassignment(ctx, dsn, installation, "create", nil)
	if err != nil {
		t.Fatal(err)
	}
	pinned := sha256.Sum256(plan)
	quiet := time.Now().Add(-11 * time.Minute)
	locked := func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1,$2)", databaseMaintenanceNamespace, databaseMaintenanceLock); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, "LOCK TABLE memberid_schema IN ACCESS EXCLUSIVE MODE")
		return err
	}
	if err := pgx.BeginFunc(ctx, c, func(tx pgx.Tx) error {
		_, err := retireAuthenticationState(ctx, tx, installation, plan, pinned, quiet)
		return err
	}); !errors.Is(err, ErrDatabaseBusy) {
		t.Fatal("retirement outside upgrade", err)
	}
	if err := pgx.BeginFunc(ctx, c, func(tx pgx.Tx) error {
		if err := locked(tx); err != nil {
			return err
		}
		_, err := retireAuthenticationState(ctx, tx, installation, plan, [sha256.Size]byte{}, quiet)
		return err
	}); err == nil || !strings.Contains(err.Error(), "reviewed digest") {
		t.Fatal("unreviewed plan", err)
	}
	for _, test := range []struct {
		name, sql, message string
		since              time.Time
	}{
		{"changed inventory", "INSERT INTO application_ids VALUES(uuidv7())", errStaleManifest.Error(), quiet},
		{"missing stop time", "", "missing issuance", time.Time{}},
		{"browser and offline expiry", "", "tokens", time.Now()},
		{"leased logout", "UPDATE oidc_logout_sessions SET logged_out_at=now(),next_attempt_at=now()+interval '15 seconds'", "back-channel", quiet},
		{"revoked grant", "UPDATE oidc_grants SET revoked_at=now(); UPDATE oidc_access_tokens SET expires_at=now()+interval '1 minute'", "tokens", quiet},
		{"application token", "UPDATE management_application_tokens SET expires_at=now()+interval '1 minute'", "tokens", quiet},
		{"password", "UPDATE password_attempt_windows SET expires_at=now()+interval '1 minute'", "password", quiet},
		{"failed send", "UPDATE phone_challenges SET created_at=now()-interval '59 minutes',consumed_at=now()", "SMS", quiet},
	} {
		t.Run(test.name, func(t *testing.T) {
			tx, err := c.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(ctx)
			if err := locked(tx); err != nil {
				t.Fatal(err)
			}
			if test.sql != "" {
				if _, err := tx.Exec(ctx, test.sql); err != nil {
					t.Fatal(err)
				}
			}
			m, err := retireAuthenticationState(ctx, tx, installation, plan, pinned, test.since)
			if err == nil || !strings.Contains(err.Error(), test.message) || m != nil {
				t.Fatal("expected refusal", err)
			}
			var intact bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT FROM authentication_sessions)
				AND EXISTS (SELECT FROM phone_challenges) AND EXISTS (SELECT FROM oidc_logout_sessions)
				AND EXISTS (SELECT FROM password_attempt_windows WHERE attempts=10)`).Scan(&intact); err != nil || !intact {
				t.Fatal("refusal changed source state", err)
			}
		})
	}

	dump := recoveryTool(t, c, nil, "pg_dump", "--format=custom", "--no-owner", "--no-acl")
	apply := func(tx pgx.Tx) error {
		if err := locked(tx); err != nil {
			return err
		}
		m, err := retireAuthenticationState(ctx, tx, installation, plan, pinned, quiet)
		if err != nil {
			return err
		}
		if len(m.Mappings) == 0 {
			return errors.New("missing verified assignments")
		}
		return nil
	}
	interrupted := errors.New("later migration failed")
	err = pgx.BeginFunc(ctx, c, func(tx pgx.Tx) error {
		if err := apply(tx); err != nil {
			return err
		}
		return interrupted
	})
	if !errors.Is(err, interrupted) || checkRecoveredState(t, c, false) != before {
		t.Fatal("retirement did not roll back", err)
	}
	if err := pgx.BeginFunc(ctx, c, apply); err != nil {
		t.Fatal(err)
	}
	after := checkRecoveredState(t, c, true)
	if _, err := managementActor(ctx, c, member, grant); !errors.Is(err, ErrManagementSession) {
		t.Fatal("old grant still accepted", err)
	}
	var valid bool
	if err := c.QueryRow(ctx, `SELECT
		NOT EXISTS (SELECT FROM oidc_logout_sessions) AND NOT EXISTS (SELECT FROM oidc_grant_api_resources)
		AND NOT EXISTS (SELECT FROM authentication_requests WHERE protocol='oidc')
		AND NOT EXISTS (SELECT FROM management_application_tokens) AND NOT EXISTS (SELECT FROM system_dingtalk_admissions)
		AND NOT EXISTS (SELECT FROM password_attempt_windows)
		AND EXISTS (SELECT FROM authentication_requests WHERE saml_request_id='pending-id' AND data='{}' AND expires_at>now())
		AND (SELECT count(*) FROM application_ids)=2 AND EXISTS (SELECT FROM saml_name_ids WHERE value='permanent')
		AND EXISTS (SELECT FROM authentication_events WHERE event_id='event')
		AND EXISTS (SELECT FROM member_updates WHERE response->>'displayName'='Historical')`).Scan(&valid); err != nil || !valid {
		t.Fatal("incorrect transient or durable state", err)
	}
	if err := pgx.BeginFunc(ctx, c, apply); err != nil || checkRecoveredState(t, c, true) != after {
		t.Fatal("retry changed retained state", err)
	}
	if _, _, err := PlanIDReassignment(ctx, dsn, installation, "verify", plan); err != nil {
		t.Fatal(err)
	}
	closeUpgradeFixture(t, c)
	// Open only a current-version store, even when the pending schema advances.
	currentFormat = canonical
	mapped, err := decodeIDManifest(plan, installation.ProtocolKey)
	if err != nil {
		t.Fatal(err)
	}
	targetMember := mapped.exportIndex().change("member", member).To
	if _, err := UpgradeDatabase(ctx, dsn, cutoverBackup(installation, plan)); err != nil {
		t.Fatal(err)
	}
	store, err := Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(store.Close)
	// The old fixture contains a bare string. Schema 60 attached a mode to
	// it, but it never defined a named permission an application could use.
	if err := store.pool.QueryRow(ctx, `SELECT EXISTS (
     SELECT FROM oauth_api_resources r WHERE r.resource_uri='https://api.example.test'
     AND r.scopes->0->>0='read'
     AND NOT EXISTS (SELECT FROM oauth_api_scope_identities d WHERE d.resource_id=r.id))`).Scan(&valid); err != nil || !valid {
		t.Fatal("upgrade discarded or authorized a legacy scope entry", err)
	}
	org := store.SystemOrganizationID()
	var fresh Principal
	err = store.VerifyPasswordAndApply(ctx, org, "fixture", password, func(tx pgx.Tx, a MemberAdmission) error {
		var id string
		if err := tx.QueryRow(ctx, `INSERT INTO authentication_sessions(id,secret_hash,verification,expires_at,absolute_expires_at)
			VALUES(gen_random_uuid(),'new-session',$1,now()+interval '1 hour',now()+interval '1 day') RETURNING id`, a.Verification).Scan(&id); err != nil {
			return err
		}
		fresh = AccountPrincipal(id, a.MemberID, a.Verification.Factor.ID, a.BindingID)
		return nil
	})
	if err != nil || fresh.memberID.String() != targetMember {
		t.Fatal("fresh sign-in", err)
	}
	if err := store.pool.QueryRow(ctx, "SELECT count(*)=1 FROM authentication_sessions").Scan(&valid); err != nil || !valid {
		t.Fatal("expected one new session", err)
	}
	store.Close()
	if retry, err := UpgradeDatabase(ctx, dsn, nil); err != nil || retry.Upgraded {
		t.Fatal("expected completed upgrade retry to do nothing", err)
	}
	reopened, err := Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if err := reopened.AuthorizeAccountView(ctx, fresh, org); err != nil {
		t.Fatal("new session denied after inventory, retry and restart", err)
	}

	restored := recoveryConnection(t, testdb.Create(t))
	recoveryTool(t, restored, dump, "pg_restore", "--exit-on-error", "--no-owner", "--no-acl")
	if checkRecoveredState(t, restored, false) != before {
		t.Fatal("recovery lost original state")
	}
	cleanup, err := os.ReadFile(filepath.Join("..", "..", "docs", "recovery-sessions.sql"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := restored.Exec(ctx, string(cleanup)); err != nil {
		t.Fatal(err)
	}
	if checkRecoveredState(t, restored, true) != before {
		t.Fatal("recovery cleanup changed retained evidence")
	}
}

func seedRetirementSource(t *testing.T, c *pgx.Conn) string {
	t.Helper()
	ctx := t.Context()
	prepared, err := syntheticBackup(ctx, "", 26)
	if err != nil {
		t.Fatal(err)
	}
	if err := pgx.BeginFunc(ctx, c, func(tx pgx.Tx) error {
		return applyDatabaseMigrations(ctx, tx, 26, 52, prepared)
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Exec(ctx, recoveryData(52)); err != nil {
		t.Fatal(err)
	}
	password, hash, err := randomPassword()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Exec(ctx, `INSERT INTO password_credentials SELECT id,$1,$2,$3 FROM authentication_factors`,
		hash.salt, hash.digest, hash.iterations); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Exec(ctx, `
INSERT INTO oidc_clients(client_id,display_name,enabled,system,revision,registration,owner_organization_id)
 VALUES(uuidv7(),'Console',true,true,1,'{}',system_organization_id());
UPDATE authentication_requests SET client_id=(SELECT client_id FROM oidc_clients) WHERE protocol='oidc';
UPDATE authentication_requests SET data='{"login":"pending"}' WHERE saml_request_id='pending-id';
UPDATE authentication_sessions SET verification=(SELECT jsonb_build_object('factor',jsonb_build_object('id',resource_id(id,'af')))
 FROM authentication_factors);
UPDATE oidc_grants SET client_id=(SELECT client_id FROM oidc_clients),
 data=(SELECT jsonb_build_object('memberId',resource_id(member_id,'mbr'),'organizationId',resource_id(organization_id,'org'),
                                'bindingId',id,'factorId',resource_id(authentication_factor_id,'af'))
       FROM member_auth_factor_bindings);
INSERT INTO administrators SELECT organization_id,id,now() FROM members;
INSERT INTO management_application_identities(id,organization_id,client_id,assigned,revision)
 SELECT uuidv7(),system_organization_id(),client_id,true,1 FROM oidc_clients;
INSERT INTO management_application_tokens SELECT gen_random_uuid(),id,revision,now() FROM management_application_identities;
INSERT INTO oidc_logout_sessions(session_id,client_id,subject,destination_hash)
 SELECT session_id,client_id,data->>'memberId','fixture' FROM oidc_grants;
INSERT INTO oauth_api_resources(id,owner_organization_id,resource_uri,display_name,scopes,enabled,revision)
 VALUES(uuidv7(),system_organization_id(),'https://api.example.test','Fixture','["read"]',true,1);
INSERT INTO oidc_grant_api_resources SELECT g.id,r.id FROM oidc_grants g CROSS JOIN oauth_api_resources r;
INSERT INTO dingtalk_applications(organization_id,provider_id,corp_id,client_id,revision,secret_ciphertext)
 VALUES(system_organization_id(),uuidv7(),'example','fixture',1,'fixture');
INSERT INTO system_dingtalk_admissions SELECT m.id,d.provider_id,'pending',now()+interval '1 day' FROM members m CROSS JOIN dingtalk_applications d;
INSERT INTO password_attempt_windows VALUES(sha256('fixture'),10,now());
UPDATE phone_challenges SET created_at=now()-interval '1 hour',expires_at=now()-interval '55 minutes';
UPDATE oidc_access_tokens SET expires_at=now();
INSERT INTO member_updates(id,organization_id,member_id,request_hash,response,created_at,request_hash_version)
 SELECT gen_random_uuid(),organization_id,id,sha256('fixture'),jsonb_build_object('displayName','Historical','organizationId',resource_id(organization_id,'org'),'memberId',resource_id(id,'mbr'),
 'member',jsonb_build_object('id',resource_id(id,'mbr'),'organizationId',resource_id(organization_id,'org'))),now(),2 FROM members;
INSERT INTO authentication_events(event_id,event_type,outcome,occurred_at,data) VALUES('event','login','success',now(),'{}');
INSERT INTO saml_name_ids(service_provider_id,member_id,value) SELECT s.id,m.id,'permanent' FROM saml_service_providers s CROSS JOIN members m;`); err != nil {
		t.Fatal(err)
	}
	var owner OrganizationID
	var provider ProviderID
	if err := c.QueryRow(ctx, "SELECT organization_id,provider_id FROM dingtalk_applications").Scan(&owner, &provider); err != nil {
		t.Fatal(err)
	}
	cipher, err := providerCipher(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	aad, err := credentialAAD("dingtalk", owner, provider, "example", "fixture", 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Exec(ctx, "UPDATE dingtalk_applications SET secret_ciphertext=$1", cipher.Seal(nil, nil, []byte("fixture"), aad)); err != nil {
		t.Fatal(err)
	}
	return password
}
