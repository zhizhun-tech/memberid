//go:build integration

package identity

import (
	"bytes"
	"context"
	_ "embed"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/zhizhun-tech/memberid/internal/pgtools"
	"github.com/zhizhun-tech/memberid/internal/testdb"
)

//go:embed testdata/recovery.sql
var recoveryFixture string

func recoveryData(version int) string {
	if version < 52 {
		return recoveryFixture
	}
	data := strings.NewReplacer(
		"'mbr_00jsckx0jw4bb31md670kvqht67'", "resource_uuid('mbr_00jsckx0jw4bb31md670kvqht67','mbr')",
		"'af_00jsckx0jw4bb31md670kvqht68'", "resource_uuid('af_00jsckx0jw4bb31md670kvqht68','af')",
		"'app_00jsckx0jw4bb31md670kvqht69'", "resource_uuid('app_00jsckx0jw4bb31md670kvqht69','app')",
		"'app_00jsckx0jw4bb31md670kvqht67'", "resource_uuid('app_00jsckx0jw4bb31md670kvqht67','app')",
		"-id','',", "-id',NULL,",
		"bindings(member_id,", "bindings(id,member_id,",
		"SELECT m.id,m.organization_id,f.id,f.type", "SELECT uuidv7(),m.id,m.organization_id,f.id,f.type",
		"type,namespace", "type,organization_id",
		"'fixture',organization_id,id,", "'fixture',resource_id(organization_id,'org'),resource_id(id,'mbr'),",
	).Replace(recoveryFixture)
	if version >= 53 {
		data = `INSERT INTO oidc_clients(client_id,display_name,enabled,system,revision,registration,owner_organization_id)
			VALUES('app_00jsckx0jw4bb31md670kvqht67','Recovery client',true,false,1,'{}',system_organization_id());
		` + data
		for i, id := range []string{"mbr_00jsckx0jw4bb31md670kvqht67", "af_00jsckx0jw4bb31md670kvqht68", "app_00jsckx0jw4bb31md670kvqht69", "app_00jsckx0jw4bb31md670kvqht67"} {
			data = strings.ReplaceAll(data, id, fmt.Sprintf("45550000-0000-4000-8000-%012d", i+1))
		}
		data = strings.ReplaceAll(data, "uuidv7()", "gen_random_uuid()")
	}
	if version >= 61 {
		data = strings.Replace(data, "grant_id,data,created_at)", "grant_id,data,expires_at,created_at)", 1)
		data = strings.Replace(data, "'{}',now());", "'{}',now()+interval '1 hour',now());", 1)
	}
	return data
}

func recoveryConnection(t *testing.T, dsn string) *pgx.Conn {
	t.Helper()
	conn, err := pgx.Connect(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close(context.Background()) })
	return conn
}

// Closing the fixture socket can return before PostgreSQL removes the backend.
// Observe that specific backend from the disposable server's control database
// so the check itself cannot keep the upgrade target busy.
func closeUpgradeFixture(t *testing.T, source *pgx.Conn) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	pid, database := source.PgConn().PID(), source.Config().Database
	if err := source.Close(ctx); err != nil {
		t.Fatal(err)
	}
	waitForFixtureDisconnect(t, database, &pid)
}

// Planning and export each close a private connection before returning. Wait
// for all client backends on this test's isolated database when their PIDs
// are unavailable. Never retry the upgrade or terminate another connection.
func waitForFixtureDisconnect(t *testing.T, database string, pid *uint32) {
	t.Helper()
	waitForFixtureClients(t, database, pid, 0)
}

func waitForFixtureClients(t *testing.T, database string, pid *uint32, want int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	observer, err := pgx.Connect(ctx, os.Getenv("MEMBERID_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	defer observer.Close(context.Background())
	for {
		var clients int
		if err := observer.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity WHERE datname=$1
		AND ($2::int IS NULL OR pid=$2) AND (backend_type='client backend' OR backend_type IS NULL)`, database, pid).Scan(&clients); err != nil {
			t.Fatalf("waiting for %d upgrade fixture clients: %v", want, err)
		}
		if clients == want {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func recoveryTool(t *testing.T, conn *pgx.Conn, input []byte, tool string, args ...string) []byte {
	t.Helper()
	env, cleanup, err := pgtools.DumpEnvironment(conn.Config().ConnString())
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	cmd := exec.CommandContext(t.Context(), tool, append([]string{"--dbname", conn.Config().Database}, args...)...)
	cmd.Env = env
	cmd.Stdin = bytes.NewReader(input)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	output, err := cmd.Output()
	if err != nil {
		t.Fatalf("%s: %v: %s", tool, err, stderr.String())
	}
	return output
}

func checkRecoveredState(t *testing.T, conn *pgx.Conn, cleaned bool) string {
	t.Helper()
	state := `SELECT ARRAY[
		(SELECT count(*) FROM authentication_sessions), (SELECT count(*) FROM oidc_grants),
		(SELECT count(*) FROM oidc_access_tokens), (SELECT count(*) FROM oidc_refresh_tokens),
		(SELECT count(*) FROM console_sessions), (SELECT count(*) FROM console_logins),
		(SELECT count(*) FROM phone_challenges), (SELECT count(*) FROM account_link_requests),
		(SELECT count(*) FROM authentication_requests WHERE consumed_at IS NULL)],
		(SELECT count(*) FROM authentication_requests WHERE id='00000000-0000-4000-8000-000000000002' AND consumed_at='2000-01-01 UTC'),
		jsonb_build_array(to_jsonb(m),to_jsonb(b),to_jsonb(f),to_jsonb(e),
			(SELECT jsonb_agg(to_jsonb(r)-'consumed_at'-'grant_id' ORDER BY r.id) FROM authentication_requests r))::text
		FROM members m JOIN member_auth_factor_bindings b ON b.member_id=m.id
		JOIN authentication_factors f ON f.id=b.authentication_factor_id
		JOIN management_events e ON e.member_id=m.id WHERE m.display_name='Recovery fixture'`
	var native bool
	if err := conn.QueryRow(t.Context(), "SELECT pg_typeof(id)='uuid'::regtype FROM members LIMIT 1").Scan(&native); err != nil {
		t.Fatal(err)
	}
	if native {
		state = strings.NewReplacer("e.member_id=m.id", "e.member_uuid=m.id AND e.organization_uuid=m.organization_id",
			"to_jsonb(e)", "(to_jsonb(e)-'organization_uuid'-'member_uuid'-'target_uuid')",
			"to_jsonb(m)", "((to_jsonb(m)-'resource_kind')||jsonb_build_object('id',resource_id(m.id,'mbr'),'organization_id',resource_id(m.organization_id,'org')))",
			"to_jsonb(b)", "((to_jsonb(b)-'resource_kind'-'provider_id'-'password_organization_id')||jsonb_build_object('member_id',resource_id(b.member_id,'mbr'),'organization_id',resource_id(b.organization_id,'org'),'authentication_factor_id',resource_id(b.authentication_factor_id,'af'),'provider_namespace',NULL))",
			"to_jsonb(f)", "((to_jsonb(f)-'resource_kind'-'provider_id'-'organization_id')||jsonb_build_object('id',resource_id(f.id,'af'),'namespace',resource_id(f.organization_id,'org')))",
			"to_jsonb(r)", "(to_jsonb(r)||jsonb_build_object('saml_service_provider_id',resource_id(r.saml_service_provider_id,'app'),'client_id',coalesce(resource_id(r.client_id,'app'),'')))",
		).Replace(state)
	}
	var live []int64
	var used int
	var retained string
	if err := conn.QueryRow(t.Context(), state).Scan(&live, &used, &retained); err != nil {
		t.Fatal(err)
	}
	want := []int64{1, 1, 1, 1, 1, 1, 1, 1, 2}
	if cleaned {
		clear(want)
	}
	if !slices.Equal(live, want) || used != 1 {
		t.Fatalf("live session, grant, token and proof counts %v, want %v; retained consumed proof count %d", live, want, used)
	}
	return retained
}

func schema53Database(t *testing.T) string {
	t.Helper()
	dsn := testdb.Create(t)
	conn := recoveryConnection(t, dsn)
	const installation = `
		INSERT INTO organizations(id,name) VALUES(gen_random_uuid(),'System organization');
		INSERT INTO organization_login_slugs(slug,organization_id) SELECT 'system',id FROM organizations;
		INSERT INTO installation_identities(slug,root_member_id) VALUES('system',gen_random_uuid());
		INSERT INTO resource_ids(id,kind,retired) SELECT root_member_id,'member',true FROM installation_identities;`
	if _, err := conn.Exec(t.Context(), schema52+"\n"+fresh53+"\n"+installation); err != nil {
		t.Fatal(err)
	}
	closeUpgradeFixture(t, conn)
	return dsn
}

func TestDatabaseUpgradeRecovery(t *testing.T) {
	script, err := os.ReadFile(filepath.Join("..", "..", "docs", "recovery-sessions.sql"))
	if err != nil {
		t.Fatal(err)
	}
	for version := 26; version <= SchemaVersion; version++ {
		t.Run(fmt.Sprint(version), func(t *testing.T) {
			ctx := t.Context()
			var dsn string
			switch {
			case version == SchemaVersion:
				dsn = testdb.Create(t)
				if err := Initialize(ctx, dsn); err != nil {
					t.Fatal(err)
				}
			case version >= 53:
				dsn = schema53Database(t)
			default:
				dsn = baselineDatabase(t)
			}
			source := recoveryConnection(t, dsn)
			prepared, err := syntheticBackup(ctx, "", 26)
			if err != nil {
				t.Fatal(err)
			}
			if err := pgx.BeginFunc(ctx, source, func(tx pgx.Tx) error {
				if version > 53 && version < SchemaVersion {
					return applyDatabaseMigrations(ctx, tx, 53, version, prepared)
				}
				if version >= 53 {
					return nil
				}
				return applyDatabaseMigrations(ctx, tx, 26, version, prepared)
			}); err != nil {
				t.Fatal(err)
			}
			if _, err := source.Exec(ctx, recoveryData(version)); err != nil {
				t.Fatal(err)
			}
			if version >= 61 {
				if _, err := source.Exec(ctx, `INSERT INTO organization_domains(organization_id,name,challenge,verified_at)
 VALUES(system_organization_id(),'verified.example.test',NULL,now()),
       (system_organization_id(),'pending.example.test','pending',NULL)`); err != nil {
					t.Fatal(err)
				}
			}
			before := checkRecoveredState(t, source, false)
			dump := recoveryTool(t, source, nil, "pg_dump", "--format=custom", "--no-owner", "--no-acl")
			restored := recoveryConnection(t, testdb.Create(t))
			recoveryTool(t, restored, dump, "pg_restore", "--exit-on-error", "--no-owner", "--no-acl")
			var actual int
			if err := restored.QueryRow(ctx, "SELECT version FROM memberid_schema").Scan(&actual); err != nil || actual != version {
				t.Fatalf("restored schema %d, want %d: %v", actual, version, err)
			}
			if checkRecoveredState(t, restored, false) != before {
				t.Fatal("restore changed identity, history or request data")
			}
			if _, err := restored.Exec(ctx, string(script)); err != nil {
				t.Fatal(err)
			}
			if checkRecoveredState(t, restored, true) != before {
				t.Fatal("cleanup changed identity, history or retained request data")
			}
			if version >= 61 {
				var valid bool
				if err := restored.QueryRow(ctx, `SELECT count(*) FILTER(WHERE verified_at IS NOT NULL AND retired_at IS NULL)=1
 AND count(*) FILTER(WHERE verified_at IS NULL AND retired_at IS NOT NULL AND challenge IS NULL)=1
 FROM organization_domains`).Scan(&valid); err != nil || !valid {
					t.Fatal("recovery must retain verified names and retire pending challenges", err)
				}
			}
		})
	}
	for _, version := range []int{25, SchemaVersion + 1} {
		t.Run(fmt.Sprintf("unsupported-%d", version), func(t *testing.T) {
			conn := recoveryConnection(t, baselineDatabase(t))
			ctx := t.Context()
			if _, err := conn.Exec(ctx, recoveryFixture); err != nil {
				t.Fatal(err)
			}
			if _, err := conn.Exec(ctx, "ALTER TABLE memberid_schema DROP CONSTRAINT memberid_schema_version_check"); err != nil {
				t.Fatal(err)
			}
			if _, err := conn.Exec(ctx, "UPDATE memberid_schema SET version=$1", version); err != nil {
				t.Fatal(err)
			}
			before := checkRecoveredState(t, conn, false)
			if _, err := conn.Exec(ctx, string(script)); err == nil || !strings.Contains(err.Error(), "Unsupported recovery schema") {
				t.Fatalf("expected unsupported recovery schema, got %v", err)
			}
			if _, err := conn.Exec(ctx, "ROLLBACK"); err != nil {
				t.Fatal(err)
			}
			if checkRecoveredState(t, conn, false) != before {
				t.Fatal("rejected cleanup changed data")
			}
		})
	}
}

func TestSchema51UpgradeStartsWithoutLogoutAssociations(t *testing.T) {
	ctx, dsn := t.Context(), baselineDatabase(t)
	source := recoveryConnection(t, dsn)
	prepared, err := syntheticBackup(ctx, "", 26)
	if err != nil {
		t.Fatal(err)
	}
	if err := pgx.BeginFunc(ctx, source, func(tx pgx.Tx) error {
		return applyDatabaseMigrations(ctx, tx, 26, 51, prepared)
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := source.Exec(ctx, recoveryFixture); err != nil {
		t.Fatal(err)
	}
	// Schema 51 used the same ID for the consumed request and its grant.
	if _, err := source.Exec(ctx, `INSERT INTO authentication_requests(id,client_id,data,code_hash,expires_at,consumed_at)
		SELECT id,client_id,'{}','redeemed-code-hash',now()+interval '1 minute',now() FROM oidc_grants`); err != nil {
		t.Fatal(err)
	}
	before := checkRecoveredState(t, source, false)
	closeUpgradeFixture(t, source)
	if _, err := UpgradeDatabase(ctx, dsn, syntheticBackup); err != nil {
		t.Fatal(err)
	}
	upgraded := recoveryConnection(t, dsn)
	var count int
	const linked = `SELECT count(*) FROM authentication_sessions s
 JOIN oidc_grants g ON g.session_id=s.id
 JOIN oidc_access_tokens a ON a.grant_id=g.id
 JOIN oidc_refresh_tokens r ON r.grant_id=g.id
 JOIN console_sessions c ON c.grant_id=g.id
 JOIN account_link_requests l ON l.session_id=s.id
 JOIN authentication_requests q ON q.id='00000000-0000-4000-8000-000000000003'::uuid AND q.grant_id IS NULL
 JOIN authentication_requests redeemed ON redeemed.id=g.id AND redeemed.grant_id=g.id
 WHERE s.id='00000000-0000-4000-8000-000000000004'::uuid
 AND g.id='00000000-0000-4000-8000-000000000005'::uuid
 AND r.id='00000000-0000-4000-8000-000000000006'::uuid
 AND a.id='00000000-0000-4000-8000-000000000007'::uuid
 AND l.id='00000000-0000-4000-8000-000000000008'::uuid`
	if err := upgraded.QueryRow(ctx, linked).Scan(&count); err != nil || count != 1 {
		t.Fatal("upgrade changed runtime UUIDs or references", count, err)
	}
	if err := upgraded.QueryRow(ctx, "SELECT count(*) FROM oidc_logout_sessions").Scan(&count); err != nil || count != 0 {
		t.Fatal("unexpected historical logout association", count, err)
	}
	if err := upgraded.QueryRow(ctx, "SELECT count(*) FROM oidc_grant_api_resources").Scan(&count); err != nil || count != 0 {
		t.Fatal("upgrade inferred an API permission", count, err)
	}
	if err := upgraded.QueryRow(ctx, "SELECT count(*) FROM oauth_api_delegations").Scan(&count); err != nil || count != 0 {
		t.Fatal("upgrade inferred a delegation", count, err)
	}
	if err := upgraded.QueryRow(ctx, "SELECT count(*) FROM oauth_api_verifiers").Scan(&count); err != nil || count != 0 {
		t.Fatal("upgrade inferred a resource verifier", count, err)
	}
	if err := upgraded.QueryRow(ctx, "SELECT count(*) FROM oauth_api_decisions").Scan(&count); err != nil || count != 0 {
		t.Fatal("upgrade inferred an API approval", count, err)
	}
	if checkRecoveredState(t, upgraded, false) != before {
		t.Fatal("upgrade changed existing identity or session data")
	}
}

func TestSchema41UpgradePreservesGrantsWithoutInferringSessionMembers(t *testing.T) {
	ctx := t.Context()
	dsn := baselineDatabase(t)
	source := recoveryConnection(t, dsn)
	prepared, err := syntheticBackup(ctx, "", 26)
	if err != nil {
		t.Fatal(err)
	}
	if err := pgx.BeginFunc(ctx, source, func(tx pgx.Tx) error {
		return applyDatabaseMigrations(ctx, tx, 26, 41, prepared)
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := source.Exec(ctx, recoveryFixture); err != nil {
		t.Fatal(err)
	}
	before := checkRecoveredState(t, source, false)
	closeUpgradeFixture(t, source)
	if _, err := UpgradeDatabase(ctx, dsn, syntheticBackup); err != nil {
		t.Fatal(err)
	}
	upgraded := recoveryConnection(t, dsn)
	var owner *string
	if err := upgraded.QueryRow(ctx, "SELECT account_member_id FROM authentication_sessions WHERE id='00000000-0000-4000-8000-000000000004'").Scan(&owner); err != nil || owner != nil {
		t.Fatal("upgrade assigned a historical session to a Member", err)
	}
	if checkRecoveredState(t, upgraded, false) != before {
		t.Fatal("upgrade changed existing identity or session data")
	}
}
