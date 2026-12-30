//go:build integration

package identity

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/zhizhun-tech/memberid/internal/testdb"
)

// Frozen from a7c3ebed19d4cfb7196108f80c6360fc9449f882, before migrations.
//
//go:embed testdata/schema26.sql
var schema26 string

func TestMaintenanceDoesNotBlockNormalAdministration(t *testing.T) {
	dsn := testdb.Create(t)
	if err := Initialize(t.Context(), dsn); err != nil {
		t.Fatal(err)
	}
	first, err := Open(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	second, err := Open(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	if _, err := first.CreateOrganization(ctx, OperatorPrincipal(), "Synthetic organization"); err != nil {
		t.Fatal("maintenance lock interfered with an ordinary management operation", err)
	}
}

func TestInitializationRefusesServingDatabasePromptly(t *testing.T) {
	dsn := testdb.Create(t)
	if err := Initialize(t.Context(), dsn); err != nil {
		t.Fatal(err)
	}
	store, err := Open(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	if err := Initialize(ctx, dsn); !errors.Is(err, ErrDatabaseNotEmpty) {
		t.Fatal("initialization waited on a serving store or changed data", err)
	}
}

func baselineDatabase(t *testing.T) string {
	t.Helper()
	dsn := testdb.Create(t)
	c, err := pgx.Connect(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(context.Background())
	if _, err = c.Exec(t.Context(), schema26); err != nil {
		t.Fatal(err)
	}
	if _, err = c.Exec(t.Context(), "UPDATE organizations SET name='retained organization' WHERE id='org_system'"); err != nil {
		t.Fatal(err)
	}
	return dsn
}

func syntheticBackup(context.Context, string, int) (UpgradePreparation, error) {
	return UpgradePreparation{Issuer: "https://id.example.test", Backup: UpgradeBackup{ID: "synthetic-backup", SHA256: strings.Repeat("a", 64)}}, nil
}

func assertBaseline(t *testing.T, dsn string) {
	t.Helper()
	c, err := pgx.Connect(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(context.Background())
	var version int
	var name string
	var journal *string
	if err = c.QueryRow(t.Context(), "SELECT version,name,to_regclass('public.database_upgrades')::text FROM memberid_schema,organizations WHERE id='org_system'").Scan(&version, &name, &journal); err != nil || version != 26 || name != "retained organization" || journal != nil {
		t.Fatal("baseline changed", version, name, journal, err)
	}
}

func TestDatabaseUpgradeAtomicFailureAndRetry(t *testing.T) {
	dsn := baselineDatabase(t)
	if _, err := Open(t.Context(), dsn); !errors.Is(err, ErrSchemaRequired) {
		t.Fatal("startup accepted old schema", err)
	}
	plan, err := InspectDatabase(t.Context(), dsn)
	if err != nil || !plan.Supported || plan.CurrentVersion != 26 || !plan.UpgradeRequired {
		t.Fatal(plan, err)
	}
	if _, err := UpgradeDatabase(t.Context(), dsn, func(context.Context, string, int) (UpgradePreparation, error) {
		return UpgradePreparation{}, errors.New("synthetic failed backup")
	}); err == nil {
		t.Fatal("accepted failed backup")
	}
	assertBaseline(t, dsn)
	c, err := pgx.Connect(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Exec(t.Context(), `CREATE FUNCTION fail_upgrade() RETURNS event_trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'synthetic migration failure'; END $$; CREATE EVENT TRIGGER fail_upgrade ON ddl_command_end WHEN TAG IN ('ALTER TABLE') EXECUTE FUNCTION fail_upgrade();`)
	if err != nil {
		t.Fatal(err)
	}
	c.Close(context.Background())
	if _, err := UpgradeDatabase(t.Context(), dsn, syntheticBackup); err == nil {
		t.Fatal("injected migration failure succeeded")
	}
	assertBaseline(t, dsn)
	c, err = pgx.Connect(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = c.Exec(t.Context(), "DROP EVENT TRIGGER fail_upgrade; DROP FUNCTION fail_upgrade()"); err != nil {
		t.Fatal(err)
	}
	c.Close(context.Background())
	result, err := UpgradeDatabase(t.Context(), dsn, syntheticBackup)
	if err != nil || !result.Upgraded || result.CurrentVersion != 52 || result.TargetVersion != 52 {
		t.Fatal("expected schema 52 checkpoint", result, err)
	}
	installation := IDManifestInstallation{Issuer: "https://issuer.example.test", ProtocolKey: make([]byte, 32)}
	data, _, err := PlanIDReassignment(t.Context(), dsn, installation, "create", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := UpgradeDatabase(t.Context(), dsn, syntheticBackup); err == nil {
		t.Fatal("missing manifest advanced the schema")
	}
	result, err = UpgradeDatabase(t.Context(), dsn, cutoverBackup(installation, data))
	if err != nil || !result.Upgraded || result.CurrentVersion != SchemaVersion {
		t.Fatal(result, err)
	}
	result, err = UpgradeDatabase(t.Context(), dsn, func(context.Context, string, int) (UpgradePreparation, error) {
		t.Error("repeat created another backup")
		return UpgradePreparation{}, nil
	})
	if err != nil || result.Upgraded || result.UpgradeRequired {
		t.Fatal(result, err)
	}
	store, err := Open(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	var count int
	var name string
	if err := store.pool.QueryRow(t.Context(), "SELECT count(*) FROM database_upgrades WHERE from_version=26 AND to_version=27 AND backup_id='synthetic-backup'").Scan(&count); err != nil || count != 1 {
		t.Fatal(count, err)
	}
	// Hash of the four embedded scripts joined with LF at release 0.6.0.
	const released52 = "6a5fd87832b650ed8d6c3a4c78b9eb9fba8c727ca99e9926bd5f8964a79f95cc"
	var checksum string
	if err := store.pool.QueryRow(t.Context(), "SELECT migration_sha256 FROM database_upgrades WHERE from_version=51 AND to_version=52").Scan(&checksum); err != nil {
		t.Fatal(err)
	}
	if checksum != released52 {
		t.Fatalf("51 → 52 migration SHA-256 = %s, want %s from 0.6.0", checksum, released52)
	}
	const released53 = "77ea56623401dd72136e37cf53d0ad3cb3ffa8a7d9ba243c97d4213377f225c2"
	if err := store.pool.QueryRow(t.Context(), "SELECT migration_sha256 FROM database_upgrades WHERE from_version=52 AND to_version=53").Scan(&checksum); err != nil {
		t.Fatal(err)
	}
	if checksum != released53 {
		t.Fatalf("52 → 53 migration SHA-256 = %s, want %s from 0.7.0", checksum, released53)
	}
	const released58 = "a43c8e480e08ab6eef21f116b0003a69aad6d6e9425b5dbad7961cff4ba772e0"
	if err := store.pool.QueryRow(t.Context(), "SELECT migration_sha256 FROM database_upgrades WHERE from_version=57 AND to_version=58").Scan(&checksum); err != nil {
		t.Fatal(err)
	}
	if checksum != released58 {
		t.Fatalf("57 → 58 migration SHA-256 = %s, want %s from 0.12.0", checksum, released58)
	}
	const released59 = "adfbfabaa0197da86bff00ded12b0a9b744c21bbdd54c19fd3dd21ebd8b2f9a6"
	if err := store.pool.QueryRow(t.Context(), "SELECT migration_sha256 FROM database_upgrades WHERE from_version=58 AND to_version=59").Scan(&checksum); err != nil {
		t.Fatal(err)
	}
	if checksum != released59 {
		t.Fatalf("58 → 59 migration SHA-256 = %s, want %s from 0.13.0", checksum, released59)
	}
	for source, want := range map[int]string{
		59: "d04bbd2d3d651c3d2299121c738ffee951f369d6122a569faec2e9bf519897af",
		60: "01cc8a58ace79fbee104f64b267cd334b209ed09bdbb9f979ea46af735a07edd",
		61: "b63fef8c25fe131888059e8039420d38e531344f518cfbf7bd9abe78ca63061e",
	} {
		if err := store.pool.QueryRow(t.Context(), "SELECT migration_sha256 FROM database_upgrades WHERE from_version=$1", source).Scan(&checksum); err != nil || checksum != want {
			t.Fatalf("frozen migration from %d: got %s, want %s: %v", source, checksum, want, err)
		}
	}
	if err := store.pool.QueryRow(t.Context(), "SELECT display_name FROM organizations WHERE id=system_organization_id()").Scan(&name); err != nil || name != "retained organization" {
		t.Fatal(name, err)
	}
	assertFreshSchema(t, store)
}

// Resume the public upgrade command from each frozen checkpoint separately.
// The failure and retry test above also exercises the complete chain from 26.
func TestSchema61BrowserInventoryUpgrade(t *testing.T) {
	ctx, dsn := t.Context(), schema53Database(t)
	db := recoveryConnection(t, dsn)
	for _, sql := range []string{upgrade54, upgrade55, upgrade56, upgrade57, upgrade58, upgrade59, upgrade60, upgrade61, recoveryData(61)} {
		if _, err := db.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec(ctx, `INSERT INTO oidc_clients(client_id,display_name,enabled,system,revision,registration,owner_organization_id,login_organization_id)
 VALUES(gen_random_uuid(),'Existing',true,false,1,'{"subjectKind":"member","redirect_uris":["https://client.example.test/cb"]}',system_organization_id(),system_organization_id())`); err != nil {
		t.Fatal(err)
	}
	if tag, err := db.Exec(ctx, `INSERT INTO member_emails(member_id,organization_id,address,revision,updated_by)
 SELECT id,organization_id,'existing@example.test',3,'installation-operator' FROM members LIMIT 1`); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("seed email", err)
	}
	const evidence = `SELECT jsonb_build_array(
		(SELECT jsonb_agg(to_jsonb(e) ORDER BY e.member_id) FROM member_emails e),
		(SELECT jsonb_agg(to_jsonb(s)-'browser_signed_out_members' ORDER BY s.id) FROM authentication_sessions s),
		(SELECT jsonb_agg(to_jsonb(r) ORDER BY r.id) FROM authentication_requests r),
		(SELECT jsonb_agg(to_jsonb(g) ORDER BY g.id) FROM oidc_grants g)
	)::text`
	var before, after string
	if err := db.QueryRow(ctx, evidence).Scan(&before); err != nil {
		t.Fatal(err)
	}
	closeUpgradeFixture(t, db)
	if _, err := UpgradeDatabase(ctx, dsn, syntheticBackup); err != nil {
		t.Fatal(err)
	}
	db = recoveryConnection(t, dsn)
	var empty bool
	if err := db.QueryRow(ctx, "SELECT NOT EXISTS (SELECT 1 FROM browser_sign_ins)").Scan(&empty); err != nil || !empty {
		t.Fatal("upgrade inferred browser access", err)
	}
	if err := db.QueryRow(ctx, `SELECT count(*)>0 AND bool_and(email_sharing='disabled' AND isempty(email_approvals))
 FROM oidc_application_enablements`).Scan(&empty); err != nil || !empty {
		t.Fatal("existing enrollments must start with email sharing disabled", err)
	}
	if err := db.QueryRow(ctx, `SELECT NOT EXISTS (SELECT FROM continuing_grants)
 AND NOT EXISTS (SELECT FROM continuing_policies)
 AND NOT EXISTS (SELECT FROM service_tokens WHERE continuing_policy_id IS NOT NULL)`).Scan(&empty); err != nil || !empty {
		t.Fatal("upgrade inferred continuing delegation", err)
	}
	if err := db.QueryRow(ctx, evidence).Scan(&after); err != nil || before != after {
		t.Fatal("upgrade changed email, sessions, pending sign-ins or grants", err)
	}
}

func TestSchema62DirectoryUpgrade(t *testing.T) {
	ctx, dsn := t.Context(), schema53Database(t)
	db := recoveryConnection(t, dsn)
	prepared, err := syntheticBackup(ctx, "", 53)
	if err != nil {
		t.Fatal(err)
	}
	if err := pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
		return applyDatabaseMigrations(ctx, tx, 53, 62, prepared)
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, recoveryData(62)); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO administrators(organization_id,member_id) SELECT organization_id,id FROM members;
		INSERT INTO member_groups(id,organization_id,display_name) VALUES(gen_random_uuid(),system_organization_id(),'Team');
		INSERT INTO member_group_memberships(organization_id,group_id,member_id)
		SELECT g.organization_id,g.id,m.id FROM member_groups g JOIN members m ON m.organization_id=g.organization_id;`); err != nil {
		t.Fatal(err)
	}
	const evidence = `SELECT jsonb_build_array(
		(SELECT jsonb_agg(to_jsonb(m) ORDER BY id) FROM members m),
		(SELECT jsonb_agg(to_jsonb(b)-'last_departure_revision' ORDER BY id) FROM member_auth_factor_bindings b),
		(SELECT jsonb_agg(to_jsonb(a) ORDER BY member_id) FROM administrators a),
		(SELECT jsonb_agg(to_jsonb(g) ORDER BY member_id) FROM member_group_memberships g),
		(SELECT jsonb_agg(to_jsonb(s) ORDER BY id) FROM authentication_sessions s),
		(SELECT jsonb_agg(to_jsonb(g) ORDER BY id) FROM oidc_grants g),
		(SELECT jsonb_agg(to_jsonb(t) ORDER BY id) FROM oidc_access_tokens t)
	)::text`
	var before, after string
	if err := db.QueryRow(ctx, evidence).Scan(&before); err != nil {
		t.Fatal(err)
	}
	closeUpgradeFixture(t, db)
	plan, err := InspectDatabase(ctx, dsn)
	if err != nil || plan.CurrentVersion != 62 || plan.TargetVersion != SchemaVersion || !plan.UpgradeRequired {
		t.Fatal("released 62 requires migration", plan, err)
	}
	if result, err := UpgradeDatabase(ctx, dsn, syntheticBackup); err != nil || !result.Upgraded || result.CurrentVersion != SchemaVersion {
		t.Fatal(result, err)
	}
	if result, err := UpgradeDatabase(ctx, dsn, nil); err != nil || result.Upgraded {
		t.Fatal("retry", result, err)
	}
	s, err := Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	if err := s.pool.QueryRow(ctx, evidence).Scan(&after); err != nil || before != after {
		t.Fatal("changed identities, assignments or access", err)
	}
	assertFreshSchema(t, s)
	org, err := s.CreateOrganization(ctx, OperatorPrincipal(), "Migrated directory")
	if err != nil {
		t.Fatal(err)
	}
	actor, factor := administratorMember(t, s, org.ID, 88)
	principal := administratorActor(t, s, actor, factor).Principal()
	_, management := testdb.RuntimeRoles(t, dsn, s.pool)
	if management != "" {
		s, err = Open(ctx, management)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(s.Close)
	}
	if _, err := NewManagementService(s, nil, nil, time.Hour).DirectorySync(ctx, principal, org.ID, ""); err != nil {
		t.Fatal("directory review after migration", err)
	}
}

func TestSchema62RejectsDivergentBuild(t *testing.T) {
	for _, test := range []struct{ name, change string }{
		{"fresh", "ALTER TABLE member_departures RENAME TO previous_departures"},
		{"upgraded", "INSERT INTO database_upgrades(from_version,to_version,migration_sha256,backup_id,backup_sha256) VALUES(61,62,repeat('0',64),'fixture',repeat('1',64))"},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx, dsn := t.Context(), schema53Database(t)
			db := recoveryConnection(t, dsn)
			for _, step := range []string{upgrade54, upgrade55, upgrade56, upgrade57, upgrade58, upgrade59, upgrade60, upgrade61, upgrade62, test.change} {
				if _, err := db.Exec(ctx, step); err != nil {
					t.Fatal(err)
				}
			}
			closeUpgradeFixture(t, db)
			if _, err := InspectDatabase(ctx, dsn); err == nil || !strings.Contains(err.Error(), "schema 62 differs") {
				t.Fatal("accepted divergent schema", err)
			}
			if _, err := UpgradeDatabase(ctx, dsn, nil); err == nil || !strings.Contains(err.Error(), "schema 62 differs") {
				t.Fatal("unexpected upgrade decision", err)
			}
		})
	}
}

func TestFrozenIDCutover(t *testing.T) {
	for version := 27; version <= 52; version++ {
		t.Run(fmt.Sprint(version), func(t *testing.T) {
			ctx, dsn := t.Context(), baselineDatabase(t)
			source := recoveryConnection(t, dsn)
			prepared, err := syntheticBackup(ctx, "", 26)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := source.Exec(ctx, "INSERT INTO members(id,organization_id,display_name) VALUES ('mbr_00jsckx0jw4bb31md670kvqht67','org_system','Frozen fixture')"); err != nil {
				t.Fatal(err)
			}
			if err := pgx.BeginFunc(ctx, source, func(tx pgx.Tx) error {
				return applyDatabaseMigrations(ctx, tx, 26, version, prepared)
			}); err != nil {
				t.Fatal(err)
			}
			database := source.Config().Database
			closeUpgradeFixture(t, source)
			if version < 52 {
				result, err := UpgradeDatabase(ctx, dsn, syntheticBackup)
				if err != nil || !result.Upgraded || result.CurrentVersion != 52 {
					t.Fatalf("checkpoint: %+v %v", result, err)
				}
			}
			in := IDManifestInstallation{Issuer: "https://issuer.example.test", ProtocolKey: make([]byte, 32)}
			plan, _, err := PlanIDReassignment(ctx, dsn, in, "create", nil)
			if err != nil {
				t.Fatal(err)
			}
			waitForFixtureDisconnect(t, database, nil)
			result, err := UpgradeDatabase(ctx, dsn, cutoverBackup(in, plan))
			if err != nil || !result.Upgraded || result.CurrentVersion != SchemaVersion {
				t.Fatalf("cutover: %+v %v", result, err)
			}
			store, err := Open(ctx, dsn)
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			var count int
			if err := store.pool.QueryRow(ctx, "SELECT count(*) FROM members WHERE organization_id=system_organization_id() AND display_name='Frozen fixture' AND uuid_extract_version(id)=4").Scan(&count); err != nil || count != 1 {
				t.Fatalf("migrated members: %d %v", count, err)
			}
			assertFreshSchema(t, store)
		})
	}
}

func TestSchema53OrganizationDisplayName(t *testing.T) {
	ctx, dsn := t.Context(), schema53Database(t)
	source := recoveryConnection(t, dsn)
	const key = "00000000-0000-4000-8000-000000000125"
	const factor = "00000000-0000-4000-8000-000000000126"
	// Reproduce the released hash independently of the current request type.
	digest := sha256.Sum256([]byte(fmt.Sprintf(`["MemberID enrollment v2",%q,"Original",%q]`, key, factor)))
	var receipt EnrollmentReceipt
	err := source.QueryRow(ctx, `WITH tenant AS (
        INSERT INTO organizations(id,name) VALUES(gen_random_uuid(),'Later') RETURNING id
    ), person AS (
        INSERT INTO members(id,organization_id,display_name) SELECT gen_random_uuid(),id,'Member' FROM tenant RETURNING id,organization_id
    ), phone AS (
        INSERT INTO authentication_factors(id,type,subject) VALUES($1,'phone','+12025550123') RETURNING id
    ), binding AS (
        INSERT INTO member_auth_factor_bindings(id,member_id,organization_id,authentication_factor_id,factor_type)
        SELECT gen_random_uuid(),person.id,person.organization_id,phone.id,'phone' FROM person,phone RETURNING *
    )
    INSERT INTO organization_enrollments(organization_id,member_id,binding_id,authentication_factor_id,request_hash,created_at,idempotency_key,request_hash_version)
    SELECT organization_id,member_id,id,authentication_factor_id,$2,clock_timestamp(),$3,2 FROM binding
    RETURNING organization_id,member_id,binding_id,authentication_factor_id,created_at`, factor, digest[:], key).
		Scan(&receipt.OrganizationID, &receipt.MemberID, &receipt.BindingID, &receipt.FactorID, &receipt.CreatedAt)
	if err != nil {
		t.Fatal(err)
	}
	receipt.CreatedAt = receipt.CreatedAt.UTC()
	if _, err := source.Exec(ctx, `INSERT INTO organization_login_slugs(slug,organization_id) VALUES('example-team',$1)`, receipt.OrganizationID); err != nil {
		t.Fatal(err)
	}
	if _, err := source.Exec(ctx, `INSERT INTO management_events(actor,organization_id,action,changes,previous)
        VALUES('installation-operator',$1,'organization.update','{"name":"Later"}','{"name":"Original"}')`, receipt.OrganizationID); err != nil {
		t.Fatal(err)
	}
	closeUpgradeFixture(t, source)
	if _, err := UpgradeDatabase(ctx, dsn, syntheticBackup); err != nil {
		t.Fatal(err)
	}
	store, err := Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	input := OrganizationEnrollment{IdempotencyKey: key, DisplayName: "Original", FactorID: factor}
	if got, err := store.EnrollOrganization(ctx, OperatorPrincipal(), input); err != nil || got != receipt {
		t.Fatalf("replay: %+v %v", got, err)
	}
	input.DisplayName = "Later"
	if _, err := store.EnrollOrganization(ctx, OperatorPrincipal(), input); !errors.Is(err, ErrConflict) {
		t.Fatal("changed enrollment accepted", err)
	}
	var preserved bool
	err = store.pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM organizations)=2 AND EXISTS (
        SELECT FROM organizations o JOIN organization_login_slugs l ON l.organization_id=o.id
        JOIN management_events e ON e.organization_uuid=o.id
        WHERE o.id=$1 AND o.display_name='Later' AND l.slug='example-team'
        AND e.changes='{"name":"Later"}' AND e.previous='{"name":"Original"}')`, receipt.OrganizationID).Scan(&preserved)
	if err != nil || !preserved {
		t.Fatal("upgrade or replay changed the organization or historical evidence", err)
	}
}

func TestSchema53UpgradePreservesSignInsUntilBlock(t *testing.T) {
	ctx, dsn := t.Context(), schema53Database(t)
	source := recoveryConnection(t, dsn)
	if _, err := source.Exec(ctx, recoveryData(53)); err != nil {
		t.Fatal(err)
	}
	var org, member, session string
	if err := source.QueryRow(ctx, "SELECT m.organization_id,m.id,s.id FROM members m CROSS JOIN authentication_sessions s").Scan(&org, &member, &session); err != nil {
		t.Fatal(err)
	}
	closeUpgradeFixture(t, source)
	if _, err := UpgradeDatabase(ctx, dsn, syntheticBackup); err != nil {
		t.Fatal(err)
	}
	store, err := Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := CheckMemberSignIn(ctx, store.pool, member, session); err != nil {
		t.Fatal("upgrade invalidated existing sign-in", err)
	}
	for _, blocked := range []bool{true, false} {
		if _, err := store.SetManualBlock(ctx, OperatorPrincipal(), org, member, blocked); err != nil {
			t.Fatal(err)
		}
	}
	if err := CheckMemberSignIn(ctx, store.pool, member, session); !errors.Is(err, ErrIneligible) {
		t.Fatal("pre-upgrade sign-in was reusable after unblock", err)
	}
}

func TestSchema53UpgradePreservesApplicationGrants(t *testing.T) {
	testUpgradeApplicationGrants(t, 53)
}

func TestSchema57UpgradePreservesApplicationGrants(t *testing.T) {
	testUpgradeApplicationGrants(t, 57)
}

func TestSchema59UpgradePreservesApplicationGrants(t *testing.T) {
	testUpgradeApplicationGrants(t, 59)
}

func testUpgradeApplicationGrants(t *testing.T, version int) {
	t.Helper()
	ctx, dsn := t.Context(), schema53Database(t)
	source := recoveryConnection(t, dsn)
	var id, org, client string
	if err := source.QueryRow(ctx, `WITH tenant AS (
		INSERT INTO organizations(id,name) VALUES(gen_random_uuid(),'Consumer') RETURNING id
	), app AS (
		INSERT INTO oidc_clients(client_id,display_name,enabled,system,revision,registration,owner_organization_id,login_organization_id)
		SELECT gen_random_uuid(),'Worker',true,false,1,jsonb_build_object('subjectKind','member','clientCredentials',true,
			'secret_sha256',repeat('a',64),'redirect_uris',jsonb_build_array('https://app.example.test/callback')),id,id FROM tenant
		RETURNING client_id,owner_organization_id
	)
	INSERT INTO management_application_identities(id,organization_id,client_id,assigned,directory_provisioning,revision)
	SELECT gen_random_uuid(),owner_organization_id,client_id,true,true,7 FROM app
	RETURNING id::text,organization_id::text,client_id::text`).Scan(&id, &org, &client); err != nil {
		t.Fatal(err)
	}
	var token string
	if err := source.QueryRow(ctx, `INSERT INTO management_application_tokens(id,identity_id,identity_revision,expires_at)
		VALUES(gen_random_uuid(),$1,7,now()+interval '10 minutes') RETURNING id::text`, id).Scan(&token); err != nil {
		t.Fatal(err)
	}
	var visible string
	if version >= 57 {
		if _, err := source.Exec(ctx, upgrade54+"\n"+upgrade55+"\n"+upgrade56+"\n"+upgrade57); err != nil {
			t.Fatal(err)
		}
		if version == 59 {
			if _, err := source.Exec(ctx, upgrade58+"\n"+upgrade59); err != nil {
				t.Fatal(err)
			}
			if _, err := source.Exec(ctx, "UPDATE management_application_identities SET member_lookup_grant=gen_random_uuid(),member_enumeration_grant=gen_random_uuid() WHERE id=$1", id); err != nil {
				t.Fatal(err)
			}
			// A schema 59 token carries the exact directory generations at issuance.
			if _, err := source.Exec(ctx, `UPDATE management_application_tokens t SET
 member_lookup_grant=i.member_lookup_grant,member_enumeration_grant=i.member_enumeration_grant
 FROM management_application_identities i WHERE t.id=$1 AND t.identity_id=i.id`, token); err != nil {
				t.Fatal(err)
			}
		} else if _, err := source.Exec(ctx, "UPDATE management_application_identities SET member_directory_read=true WHERE id=$1", id); err != nil {
			t.Fatal(err)
		}
		if err := source.QueryRow(ctx, `WITH g AS (
 INSERT INTO member_groups (id,organization_id,display_name) VALUES(gen_random_uuid(),$1,'Selected') RETURNING id
 ), v AS (
 INSERT INTO oidc_group_visibility VALUES($1,$2,2) RETURNING organization_id,client_id
 ) INSERT INTO oidc_visible_groups SELECT organization_id,client_id,g.id FROM v,g RETURNING group_id::text`, org, client).Scan(&visible); err != nil {
			t.Fatal(err)
		}
	}
	backup := recoveryTool(t, source, nil, "pg_dump", "--format=custom", "--no-owner", "--no-acl")
	closeUpgradeFixture(t, source)
	result, err := UpgradeDatabase(ctx, dsn, syntheticBackup)
	if err != nil || !result.Upgraded || result.CurrentVersion != SchemaVersion {
		t.Fatal(result, err)
	}
	store, err := Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	grant, err := store.AssignedApplicationIdentity(ctx, client, org)
	if err != nil || grant.ID != id || !grant.Assigned || !grant.DirectoryProvisioning || grant.MemberDirectoryRead != (version >= 57) || grant.EnrollmentRead || grant.GroupDirectoryRead {
		t.Fatalf("unexpected grants after upgrade: %+v %v", grant, err)
	}
	if _, err := ResolveServiceSubject(ctx, store.pool, ServicePath{OrganizationID: org, ClientID: client, Use: "application"}); !errors.Is(err, ErrNotFound) {
		t.Fatal("management assignment enabled service access", err)
	}
	var noBindings bool
	if err := store.pool.QueryRow(ctx, "SELECT NOT EXISTS(SELECT FROM service_trust_bindings)").Scan(&noBindings); err != nil || !noBindings {
		t.Fatal("upgrade inferred a Trust Binding", err)
	}
	if keyed, err := store.UsesServiceKeys(ctx, client); err != nil || keyed {
		t.Fatal("upgrade changed client authentication", err)
	}
	app, err := store.OIDCClient(ctx, client)
	if err != nil || app.Retired || !app.Enabled || app.Client.ID != client || len(app.Client.RedirectURIs) != 1 || app.Client.RedirectURIs[0] != "https://app.example.test/callback" {
		t.Fatal("registration or callback changed", err)
	}
	principal, target, err := store.VerifyApplicationToken(ctx, id, token, client)
	if err != nil || target != org || !principal.management() {
		t.Fatal("existing administrator token lost its assignment", err)
	}
	service := NewManagementService(store, nil, nil, 0)
	_, err = service.SearchDirectoryMembers(ctx, principal, org, "", "", 10)
	if (version == 53 && !errors.Is(err, ErrForbidden)) || (version >= 57 && err != nil) {
		t.Fatal("upgrade changed Member directory access", err)
	}
	if _, err := service.SearchEnrolledOrganizations(ctx, principal, "", "", 10); !errors.Is(err, ErrForbidden) {
		t.Fatal("upgrade implicitly granted enrollment access", err)
	}
	if _, err := service.SearchDirectoryGroups(ctx, principal, org, "", "", 10); !errors.Is(err, ErrForbidden) {
		t.Fatal("upgrade implicitly granted group directory access", err)
	}
	if version >= 57 {
		v, err := service.OIDCGroupVisibility(ctx, principal, org, client, nil)
		if err != nil || len(v.Groups) != 1 || v.Groups[0].ID != visible || v.Revision != 2 || v.GroupDirectoryRead {
			t.Fatal("upgrade changed group visibility", v, err)
		}
	}
	assertFreshSchema(t, store)
	restored := recoveryConnection(t, testdb.Create(t))
	recoveryTool(t, restored, backup, "pg_restore", "--exit-on-error", "--no-owner", "--no-acl")
	var preserved bool
	if err := restored.QueryRow(ctx, `SELECT EXISTS(SELECT FROM management_application_identities i JOIN management_application_tokens t
 ON t.identity_id=i.id AND t.identity_revision=i.revision WHERE i.id=$1 AND t.id=$2 AND i.assigned AND i.directory_provisioning)
 AND (SELECT version FROM memberid_schema)=$3`, id, token, version).Scan(&preserved); err != nil || !preserved {
		t.Fatal("source application token recovery", err)
	}
}

func assertFreshSchema(t *testing.T, store *Store) {
	t.Helper()
	compareFreshSchema(t, store, false)
}

func compareFreshSchema(t *testing.T, store *Store, restored bool) {
	t.Helper()
	freshDSN := testdb.Create(t)
	if err := Initialize(t.Context(), freshDSN); err != nil {
		t.Fatal(err)
	}
	if restored {
		// pg_dump deparses CHECK expressions. Reparse both sides once so
		// harmless grouping of consecutive AND terms compares identically.
		original := recoveryConnection(t, freshDSN)
		backup := recoveryTool(t, original, nil, "pg_dump", "--format=custom", "--no-owner", "--no-acl")
		freshDSN = testdb.Create(t)
		copy := recoveryConnection(t, freshDSN)
		recoveryTool(t, copy, backup, "pg_restore", "--exit-on-error", "--no-owner", "--no-acl")
	}
	fresh, err := Open(t.Context(), freshDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer fresh.Close()
	for _, query := range []string{
		`SELECT table_name||'.'||column_name||':'||udt_name||':'||is_nullable||':'||coalesce(column_default,'') FROM information_schema.columns WHERE table_schema='public' ORDER BY table_name,column_name`,
		`SELECT conrelid::regclass::text||':'||conname||':'||pg_get_constraintdef(oid) FROM pg_constraint WHERE connamespace='public'::regnamespace ORDER BY conrelid::regclass::text,conname`,
		`SELECT indexname||':'||indexdef FROM pg_indexes WHERE schemaname='public' ORDER BY indexname`,
		`SELECT viewname||':'||definition FROM pg_views WHERE schemaname='public' ORDER BY viewname`,
		`SELECT pg_get_triggerdef(oid) FROM pg_trigger WHERE NOT tgisinternal ORDER BY tgrelid::regclass::text,tgname`,
	} {
		left, err := store.pool.Query(t.Context(), query)
		if err != nil {
			t.Fatal(err)
		}
		actual, err := pgx.CollectRows(left, pgx.RowTo[string])
		if err != nil {
			t.Fatal(err)
		}
		right, err := fresh.pool.Query(t.Context(), query)
		if err != nil {
			t.Fatal(err)
		}
		expected, err := pgx.CollectRows(right, pgx.RowTo[string])
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(actual, expected) {
			for i := 0; i < min(len(actual), len(expected)); i++ {
				if actual[i] != expected[i] {
					t.Fatalf("schema difference at %d: upgraded %q, fresh %q", i, actual[i], expected[i])
				}
			}
			t.Fatalf("schema entry counts differ: upgraded %d, fresh %d", len(actual), len(expected))
		}
	}
}

func TestSchema30UpgradePreservesOIDCRegistrations(t *testing.T) {
	useSourceFormat(t)
	ctx := t.Context()
	dsn := baselineDatabase(t)
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(context.Background())
	for _, sql := range []string{upgrade27, upgrade28, upgrade29, upgrade30} {
		if _, err := conn.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	org, err := NewID(OrganizationKind)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, "INSERT INTO organizations(id,name) VALUES ($1,'Synthetic tenant')", org); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, "INSERT INTO organization_login_slugs(slug, organization_id) VALUES ('existing-team', $1)", org); err != nil {
		t.Fatal(err)
	}
	restricted := OIDCClient{ID: "app_00jsckx0jw4bb31md670kvqht64", SubjectKind: "member", OrganizationID: org, Refresh: true,
		SecretSHA256: strings.Repeat("a", 64), RedirectURIs: []string{"https://app.example.test/callback"}}
	protected := restricted
	protected.ID, protected.OrganizationID = "app_00jsckx0jw4bb31md670kvqht65", ""
	unrestricted := protected
	unrestricted.ID = "app_00jsckx0jw4bb31md670kvqht66"
	for _, client := range []OIDCClient{restricted, protected, unrestricted} {
		if _, err := conn.Exec(ctx, "INSERT INTO oidc_clients(client_id,display_name,enabled,system,revision,registration) VALUES($1,$1,true,$2,7,$3)",
			client.ID, client.ID == protected.ID, client); err != nil {
			t.Fatal(err)
		}
	}
	conn.Close(ctx)
	plan, err := PlanApplicationIDs(ctx, dsn, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := UpgradeDatabase(ctx, dsn, func(ctx context.Context, snapshot string, version int) (UpgradePreparation, error) {
		prep, err := syntheticBackup(ctx, snapshot, version)
		prep.ApplicationIDs = plan
		return prep, err
	}); err != nil {
		t.Fatal(err)
	}
	store, err := openSource52(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if id, err := store.LoginOrganizationIDBySlug(ctx, "existing-team"); err != nil || id != org {
		t.Fatal("existing organization login name changed on upgrade", err)
	}
	for _, client := range []OIDCClient{restricted, protected, unrestricted} {
		oldID := client.ID
		for _, row := range plan {
			if row.OldID == oldID {
				client.ID = row.NewID
			}
		}
		expectedRevision := int64(7)
		if oldID == restricted.ID || oldID == unrestricted.ID {
			client.OrganizationID = store.SystemOrganizationID()
			expectedRevision++
		}
		got, err := store.OIDCClient(ctx, client.ID)
		if err != nil || got.OwnerOrganizationID != store.SystemOrganizationID() || got.Enabled != (oldID != restricted.ID) || got.Published != (oldID == unrestricted.ID) || got.DisplayName != oldID ||
			got.System != (oldID == protected.ID) || got.Revision != expectedRevision || !reflect.DeepEqual(got.Client, client) {
			t.Fatalf("upgrade did not preserve %s registration and assign platform ownership: %v", client.ID, err)
		}
	}
}

func TestSchema43UpgradePreservesApplicationTokenValidity(t *testing.T) {
	useSourceFormat(t)
	ctx := t.Context()
	dsn := baselineDatabase(t)
	source := recoveryConnection(t, dsn)
	prepared, err := syntheticBackup(ctx, "", 26)
	if err != nil {
		t.Fatal(err)
	}
	if err := pgx.BeginFunc(ctx, source, func(tx pgx.Tx) error {
		return applyDatabaseMigrations(ctx, tx, 26, 43, prepared)
	}); err != nil {
		t.Fatal(err)
	}
	clientID, err := NewID(ApplicationKind)
	if err != nil {
		t.Fatal(err)
	}
	identityID, err := NewID(ApplicationIdentityKind)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := source.Exec(ctx, `INSERT INTO oidc_clients(client_id,display_name,enabled,system,revision,registration,owner_organization_id)
 VALUES($1,'Upgrade worker',true,false,2,jsonb_build_object('client_id',$1::text,'clientCredentials',true,'subjectKind','member','organizationId',system_organization_id()),system_organization_id())`, clientID); err != nil {
		t.Fatal(err)
	}
	if _, err := source.Exec(ctx, `INSERT INTO management_application_identities(id,organization_id,client_id,assigned,revision)
 VALUES($1,system_organization_id(),$2,true,2)`, identityID, clientID); err != nil {
		t.Fatal(err)
	}
	issue := func(clientRevision, identityRevision int) string {
		t.Helper()
		var id string
		if err := source.QueryRow(ctx, `INSERT INTO management_application_tokens(id,identity_id,identity_revision,client_revision,expires_at)
 VALUES(gen_random_uuid(),$1,$2,$3,now()+interval '10 minutes') RETURNING id`, identityID, identityRevision, clientRevision).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	current, staleClient, staleRole := issue(2, 2), issue(1, 2), issue(2, 1)
	closeUpgradeFixture(t, source)
	if _, err := UpgradeDatabase(ctx, dsn, syntheticBackup); err != nil {
		t.Fatal(err)
	}
	store, err := openSource52(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	// The schema 52 checkpoint supports the original administrator role.
	// Check that role directly without consulting later directory grants.
	actor := func(token string) (ManagementActor, error) {
		return applicationTokenPrincipal(identityID, token, clientID).currentManagementActor(ctx, store.pool)
	}
	if admin, err := actor(current); err != nil || admin.OrganizationID != store.SystemOrganizationID() || !admin.Platform {
		t.Fatal("previously valid token rejected after upgrade", err)
	}
	var granted bool
	if err := store.pool.QueryRow(ctx, "SELECT directory_provisioning FROM management_application_identities WHERE id=resource_uuid($1,'aid')", identityID).Scan(&granted); err != nil || granted {
		t.Fatal("upgrade granted directory provisioning", err)
	}
	for _, token := range []string{staleClient, staleRole} {
		if _, err := actor(token); !errors.Is(err, ErrManagementSession) {
			t.Fatal("expected previously invalid token to stay invalid after upgrade", err)
		}
	}
}

func TestDatabaseUpgradeMaintenanceAndConcurrentAttempts(t *testing.T) {
	dsn := baselineDatabase(t)
	legacy, err := pgx.Connect(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := UpgradeDatabase(t.Context(), dsn, syntheticBackup); !errors.Is(err, ErrDatabaseBusy) {
		t.Fatal("legacy client did not block upgrade", err)
	}
	database := legacy.Config().Database
	if err := legacy.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	waitForFixtureDisconnect(t, database, nil)
	entered, release := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		_, err := UpgradeDatabase(t.Context(), dsn, func(ctx context.Context, _ string, _ int) (UpgradePreparation, error) {
			close(entered)
			<-release
			return syntheticBackup(ctx, "", 26)
		})
		done <- err
	}()
	select {
	case <-entered:
	case err := <-done:
		t.Fatal("upgrade ended before backup", err)
	}
	defer func() {
		close(release)
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	if _, err := UpgradeDatabase(t.Context(), dsn, syntheticBackup); !errors.Is(err, ErrDatabaseBusy) {
		t.Error("concurrent upgrade admitted", err)
	}
	if s, err := Open(t.Context(), dsn); !errors.Is(err, ErrDatabaseBusy) {
		if s != nil {
			s.Close()
		}
		t.Error("server opened during maintenance", err)
	}
	// Both rejected clients have closed their sockets. Wait until PostgreSQL
	// sees only the paused upgrade before it checks for other clients again.
	waitForFixtureClients(t, database, nil, 1)
}

func TestDatabaseUpgradeUnsupportedAndCancellation(t *testing.T) {
	for _, version := range []int{25, SchemaVersion + 1} {
		dsn := testdb.Create(t)
		c, err := pgx.Connect(t.Context(), dsn)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = c.Exec(t.Context(), "CREATE TABLE memberid_schema(version integer)"); err != nil {
			t.Fatal(err)
		}
		if _, err = c.Exec(t.Context(), "INSERT INTO memberid_schema VALUES($1)", version); err != nil {
			t.Fatal(err)
		}
		c.Close(context.Background())
		if _, err := UpgradeDatabase(t.Context(), dsn, func(context.Context, string, int) (UpgradePreparation, error) {
			t.Error("unsupported version backed up")
			return UpgradePreparation{}, nil
		}); !errors.Is(err, ErrUpgradeUnsupported) {
			t.Fatal(err)
		}
		plan, err := InspectDatabase(t.Context(), dsn)
		if err != nil || plan.Supported || plan.CurrentVersion != version {
			t.Fatal(plan, err)
		}
	}
	dsn := baselineDatabase(t)
	ctx, cancel := context.WithCancel(t.Context())
	if _, err := UpgradeDatabase(ctx, dsn, func(context.Context, string, int) (UpgradePreparation, error) {
		cancel()
		return syntheticBackup(ctx, "", 26)
	}); err == nil {
		t.Fatal("canceled upgrade succeeded")
	}
	assertBaseline(t, dsn)
}

func TestSchema27UpgradeRetainsAdmittedFeishuBindings(t *testing.T) {
	useSourceFormat(t)
	dsn := baselineDatabase(t)
	c, err := pgx.Connect(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Exec(t.Context(), upgrade27); err != nil {
		t.Fatal(err)
	}
	org, _ := NewID(OrganizationKind)
	member, _ := NewID(MemberKind)
	factor, _ := NewID(FactorKind)
	if _, err := c.Exec(t.Context(), "INSERT INTO organizations(id,name) VALUES($1,'Synthetic tenant')", org); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Exec(t.Context(), "INSERT INTO members(id,organization_id,display_name,manual_block) VALUES($1,$2,'Retained Member',true)", member, org); err != nil {
		t.Fatal(err)
	}
	key := make([]byte, 32)
	cipher, err := providerCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	original, _ := json.Marshal([]string{"MemberID Feishu credential v1", org, "synthetic-feishu", "synthetic-tenant", "cli_synthetic", "1"})
	sealed := cipher.Seal(nil, nil, []byte("synthetic credential"), original)
	if _, err := c.Exec(t.Context(), "INSERT INTO feishu_applications(organization_id,namespace,display_name,enabled,tenant_key,client_id,revision,secret_ciphertext) VALUES($1,'synthetic-feishu','Synthetic Feishu',true,'synthetic-tenant','cli_synthetic',1,$2)", org, sealed); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Exec(t.Context(), "INSERT INTO authentication_factors(id,type,namespace,subject) VALUES($1,'feishu','synthetic-feishu','ou_synthetic')", factor); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Exec(t.Context(), "INSERT INTO member_auth_factor_bindings(member_id,organization_id,authentication_factor_id,factor_type,provider_namespace) VALUES($1,$2,$3,'feishu','synthetic-feishu')", member, org, factor); err != nil {
		t.Fatal(err)
	}
	var binding string
	if err := c.QueryRow(t.Context(), "SELECT id::text FROM member_auth_factor_bindings WHERE authentication_factor_id=$1", factor).Scan(&binding); err != nil {
		t.Fatal(err)
	}
	c.Close(context.Background())
	result, err := UpgradeDatabase(t.Context(), dsn, func(ctx context.Context, snapshot string, version int) (UpgradePreparation, error) {
		if version != 27 || snapshot == "" {
			t.Fatal("incorrect backup source", version)
		}
		prep, err := syntheticBackup(ctx, snapshot, version)
		prep.ProviderKey = key
		return prep, err
	})
	if err != nil || result.CurrentVersion != 52 || !result.Upgraded {
		t.Fatal(result, err)
	}
	store, err := openSource52(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	var providerID string
	if err := store.pool.QueryRow(t.Context(), "SELECT f.provider_id::text FROM authentication_factors f JOIN member_auth_factor_bindings b ON b.authentication_factor_id=f.id JOIN members m ON m.id=b.member_id WHERE b.id=$1 AND m.id=resource_uuid($2,'mbr') AND m.manual_block AND f.id=resource_uuid($3,'af') AND f.subject='ou_synthetic' AND NOT b.source_deleted", binding, member, factor).Scan(&providerID); err != nil {
		t.Fatal(err)
	}
	apps := &FeishuApplications{store: store, cipher: cipher}
	app, err := apps.lookup(t.Context(), store.pool, org, providerID)
	if err != nil || app.AutoCreateMembers || app.DisplayName != "Synthetic Feishu" {
		t.Fatal("missing provider after upgrade", err)
	}
	if secret, err := apps.secret(app); err != nil || secret != "synthetic credential" {
		t.Fatal("upgraded credential failed", err)
	}
	var count int
	if err := store.pool.QueryRow(t.Context(), "SELECT count(*) FROM feishu_memberships WHERE NOT departed AND checked_at IS NULL").Scan(&count); err != nil || count != 1 {
		t.Fatal("upgrade invented directory evidence", count, err)
	}
	if binding[14] != '4' {
		t.Fatal("fixture must exercise a historical UUIDv4 binding")
	}
	if err := store.RevokeBinding(t.Context(), OperatorPrincipal(), org, member, factor); err != nil {
		t.Fatal("cannot revoke the original binding after upgrade", err)
	}
}

func TestSchema45UpgradePreservesDingTalkSource(t *testing.T) {
	useSourceFormat(t)
	ctx := t.Context()
	dsn := baselineDatabase(t)
	source := recoveryConnection(t, dsn)
	prepared, err := syntheticBackup(ctx, "", 26)
	if err != nil {
		t.Fatal(err)
	}
	if err := pgx.BeginFunc(ctx, source, func(tx pgx.Tx) error { return applyDatabaseMigrations(ctx, tx, 26, 45, prepared) }); err != nil {
		t.Fatal(err)
	}
	var owner string
	if err := source.QueryRow(ctx, "SELECT system_organization_id()").Scan(&owner); err != nil {
		t.Fatal(err)
	}
	key := make([]byte, 32)
	cipher, err := providerCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	original, _ := json.Marshal([]string{"MemberID DingTalk credential v1", owner, "fixture", "example-corp", "example-client", "3"})
	sealed := cipher.Seal(nil, nil, []byte("example credential"), original)
	if _, err := source.Exec(ctx, "INSERT INTO dingtalk_applications(organization_id,namespace,corp_id,client_id,revision,secret_ciphertext,directory_revision,authorization_status) VALUES(system_organization_id(),'fixture','example-corp','example-client',3,$1,12,'revoked')", sealed); err != nil {
		t.Fatal(err)
	}
	if _, err := source.Exec(ctx, "INSERT INTO dingtalk_events(namespace,event_id,event_hash) VALUES('fixture','existing',decode(repeat('00',32),'hex'))"); err != nil {
		t.Fatal(err)
	}
	closeUpgradeFixture(t, source)
	if _, err := UpgradeDatabase(ctx, dsn, syntheticBackup); !errors.Is(err, ErrProviderConfiguration) {
		t.Fatal("upgrade without matching credentials", err)
	}
	prepared.ProviderKey = key
	if _, err := UpgradeDatabase(ctx, dsn, func(context.Context, string, int) (UpgradePreparation, error) { return prepared, nil }); err != nil {
		t.Fatal(err)
	}
	store, err := openSource52(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	var preserved bool
	if err := store.pool.QueryRow(ctx, `SELECT a.authorization_status='revoked' AND a.revision=3 AND a.directory_revision=12
 AND NOT a.auto_create_members AND a.last_revocation_revision=0 AND NOT EXISTS(SELECT 1 FROM dingtalk_provisioning_guards)
 FROM dingtalk_applications a JOIN dingtalk_events e USING(provider_id) WHERE uuid_extract_version(a.provider_id)=7 AND e.event_id='existing'`).Scan(&preserved); err != nil || !preserved {
		t.Fatal("upgrade changed source or receipt", err)
	}
}

// The intermediate schema 52 checkpoint still carries shared attributes
// in the registration JSON. Its enrollment table has no local disclosure.
const selectCheckpointSAML = "SELECT data,NULL::record[]" + samlSharedColumns + ",NULL::text[] FROM saml_service_providers s"

func checkpointSAMLProvider(t *testing.T, s *Store, org, entity string) SAMLServiceProvider {
	t.Helper()
	ctx := t.Context()
	_, err := s.pool.Exec(ctx, `INSERT INTO saml_service_providers(id,entity_id,organization_id,revision,data)
 VALUES(uuidv7(),$1,$2,1,'{"enabled":true,"acsUrl":"https://sp.example.test/acs","nameIdFormat":"persistent","allowUnsignedRequests":true}')`, entity, keyOf[Organization](org))
	if err != nil {
		t.Fatal(err)
	}
	sp, err := readSAMLProvider(s.pool.QueryRow(ctx, selectCheckpointSAML+" WHERE entity_id=$1", entity))
	if err != nil {
		t.Fatal(err)
	}
	return sp
}

func TestSchema50UpgradeRequiresSAMLUsername(t *testing.T) {
	useSourceFormat(t)
	ctx, dsn := t.Context(), baselineDatabase(t)
	source := recoveryConnection(t, dsn)
	prepared, err := syntheticBackup(ctx, "", 26)
	if err != nil {
		t.Fatal(err)
	}
	if err := pgx.BeginFunc(ctx, source, func(tx pgx.Tx) error {
		if err := applyDatabaseMigrations(ctx, tx, 26, 50, prepared); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO saml_service_providers(id,entity_id,organization_id,revision,login_revision,data)
			SELECT id,'urn:example:'||id,system_organization_id(),7,5,
				jsonb_build_object('id',id,'organizationId',system_organization_id(),'enabled',true,'preauthorized',true)
				|| CASE WHEN id='app_00jsckx0jw4bb31md670kvqht60' THEN jsonb_build_object('usernameTemplates',jsonb_build_object(system_organization_id(),'team-{username}')) ELSE '{}'::jsonb END
			FROM (VALUES ('app_00jsckx0jw4bb31md670kvqht60'),('app_00jsckx0jw4bb31md670kvqht61')) AS registrations(id)`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	consumer, _ := NewID(OrganizationKind)
	if _, err := source.Exec(ctx, `INSERT INTO organizations(id,name) VALUES($1,'Consumer')`, consumer); err != nil {
		t.Fatal(err)
	}
	const shared = "app_00jsckx0jw4bb31md670kvqht60"
	if _, err := source.Exec(ctx, `UPDATE saml_service_providers SET data=jsonb_set(
 data || '{"published":true,"enrollmentMode":"open"}',ARRAY['usernameTemplates',$2::text],'"partner-{username}"')
 WHERE id=$1`, shared, consumer); err != nil {
		t.Fatal(err)
	}
	closeUpgradeFixture(t, source)
	if _, err := UpgradeDatabase(ctx, dsn, syntheticBackup); err == nil || !strings.Contains(err.Error(), "SAML username template") {
		t.Fatal("expected rejection of template without enrollment", err)
	}
	source = recoveryConnection(t, dsn)
	if _, err := source.Exec(ctx, `INSERT INTO saml_application_enablements(service_provider_id,organization_id) VALUES($1,$2)`, shared, consumer); err != nil {
		t.Fatal(err)
	}
	closeUpgradeFixture(t, source)
	if _, err := UpgradeDatabase(ctx, dsn, syntheticBackup); err != nil {
		t.Fatal(err)
	}
	store, err := openSource52(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	for id, rule := range map[string]string{"app_00jsckx0jw4bb31md670kvqht60": "team-{username}", "app_00jsckx0jw4bb31md670kvqht61": ""} {
		sp, err := readSAMLProvider(store.pool.QueryRow(ctx, selectCheckpointSAML+" WHERE id=$1", ParseKey[SAMLServiceProvider](id)))
		if err != nil || sp.AllowMissingUsername || !sp.Enabled || !sp.Preauthorized || sp.LoginRevision != 5 || sp.Revision != 7 || sp.UsernameTemplates[store.SystemOrganizationID()] != rule {
			t.Fatal("unexpected upgraded username policy or registration", sp, err)
		}
		if (id == shared && sp.UsernameTemplates[consumer] != "partner-{username}") || (id != shared && len(sp.UsernameTemplates) != 0) {
			t.Fatal("consumer template isolation", sp.UsernameTemplates)
		}
	}
	var migrated bool
	if err := store.pool.QueryRow(ctx, `SELECT count(*)=2 AND NOT EXISTS(
 SELECT FROM saml_service_providers WHERE data ? 'usernameTemplates') FROM saml_username_templates`).Scan(&migrated); err != nil || !migrated {
		t.Fatal("expected only native template associations", err)
	}
}

func TestSchema48UpgradePreservesSAMLSharing(t *testing.T) {
	useSourceFormat(t)
	ctx, dsn := t.Context(), baselineDatabase(t)
	source := recoveryConnection(t, dsn)
	prepared, err := syntheticBackup(ctx, "", 26)
	if err != nil {
		t.Fatal(err)
	}
	consumer, err := NewID(OrganizationKind)
	if err != nil {
		t.Fatal(err)
	}
	member, err := NewID(MemberKind)
	if err != nil {
		t.Fatal(err)
	}
	var activation string
	if err := pgx.BeginFunc(ctx, source, func(tx pgx.Tx) error {
		if err := applyDatabaseMigrations(ctx, tx, 26, 48, prepared); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "INSERT INTO organizations(id,name) VALUES($1,'Consumer')", consumer); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "INSERT INTO members(id,organization_id,display_name) VALUES($1,$2,'Member')", member, consumer); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO saml_service_providers(id,entity_id,organization_id,revision,data)
			SELECT id,'urn:example:'||id,system_organization_id(),7,
			  jsonb_build_object('id',id,'organizationId',system_organization_id(),'enabled',true,'published',id='app_00jsckx0jw4bb31md670kvqht63')
			FROM (VALUES ('app_00jsckx0jw4bb31md670kvqht62'),('app_00jsckx0jw4bb31md670kvqht63')) AS registrations(id)`); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "INSERT INTO saml_name_ids(service_provider_id,member_id,value) VALUES('app_00jsckx0jw4bb31md670kvqht63',$1,'stable-subject')", member); err != nil {
			return err
		}
		return tx.QueryRow(ctx, "INSERT INTO saml_application_enablements(service_provider_id,organization_id) VALUES('app_00jsckx0jw4bb31md670kvqht63',$1) RETURNING activation_id::text", consumer).Scan(&activation)
	}); err != nil {
		t.Fatal(err)
	}
	closeUpgradeFixture(t, source)
	if _, err := UpgradeDatabase(ctx, dsn, syntheticBackup); err != nil {
		t.Fatal(err)
	}
	store, err := openSource52(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	for id, mode := range map[string]string{"app_00jsckx0jw4bb31md670kvqht62": SAMLOwnerOnly, "app_00jsckx0jw4bb31md670kvqht63": SAMLOpen} {
		sp, err := readSAMLProvider(store.pool.QueryRow(ctx, selectCheckpointSAML+" WHERE id=$1", ParseKey[SAMLServiceProvider](id)))
		if err != nil || sp.EnrollmentMode != mode || sp.LoginRevision != 7 || sp.Revision != 7 || len(sp.UsernameTemplates) != 0 || len(sp.ApprovedOrganizationIDs) != 0 {
			t.Fatal(sp, err)
		}
		if mode == SAMLOpen {
			if err := sp.CheckActivation(ctx, store.pool, consumer, activation); err != nil {
				t.Fatal(err)
			}
		} else if _, err := sp.OrganizationActivation(ctx, store.pool, consumer); !errors.Is(err, ErrIneligible) {
			t.Fatal(err)
		}
	}
	var value string
	if err := store.pool.QueryRow(ctx, "SELECT value FROM saml_name_ids WHERE service_provider_id=resource_uuid('app_00jsckx0jw4bb31md670kvqht63','app') AND member_id=resource_uuid($1,'mbr')", member).Scan(&value); err != nil || value != "stable-subject" {
		t.Fatal(value, err)
	}
}

func TestSchema47UpgradePreservesMemberLogin(t *testing.T) {
	useSourceFormat(t)
	ctx := t.Context()
	dsn := baselineDatabase(t)
	source := recoveryConnection(t, dsn)
	prepared, err := syntheticBackup(ctx, "", 26)
	if err != nil {
		t.Fatal(err)
	}
	password, hash, err := randomPassword()
	if err != nil {
		t.Fatal(err)
	}
	org, err := NewID(OrganizationKind)
	if err != nil {
		t.Fatal(err)
	}
	member, err := NewID(MemberKind)
	if err != nil {
		t.Fatal(err)
	}
	var binding, factor string
	if err := pgx.BeginFunc(ctx, source, func(tx pgx.Tx) error {
		if err := applyDatabaseMigrations(ctx, tx, 26, 47, prepared); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "INSERT INTO organizations(id,name) VALUES($1,'Existing organization')", org); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "INSERT INTO members(id,organization_id,display_name) VALUES($1,$2,'Existing Member')", member, org); err != nil {
			return err
		}
		factor, err = NewID(FactorKind)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "INSERT INTO authentication_factors(id,type,namespace,subject) VALUES($1,'password',$2,'existing')", factor, org); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "INSERT INTO password_credentials(authentication_factor_id,salt,digest,iterations) VALUES($1,$2,$3,$4)", factor, hash.salt, hash.digest, hash.iterations); err != nil {
			return err
		}
		return tx.QueryRow(ctx, "INSERT INTO member_auth_factor_bindings(member_id,organization_id,authentication_factor_id,factor_type) VALUES($1,$2,$3,'password') RETURNING id::text", member, org, factor).Scan(&binding)
	}); err != nil {
		t.Fatal(err)
	}
	closeUpgradeFixture(t, source)
	if _, err := UpgradeDatabase(ctx, dsn, syntheticBackup); err != nil {
		t.Fatal(err)
	}
	store, err := openSource52(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	var enabled bool
	if err := store.pool.QueryRow(ctx, "SELECT bool_or(allow_self_service_username) FROM organizations").Scan(&enabled); err != nil || enabled {
		t.Fatal("upgraded organizations opted in", err)
	}
	if err := store.VerifyPasswordAndApply(ctx, org, "existing", password, func(_ pgx.Tx, a MemberAdmission) error {
		if a.MemberID != member || a.OrganizationID != org || a.BindingID != binding || a.Factor.ID != factor {
			return errors.New("upgrade changed login identity")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestSchema51RequestReplay(t *testing.T) {
	useSourceFormat(t)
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
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := source.Exec(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	org, _ := NewID(OrganizationKind)
	member, _ := NewID(MemberKind)
	factor, _ := NewID(FactorKind)
	const key = "00000000-0000-4000-8000-000000000112"
	const binding = "00000000-0000-4000-8000-000000000113"
	const update = "00000000-0000-4000-8000-000000000114"
	exec("INSERT INTO organizations(id,name) VALUES($1,'Renamed')", org)
	exec("INSERT INTO members(id,organization_id,display_name) VALUES($1,$2,'Later')", member, org)
	exec("INSERT INTO authentication_factors(id,type,namespace,subject) VALUES($1,'phone','phone:e164','+12025550123')", factor)
	exec("INSERT INTO member_auth_factor_bindings(id,member_id,organization_id,authentication_factor_id,factor_type) VALUES($1,$2,$3,$4,'phone')", binding, member, org, factor)
	enrollHash := sha256.Sum256([]byte(fmt.Sprintf(`{"idempotencyKey":%q,"name":"First","bindingId":%q,"authenticationFactorId":%q}`, key, binding, factor)))
	exec(`INSERT INTO organization_enrollments(organization_id,member_id,binding_id,authentication_factor_id,request_hash,created_at,idempotency_key)
    VALUES($1,$2,$3,$4,$5,clock_timestamp(),$6)`, org, member, binding, factor, enrollHash[:], key)
	updateHash := sha256.Sum256([]byte(fmt.Sprintf(`{"organizationId":%q,"memberId":%q,"change":{"displayName":"Former","manualBlocked":null}}`, org, member)))
	snapshot := fmt.Sprintf(`{"id":%q,"organizationId":%q,"memberId":%q,"member":{"id":%q,"organizationId":%q,"displayName":"Former"}}`, update, org, member, member, org)
	exec(`INSERT INTO member_updates(id,organization_id,member_id,request_hash,response,created_at)
    VALUES($1,$2,$3,$4,$5,clock_timestamp())`, update, org, member, updateHash[:], snapshot)
	closeUpgradeFixture(t, source)
	if _, err := UpgradeDatabase(ctx, dsn, syntheticBackup); err != nil {
		t.Fatal(err)
	}
	store, err := openSource52(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	input := OrganizationEnrollment{IdempotencyKey: key, DisplayName: "First", FactorID: factor}
	receipt, err := store.EnrollOrganization(ctx, OperatorPrincipal(), input)
	if err != nil || receipt.OrganizationID != org || receipt.MemberID != member || receipt.BindingID != binding {
		t.Fatal("lost original enrollment", err)
	}
	input.FactorID, _ = NewID(FactorKind)
	if _, err := store.EnrollOrganization(ctx, OperatorPrincipal(), input); !errors.Is(err, ErrConflict) {
		t.Fatal("accepted changed factor", err)
	}
	name := "Former"
	result, created, err := store.UpdateMemberOnce(ctx, OperatorPrincipal(), org, member, update, MemberChange{DisplayName: &name})
	if err != nil || created || result.Member.DisplayName != name {
		t.Fatal("lost original update", err)
	}
	name = "Changed"
	if _, _, err := store.UpdateMemberOnce(ctx, OperatorPrincipal(), org, member, update, MemberChange{DisplayName: &name}); !errors.Is(err, ErrConflict) {
		t.Fatal("accepted changed update", err)
	}
	current, err := store.Member(ctx, ParseKey[Organization](org), ParseKey[Member](member))
	if err != nil || current.DisplayName != "Later" {
		t.Fatal("replay changed the Member", err)
	}
}

func TestSchema56ClientRevisions(t *testing.T) {
	testClientRevisions(t, 56)
}

func TestSchema57ScopeEligibility(t *testing.T) {
	testClientRevisions(t, 57)
}

func TestSchema58UpgradePreservesClientRevisions(t *testing.T) {
	testClientRevisions(t, 58)
}

func TestSchema59ServiceAccountUpgrade(t *testing.T) {
	testClientRevisions(t, 59)
}

func testClientRevisions(t *testing.T, source int) {
	ctx, dsn := t.Context(), schema53Database(t)
	db := recoveryConnection(t, dsn)
	if _, err := db.Exec(ctx, upgrade54+"\n"+upgrade55+"\n"+upgrade56); err != nil {
		t.Fatal(err)
	}
	var id string
	if err := db.QueryRow(ctx, `INSERT INTO oidc_clients(client_id,display_name,enabled,system,revision,registration,owner_organization_id,login_organization_id)
 VALUES(gen_random_uuid(),'Existing',true,false,8,'{"subjectKind":"member","redirect_uris":["https://client.example.test/cb"]}',system_organization_id(),system_organization_id()) RETURNING client_id`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `WITH api AS (
 INSERT INTO oauth_api_resources(id,owner_organization_id,resource_uri,display_name,scopes,enabled,revision)
 VALUES(gen_random_uuid(),system_organization_id(),'https://example.test/api','Existing','[{"name":"read","description":"Read"}]',true,6)
 RETURNING id,owner_organization_id)
 INSERT INTO oauth_api_verifier_policies(id,resource_id,display_name,all_organizations,resource_revision,owner_lifecycle)
 SELECT gen_random_uuid(),api.id,'Replica',true,rev,o.lifecycle_revision FROM api JOIN organizations o ON api.owner_organization_id=o.id CROSS JOIN generate_series(5,6) rev`); err != nil {
		t.Fatal(err)
	}
	var api, org, activation, offer, selection, acceptance string
	var life int64
	if err := db.QueryRow(ctx, `SELECT r.id,o.id,o.lifecycle_revision,coalesce(c.owner_activation_id::text,'') FROM oidc_clients c
 JOIN organizations o ON o.id=c.owner_organization_id JOIN oauth_api_resources r ON r.owner_organization_id=o.id
 WHERE c.client_id=$1 AND r.resource_uri='https://example.test/api'`, id).Scan(&api, &org, &life, &activation); err != nil {
		t.Fatal(err)
	}
	seed := func(role, key string, revision *string) {
		t.Helper()
		if err := db.QueryRow(ctx, `INSERT INTO oauth_api_decisions(resource_id,client_id,organization_id,authority,reviewed,scopes,preauthorized)
 VALUES($1,$2,$3,$4,$5,'{read}',false) RETURNING revision`, api, id, org, role, key).Scan(revision); err != nil {
			t.Fatal(err)
		}
	}
	resourceKey := reviewKey("resource", api, 6, life, id, 8, life)
	seed("resource", resourceKey, &offer)
	clientKey := reviewKey("client", resourceKey, offer)
	seed("client", clientKey, &selection)
	seed("consumer", reviewKey("consumer", clientKey, selection, org, life, activation), &acceptance)
	if source >= 57 {
		if _, err := db.Exec(ctx, upgrade57); err != nil {
			t.Fatal(err)
		}
	}
	var member, grant, snapshot string
	if err := db.QueryRow(ctx, `WITH person AS (
 INSERT INTO members(id,organization_id,display_name) VALUES(gen_random_uuid(),$1,'Reader') RETURNING id
 ), session AS (
 INSERT INTO authentication_sessions(id,secret_hash,verification,expires_at,absolute_expires_at)
 VALUES(gen_random_uuid(),gen_random_uuid()::text,'{}',now()+interval '1 hour',now()+interval '2 hours') RETURNING id
 ), issued AS (
 INSERT INTO oidc_grants(id,client_id,session_id,data,expires_at,absolute_expires_at)
 SELECT gen_random_uuid(),$2::uuid,s.id,jsonb_build_object('organizationId',$1::uuid,'memberId',m.id,
  'clientId',$2::uuid,'scopes',jsonb_build_array('openid','offline_access',$3::uuid::text||'/read'),
  'audience',jsonb_build_array('https://example.test/api'),
  'apiAccess',jsonb_build_object($3::uuid::text,jsonb_build_object('client',$4::text,'consumer',$5::text,
     'organizationId',$1::uuid,'uri','https://example.test/api'))),
  now()+interval '1 hour',now()+interval '2 hours' FROM person m,session s RETURNING *
 ), linked AS (
 INSERT INTO oidc_grant_api_resources(grant_id,resource_id) SELECT id,$3::uuid FROM issued
 ), renewal AS (
 INSERT INTO oidc_refresh_tokens(id,secret_hash,grant_id,data,created_at)
 SELECT gen_random_uuid(),gen_random_uuid()::text,id,data,now() FROM issued
 )
 SELECT member_id,id,data::text FROM issued`, org, id, api, selection, acceptance).Scan(&member, &grant, &snapshot); err != nil {
		t.Fatal(err)
	}
	if source >= 58 {
		if _, err := db.Exec(ctx, upgrade58); err != nil {
			t.Fatal(err)
		}
	}
	var delegation, delegationSnapshot string
	if source >= 59 {
		if _, err := db.Exec(ctx, upgrade59); err != nil {
			t.Fatal(err)
		}
		var target string
		var access int64
		if err := db.QueryRow(ctx, `INSERT INTO oauth_api_resources(id,owner_organization_id,resource_uri,display_name,scopes,enabled,revision)
 VALUES(gen_random_uuid(),$1,'https://example.test/target','Target','[{"name":"view","description":"View"}]',true,1)
 RETURNING id,access_revision`, org).Scan(&target, &access); err != nil {
			t.Fatal(err)
		}
		if err := db.QueryRow(ctx, `INSERT INTO oauth_api_delegations AS d(id,organization_id,client_id,source_id,source_scope,target_id,target_scopes,reviewed,approved_by,secret_sha256)
 VALUES(gen_random_uuid(),$1,$2,$3,'read',$4,'{view}',$5,ARRAY[$1::uuid],repeat('0',64)) RETURNING id,to_jsonb(d)::text`,
			org, id, api, target, reviewKey("delegation", acceptance, target, access, life)).Scan(&delegation, &delegationSnapshot); err != nil {
			t.Fatal(err)
		}
	}
	backup := recoveryTool(t, db, nil, "pg_dump", "--format=custom", "--no-owner", "--no-acl")
	closeUpgradeFixture(t, db)
	if _, err := UpgradeDatabase(ctx, dsn, syntheticBackup); err != nil {
		t.Fatal(err)
	}
	store, err := Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	approval, err := ReadApprovedAPI(ctx, store.pool, org, id, api)
	if err != nil || approval.ClientRevision != selection || approval.ConsumerRevision != acceptance || approval.ClientVersion != 0 || approval.ConsumerVersion != 0 || len(approval.Resource.Scopes) != 1 {
		t.Fatal("decision bindings changed", err)
	}
	if scope := approval.Resource.Scopes[0]; scope.Mode != "delegated" || scope.AllowsApplication() {
		t.Fatal("legacy approval changed permission mode", scope)
	}
	if delegation != "" {
		if d, err := ActiveDelegation(ctx, store.pool, delegation); err != nil || d.Revision != 1 || d.SourceScope != "read" {
			t.Fatal("existing delegation changed", err)
		}
		var empty bool
		if err := store.pool.QueryRow(ctx, "SELECT NOT EXISTS(SELECT FROM service_grants) AND NOT EXISTS(SELECT FROM service_enrollments) AND NOT EXISTS(SELECT FROM service_tokens)").Scan(&empty); err != nil || !empty {
			t.Fatal("upgrade inferred a service grant or installation enrollment", err)
		}
	}
	var valid bool
	if err := store.pool.QueryRow(ctx, `SELECT count(*)=2 AND bool_and((`+currentVerifier+`)=(p.resource_revision=6)) FROM oauth_api_verifier_policies p JOIN oauth_api_resources r ON r.id=p.resource_id JOIN organizations o ON o.id=r.owner_organization_id WHERE r.resource_uri='https://example.test/api'`).Scan(&valid); err != nil || !valid {
		t.Fatal("current or stale verifier changed", err)
	}
	app, err := store.OIDCClient(ctx, id)
	if err != nil || app.Revision != 8 || app.LoginRevision != 8 {
		t.Fatal("registration or pending login changed", err)
	}
	var references int
	if err := store.pool.QueryRow(ctx, "SELECT count(*) FROM operator_client_registrations").Scan(&references); err != nil || references != 0 {
		t.Fatal("upgrade assigned an operator reference to an existing client", err)
	}
	if err := store.pool.QueryRow(ctx, "SELECT count(*) FROM service_accounts").Scan(&references); err != nil || references != 0 {
		t.Fatal("upgrade inferred a Service Account from an existing registration", err)
	}
	var revision int64
	if err := store.pool.QueryRow(ctx, "SELECT recipient_revision FROM oidc_clients WHERE client_id=$1 AND scope_loss_revision=0", id).Scan(&revision); err != nil || revision != 8 {
		t.Fatal("approval boundary changed", err)
	}
	if err := store.pool.QueryRow(ctx, `SELECT EXISTS (SELECT FROM oidc_grants g
 JOIN oidc_refresh_tokens t ON t.grant_id=g.id JOIN oidc_grant_api_resources a ON a.grant_id=g.id
 WHERE g.id=$1 AND a.resource_id=$2 AND g.revoked_at IS NOT NULL AND t.expires_at<=g.revoked_at AND t.expires_at<=now()
 AND g.expires_at>now() AND g.data=$3::jsonb AND t.data=g.data)`, grant, api, snapshot).Scan(&valid); err != nil || !valid {
		t.Fatal("earlier logout terms must retire renewal without changing the original API approval evidence", err)
	}
	names, err := EligibleAPIScopes(ctx, store.pool, org, id, api, member, []string{"read"}, 0)
	if err != nil || len(names) != 1 || names[0] != "read" {
		t.Fatal("existing consumer restricted by upgrade", err)
	}
	assertFreshSchema(t, store)
	if source >= 57 {
		admin := groupAdmin(t, store, org, 66)
		before, err := NewManagementService(store, nil, nil, 0).APIAccess(ctx, admin, org, id, api)
		if err != nil || len(before.Decisions) != 3 || before.Decisions[2].selection("read").Mode != "all" {
			t.Fatal("existing approval must remain open to admitted Members", err)
		}
		store.Close()
		restarted, err := Open(ctx, dsn)
		if err != nil {
			t.Fatal(err)
		}
		defer restarted.Close()
		svc := NewManagementService(restarted, nil, nil, 0)
		change := APIAccessChange{before.Review, []APIDecision{{Authority: "consumer", Scopes: []string{"read"}}}}
		if err := svc.SetAPIAccess(ctx, admin, org, id, api, change); err != nil {
			t.Fatal(err)
		}
		after, err := svc.PreviewAPIAccess(ctx, admin, org, id, api, member, change)
		if err != nil || len(after.After) != 1 || !after.After[0].Eligible {
			t.Fatal("upgrade changed preview after restart", err)
		}
	}
	recoveredDSN := testdb.Create(t)
	restored := recoveryConnection(t, recoveredDSN)
	recoveryTool(t, restored, backup, "pg_restore", "--exit-on-error", "--no-owner", "--no-acl")
	if err := restored.QueryRow(ctx, "SELECT revision FROM oidc_clients WHERE client_id=$1 AND (SELECT version FROM memberid_schema)=$2", id, source).Scan(&revision); err != nil || revision != 8 {
		t.Fatal("source backup", err)
	}
	if delegation != "" {
		// Compare the entire original row before upgrade. The live resolver
		// uses URI bindings introduced in 61 and runs after upgrade below.
		var identical bool
		if err := restored.QueryRow(ctx, `SELECT to_jsonb(d)=$2::jsonb AND revision=1 AND NOT withdrawn
 FROM oauth_api_delegations d WHERE id=$1`, delegation, delegationSnapshot).Scan(&identical); err != nil || !identical {
			t.Fatal("restored delegation changed", err)
		}
		script, err := os.ReadFile("../../docs/recovery-sessions.sql")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := restored.Exec(ctx, string(script)); err != nil {
			t.Fatal(err)
		}
		closeUpgradeFixture(t, restored)
		if _, err := UpgradeDatabase(ctx, recoveredDSN, syntheticBackup); err != nil {
			t.Fatal(err)
		}
		upgraded, err := Open(ctx, recoveredDSN)
		if err != nil {
			t.Fatal(err)
		}
		defer upgraded.Close()
		if d, err := ActiveDelegation(ctx, upgraded.pool, delegation); err != nil || d.Revision != 1 || d.SourceScope != "read" {
			t.Fatal("recovered policy changed on upgrade", err)
		}
		retained, err := ReadApprovedAPI(ctx, upgraded.pool, org, id, api)
		if err != nil || retained.ClientRevision != selection || retained.ConsumerRevision != acceptance || len(retained.Resource.Scopes) != 1 || retained.Resource.Scopes[0].AllowsApplication() {
			t.Fatal("recovered permissions changed", err)
		}
		if err := upgraded.pool.QueryRow(ctx, "SELECT NOT EXISTS(SELECT FROM oidc_refresh_tokens WHERE grant_id=$1)", grant).Scan(&valid); err != nil || !valid {
			t.Fatal("restored renewal survived cleanup", err)
		}
		compareFreshSchema(t, upgraded, true)
	}
}

func TestSchema55DirectoryUpgrade(t *testing.T) {
	ctx, dsn := t.Context(), schema53Database(t)
	db := recoveryConnection(t, dsn)
	if _, err := db.Exec(ctx, upgrade54+"\n"+upgrade55); err != nil {
		t.Fatal(err)
	}
	var org string
	if err := db.QueryRow(ctx, "INSERT INTO organizations(id,display_name) VALUES(gen_random_uuid(),'Legacy') RETURNING id").Scan(&org); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`INSERT INTO dingtalk_applications(organization_id,provider_id,corp_id,client_id,revision,secret_ciphertext,auto_create_members) VALUES($1,gen_random_uuid(),'example-corp','example-client',3,'synthetic',true)`,
		`INSERT INTO feishu_applications(organization_id,provider_id,display_name,enabled,tenant_key,client_id,revision,secret_ciphertext,auto_create_members) VALUES($1,gen_random_uuid(),'Feishu',true,'example','cli_example',3,'synthetic',true)`,
		`WITH c AS (INSERT INTO oidc_clients(client_id,display_name,enabled,system,revision,registration,owner_organization_id)
VALUES(gen_random_uuid(),'Worker',true,false,1,'{"clientCredentials":true}',$1) RETURNING client_id)
INSERT INTO management_application_identities(id,organization_id,client_id,assigned,directory_provisioning,revision)
SELECT gen_random_uuid(),$1,client_id,false,true,1 FROM c`,
	} {
		if _, err := db.Exec(ctx, q, org); err != nil {
			t.Fatal(err)
		}
	}
	closeUpgradeFixture(t, db)
	if _, err := UpgradeDatabase(ctx, dsn, syntheticBackup); err != nil {
		t.Fatal(err)
	}
	store, err := Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	providers, err := store.Providers(ctx, org)
	if err != nil || len(providers) != 2 {
		t.Fatal(err, len(providers))
	}
	var migrated string
	if err := store.pool.QueryRow(ctx, `SELECT string_agg(provider_type||':'||access,',') FROM application_directory_grants WHERE organization_id=$1`, org).Scan(&migrated); err != nil || migrated != "dingtalk:provision" {
		t.Fatal(migrated, err)
	}
	for _, p := range providers {
		if p.DirectoryEventsEnabled || p.CallbackRevision != 0 || p.UsernameSource != "none" || p.RejectMissingUsername || !p.AutoCreateMembers || p.Revision != 3 {
			t.Fatal("provider changed", p)
		}
	}
	assertFreshSchema(t, store)
}
