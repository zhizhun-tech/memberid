//go:build integration

package identity

import (
	"context"
	_ "embed"
	"errors"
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
	if _, err := first.CreateOrganization(ctx, OperatorPrincipal(), "", "Synthetic organization"); err != nil {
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
	return UpgradePreparation{Backup: UpgradeBackup{ID: "synthetic-backup", SHA256: strings.Repeat("a", 64)}}, nil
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
	if err := store.pool.QueryRow(t.Context(), "SELECT name FROM organizations WHERE id=system_organization_id()").Scan(&name); err != nil || name != "retained organization" {
		t.Fatal(name, err)
	}
	freshDSN := testdb.Create(t)
	if err := Initialize(t.Context(), freshDSN); err != nil {
		t.Fatal(err)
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
			t.Fatal("upgraded and freshly initialized schemas differ", actual, expected)
		}
	}
}

func TestSchema30UpgradePreservesOIDCRegistrations(t *testing.T) {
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
	restricted := OIDCClient{ID: "restricted", SubjectKind: "member", OrganizationID: org, Refresh: true,
		SecretSHA256: strings.Repeat("a", 64), RedirectURIs: []string{"https://app.example.test/callback"}}
	protected := restricted
	protected.ID, protected.OrganizationID = "console", ""
	unrestricted := protected
	unrestricted.ID = "open"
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
	store, err := Open(ctx, dsn)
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
	store, err := Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if _, err := store.VerifyApplicationToken(ctx, identityID, current, clientID); err != nil {
		t.Fatal("previously valid token rejected after upgrade", err)
	}
	var granted bool
	if err := store.pool.QueryRow(ctx, "SELECT directory_provisioning FROM management_application_identities WHERE id=$1", identityID).Scan(&granted); err != nil || granted {
		t.Fatal("upgrade granted directory provisioning", err)
	}
	for _, token := range []string{staleClient, staleRole} {
		if _, err := store.VerifyApplicationToken(ctx, identityID, token, clientID); !errors.Is(err, ErrManagementSession) {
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
	legacy.Close(context.Background())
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
	<-entered
	if _, err := UpgradeDatabase(t.Context(), dsn, syntheticBackup); !errors.Is(err, ErrDatabaseBusy) {
		t.Error("concurrent upgrade admitted", err)
	}
	if s, err := Open(t.Context(), dsn); !errors.Is(err, ErrDatabaseBusy) {
		if s != nil {
			s.Close()
		}
		t.Error("server opened during maintenance", err)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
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
	if _, err := c.Exec(t.Context(), "INSERT INTO feishu_applications(organization_id,namespace,display_name,enabled,tenant_key,client_id,revision,secret_ciphertext) VALUES($1,'synthetic-feishu','Synthetic Feishu',true,'synthetic-tenant','cli_synthetic',1,$2)", org, []byte("synthetic encrypted fixture")); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Exec(t.Context(), "INSERT INTO authentication_factors(id,type,namespace,subject) VALUES($1,'feishu','synthetic-feishu','ou_synthetic')", factor); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Exec(t.Context(), "INSERT INTO member_auth_factor_bindings(member_id,organization_id,authentication_factor_id,factor_type,provider_namespace) VALUES($1,$2,$3,'feishu','synthetic-feishu')", member, org, factor); err != nil {
		t.Fatal(err)
	}
	const snapshot = `SELECT jsonb_build_object('member',(SELECT to_jsonb(m) FROM members m WHERE id=$1),'factor',(SELECT to_jsonb(f) FROM authentication_factors f WHERE id=$2),'binding',(SELECT jsonb_build_object('source_deleted',false) || to_jsonb(b) FROM member_auth_factor_bindings b WHERE authentication_factor_id=$2),'app',(SELECT jsonb_build_object('auto_create_members',false) || to_jsonb(a) FROM feishu_applications a WHERE namespace='synthetic-feishu'))::text`
	var before, after string
	if err := c.QueryRow(t.Context(), snapshot, member, factor).Scan(&before); err != nil {
		t.Fatal(err)
	}
	c.Close(context.Background())
	result, err := UpgradeDatabase(t.Context(), dsn, func(ctx context.Context, snapshot string, version int) (UpgradePreparation, error) {
		if version != 27 || snapshot == "" {
			t.Fatal("incorrect backup source", version)
		}
		return syntheticBackup(ctx, snapshot, version)
	})
	if err != nil || result.CurrentVersion != SchemaVersion || !result.Upgraded {
		t.Fatal(result, err)
	}
	store, err := Open(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := store.pool.QueryRow(t.Context(), snapshot, member, factor).Scan(&after); err != nil || after != before {
		t.Fatal("upgrade changed existing admitted identity", err)
	}
	var count int
	if err := store.pool.QueryRow(t.Context(), "SELECT count(*) FROM feishu_memberships WHERE NOT departed AND checked_at IS NULL").Scan(&count); err != nil || count != 1 {
		t.Fatal("upgrade invented directory evidence", count, err)
	}
}

func TestSchema45UpgradePreservesDingTalkSource(t *testing.T) {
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
	if _, err := source.Exec(ctx, `INSERT INTO dingtalk_applications(organization_id,namespace,corp_id,client_id,revision,secret_ciphertext,directory_revision,authorization_status)
 VALUES(system_organization_id(),'fixture','example-corp','example-client',3,'synthetic',12,'revoked');
 INSERT INTO dingtalk_events(namespace,event_id,event_hash) VALUES('fixture','existing',decode(repeat('00',32),'hex'))`); err != nil {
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
	var preserved bool
	if err := store.pool.QueryRow(ctx, `SELECT a.authorization_status='revoked' AND a.revision=3 AND a.directory_revision=12
 AND NOT a.auto_create_members AND a.last_revocation_revision=0 AND NOT EXISTS(SELECT 1 FROM dingtalk_provisioning_guards)
 FROM dingtalk_applications a JOIN dingtalk_events e USING(namespace) WHERE a.namespace='fixture' AND e.event_id='existing'`).Scan(&preserved); err != nil || !preserved {
		t.Fatal("upgrade changed source or receipt", err)
	}
}

func TestSchema50UpgradeRequiresSAMLUsername(t *testing.T) {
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
				|| CASE WHEN id='mapped' THEN jsonb_build_object('usernameTemplates',jsonb_build_object(system_organization_id(),'team-{username}')) ELSE '{}'::jsonb END
			FROM (VALUES ('mapped'),('unmapped')) AS registrations(id)`)
		return err
	}); err != nil {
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
	for id, rule := range map[string]string{"mapped": "team-{username}", "unmapped": ""} {
		sp, err := store.SAMLServiceProvider(ctx, id)
		if err != nil || sp.AllowMissingUsername || !sp.Enabled || !sp.Preauthorized || sp.LoginRevision != 5 || sp.Revision != 7 || sp.UsernameTemplates[store.SystemOrganizationID()] != rule {
			t.Fatal("unexpected upgraded username policy or registration", sp, err)
		}
	}
}

func TestSchema48UpgradePreservesSAMLSharing(t *testing.T) {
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
			  jsonb_build_object('id',id,'organizationId',system_organization_id(),'enabled',true,'published',id='shared')
			FROM (VALUES ('single'),('shared')) AS registrations(id)`); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "INSERT INTO saml_name_ids(service_provider_id,member_id,value) VALUES('shared',$1,'stable-subject')", member); err != nil {
			return err
		}
		return tx.QueryRow(ctx, "INSERT INTO saml_application_enablements(service_provider_id,organization_id) VALUES('shared',$1) RETURNING activation_id::text", consumer).Scan(&activation)
	}); err != nil {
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
	for id, mode := range map[string]string{"single": SAMLOwnerOnly, "shared": SAMLOpen} {
		sp, err := store.SAMLServiceProvider(ctx, id)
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
	if err := store.pool.QueryRow(ctx, "SELECT value FROM saml_name_ids WHERE service_provider_id='shared' AND member_id=$1", member).Scan(&value); err != nil || value != "stable-subject" {
		t.Fatal(value, err)
	}
}

func TestSchema47UpgradePreservesMemberLogin(t *testing.T) {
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
		if err := insertMemberPassword(ctx, tx, OperatorPrincipal(), org, member, "existing", hash); err != nil {
			return err
		}
		return tx.QueryRow(ctx, "SELECT b.id::text,f.id"+memberLoginBinding, org, member).Scan(&binding, &factor)
	}); err != nil {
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
