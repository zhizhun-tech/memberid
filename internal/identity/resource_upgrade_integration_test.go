//go:build integration

package identity

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestSchema51UpgradePreservesEventReferences(t *testing.T) {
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
	org, _ := NewID(OrganizationKind)
	member, _ := NewID(MemberKind)
	client, _ := NewID(ApplicationKind)
	if _, err := source.Exec(ctx, "INSERT INTO organizations(id,name) VALUES($1,'Consumer')", org); err != nil {
		t.Fatal(err)
	}
	// The historical Member and application no longer have live records.
	for _, owner := range []string{org, "unknown"} {
		if _, err := source.Exec(ctx, `INSERT INTO management_events(actor,organization_id,member_id,action,changes)
			VALUES('operator',$1,$2,'member.update','{}')`, owner, member); err != nil {
			t.Fatal(err)
		}
		if _, err := source.Exec(ctx, `INSERT INTO authentication_events(event_id,event_type,outcome,occurred_at,organization_id,member_id,client_id,data)
			VALUES($1,'grant.revoke','succeeded',now(),$1,$2,$3,'{"causationId":"unknown"}')`, owner, member, client); err != nil {
			t.Fatal(err)
		}
	}
	closeUpgradeFixture(t, source)
	if _, err := UpgradeDatabase(ctx, dsn, syntheticBackup); err != nil {
		t.Fatal(err)
	}
	// Check the actual schema 52 indexes before the next migration drops
	// unresolved projections. Historical records have no new resource IDs.
	checkpoint := recoveryConnection(t, dsn)
	var indexed bool
	if err := checkpoint.QueryRow(ctx, `SELECT EXISTS(SELECT FROM management_events WHERE organization_uuid=$1 AND member_uuid=$2)
        AND EXISTS(SELECT FROM authentication_events WHERE organization_uuid=$1 AND member_uuid=$2 AND client_uuid=$3)`, ParseKey[Organization](org), ParseKey[Member](member), ParseKey[OIDCApplication](client)).Scan(&indexed); err != nil || !indexed {
		t.Fatal("missing source projections", err)
	}
	closeUpgradeFixture(t, checkpoint)
	store, index := upgradeResourceFixture(t, dsn)
	mapped := index.change("organization", org).To
	admin, factor := administratorMember(t, store, mapped, 81)
	caller := administratorActor(t, store, admin, factor).Principal()
	service := NewManagementService(store, nil, nil, time.Hour)
	page, err := service.AuthenticationEvents(ctx, caller, mapped, AuthenticationEventFilter{Limit: 10})
	if err != nil || len(page.Items) != 1 || page.Items[0].EventID != org || page.Items[0].ClientID != client || page.Items[0].CausationID != "" || page.Items[0].MemberID != member {
		t.Fatal("scoped authentication history", page, err)
	}
	if _, err := service.AuthenticationEvent(ctx, caller, mapped, "unknown"); !errors.Is(err, ErrNotFound) {
		t.Fatal("unresolved organization entered scoped detail", err)
	}
	var scoped bool
	if err := store.pool.QueryRow(ctx, `SELECT EXISTS(SELECT FROM management_events WHERE organization_uuid=$1 AND member_uuid IS NULL AND organization_id=$2 AND member_id=$3)`, ParseKey[Organization](mapped), org, member).Scan(&scoped); err != nil || !scoped {
		t.Fatal("scoped management history", err)
	}
	var retained bool
	if err := store.pool.QueryRow(ctx, `SELECT EXISTS(SELECT FROM management_events WHERE organization_id='unknown' AND organization_uuid IS NULL)
		AND EXISTS(SELECT FROM authentication_events WHERE event_id='unknown' AND organization_uuid IS NULL AND data->>'causationId'='unknown')`).Scan(&retained); err != nil || !retained {
		t.Fatal("unresolved audit evidence lost", err)
	}
}

// Check historical invariants at schema 52, then exercise today's management
// APIs on a fully upgraded installation with its reassigned resource IDs.
func upgradeResourceFixture(t *testing.T, dsn string) (*Store, exportIndex) {
	t.Helper()
	ctx := t.Context()
	currentFormat = canonical
	installation := IDManifestInstallation{Issuer: "https://issuer.example.test", ProtocolKey: make([]byte, 32)}
	plan, _, err := PlanIDReassignment(ctx, dsn, installation, "create", nil)
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := decodeIDManifest(plan, installation.ProtocolKey)
	if err != nil {
		t.Fatal(err)
	}
	config, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	// The planning connection may still be visible to the offline upgrade.
	waitForFixtureDisconnect(t, config.Database, nil)
	if _, err := UpgradeDatabase(ctx, dsn, cutoverBackup(installation, plan)); err != nil {
		t.Fatal(err)
	}
	store, err := Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(store.Close)
	return store, manifest.exportIndex()
}

func TestSchema51UpgradePreservesApplicationWithdrawals(t *testing.T) {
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
	consumer, _ := NewID(OrganizationKind)
	other, _ := NewID(OrganizationKind)
	client, _ := NewID(ApplicationKind)
	sp, _ := NewID(ApplicationKind)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := source.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec("INSERT INTO organizations(id,name) VALUES($1,'Consumer'),($2,'Other')", consumer, other)
	exec(`INSERT INTO oidc_clients(client_id,display_name,enabled,system,revision,registration,owner_organization_id,published)
        VALUES($1,'OIDC',true,false,1,jsonb_build_object('client_id',$1::text,'subjectKind','member','organizationId',system_organization_id()),system_organization_id(),true)`, client)
	exec(`INSERT INTO saml_service_providers(id,entity_id,organization_id,revision,data)
        VALUES($1,'urn:example:sp',system_organization_id(),1,jsonb_build_object('id',$1::text,'organizationId',system_organization_id(),'enabled',true,'published',true))`, sp)
	// The latest consumer decision wins. A retained active enrollment
	// outranks an old withdrawal when its later audit event is missing.
	exec(`INSERT INTO management_events(actor,organization_id,action,changes) VALUES
        ('operator',$1,'oidc.application.enablement.update',jsonb_build_object('clientId',$3::text,'enabled',true)),
        ('operator',$1,'oidc.application.enablement.update',jsonb_build_object('clientId',$3::text,'enabled',false)),
        ('operator',$1,'saml.serviceProvider.enablement.update',jsonb_build_object('id',$4::text,'enabled',false)),
        ('operator',$2,'oidc.application.enablement.update',jsonb_build_object('clientId',$3::text,'enabled',false)),
        ('operator',$2,'oidc.application.enablement.update',jsonb_build_object('clientId',$3::text,'enabled',true)),
        ('operator',$2,'saml.serviceProvider.enablement.update',jsonb_build_object('id',$4::text,'enabled',false))`, consumer, other, client, sp)
	exec("INSERT INTO saml_application_enablements(service_provider_id,organization_id) VALUES($1,$2)", sp, other)
	closeUpgradeFixture(t, source)
	if _, err := UpgradeDatabase(ctx, dsn, syntheticBackup); err != nil {
		t.Fatal(err)
	}
	checkWithdrawalCheckpoint(t, dsn, client, sp)
	store, index := upgradeResourceFixture(t, dsn)
	consumer = index.change("organization", consumer).To
	other = index.change("organization", other).To
	client = index.change("application", client).To
	sp = index.change("application", sp).To
	service := NewManagementService(store, nil, nil, 0)
	for i, tc := range []struct{ org, oidc, saml string }{
		{consumer, "withdrawn", "withdrawn"},
		{other, "available", "enabled"},
	} {
		m, factor := administratorMember(t, store, tc.org, 81+i)
		principal := administratorActor(t, store, m, factor).Principal()
		clients, err := service.OIDCApplicationUses(ctx, principal, tc.org, client)
		if err != nil || len(clients) != 1 || clients[0].Use != tc.oidc {
			t.Fatal("OIDC use after upgrade", clients, err)
		}
		providers, err := service.SAMLApplicationUses(ctx, principal, tc.org, sp)
		if err != nil || len(providers) != 1 || providers[0].Use != tc.saml {
			t.Fatal("SAML use after upgrade", providers, err)
		}
	}
}

func checkWithdrawalCheckpoint(t *testing.T, dsn, client, sp string) {
	t.Helper()
	ctx := t.Context()
	store, err := openSource52(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	var count int
	if err := store.pool.QueryRow(ctx, "SELECT count(*) FROM application_withdrawals").Scan(&count); err != nil || count != 2 {
		t.Fatal("unexpected withdrawal count", count, err)
	}
	owner := store.SystemOrganizationID()
	registration, err := store.OIDCClient(ctx, client)
	if err != nil || registration.Client.ID != client || registration.Client.OrganizationID != owner || !registration.Published {
		t.Fatal("lost OIDC registration identity or scope", err)
	}
	provider, err := readSAMLProvider(store.pool.QueryRow(ctx, selectCheckpointSAML+" WHERE entity_id=$1", "urn:example:sp"))
	if err != nil || provider.ID != sp || provider.OrganizationID != owner || provider.EntityID != "urn:example:sp" {
		t.Fatal("lost SAML registration identity", err)
	}
	isCheckViolation := func(err error) bool {
		var pg *pgconn.PgError
		return errors.As(err, &pg) && pg.Code == "23514"
	}
	for _, query := range []string{
		"UPDATE oidc_clients SET login_organization_id=NULL WHERE client_id=$1",
		"UPDATE oidc_clients SET registration=registration || '{\"client_id\":\"duplicate\"}' WHERE client_id=$1",
	} {
		if _, err := store.pool.Exec(ctx, query, ParseKey[OIDCApplication](client)); !isCheckViolation(err) {
			t.Fatal("registration invariant", err)
		}
	}
	if _, err := store.pool.Exec(ctx, `UPDATE saml_service_providers SET data=data || '{"organizationId":"duplicate"}' WHERE id=$1`, ParseKey[SAMLServiceProvider](sp)); !isCheckViolation(err) {
		t.Fatal("SAML registration invariant", err)
	}
}

func TestUUIDSlugBlocksUpgradeBeforeBackup(t *testing.T) {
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
	const slug = "01234567-89ab-cdef-0123-456789abcdef"
	org, err := NewID(OrganizationKind)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := source.Exec(ctx, "INSERT INTO organizations(id,name) VALUES ($1,'Test tenant')", org); err != nil {
		t.Fatal(err)
	}
	if _, err := source.Exec(ctx, "INSERT INTO organization_login_slugs(slug,organization_id) VALUES($1,$2)", slug, org); err != nil {
		t.Fatal(err)
	}
	closeUpgradeFixture(t, source)
	check := func(err error) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), "organization_login_slugs.slug: 1") || strings.Contains(err.Error(), slug) {
			t.Fatalf("expected redacted slug conflict, got %v", err)
		}
	}
	_, err = InspectDatabase(ctx, dsn)
	check(err)
	_, err = UpgradeDatabase(ctx, dsn, func(context.Context, string, int) (UpgradePreparation, error) {
		t.Fatal("backup started with a UUID slug")
		return UpgradePreparation{}, nil
	})
	check(err)
	source = recoveryConnection(t, dsn)
	result, err := source.Exec(ctx, "UPDATE organization_login_slugs SET slug='test-team' WHERE organization_id=$1 AND slug=$2", org, slug)
	if err != nil || result.RowsAffected() != 1 {
		t.Fatal("source slug changed", err)
	}
	closeUpgradeFixture(t, source)
	if _, err := UpgradeDatabase(ctx, dsn, syntheticBackup); err != nil {
		t.Fatal("upgrade after rename", err)
	}
}

func TestLegacyReservationBlocksUpgradeBeforeBackup(t *testing.T) {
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
	if _, err := source.Exec(ctx, "INSERT INTO application_ids(id) VALUES ('legacy-client')"); err != nil {
		t.Fatal(err)
	}
	closeUpgradeFixture(t, source)
	check := func(err error) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), "application_ids.id") || strings.Contains(err.Error(), "legacy-client") {
			t.Fatalf("expected a redacted upgrade blocker, got %v", err)
		}
	}
	_, err = InspectDatabase(ctx, dsn)
	check(err)
	_, err = UpgradeDatabase(ctx, dsn, func(context.Context, string, int) (UpgradePreparation, error) {
		t.Fatal("backup started for incompatible IDs")
		return UpgradePreparation{}, nil
	})
	check(err)
	source = recoveryConnection(t, dsn)
	var intact bool
	if err := source.QueryRow(ctx, "SELECT version=51 AND EXISTS(SELECT FROM application_ids WHERE id='legacy-client') FROM memberid_schema").Scan(&intact); err != nil || !intact {
		t.Fatal("source changed", err)
	}
}

func TestNoncanonicalRuntimeIDBlocksUpgradeBeforeBackup(t *testing.T) {
	useSourceFormat(t)
	ctx, dsn := t.Context(), baselineDatabase(t)
	source := recoveryConnection(t, dsn)
	const alias = "00000000-0000-4000-8000-00000000000A"
	if _, err := source.Exec(ctx, "INSERT INTO authentication_sessions(id,secret_hash,verification,expires_at,absolute_expires_at) VALUES($1,'fixture','{}',now(),now())", alias); err != nil {
		t.Fatal(err)
	}
	closeUpgradeFixture(t, source)
	check := func(err error) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), "authentication_sessions.id: 1") || strings.Contains(err.Error(), alias) {
			t.Fatalf("expected redacted runtime ID failure, got %v", err)
		}
	}
	_, err := InspectDatabase(ctx, dsn)
	check(err)
	_, err = UpgradeDatabase(ctx, dsn, func(context.Context, string, int) (UpgradePreparation, error) {
		t.Fatal("backup started for noncanonical UUID")
		return UpgradePreparation{}, nil
	})
	check(err)
}

func TestNativeResourceKeysAndOwnership(t *testing.T) {
	ctx, store := t.Context(), testStore(t)
	org, _ := organizationAndMember(t, store)
	other, member := organizationAndMember(t, store)
	for _, kind := range []Kind{OrganizationKind, MemberKind, FactorKind, ApplicationKind, ApplicationIdentityKind, APIResourceKind} {
		id, err := NewID(kind)
		if err != nil {
			t.Fatal(err)
		}
		var decoded ResourceUUID
		var public string
		if err := store.pool.QueryRow(ctx, "SELECT resource_uuid($1,$2),resource_uuid($1,$2)::text", id, string(kind)).Scan(&decoded, &public); err != nil || public != id || decoded.Encode(kind) != id {
			t.Fatal("UUID codecs disagree", kind, err)
		}
	}
	if _, err := store.Member(ctx, keyOf[Organization](member.ID), keyOf[Member](member.ID)); !errors.Is(err, ErrNotFound) {
		t.Fatal("Member used as organization key")
	}
	reject := func(code, sql string, args ...any) {
		t.Helper()
		_, err := store.pool.Exec(ctx, sql, args...)
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != code {
			t.Fatalf("expected SQLSTATE %s, got %v", code, err)
		}
	}
	reject("23514", "INSERT INTO organizations(id,display_name) VALUES(uuidv7(),'Wrong version')")
	reject("23514", "INSERT INTO resource_ids(id,kind,retired) VALUES('00000000-0000-7000-0000-000000000000','reservedApplication',true)")
	reject("23514", "INSERT INTO authentication_factors(id,type,organization_id,subject) VALUES(gen_random_uuid(),'phone',$1,'+12025550110')", keyOf[Organization](org.ID))
	var factor resourceKey[Factor]
	if err := store.pool.QueryRow(ctx, "INSERT INTO authentication_factors(id,type,organization_id,subject) VALUES(gen_random_uuid(),'password',$1,'login') RETURNING id", keyOf[Organization](org.ID)).Scan(&factor); err != nil {
		t.Fatal(err)
	}
	reject("23503", "INSERT INTO member_auth_factor_bindings(id,member_id,organization_id,authentication_factor_id,factor_type) VALUES(gen_random_uuid(),$1,$2,$3,'password')", keyOf[Member](member.ID), keyOf[Organization](other.ID), factor)
	phone, err := store.EnsureFactor(ctx, "phone", "", "+12025550113")
	if err != nil {
		t.Fatal(err)
	}
	reject("23514", "INSERT INTO member_auth_factor_bindings(id,member_id,organization_id,authentication_factor_id,factor_type) VALUES(uuidv7(),$1,$2,$3,'phone')", keyOf[Member](member.ID), keyOf[Organization](other.ID), keyOf[Factor](phone.ID))
	binding, err := store.BindFactor(ctx, OperatorPrincipal(), other.ID, member.ID, phone.ID)
	if err != nil || !ValidUUID(binding.ID) || binding.ID[14] != '4' {
		t.Fatal("binding must be server-generated UUIDv4", err)
	}
	reject("23514", "UPDATE member_auth_factor_bindings SET id=gen_random_uuid() WHERE id=$1", ParseKey[Binding](binding.ID))
}

func TestResourceQueryParametersAndProjections(t *testing.T) {
	ctx, store := t.Context(), testStore(t)
	first, member := organizationAndMember(t, store)
	second, _ := organizationAndMember(t, store)

	if _, err := store.OIDCClient(ctx, member.ID); !errors.Is(err, ErrNotFound) {
		t.Fatal("malformed client ID reached the database", err)
	}
	var omitted string
	if err := store.pool.QueryRow(ctx, "SELECT $1::uuid", OptionalKey[Member]("")).Scan(ScanOptionalKey[Member](&omitted)); err != nil || omitted != "" {
		t.Fatal("omitted key", err)
	}
	if _, err := store.pool.Exec(ctx, "SELECT $1::uuid", OptionalKey[Member]("org_"+first.ID)); !errors.Is(err, ErrInvalid) {
		t.Fatal("invalid filter was ignored", err)
	}
	var ids []OrganizationID
	if err := store.pool.QueryRow(ctx, "SELECT $1::uuid[]", ParseKeys[Organization]([]string{first.ID, second.ID})).Scan(&ids); err != nil || len(ids) != 2 || ids[0].String() != first.ID || ids[1].String() != second.ID {
		t.Fatal("array order", err)
	}
	if _, err := store.pool.Exec(ctx, "SELECT $1::uuid[]", ParseKeys[Organization]([]string{first.ID, "mbr_" + member.ID})); !errors.Is(err, ErrInvalid) {
		t.Fatal("mixed UUID array", err)
	}
	if err := store.pool.QueryRow(ctx, "SELECT NULL::uuid").Scan(ScanKey[Member](&omitted)); err == nil {
		t.Fatal("NULL scanned as a required key")
	}

	seen := map[string]bool{}
	after := ""
	for {
		page, err := store.Organizations(ctx, after, 1)
		if err != nil {
			t.Fatal(err)
		}
		for _, org := range page.Items {
			if seen[org.ID] {
				t.Fatal("cursor repeated an organization")
			}
			seen[org.ID] = true
		}
		if page.NextAfter == "" {
			break
		}
		after = page.NextAfter
	}
	if !seen[first.ID] || !seen[second.ID] {
		t.Fatal("cursor skipped an organization")
	}
	if _, err := store.Member(ctx, ParseKey[Organization](second.ID), ParseKey[Member](member.ID)); !errors.Is(err, ErrNotFound) {
		t.Fatal("foreign Member lookup", err)
	}
}

func TestGrantAndSessionIdentityReferences(t *testing.T) {
	ctx, store := t.Context(), testStore(t)
	first, _ := organizationAndMember(t, store)
	second, _ := organizationAndMember(t, store)
	member, factor := administratorMember(t, store, first.ID, 1)
	_, other := administratorMember(t, store, second.ID, 2)
	actor := administratorActor(t, store, member, factor)
	// A single grant must point to the same binding, subject and organization.
	var valid bool
	err := store.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM oidc_grants g
 JOIN authentication_sessions s ON s.id=g.session_id
 JOIN member_auth_factor_bindings b ON b.id=g.binding_id
 WHERE g.id=$1 AND g.member_id=b.member_id AND g.organization_id=b.organization_id
 AND g.authentication_factor_id=b.authentication_factor_id AND g.authentication_factor_id=s.authentication_factor_id)`, actor.GrantID).Scan(&valid)
	if err != nil || !valid {
		t.Fatal(valid, err)
	}
	for _, tc := range []struct{ field, id, code string }{
		{"organizationId", second.ID, "23503"},
		{"factorId", other.ID, "23503"},
		{"memberId", first.ID, "23503"},
	} {
		_, err := store.pool.Exec(ctx, "UPDATE oidc_grants SET data=data||jsonb_build_object($2::text,$3::text) WHERE id=$1", actor.GrantID, tc.field, tc.id)
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != tc.code {
			t.Fatalf("%s: %v", tc.field, err)
		}
	}
	if _, err := store.pool.Exec(ctx, "UPDATE oidc_grants SET data=data-'memberId'-'organizationId'-'bindingId' WHERE id=$1", actor.GrantID); err != nil {
		t.Fatal(err)
	}
	err = store.pool.QueryRow(ctx, "SELECT member_id IS NULL AND binding_id IS NULL AND organization_id IS NULL AND authentication_factor_id=$2 FROM oidc_grants WHERE id=$1", actor.GrantID, ParseKey[Factor](factor.ID)).Scan(&valid)
	if err != nil || !valid {
		t.Fatal("factor-only grant", err)
	}
}
