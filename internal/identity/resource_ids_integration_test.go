//go:build integration

package identity

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/zhizhun-tech/memberid/internal/testdb"
)

func requireResourceError(t *testing.T, err error, code string) {
	t.Helper()
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != code {
		t.Fatalf("wanted SQLSTATE %s, got %v", code, err)
	}
}

func TestResourceIDTransactions(t *testing.T) {
	ctx, store := t.Context(), testStore(t)
	query := func(sql string, args ...any) {
		t.Helper()
		var ok bool
		if err := store.pool.QueryRow(ctx, sql, args...).Scan(&ok); err != nil || !ok {
			t.Fatal(sql, err)
		}
	}
	reject := func(code, sql string) {
		t.Helper()
		_, err := store.pool.Exec(ctx, sql)
		requireResourceError(t, err, code)
	}
	query(`SELECT count(*)=2 AND bool_and(
        (id=system_organization_id() AND kind='organization' AND NOT retired)
        OR (id=(SELECT root_member_id FROM installation_identities) AND kind='member' AND retired))
        FROM resource_ids`)
	reject("23505", `INSERT INTO members(id,organization_id,display_name)
        SELECT root_member_id,system_organization_id(),'Not root' FROM installation_identities`)
	reject("23514", `INSERT INTO organizations(id,display_name,resource_kind) VALUES(uuidv7(),'Wrong kind','member')`)
	reject("23514", `UPDATE resource_ids SET kind='member' WHERE kind='organization'`)
	reject("23514", `DELETE FROM resource_ids WHERE retired`)
	reject("23514", `UPDATE resource_ids SET retired=false WHERE retired`)
	reject("23514", `UPDATE organizations SET id=uuidv7()`)
	reject("23503", `INSERT INTO application_withdrawals(organization_id,application_id,resource_kind)
            SELECT id,id,'oidcApplication' FROM organizations`)

	var id string
	if err := store.pool.QueryRow(ctx, "SELECT gen_random_uuid()::text").Scan(&id); err != nil {
		t.Fatal(err)
	}
	const createOrg = "INSERT INTO organizations(id,display_name) VALUES($1,'New')"
	const createMember = "INSERT INTO members(id,organization_id,display_name) VALUES($1,system_organization_id(),'New')"
	rollback := errors.New("cancel registration")
	if err := pgx.BeginFunc(ctx, store.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, createOrg, id); err != nil {
			return err
		}
		var exists bool
		if err := tx.QueryRow(ctx, "SELECT EXISTS(SELECT FROM resource_ids WHERE id=$1)", id).Scan(&exists); err != nil || !exists {
			return errors.New("missing transactional registration")
		}
		return rollback
	}); !errors.Is(err, rollback) {
		t.Fatal(err)
	}
	query("SELECT NOT EXISTS(SELECT FROM resource_ids WHERE id=$1)", id)

	// Independent inserts can each satisfy their own PK. Exactly one must
	// commit the global reservation, including at concurrent first use.
	start := make(chan struct{})
	results := make(chan error, 2)
	for _, stmt := range []string{createOrg, createMember} {
		go func() {
			<-start
			_, err := store.pool.Exec(ctx, stmt, id)
			results <- err
		}()
	}
	close(start)
	first, second := <-results, <-results
	if first != nil {
		first, second = second, first
	}
	if first != nil {
		t.Fatal("both candidates failed", first, second)
	}
	requireResourceError(t, second, "23505")
	query(`SELECT count(*)=1 AND bool_and(kind=resource_kind) FROM resource_ids JOIN
        (SELECT id,resource_kind FROM organizations UNION ALL SELECT id,resource_kind FROM members) owners USING(id) WHERE id=$1`, id)
	if err := pgx.BeginFunc(ctx, store.pool, func(tx pgx.Tx) error {
		for _, table := range []string{"members", "organizations"} {
			if _, err := tx.Exec(ctx, "DELETE FROM "+table+" WHERE id=$1", id); err != nil {
				return err
			}
		}
		return rollback
	}); !errors.Is(err, rollback) {
		t.Fatal(err)
	}
	query("SELECT NOT retired FROM resource_ids WHERE id=$1", id)
	for _, table := range []string{"members", "organizations"} {
		if _, err := store.pool.Exec(ctx, "DELETE FROM "+table+" WHERE id=$1", id); err != nil {
			t.Fatal(err)
		}
	}
	query("SELECT retired FROM resource_ids WHERE id=$1", id)
	for _, stmt := range []string{createOrg, createMember} {
		_, err := store.pool.Exec(ctx, stmt, id)
		requireResourceError(t, err, "23505")
	}

	// Repeated requests must not register a discarded candidate UUID.
	for range 2 {
		if _, err := store.EnsureFactor(ctx, "phone", "", "+12025550113"); err != nil {
			t.Fatal(err)
		}
	}
	query("SELECT count(*)=1 FROM resource_ids WHERE kind='authenticationFactor'")
}

func TestProtocolResourceReferences(t *testing.T) {
	checkProtocolResourceReferences(t, testStore(t))
}

func checkProtocolResourceReferences(t *testing.T, store *Store) {
	t.Helper()
	ctx := t.Context()
	_, member := organizationAndMember(t, store)
	var client, session string
	if err := store.pool.QueryRow(ctx, `INSERT INTO oidc_clients(client_id,display_name,enabled,system,revision,registration,owner_organization_id)
		VALUES(gen_random_uuid(),'Grant client',true,false,1,'{}',system_organization_id()) RETURNING client_id`).Scan(&client); err != nil {
		t.Fatal(err)
	}
	if err := store.pool.QueryRow(ctx, `INSERT INTO authentication_sessions(id,secret_hash,verification,expires_at,absolute_expires_at)
		VALUES(gen_random_uuid(),'references','{}',now(),now()) RETURNING id`).Scan(&session); err != nil {
		t.Fatal(err)
	}
	write := func(sql string, args ...any) {
		t.Helper()
		if tag, err := store.pool.Exec(ctx, sql, args...); err != nil || tag.RowsAffected() != 1 {
			t.Fatal(sql, tag, err)
		}
	}
	write(`INSERT INTO authentication_requests(id,client_id,data,expires_at) VALUES(gen_random_uuid(),$1,'{}',now())`, client)
	write(`INSERT INTO oidc_grants(id,client_id,session_id,data,expires_at,absolute_expires_at)
		VALUES(gen_random_uuid(),$1,$2,'{}',now(),now())`, client, session)
	write(`INSERT INTO account_link_requests(id,session_id,data,state,expires_at)
		VALUES(gen_random_uuid(),$1,jsonb_build_object('clientId',$2::text),'ready',now())`, session, client)
	write(`INSERT INTO console_logins(state_hash,browser_hash,verifier,nonce,return_to,switch_member_id,expires_at)
		VALUES('references','browser','verifier','nonce','/',$1,now())`, member.ID)

	for _, stmt := range []string{
		"UPDATE authentication_requests SET client_id=$1 WHERE client_id IS NOT NULL",
		"UPDATE oidc_grants SET client_id=$1",
		"UPDATE account_link_requests SET data=jsonb_build_object('clientId',$1::text)",
		"UPDATE console_logins SET switch_member_id=$1",
	} {
		t.Run(strings.Fields(stmt)[1], func(t *testing.T) {
			for _, id := range []string{store.SystemOrganizationID(), "00000000-0000-4000-8000-000000000001"} {
				_, err := store.pool.Exec(ctx, stmt, id)
				requireResourceError(t, err, "23503")
			}
		})
	}

	// Direct login, linking without a return client and ordinary console login omit these keys.
	write("UPDATE authentication_requests SET client_id=NULL WHERE client_id=$1", client)
	write("UPDATE account_link_requests SET data=data-'clientId' WHERE session_id=$1", session)
	write("UPDATE console_logins SET switch_member_id=NULL WHERE state_hash='references'")
	write("DELETE FROM oidc_clients WHERE client_id=$1", client)
	var retained bool
	if err := store.pool.QueryRow(ctx, `SELECT r.retired AND r.kind='oidcApplication' FROM oidc_grants g
		JOIN resource_ids r ON r.id=g.client_id WHERE g.session_id=$1`, session).Scan(&retained); err != nil || !retained {
		t.Fatal("lost historical grant reference", err)
	}
}

func TestResourceIDUpgrade(t *testing.T) {
	ctx, source := t.Context(), Schema52Fixture(t)
	dsn := source.pool.Config().ConnString()
	organizationAndMember(t, source)
	if _, err := source.pool.Exec(ctx, `INSERT INTO oidc_clients(client_id,display_name,enabled,system,revision,registration,owner_organization_id)
        VALUES(uuidv7(),'Console',true,true,1,'{}',system_organization_id());
        INSERT INTO management_application_identities(id,organization_id,client_id,assigned,revision)
        SELECT uuidv7(),system_organization_id(),client_id,false,1 FROM oidc_clients;
        INSERT INTO saml_service_providers(id,entity_id,organization_id,revision,data,retired_at)
        VALUES(uuidv7(),'urn:example:sp',system_organization_id(),1,'{}',now());
        INSERT INTO application_ids(id) VALUES(uuidv7());
        INSERT INTO application_withdrawals(organization_id,application_id) SELECT system_organization_id(),id FROM application_ids;
        INSERT INTO oauth_api_resources(id,owner_organization_id,resource_uri,display_name,scopes,enabled,revision)
        VALUES(uuidv7(),system_organization_id(),'https://source.example.test','Source','[{"name":"read","description":"Read"}]',true,1)`); err != nil {
		t.Fatal(err)
	}
	seedNativeInventory(t, source)
	if _, err := source.pool.Exec(ctx, "UPDATE oauth_api_delegations SET revision=2 WHERE withdrawn; UPDATE oauth_api_resources SET scopes='[{\"name\":\"read\",\"description\":\"Read\"}]'"); err != nil {
		t.Fatal(err)
	}
	var owner OrganizationID
	var provider ProviderID
	if err := source.pool.QueryRow(ctx, "SELECT organization_id,provider_id FROM feishu_applications").Scan(&owner, &provider); err != nil {
		t.Fatal(err)
	}
	cipher, err := providerCipher(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	aad, err := credentialAAD("feishu", owner, provider, "private-fixture", "private-fixture", 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := source.pool.Exec(ctx, "UPDATE feishu_applications SET secret_ciphertext=$1", cipher.Seal(nil, nil, []byte("fixture"), aad)); err != nil {
		t.Fatal(err)
	}

	// Give the inventory's verifier a current lifecycle on the 0.6.0 source.
	if _, err := source.pool.Exec(ctx, `UPDATE oauth_api_verifiers v
        SET owner_lifecycle=o.lifecycle_revision,consumer_lifecycle=o.lifecycle_revision
        FROM organizations o WHERE v.organization_id=o.id AND o.id=system_organization_id()`); err != nil {
		t.Fatal(err)
	}
	source.Close()
	currentFormat = canonical
	installation := IDManifestInstallation{Issuer: "https://issuer.example.test", ProtocolKey: bytes.Repeat([]byte{1}, 32)}
	plan, _, err := PlanIDReassignment(ctx, dsn, installation, "create", nil)
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := decodeIDManifest(plan, installation.ProtocolKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(ctx, dsn); !errors.Is(err, ErrSchemaRequired) {
		t.Fatal("service opened migration source", err)
	}
	fixture := recoveryConnection(t, dsn)
	dump := recoveryTool(t, fixture, nil, "pg_dump", "--format=custom", "--no-owner", "--no-acl")
	closeUpgradeFixture(t, fixture)
	fail := errors.New("injected report write failure")
	if _, err := UpgradeDatabase(ctx, dsn, func(ctx context.Context, snapshot string, version int) (UpgradePreparation, error) {
		prep, err := cutoverBackup(installation, plan)(ctx, snapshot, version)
		prep.Cutover.SaveReport = func([]APIReviewRequired) error { return fail }
		return prep, err
	}); !errors.Is(err, fail) {
		t.Fatal("expected a late rollback", err)
	}
	if _, _, err := PlanIDReassignment(ctx, dsn, installation, "verify", plan); err != nil {
		t.Fatal("source changed after failed upgrade", err)
	}
	if _, err := UpgradeDatabase(ctx, dsn, cutoverBackup(installation, plan)); err != nil {
		t.Fatal(err)
	}
	store, err := Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if _, err := store.ResolveOAuthClient(ctx, "_verify.12345678-0000-4000-8000-000000000001"); !errors.Is(err, ErrNotFound) {
		t.Fatal("old verifier spelling accepted", err)
	}
	verifier, err := store.ResolveOAuthClient(ctx, "12345678-0000-4000-8000-000000000001")
	if err != nil || verifier.Kind != VerifierClient {
		t.Fatal("lost verifier reservation", err)
	}
	resource, err := store.AuthenticateAPIVerifier(ctx, verifier, "private-fixture")
	covered, coverErr := store.VerifierCovers(ctx, verifier, store.SystemOrganizationID())
	if err != nil || !covered || coverErr != nil || resource.ResourceURI != "https://source.example.test" {
		t.Fatal("upgrade changed verifier authority", err)
	}
	if _, _, err := PlanIDReassignment(ctx, dsn, installation, "verify", plan); err == nil {
		t.Fatal("reassignment accepted a non-source database")
	}
	var n int
	total := len(manifest.Mappings)
	for _, m := range manifest.Mappings {
		if m.UUID != m.TargetUUID {
			total++
		}
	}
	if err := store.pool.QueryRow(ctx, "SELECT count(*) FROM resource_ids WHERE kind NOT IN ('apiVerifier','apiVerifierPolicy')").Scan(&n); err != nil || n != total {
		t.Fatal("unexpected reservation count", n, len(manifest.Mappings), err)
	}
	for _, row := range manifest.Mappings {
		kind := row.Kind
		if kind == "application" {
			kind = map[string]string{"oidc": "oidcApplication", "saml": "samlServiceProvider", "": "reservedApplication"}[row.Protocol]
		}
		terminal := map[string]bool{"reserved": true, "reservedRoot": true, "retired": true, "sourceDeleted": true, "revoked": true, "withdrawn": true, "deleted": true}[row.State]
		var ok bool
		if row.UUID != row.TargetUUID {
			if err := store.pool.QueryRow(ctx, "SELECT retired AND kind=$2 FROM resource_ids WHERE id=$1", row.UUID, kind).Scan(&ok); err != nil || !ok {
				t.Fatal("source slot not retired", kind, err)
			}
		}
		if err := store.pool.QueryRow(ctx, "SELECT kind=$2 AND retired=$3 FROM resource_ids WHERE id=$1", row.TargetUUID, kind, terminal).Scan(&ok); err != nil || !ok {
			t.Fatal("lost source reservation", kind, row.State, err)
		}
	}
	if err := store.pool.QueryRow(ctx, "SELECT count(*) FROM application_withdrawals").Scan(&n); err != nil || n != 3 {
		t.Fatal("lost withdrawals", n, err)
	}
	for _, stmt := range []string{
		"UPDATE saml_service_providers SET retired_at=NULL",
		"UPDATE authentication_providers SET deleted_at=NULL WHERE deleted_at IS NOT NULL",
		"UPDATE member_auth_factor_bindings SET status='active',revoked_at=NULL WHERE factor_type='feishu'",
		"UPDATE oauth_api_delegations SET withdrawn=false WHERE withdrawn",
		"INSERT INTO application_withdrawals(organization_id,application_id,resource_kind) SELECT id,id,'organization' FROM organizations",
	} {
		_, err := store.pool.Exec(ctx, stmt)
		requireResourceError(t, err, "23514")
	}
	_, err = store.pool.Exec(ctx, `INSERT INTO saml_service_providers(id,entity_id,organization_id,revision,data)
        SELECT id,'urn:example:recycled',system_organization_id(),1,'{}' FROM resource_ids WHERE kind='reservedApplication'`)
	requireResourceError(t, err, "23514")
	if _, err := store.pool.Exec(ctx, `UPDATE management_application_identities SET assigned=true,revision=revision+1;
        UPDATE oauth_api_resources SET enabled=true,revision=revision+1;
        DELETE FROM feishu_applications;
        UPDATE oauth_api_delegations SET withdrawn=true WHERE NOT withdrawn`); err != nil {
		t.Fatal(err)
	}
	if err := store.pool.QueryRow(ctx, `SELECT count(*) FROM resource_ids WHERE
        (kind IN ('applicationIdentity','apiResource') AND retired AND uuid_extract_version(id)=4) OR (kind IN ('provider','apiDelegation') AND NOT retired)`).Scan(&n); err != nil || n != 0 {
		t.Fatal("incorrect retirement", n, err)
	}
	checkProtocolResourceReferences(t, store)
	restored := testdb.Create(t)
	dest := recoveryConnection(t, restored)
	recoveryTool(t, dest, dump, "pg_restore", "--exit-on-error", "--no-owner", "--no-acl")
	if _, _, err := PlanIDReassignment(ctx, restored, installation, "verify", plan); err != nil {
		t.Fatal("restored 0.6.0 source", err)
	}
}

func TestResourceIDConflictAbortsUpgrade(t *testing.T) {
	for _, tc := range []struct {
		name, seed, retained string
	}{
		{"cross-kind collision",
			`INSERT INTO members(id,organization_id,display_name)
             VALUES(system_organization_id(),system_organization_id(),'Collision')`,
			"EXISTS(SELECT FROM members WHERE id=system_organization_id())"},
		{"noncanonical verifier",
			`INSERT INTO oauth_api_resources(id,owner_organization_id,resource_uri,display_name,scopes,enabled,revision)
             VALUES(uuidv7(),system_organization_id(),'https://api.example.test','API','["read"]',true,1);
             INSERT INTO oauth_api_verifiers(resource_id,organization_id,verifier_id,secret_sha256,revision,resource_revision,owner_lifecycle,consumer_lifecycle)
             SELECT id,system_organization_id(),'_delegate.'||gen_random_uuid(),'fixture',1,1,1,1 FROM oauth_api_resources`,
			"EXISTS(SELECT FROM oauth_api_verifiers WHERE starts_with(verifier_id,'_delegate.'))"},
		{"missing reservation",
			`INSERT INTO saml_service_providers(id,entity_id,organization_id,revision,data)
             VALUES(uuidv7(),'urn:example:missing',system_organization_id(),1,'{}');
             DELETE FROM application_ids`,
			"EXISTS(SELECT FROM saml_service_providers) AND NOT EXISTS(SELECT FROM application_ids)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, source := t.Context(), Schema52Fixture(t)
			dsn := source.pool.Config().ConnString()
			source.Close()
			installation := IDManifestInstallation{Issuer: "https://issuer.example.test", ProtocolKey: bytes.Repeat([]byte{1}, 32)}
			plan, _, err := PlanIDReassignment(ctx, dsn, installation, "create", nil)
			if err != nil {
				t.Fatal(err)
			}
			fixture := recoveryConnection(t, dsn)
			if _, err := fixture.Exec(ctx, tc.seed); err != nil {
				t.Fatal(err)
			}
			closeUpgradeFixture(t, fixture)
			_, err = UpgradeDatabase(ctx, dsn, cutoverBackup(installation, plan))
			if err == nil || !strings.Contains(err.Error(), "resolve blockers") {
				t.Fatal("expected an inventory blocker", err)
			}
			check := recoveryConnection(t, dsn)
			var intact bool
			if err := check.QueryRow(ctx, `SELECT version=52 AND to_regclass('resource_ids') IS NULL
                AND NOT EXISTS(SELECT FROM database_upgrades) AND `+tc.retained+" FROM memberid_schema").Scan(&intact); err != nil || !intact {
				t.Fatal("failed upgrade changed source", err)
			}
		})
	}
}

func cutoverBackup(in IDManifestInstallation, plan []byte) func(context.Context, string, int) (UpgradePreparation, error) {
	return func(ctx context.Context, snapshot string, version int) (UpgradePreparation, error) {
		prep, err := syntheticBackup(ctx, snapshot, version)
		prep.ProviderKey = make([]byte, 32)
		prep.Cutover = &IDCutover{Installation: in, Manifest: plan, Digest: sha256.Sum256(plan), QuietSince: time.Now().Add(-2 * time.Hour), SaveReport: func([]APIReviewRequired) error { return nil }}
		return prep, err
	}
}
