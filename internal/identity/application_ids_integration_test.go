//go:build integration

package identity

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestConcurrentApplicationRegistrationIDs(t *testing.T) {
	store := testStore(t)
	ctx := t.Context()
	operator := OperatorPrincipal()
	const name = "Shared display name"
	var ids [4]string
	var group sync.WaitGroup
	for i := range ids {
		group.Go(func() {
			if i%2 == 0 {
				app, err := store.CreateOIDCClient(ctx, operator, OIDCClientRegistration{Client: OIDCClient{SubjectKind: "member", SecretSHA256: strings.Repeat("a", 64), RedirectURIs: []string{"https://example.test/callback"}}, DisplayName: name, OwnerOrganizationID: store.SystemOrganizationID()}, OIDCURLPolicy{})
				if err != nil {
					t.Error(err)
					return
				}
				ids[i] = app.ClientID
			} else {
				entity := "https://a.example.test"
				if i == 3 {
					entity = "https://b.example.test"
				}
				sp, err := store.PutSAMLServiceProvider(ctx, operator, SAMLServiceProvider{DisplayName: name, EntityID: entity, OrganizationID: store.SystemOrganizationID(), ACSURL: "https://example.test/acs", Enabled: true, AllowUnsignedRequests: true}, false)
				if err != nil {
					t.Error(err)
					return
				}
				ids[i] = sp.ID
			}
		})
	}
	group.Wait()
	seen := map[string]bool{}
	for i, id := range ids {
		if !ValidID(id, ApplicationKind) || seen[id] {
			t.Fatalf("invalid or repeated registration ID %q", id)
		}
		seen[id] = true
		var count int
		query := `SELECT count(*) FROM oidc_application_enablements e
 JOIN management_application_identities i ON i.id=e.owner_identity_id AND i.organization_id=e.organization_id AND i.client_id=e.client_id
 WHERE e.client_id=$1 AND e.organization_id=system_organization_id() AND i.id<>e.activation_id AND NOT i.assigned`
		if i%2 == 1 {
			query = `SELECT count(*) FROM saml_application_enablements WHERE service_provider_id=$1
 AND organization_id=system_organization_id() AND attributes=ARRAY['DisplayName','Email','OrganizationID']`
		}
		if err := store.pool.QueryRow(ctx, query, id).Scan(&count); err != nil || count != 1 {
			t.Fatal("expected exactly one owner enrollment", count, err)
		}
	}
	// Force a cross-protocol collision that concurrent random allocations are
	// unlikely to encounter. The database must reject the entire registration.
	_, err := store.pool.Exec(ctx, `INSERT INTO saml_service_providers(id,entity_id,organization_id,revision,data)
		VALUES (resource_uuid($1,'app'),'urn:test:collision',system_organization_id(),1,'{}')`, ids[0])
	var conflict *pgconn.PgError
	if !errors.As(err, &conflict) || conflict.Code != "23505" || conflict.ConstraintName != "resource_ids_pkey" {
		t.Fatalf("shared application ID reservation did not reject collision: %v", err)
	}
}

func TestOIDCOwnerEnrollment(t *testing.T) {
	ctx, s, op := t.Context(), testStore(t), OperatorPrincipal()
	owner, _ := organizationAndMember(t, s)
	service := NewManagementService(s, nil, nil, 0)
	if err := service.SetOIDCSignInDefault(ctx, op, owner.ID, false); err != nil {
		t.Fatal(err)
	}
	client, _ := directoryRegistration(t, s, owner.ID)
	read := func(allowed bool) (string, string) {
		t.Helper()
		var subject, activation string
		var ok bool
		err := s.pool.QueryRow(ctx, `SELECT i.id,p.activation_id,p.allowed=$3 AND NOT i.assigned
 AND NOT i.directory_provisioning AND NOT i.service_enabled AND i.member_lookup_grant IS NULL
 AND i.enrollment_read_grant IS NULL AND i.group_directory_read_grant IS NULL
 AND EXISTS (SELECT FROM management_events WHERE organization_uuid=i.organization_id
   AND action='oidc.application.create' AND changes->>'clientId'=i.client_id::text AND changes @> '{"ownerEnrolled":true}')
 FROM management_application_identities i JOIN oidc_organization_application_policies p USING (organization_id,client_id)
 WHERE i.organization_id=$1 AND i.client_id=$2`, owner.ID, client, allowed).Scan(&subject, &activation, &ok)
		if err != nil || !ok || subject == activation {
			t.Fatal("unexpected owner enrollment or authority", err)
		}
		return subject, activation
	}
	subject, activation := read(true)
	for range 2 {
		if err := service.SetOIDCSignInPolicy(ctx, op, owner.ID, client, "block"); err != nil {
			t.Fatal(err)
		}
	}
	if id, after := read(false); id != subject || after == activation {
		t.Fatal("blocking must replace only the activation")
	}
	if _, err := s.RotateOIDCClientSecret(ctx, op, owner.ID, client, 1, strings.Repeat("b", 64)); err != nil {
		t.Fatal(err)
	}
	if err := service.SetOIDCSignInPolicy(ctx, op, owner.ID, client, "inherit"); err != nil {
		t.Fatal(err)
	}
	if id, _ := read(true); id != subject {
		t.Fatal("credential rotation changed subject")
	}
	protected, err := s.CreateOIDCClient(ctx, op, OIDCClientRegistration{
		OwnerOrganizationID: s.SystemOrganizationID(), System: true,
		Client: OIDCClient{SubjectKind: "member", SecretSHA256: strings.Repeat("c", 64), RedirectURIs: []string{"https://example.test/console"}},
	}, OIDCURLPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	var isolated bool
	if err := s.pool.QueryRow(ctx, `SELECT NOT EXISTS(SELECT FROM oidc_application_enablements WHERE client_id=$1)
 AND NOT EXISTS(SELECT FROM management_application_identities WHERE client_id=$1)`, protected.ClientID).Scan(&isolated); err != nil || !isolated {
		t.Fatal("protected client received an owner enrollment", err)
	}
}

func TestDatabaseUpgradeChecksApplicationInventoryBeforeCommit(t *testing.T) {
	useSourceFormat(t)
	dsn := baselineDatabase(t)
	ctx := t.Context()
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = conn.Exec(ctx, `INSERT INTO saml_service_providers(id,entity_id,organization_id,revision,data,retired_at)
	VALUES('app_00jsckx0jw4bb31md670kvqht65','urn:example:sp','org_system',1,'{"id":"app_00jsckx0jw4bb31md670kvqht65"}',now())`); err != nil {
		t.Fatal(err)
	}
	conn.Close(ctx)
	legacy := []OIDCClientRegistration{{Client: OIDCClient{ID: "app_00jsckx0jw4bb31md670kvqht65", SecretSHA256: strings.Repeat("a", 64)}, DisplayName: "Protected console", System: true}}
	plan, err := PlanApplicationIDs(ctx, dsn, func() ([]OIDCClientRegistration, error) { return legacy, nil }, nil)
	if err != nil {
		t.Fatal(err)
	}
	apply := func(rows []ApplicationIDAssignment) error {
		_, err := UpgradeDatabase(ctx, dsn, func(ctx context.Context, s string, version int) (UpgradePreparation, error) {
			prep, err := syntheticBackup(ctx, s, version)
			prep.ApplicationIDs, prep.OIDCClients = rows, legacy
			return prep, err
		})
		return err
	}
	if err := apply(plan[:1]); err == nil {
		t.Fatal("missing mapping committed")
	}
	assertBaseline(t, dsn)
	if err := apply(plan); err != nil {
		t.Fatal(err)
	}
	store, err := openSource52(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	client, err := store.OIDCClient(ctx, plan[0].NewID)
	if err != nil || !client.System || client.Client.ID != plan[0].NewID {
		t.Fatal("console registration lost", err)
	}
	sp, err := readSAMLProvider(store.pool.QueryRow(ctx, selectCheckpointSAML+" WHERE entity_id=$1", "urn:example:sp"))
	if err != nil || !sp.Retired || sp.ID != plan[1].NewID {
		t.Fatal("retired SP reservation lost", err)
	}
}
