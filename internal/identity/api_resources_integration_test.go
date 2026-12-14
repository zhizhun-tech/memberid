//go:build integration

package identity

import (
	"errors"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

const apiTestIssuer = "https://issuer.example.test"

func apiTestInput(uri string) APIResourceInput {
	return APIResourceInput{ResourceURI: uri, DisplayName: "Reports", Scopes: []APIScope{{"read", "Read reports"}, {"publish", "Publish reports"}}}
}

func TestAPIResourceOwnership(t *testing.T) {
	ctx, s := t.Context(), testStore(t)
	service := NewManagementService(s, nil, nil, 0)
	owner, _ := organizationAndMember(t, s)
	other, _ := organizationAndMember(t, s)
	admin := func(org string, n int) Principal {
		m, f := administratorMember(t, s, org, n)
		return administratorActor(t, s, m, f).Principal()
	}
	a, b := admin(owner.ID, 71), admin(other.ID, 72)
	input := apiTestInput("https://api.example.test/reports")
	first, err := service.CreateAPIResource(ctx, a, owner.ID, apiTestIssuer, input)
	if err != nil || !ValidID(first.ID, APIResourceKind) || first.OwnerOrganizationID != owner.ID || !first.Enabled || first.Revision != 1 {
		t.Fatal(first, err)
	}
	if _, err := service.CreateAPIResource(ctx, b, other.ID, apiTestIssuer, input); !errors.Is(err, ErrConflict) {
		t.Fatal("duplicate audience", err)
	}
	second, err := service.CreateAPIResource(ctx, b, other.ID, apiTestIssuer, apiTestInput(input.ResourceURI+"/"))
	if err != nil || first.ScopeToken("read") == second.ScopeToken("read") || evidenceScope.MatchString(first.ScopeToken("read")) {
		t.Fatal(second, err)
	}
	items, err := service.APIResources(ctx, b, other.ID)
	if err != nil || len(items) != 1 || items[0].ID != second.ID {
		t.Fatal(items, err)
	}
	if _, err := service.APIResources(ctx, b, owner.ID); !errors.Is(err, ErrForbidden) {
		t.Fatal("foreign list", err)
	}
	if _, err := service.APIResource(ctx, b, other.ID, first.ID); !errors.Is(err, ErrNotFound) {
		t.Fatal("foreign item", err)
	}
	change := APIResourceChange{ExpectedRevision: 1, DisplayName: "Updated", Scopes: input.Scopes[:1]}
	for org, want := range map[string]error{owner.ID: ErrForbidden, other.ID: ErrNotFound} {
		if _, err := service.UpdateAPIResource(ctx, b, org, first.ID, change); !errors.Is(err, want) {
			t.Fatal("foreign update", org, err)
		}
	}
	updated, err := service.UpdateAPIResource(ctx, a, owner.ID, first.ID, change)
	if err != nil || updated.Revision != 2 || len(updated.Scopes) != 1 || updated.ResourceURI != input.ResourceURI {
		t.Fatal(updated, err)
	}
	if _, err := service.UpdateAPIResource(ctx, a, owner.ID, first.ID, change); !errors.Is(err, ErrConflict) {
		t.Fatal("stale revision", err)
	}
	enabled := false
	disabled, err := service.UpdateAPIResource(ctx, a, owner.ID, first.ID, APIResourceChange{ExpectedRevision: 2, Enabled: &enabled})
	if err != nil || disabled.Enabled || disabled.Revision != 3 {
		t.Fatal(disabled, err)
	}
	if _, err := service.CreateAPIResource(ctx, b, other.ID, apiTestIssuer, input); !errors.Is(err, ErrConflict) {
		t.Fatal("disabled audience reused", err)
	}
	events, err := s.ManagementEvents(ctx, owner.ID, "", 0)
	if err != nil || len(events) < 3 || events[0].Action != "oauth.resource.status.update" || events[1].Snapshot.TargetName != "Updated" || !strings.Contains(string(events[1].Previous), "publish") || events[2].Action != "oauth.resource.create" {
		t.Fatal(events, err)
	}
}

func TestAPIVerifierAuthority(t *testing.T) {
	ctx, s := t.Context(), testStore(t)
	service := NewManagementService(s, nil, nil, 0)
	owner, _ := organizationAndMember(t, s)
	other, _ := organizationAndMember(t, s)
	admin := func(org string, n int) Principal {
		member, factor := administratorMember(t, s, org, n)
		return administratorActor(t, s, member, factor).Principal()
	}
	a, b := admin(owner.ID, 76), admin(other.ID, 77)
	input := apiTestInput("https://verify.example.test")
	r, err := service.CreateAPIResource(ctx, a, owner.ID, apiTestIssuer, input)
	if err != nil {
		t.Fatal(err)
	}
	hash := strings.Repeat("a", 64)
	change := APIVerifierChange{OrganizationID: other.ID, Operation: "issue", ExpectedResourceRevision: 1}
	for _, p := range []Principal{b, OperatorPrincipal()} {
		if _, err := service.SetAPIVerifier(ctx, p, owner.ID, r.ID, change, hash); !errors.Is(err, ErrForbidden) {
			t.Fatal("unauthorized issuance", err)
		}
		if _, err := service.APIVerifiers(ctx, p, owner.ID, r.ID); !errors.Is(err, ErrForbidden) {
			t.Fatal("unauthorized list", err)
		}
	}
	if _, err := service.SetAPIVerifier(ctx, b, other.ID, r.ID, change, hash); !errors.Is(err, ErrNotFound) {
		t.Fatal("foreign API", err)
	}
	issued, err := service.SetAPIVerifier(ctx, a, owner.ID, r.ID, change, hash)
	if err != nil {
		t.Fatal(err)
	}
	client, err := s.ResolveOAuthClient(ctx, issued.VerifierID)
	if err != nil || client.Kind != VerifierClient {
		t.Fatal("verifier registration", err)
	}
	if _, _, err = s.AuthenticateAPIVerifier(ctx, client, strings.Repeat("b", 64)); !errors.Is(err, ErrNotFound) {
		t.Fatal("wrong key accepted")
	}
	// A generation cannot be relabeled as a different kind of client or
	// given a different secret without reserving a new UUID.
	for _, alias := range []string{VerifierPrefix + client.id.String(), DelegationClientPrefix + client.id.String(), "other." + client.id.String()} {
		if _, err := s.ResolveOAuthClient(ctx, alias); !errors.Is(err, ErrNotFound) {
			t.Fatal("accepted an alias for a verifier", err)
		}
	}
	_, err = s.pool.Exec(ctx, "INSERT INTO resource_ids(id,kind) VALUES($1,'binding')", client.id)
	requireResourceError(t, err, "23505")
	_, err = s.pool.Exec(ctx, "UPDATE oauth_api_verifiers SET secret_sha256='changed'")
	requireResourceError(t, err, "23514")
	change.ExpectedRevision = issued.Revision
	rotated, err := service.SetAPIVerifier(ctx, a, owner.ID, r.ID, change, hash)
	if err != nil || rotated.VerifierID == issued.VerifierID {
		t.Fatal("rotation did not allocate a fresh ID", err)
	}
	if _, err := s.ResolveOAuthClient(ctx, issued.VerifierID); !errors.Is(err, ErrNotFound) {
		t.Fatal("rotation retained the old registration", err)
	}
	if _, _, err := s.AuthenticateAPIVerifier(ctx, client, hash); !errors.Is(err, ErrNotFound) {
		t.Fatal("rotation retained a previously resolved client", err)
	}
	_, err = s.pool.Exec(ctx, "UPDATE oauth_api_verifiers SET verifier_id=$1", client.id)
	requireResourceError(t, err, "23505")
	client, err = s.ResolveOAuthClient(ctx, rotated.VerifierID)
	if err != nil || client.Kind != VerifierClient || client.id.Bytes[6]>>4 != 4 {
		t.Fatal("failed collision did not preserve the new registration", err)
	}
	if _, _, err := s.AuthenticateAPIVerifier(ctx, client, hash); err != nil {
		t.Fatal("new verifier unusable after rollback", err)
	}
	history, err := s.ManagementEvents(ctx, owner.ID, "", 0)
	if err != nil || len(history) == 0 || history[0].Action != "oauth.resource.verifier.issue" || strings.Contains(string(history[0].Changes), hash) {
		t.Fatal("unsafe or missing audit entry")
	}
	if _, err := service.UpdateAPIResource(ctx, a, owner.ID, r.ID, APIResourceChange{ExpectedRevision: 1, DisplayName: "Updated", Scopes: input.Scopes}); err != nil {
		t.Fatal(err)
	}
	if _, _, err = s.AuthenticateAPIVerifier(ctx, client, hash); !errors.Is(err, ErrNotFound) {
		t.Fatal("stale verifier")
	}
}

func TestAPIResourceEvidenceSeparation(t *testing.T) {
	ctx, s := t.Context(), testStore(t)
	service, p := NewManagementService(s, nil, nil, 0), OperatorPrincipal()
	owner := s.SystemOrganizationID()
	input := apiTestInput("https://api.example.test")
	if _, err := service.CreateAPIResource(ctx, p, owner, apiTestIssuer, input); err != nil {
		t.Fatal(err)
	}
	client := OIDCApplication{DisplayName: "Reader", RedirectURIs: []string{"https://client.example.test/cb"}, EvidenceAudience: input.ResourceURI, EvidenceScope: "read"}
	create := func() (OIDCApplication, error) {
		return service.CreateOIDCApplication(ctx, p, "", client, strings.Repeat("a", 64), OIDCURLPolicy{})
	}
	if _, err := create(); !errors.Is(err, ErrConflict) {
		t.Fatal("evidence reused API", err)
	}
	client.EvidenceAudience = "https://evidence.example.test"
	app, err := create()
	if err != nil {
		t.Fatal(err)
	}
	change := OIDCApplicationChange{ExpectedRevision: app.Revision, DisplayName: app.DisplayName, RedirectURIs: app.RedirectURIs, EvidenceScope: &client.EvidenceScope, EvidenceAudience: &input.ResourceURI}
	if _, err := service.UpdateOIDCApplication(ctx, p, "", app.ClientID, change, OIDCURLPolicy{}); !errors.Is(err, ErrConflict) {
		t.Fatal("edit reused API", err)
	}
	empty := ""
	change.EvidenceScope, change.EvidenceAudience = &empty, &empty
	if _, err := service.UpdateOIDCApplication(ctx, p, "", app.ClientID, change, OIDCURLPolicy{}); err != nil {
		t.Fatal(err)
	}
	if _, err := service.CreateAPIResource(ctx, p, owner, apiTestIssuer, apiTestInput(client.EvidenceAudience)); !errors.Is(err, ErrConflict) {
		t.Fatal("reassigned old evidence audience", err)
	}
}

func TestSchema51UpgradeReservesEvidenceAudiences(t *testing.T) {
	useSourceFormat(t)
	ctx, dsn := t.Context(), baselineDatabase(t)
	source := recoveryConnection(t, dsn)
	prepared, err := syntheticBackup(ctx, "", 26)
	if err != nil {
		t.Fatal(err)
	}
	id, err := NewID(ApplicationKind)
	if err != nil {
		t.Fatal(err)
	}
	const uri = "https://evidence.example.test"
	if err := pgx.BeginFunc(ctx, source, func(tx pgx.Tx) error {
		if err := applyDatabaseMigrations(ctx, tx, 26, 51, prepared); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO oidc_clients(client_id,display_name,enabled,system,revision,registration,owner_organization_id)
    VALUES($1,'Legacy',false,false,7,jsonb_build_object('client_id',$1::text,'subjectKind','member','organizationId',system_organization_id(),'evidenceAudience',$2::text,'evidenceScope','proof.read'),system_organization_id())`, id, uri)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	closeUpgradeFixture(t, source)
	if _, err := UpgradeDatabase(ctx, dsn, syntheticBackup); err != nil {
		t.Fatal(err)
	}
	s, err := openSource52(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	client, err := s.OIDCClient(ctx, id)
	if err != nil || client.Revision != 7 || client.Enabled || client.Client.EvidenceAudience != uri {
		t.Fatal(client, err)
	}
	service := NewManagementService(s, nil, nil, 0)
	if _, err := service.CreateAPIResource(ctx, OperatorPrincipal(), s.SystemOrganizationID(), apiTestIssuer, apiTestInput(uri)); !errors.Is(err, ErrConflict) {
		t.Fatal("existing evidence audience reused", err)
	}
}
