//go:build integration

package identity

import (
	"errors"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/zhizhun-tech/memberid/internal/testdb"
)

const apiTestIssuer = "https://issuer.example.test"

func apiTestInput(uri string) APIResourceInput {
	return APIResourceInput{ResourceURI: &uri, DisplayName: "Reports", Scopes: []APIScope{{Name: "read", Description: "Read reports"}, {Name: "publish", Description: "Publish reports"}}}
}

func seedVerifiedDomain(t *testing.T, s *Store, owner, name string) {
	t.Helper()
	if _, err := s.pool.Exec(t.Context(), "INSERT INTO organization_domains(organization_id,name,verified_at) VALUES($1,$2,now())", keyOf[Organization](owner), name); err != nil {
		t.Fatal(err)
	}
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
	seedVerifiedDomain(t, s, owner.ID, "example.test")
	seedVerifiedDomain(t, s, other.ID, "other.test")
	input := apiTestInput("https://api.example.test/reports")
	first, err := service.CreateAPIResource(ctx, a, owner.ID, apiTestIssuer, input)
	if err != nil || !ValidID(first.ID, APIResourceKind) || first.OwnerOrganizationID != owner.ID || !first.Enabled || first.Revision != 1 {
		t.Fatal(first, err)
	}
	if _, err := service.CreateAPIResource(ctx, b, other.ID, apiTestIssuer, input); !errors.Is(err, ErrConflict) {
		t.Fatal("duplicate audience", err)
	}
	if _, err := service.CreateAPIResource(ctx, b, other.ID, apiTestIssuer, apiTestInput(first.ResourceURI+"/")); !errors.Is(err, ErrVerifiedDomainRequired) {
		t.Fatal("foreign host", err)
	}
	second, err := service.CreateAPIResource(ctx, b, other.ID, apiTestIssuer, apiTestInput("https://api.other.test/reports/"))
	if err != nil || first.ScopeToken("read") == second.ScopeToken("read") || evidenceScope.MatchString(first.ScopeToken("read")) ||
		first.Scopes[0].ID == second.Scopes[0].ID {
		t.Fatal(second, err)
	}
	if _, err := service.CreateAPIResource(ctx, a, owner.ID, apiTestIssuer, APIResourceInput{
		DisplayName: "Third", Scopes: second.Scopes,
	}); !errors.Is(err, ErrInvalid) {
		t.Fatal("accepted caller-assigned permission IDs", err)
	}
	items, err := service.APIResources(ctx, b, other.ID)
	if err != nil || len(items) != 1 || items[0].ID != second.ID ||
		items[0].DefaultURI != "api://"+second.ID || len(items[0].CustomURIs) != 1 || items[0].CustomURIs[0] != second.ResourceURI {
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
		if _, err := service.UpdateAPIResource(ctx, b, org, first.ID, apiTestIssuer, change); !errors.Is(err, want) {
			t.Fatal("foreign update", org, err)
		}
	}
	updated, err := service.UpdateAPIResource(ctx, a, owner.ID, first.ID, apiTestIssuer, change)
	if err != nil || updated.Revision != 2 || len(updated.Scopes) != 1 || updated.ResourceURI != first.ResourceURI {
		t.Fatal(updated, err)
	}
	if _, err := service.UpdateAPIResource(ctx, a, owner.ID, first.ID, apiTestIssuer, change); !errors.Is(err, ErrConflict) {
		t.Fatal("stale revision", err)
	}
	enabled := false
	disabled, err := service.UpdateAPIResource(ctx, a, owner.ID, first.ID, apiTestIssuer, APIResourceChange{ExpectedRevision: 2, Enabled: &enabled})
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
	seedVerifiedDomain(t, s, owner.ID, "example.test")
	input := apiTestInput("https://verify.example.test")
	r, err := service.CreateAPIResource(ctx, a, owner.ID, apiTestIssuer, input)
	if err != nil {
		t.Fatal(err)
	}
	hash := strings.Repeat("a", 64)
	change := APIVerifierChange{DisplayName: "Dedicated", OrganizationIDs: []string{other.ID}, Operation: "issue", ExpectedResourceRevision: 1}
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
	client, err := s.ResolveOAuthClient(ctx, issued.CredentialID)
	if err != nil || client.Kind != VerifierClient {
		t.Fatal("verifier registration", err)
	}
	if _, err = s.AuthenticateAPIVerifier(ctx, client, strings.Repeat("b", 64)); !errors.Is(err, ErrNotFound) {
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
	change = APIVerifierChange{ID: issued.ID, Operation: "issue", ExpectedRevision: issued.Revision, ExpectedResourceRevision: 1}
	rotated, err := service.SetAPIVerifier(ctx, a, owner.ID, r.ID, change, hash)
	if err != nil || rotated.CredentialID == issued.CredentialID {
		t.Fatal("rotation did not allocate a fresh ID", err)
	}
	if _, err := s.ResolveOAuthClient(ctx, issued.CredentialID); !errors.Is(err, ErrNotFound) {
		t.Fatal("rotation retained the old registration", err)
	}
	if _, err := s.AuthenticateAPIVerifier(ctx, client, hash); !errors.Is(err, ErrNotFound) {
		t.Fatal("rotation retained a previously resolved client", err)
	}
	_, err = s.pool.Exec(ctx, "INSERT INTO oauth_api_verifiers(policy_id,verifier_id,secret_sha256) SELECT policy_id,$1,secret_sha256 FROM oauth_api_verifiers", client.id)
	requireResourceError(t, err, "23505")
	client, err = s.ResolveOAuthClient(ctx, rotated.CredentialID)
	if err != nil || client.Kind != VerifierClient || client.id.Bytes[6]>>4 != 4 {
		t.Fatal("failed collision did not preserve the new registration", err)
	}
	if _, err := s.AuthenticateAPIVerifier(ctx, client, hash); err != nil {
		t.Fatal("new verifier unusable after rollback", err)
	}
	history, err := s.ManagementEvents(ctx, owner.ID, "", 0)
	if err != nil || len(history) == 0 || history[0].Action != "oauth.resource.verifier.issue" || strings.Contains(string(history[0].Changes), hash) {
		t.Fatal("unsafe or missing audit entry")
	}
	shared, err := service.SetAPIVerifier(ctx, a, owner.ID, r.ID, APIVerifierChange{Operation: "issue", DisplayName: "Regional", OrganizationIDs: []string{owner.ID, other.ID}, ExpectedResourceRevision: 1}, hash)
	if err != nil {
		t.Fatal(err)
	}
	regional, err := s.ResolveOAuthClient(ctx, shared.CredentialID)
	if err != nil {
		t.Fatal(err)
	}
	for _, state := range []string{"disabled", "enabled"} {
		actor := OperatorPrincipal()
		if state == "disabled" {
			var impact *AdministratorImpact
			if _, err := s.UpdateOrganization(ctx, actor, other.ID, OrganizationChange{Status: &state}); !errors.As(err, &impact) || !impact.LosesLastAdministrator {
				t.Fatal("expected impact review", err)
			}
			actor = actor.WithImpactConfirmation(impact.Confirmation)
		}
		if _, err := s.UpdateOrganization(ctx, actor, other.ID, OrganizationChange{Status: &state}); err != nil {
			t.Fatal(err)
		}
		if ok, err := s.VerifierCovers(ctx, regional, other.ID); err != nil || ok {
			t.Fatal("invalidated coverage", err)
		}
		if ok, err := s.VerifierCovers(ctx, regional, owner.ID); err != nil || !ok {
			t.Fatal("unaffected coverage", err)
		}
		if _, err := s.AuthenticateAPIVerifier(ctx, client, hash); !errors.Is(err, ErrNotFound) {
			t.Fatal("single-organization credential survived invalidation", err)
		}
	}
	if _, err := service.UpdateAPIResource(ctx, a, owner.ID, r.ID, apiTestIssuer, APIResourceChange{ExpectedRevision: 1, DisplayName: "Updated", Scopes: input.Scopes}); err != nil {
		t.Fatal(err)
	}
	if _, err = s.AuthenticateAPIVerifier(ctx, regional, hash); err != nil {
		t.Fatal("rename invalidated verifier", err)
	}
	for _, enabled := range []bool{false, true} {
		r, err = service.APIResource(ctx, a, owner.ID, r.ID)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = service.UpdateAPIResource(ctx, a, owner.ID, r.ID, apiTestIssuer, APIResourceChange{ExpectedRevision: r.Revision, Enabled: &enabled}); err != nil {
			t.Fatal(err)
		}
		if api, err := s.AuthenticateAPIVerifier(ctx, regional, hash); err != nil || api.Enabled != enabled {
			t.Fatal("suspension replaced the verifier", err)
		}
		if ok, err := s.VerifierCovers(ctx, regional, owner.ID); err != nil || ok != enabled {
			t.Fatal("incorrect verifier availability", err)
		}
		if ok, err := s.VerifierCovers(ctx, regional, other.ID); err != nil || ok {
			t.Fatal("an unrelated coverage loss was reversed", err)
		}
	}
}

func TestAPIVerifierRotationDeadlineAndConflicts(t *testing.T) {
	ctx, s := t.Context(), testStore(t)
	service := NewManagementService(s, nil, nil, 0)
	owner, _ := organizationAndMember(t, s)
	member, factor := administratorMember(t, s, owner.ID, 78)
	admin := administratorActor(t, s, member, factor).Principal()
	seedVerifiedDomain(t, s, owner.ID, "example.test")
	api, err := service.CreateAPIResource(ctx, admin, owner.ID, apiTestIssuer, apiTestInput("https://rotation.example.test"))
	if err != nil {
		t.Fatal(err)
	}
	hash := strings.Repeat("b", 64)
	issued, err := service.SetAPIVerifier(ctx, admin, owner.ID, api.ID, APIVerifierChange{Operation: "issue", ExpectedResourceRevision: 1, DisplayName: "Rotation", OrganizationIDs: []string{owner.ID}}, hash)
	if err != nil {
		t.Fatal(err)
	}
	old, err := s.ResolveOAuthClient(ctx, issued.CredentialID)
	if err != nil {
		t.Fatal(err)
	}
	change := func(op string, rev int64) (APIVerifier, error) {
		in := APIVerifierChange{ID: issued.ID, Operation: op, ExpectedRevision: rev, ExpectedResourceRevision: api.Revision}
		var digest string
		if op == "stage" {
			in.OverlapMinutes = 1440
			digest = hash
		}
		return service.SetAPIVerifier(ctx, admin, owner.ID, api.ID, in, digest)
	}
	results := make(chan error, 2)
	for range 2 {
		go func() { _, err := change("stage", 1); results <- err }()
	}
	first, second := <-results, <-results
	if first != nil {
		first, second = second, first
	}
	if first != nil || !errors.Is(second, ErrConflict) {
		t.Fatal("concurrent rotation", first, second)
	}
	read := func() APIVerifier {
		t.Helper()
		items, err := service.APIVerifiers(ctx, admin, owner.ID, api.ID)
		if err != nil || len(items) != 1 {
			t.Fatal("list after race", err)
		}
		return items[0]
	}
	pair := read()
	if pair.Revision != 2 || pair.PreviousCredentialID != issued.CredentialID || !pair.Overlapping {
		t.Fatal("wrong generations")
	}
	history, err := s.ManagementEvents(ctx, owner.ID, "", 0)
	if err != nil || len(history) == 0 || history[0].Action != "oauth.resource.verifier.stage" {
		t.Fatal("missing stage event", err)
	}
	audit := string(history[0].Changes)
	if !strings.Contains(audit, issued.ID) || !strings.Contains(audit, issued.CredentialID) || !strings.Contains(audit, pair.CredentialID) || strings.Contains(audit, hash) {
		t.Fatal("incomplete or unsafe rotation audit")
	}
	current, err := s.ResolveOAuthClient(ctx, pair.CredentialID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.AuthenticateAPIVerifier(ctx, old, hash); err != nil {
		t.Fatal(err)
	}
	setEnabled := func(enabled bool) {
		t.Helper()
		api, err = service.UpdateAPIResource(ctx, admin, owner.ID, api.ID, apiTestIssuer, APIResourceChange{ExpectedRevision: api.Revision, Enabled: &enabled})
		if err != nil {
			t.Fatal(err)
		}
	}
	setEnabled(false)
	// Move the deadline to database time without sleeping or depending on the host clock.
	if _, err = s.pool.Exec(ctx, "UPDATE oauth_api_verifiers SET retire_at=clock_timestamp() WHERE verifier_id=$1", old.id); err != nil {
		t.Fatal(err)
	}
	setEnabled(true)
	if ok, err := s.VerifierCovers(ctx, old, owner.ID); err != nil || ok {
		t.Fatal("expired during validation", err)
	}
	if _, err = s.AuthenticateAPIVerifier(ctx, old, hash); !errors.Is(err, ErrNotFound) {
		t.Fatal("expired authentication", err)
	}
	for _, op := range []string{"finish", "cancel"} {
		if _, err = change(op, 2); !errors.Is(err, ErrConflict) {
			t.Fatal("stale deadline operation", op, err)
		}
	}
	if v := read(); v.Overlapping || v.Revision != 2 || v.CredentialID != pair.CredentialID {
		t.Fatal("deadline or rollback")
	}
	if _, err = s.AuthenticateAPIVerifier(ctx, current, hash); err != nil {
		t.Fatal("partial rollback", err)
	}
	pending, err := change("stage", 2)
	if err != nil || pending.PreviousCredentialID != pair.CredentialID {
		t.Fatal("next rotation", err)
	}
	if _, err = change("revoke", 3); err != nil {
		t.Fatal(err)
	}
	for _, op := range []string{"cancel", "stage"} {
		if _, err = change(op, 4); !errors.Is(err, ErrConflict) {
			t.Fatal("revived after revocation", err)
		}
	}
	if _, err = s.AuthenticateAPIVerifier(ctx, current, hash); !errors.Is(err, ErrNotFound) {
		t.Fatal("revoked verifier", err)
	}
}

func TestAPIVerifierUpgradeAndRecovery(t *testing.T) {
	ctx, dsn := t.Context(), schema53Database(t)
	source := recoveryConnection(t, dsn)
	if _, err := source.Exec(ctx, upgrade54); err != nil {
		t.Fatal(err)
	}
	if _, err := source.Exec(ctx, `
 INSERT INTO organizations(id,display_name) VALUES(gen_random_uuid(),'Revoked'),(gen_random_uuid(),'Invalidated');
 INSERT INTO oauth_api_resources(id,owner_organization_id,resource_uri,display_name,scopes,enabled,revision)
 VALUES(gen_random_uuid(),system_organization_id(),'https://reports.example.test','Reports','[{"name":"read","description":"Read"}]',true,1);
 INSERT INTO oauth_api_verifiers(resource_id,organization_id,verifier_id,secret_sha256,revision,resource_revision,owner_lifecycle,consumer_lifecycle)
 SELECT r.id,c.id,CASE WHEN c.display_name<>'Revoked' THEN gen_random_uuid() END,
 CASE WHEN c.display_name<>'Revoked' THEN repeat('a',64) END,4,1,o.lifecycle_revision,
 c.lifecycle_revision+CASE WHEN c.display_name='Invalidated' THEN 1 ELSE 0 END
 FROM oauth_api_resources r JOIN organizations o ON o.id=r.owner_organization_id CROSS JOIN organizations c`); err != nil {
		t.Fatal(err)
	}
	var org, id, key, stale string
	if err := source.QueryRow(ctx, `SELECT organization_id,resource_id,verifier_id,(SELECT verifier_id FROM oauth_api_verifiers WHERE consumer_lifecycle>0 AND verifier_id IS NOT NULL AND organization_id<>system_organization_id())
 FROM oauth_api_verifiers WHERE organization_id=system_organization_id()`).Scan(&org, &id, &key, &stale); err != nil {
		t.Fatal(err)
	}
	backup := recoveryTool(t, source, nil, "pg_dump", "--format=custom", "--no-owner", "--no-acl")
	closeUpgradeFixture(t, source)
	if _, err := UpgradeDatabase(ctx, dsn, syntheticBackup); err != nil {
		t.Fatal(err)
	}
	store, err := Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	var current, revoked, invalid int
	policyRows, err := store.pool.Query(ctx, verifierQuery, keyOf[Organization](org), keyOf[APIResource](id))
	if err != nil {
		t.Fatal(err)
	}
	policies, err := pgx.CollectRows(policyRows, func(row pgx.CollectableRow) (APIVerifier, error) { return scanVerifier(row) })
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range policies {
		if v.Revision != 4 || v.AllOrganizations || len(v.OrganizationIDs) != 1 || v.ID == v.CredentialID {
			t.Fatal("lost policy state")
		}
		switch {
		case v.Revoked && !v.Current && v.CredentialID == "":
			revoked++
		case !v.Current && v.CredentialID == stale:
			invalid++
		case v.Current && v.CredentialID == key && v.OrganizationIDs[0] == org:
			current++
		}
	}
	if current != 1 || revoked != 1 || invalid != 1 {
		t.Fatal(current, revoked, invalid)
	}
	for _, credential := range []string{key, stale} {
		client, err := store.ResolveOAuthClient(ctx, credential)
		if err != nil {
			t.Fatal(err)
		}
		_, err = store.AuthenticateAPIVerifier(ctx, client, strings.Repeat("a", 64))
		if credential == key && err != nil || credential == stale && !errors.Is(err, ErrNotFound) {
			t.Fatal("changed verifier eligibility", err)
		}
	}
	restored := recoveryConnection(t, testdb.Create(t))
	recoveryTool(t, restored, backup, "pg_restore", "--exit-on-error", "--no-owner", "--no-acl")
	var count int
	if err := restored.QueryRow(ctx, `SELECT count(*) FROM oauth_api_verifiers WHERE (SELECT version FROM memberid_schema)=54 AND
 (verifier_id IS NULL OR (verifier_id IN ($1,$2) AND secret_sha256=repeat('a',64)))`, key, stale).Scan(&count); err != nil || count != 3 {
		t.Fatal("source backup", count, err)
	}
}

func TestAPIResourceConcurrentURIs(t *testing.T) {
	ctx, s := t.Context(), testStore(t)
	org, _ := organizationAndMember(t, s)
	admin, factor := administratorMember(t, s, org.ID, 73)
	m, p, owner := NewManagementService(s, nil, nil, 0), administratorActor(t, s, admin, factor).Principal(), org.ID
	seedVerifiedDomain(t, s, owner, "example.test")
	const alias = "https://api.example.test/shared"
	results := make(chan error, 2)
	var resources []APIResource
	for _, path := range []string{"a", "b"} {
		r, err := m.CreateAPIResource(ctx, p, owner, apiTestIssuer, apiTestInput("https://api.example.test/"+path))
		if err != nil {
			t.Fatal(err)
		}
		resources = append(resources, r)
	}
	change := func(r APIResource, names []string) error {
		_, err := m.UpdateAPIResource(ctx, p, owner, r.ID, apiTestIssuer, APIResourceChange{ExpectedRevision: r.Revision, CustomURIs: names})
		return err
	}
	for _, r := range resources {
		go func() { results <- change(r, []string{r.ResourceURI, alias}) }()
	}
	a, b := <-results, <-results
	if a != nil {
		a, b = b, a
	}
	if a != nil || !errors.Is(b, ErrConflict) {
		t.Fatal("competing claims", a, b)
	}
	var winner APIResource
	for _, r := range resources {
		got, err := m.APIResource(ctx, p, owner, r.ID)
		if err != nil || got.ResourceURI != r.ResourceURI || len(got.CustomURIs) == 0 || got.CustomURIs[0] != r.ResourceURI {
			t.Fatal("unexpected URI state", got, err)
		}
		if len(got.CustomURIs) == 2 && got.CustomURIs[1] == alias && got.Revision == 2 && winner.ID == "" {
			winner = got
		} else if len(got.CustomURIs) != 1 || got.Revision != 1 {
			t.Fatal("failed claim changed the resource", got)
		}
	}
	if winner.ID == "" {
		t.Fatal("no winning URI binding")
	}
	enabled := false
	off, err := m.UpdateAPIResource(ctx, p, owner, winner.ID, apiTestIssuer, APIResourceChange{ExpectedRevision: winner.Revision, Enabled: &enabled})
	if err != nil || off.Enabled {
		t.Fatal("could not suspend the winning registration", err)
	}
	if _, err := m.CreateAPIResource(ctx, p, owner, apiTestIssuer, apiTestInput(alias)); !errors.Is(err, ErrConflict) {
		t.Fatal("disabled resource lost its reservation", err)
	}
	if err := change(off, []string{winner.ResourceURI}); err != nil {
		t.Fatal("could not release an alias during suspension", err)
	}
	if _, err := m.CreateAPIResource(ctx, p, owner, apiTestIssuer, apiTestInput(alias)); err != nil {
		t.Fatal("released alias still reserved", err)
	}
}

func TestAPIResourceEvidenceSeparation(t *testing.T) {
	ctx, s := t.Context(), testStore(t)
	service, p := NewManagementService(s, nil, nil, 0), OperatorPrincipal()
	owner := s.SystemOrganizationID()
	seedVerifiedDomain(t, s, owner, "example.test")
	input := apiTestInput("https://api.example.test")
	r, err := service.CreateAPIResource(ctx, p, owner, apiTestIssuer, input)
	if err != nil {
		t.Fatal(err)
	}
	const alias = "https://api.example.test/alias"
	r, err = service.UpdateAPIResource(ctx, p, owner, r.ID, apiTestIssuer, APIResourceChange{ExpectedRevision: r.Revision, CustomURIs: []string{r.ResourceURI, alias}})
	if err != nil {
		t.Fatal(err)
	}
	client := OIDCApplication{DisplayName: "Reader", RedirectURIs: []string{"https://client.example.test/cb"}, EvidenceAudience: *input.ResourceURI, EvidenceScope: "read"}
	create := func() (OIDCApplication, error) {
		return service.CreateOIDCApplication(ctx, p, "", client, strings.Repeat("a", 64), OIDCURLPolicy{})
	}
	if _, err := create(); !errors.Is(err, ErrConflict) {
		t.Fatal("evidence reused API", err)
	}
	client.EvidenceAudience = alias
	if _, err := create(); !errors.Is(err, ErrConflict) {
		t.Fatal("evidence reused a secondary URI", err)
	}
	client.EvidenceAudience = "https://evidence.example.test"
	app, err := create()
	if err != nil {
		t.Fatal(err)
	}
	change := OIDCApplicationChange{ExpectedRevision: app.Revision, DisplayName: app.DisplayName, RedirectURIs: app.RedirectURIs, EvidenceScope: &client.EvidenceScope, EvidenceAudience: input.ResourceURI}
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
	if _, err := service.UpdateAPIResource(ctx, p, owner, r.ID, apiTestIssuer, APIResourceChange{ExpectedRevision: r.Revision, CustomURIs: []string{client.EvidenceAudience}}); !errors.Is(err, ErrConflict) {
		t.Fatal("reassigned old evidence audience as an alias", err)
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
