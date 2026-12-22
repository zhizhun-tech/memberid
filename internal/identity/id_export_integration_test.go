//go:build integration

package identity

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

func TestIDExportIsolation(t *testing.T) {
	ctx, s := t.Context(), Schema52Fixture(t)
	org, member := organizationAndMember(t, s)
	other, foreign := organizationAndMember(t, s)
	phone := boundPhone(t, s, org.ID, member.ID, "+8619900000541")
	if _, err := s.BindFactor(ctx, OperatorPrincipal(), other.ID, foreign.ID, phone.ID); err != nil {
		t.Fatal(err)
	}
	client := func(c OIDCClient) string {
		t.Helper()
		c.SecretSHA256 = strings.Repeat("b", 64)
		c.RedirectURIs = []string{"https://app.example.test/callback"}
		app, err := s.CreateOIDCClient(ctx, OperatorPrincipal(), OIDCClientRegistration{OwnerOrganizationID: org.ID, Client: c}, OIDCURLPolicy{})
		if err != nil {
			t.Fatal(err)
		}
		return app.ClientID
	}
	app := client(OIDCClient{SubjectKind: "member", ClientCredentials: true})
	factorClient := client(OIDCClient{SubjectKind: "factor", EvidenceScope: "factor.evidence", EvidenceAudience: "https://factor.example.test"})
	var machine string
	if err := s.pool.QueryRow(ctx, `INSERT INTO management_application_identities(id,organization_id,client_id,assigned,revision)
 VALUES(uuidv7(),$1,$2,true,1) RETURNING id`, keyOf[Organization](org.ID), keyOf[OIDCApplication](app)).Scan(ScanKey[ApplicationIdentity](&machine)); err != nil {
		t.Fatal(err)
	}
	sp := checkpointSAMLProvider(t, s, org.ID, "https://export.example.test")
	allocate := func() (string, error) {
		var value string
		err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
			locked, err := readSAMLProvider(tx.QueryRow(ctx, selectCheckpointSAML+" WHERE id=$1 FOR SHARE", keyOf[SAMLServiceProvider](sp.ID)))
			if err != nil {
				return err
			}
			value, err = SAMLNameID(ctx, tx, locked, org.ID, member.ID, true)
			return err
		})
		return value, err
	}
	nameID, err := allocate()
	if err != nil {
		t.Fatal(err)
	}
	installation := IDManifestInstallation{Issuer: apiTestIssuer, ProtocolKey: bytes.Repeat([]byte{7}, 32)}
	url := s.pool.Config().ConnString()
	data, _, err := PlanIDReassignment(ctx, url, installation, "create", nil)
	if err != nil {
		t.Fatal(err)
	}
	check := func(req IDExportRequest, ok bool) *IDExport {
		t.Helper()
		got, err := ExportIDMapping(ctx, url, installation, data, req)
		if (err == nil) != ok || (got != nil) != ok {
			t.Fatalf("export success=%v, want %v: %v", got != nil, ok, err)
		}
		return got
	}
	base := IDExportRequest{Issuer: apiTestIssuer, ClientID: app, OrganizationID: org.ID, SubjectKind: "member", Subjects: []string{member.ID}}
	got := check(base, true)
	if got.Issuer != apiTestIssuer || got.Configuration.Client.From != app || got.Configuration.Organization.From != org.ID || len(got.Accounts) != 1 || got.Accounts[0].From != member.ID || !ParseRuntimeUUID(got.Accounts[0].To).Valid {
		t.Fatal("not an exact issuer and subject transition")
	}
	buf, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{foreign.ID, other.ID, member.DisplayName, machine, phone.ID, phone.Subject, nameID, sp.EntityID, factorClient, strings.Repeat("b", 64), "sourceSha256", "rootMemberUuid"} {
		if bytes.Contains(buf, []byte(value)) {
			t.Fatal("leaked unrelated information")
		}
	}
	for _, change := range []func(*IDExportRequest){
		func(r *IDExportRequest) { r.Issuer = "https://other.example.test" },
		func(r *IDExportRequest) { r.OrganizationID = other.ID; r.Subjects = []string{foreign.ID} },
		func(r *IDExportRequest) { r.Subjects = []string{member.ID, foreign.ID} },
		func(r *IDExportRequest) { r.Subjects = []string{member.ID, member.ID} },
		func(r *IDExportRequest) { r.OccupiedSubjects = []string{got.Accounts[0].To} },
		func(r *IDExportRequest) { r.Subjects = []string{phone.ID} },
		func(r *IDExportRequest) { r.ClientID = factorClient },
		func(r *IDExportRequest) { r.ClientID = sp.ID },
		func(r *IDExportRequest) {
			r.SubjectKind = "applicationIdentity"
			r.OrganizationID = other.ID
			r.Subjects = []string{machine}
		},
	} {
		req := base
		change(&req)
		check(req, false)
	}
	factor := check(IDExportRequest{Issuer: apiTestIssuer, ClientID: factorClient, SubjectKind: "factor", Subjects: []string{phone.ID}}, true)
	if factor.Configuration.Organization != nil || factor.Accounts[0].From != phone.ID {
		t.Fatal("factor disclosed membership")
	}
	svc := check(IDExportRequest{Issuer: apiTestIssuer, ClientID: app, OrganizationID: org.ID, SubjectKind: "applicationIdentity", Subjects: []string{machine}}, true)
	if svc.Accounts[0].From != machine || svc.Accounts[0].To == got.Accounts[0].To {
		t.Fatal("machine and member mixed")
	}
	saml := check(IDExportRequest{Issuer: apiTestIssuer, ClientID: sp.ID}, true)
	again, err := allocate()
	if err != nil || again != nameID || saml.Configuration.ServiceProvider.From != sp.ID || saml.Configuration.Client != nil || len(saml.Accounts) != 0 {
		t.Fatal("SAML account changed")
	}
	installation.ProtocolKey[0]++
	check(base, false)
	installation.ProtocolKey[0]--
	organizationAndMember(t, s)
	check(base, false)
}

func TestIDExportApplicationIdentity(t *testing.T) {
	ctx, s := t.Context(), Schema52Fixture(t)
	org, _ := organizationAndMember(t, s)
	other, _ := organizationAndMember(t, s)
	app, err := s.CreateOIDCClient(ctx, OperatorPrincipal(), OIDCClientRegistration{
		OwnerOrganizationID: org.ID, Published: true,
		Client: OIDCClient{SubjectKind: "member", ClientCredentials: true, SecretSHA256: strings.Repeat("c", 64), RedirectURIs: []string{"https://app.example.test/callback"}},
	}, OIDCURLPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	// Seed the frozen source directly. Live grant writes require schema 54.
	grant := func(org string, admin, provisioning bool) ApplicationIdentity {
		t.Helper()
		a := ApplicationIdentity{OrganizationID: org, ClientID: app.ClientID, Assigned: admin, DirectoryProvisioning: provisioning}
		if err := s.pool.QueryRow(ctx, `INSERT INTO management_application_identities(id,organization_id,client_id,assigned,directory_provisioning,revision)
			VALUES(uuidv7(),$1,$2,$3,$4,1) ON CONFLICT (organization_id,client_id)
			DO UPDATE SET directory_provisioning=excluded.directory_provisioning,revision=management_application_identities.revision+1
			RETURNING id`, keyOf[Organization](org), keyOf[OIDCApplication](app.ClientID), admin, provisioning).Scan(ScanKey[ApplicationIdentity](&a.ID)); err != nil {
			t.Fatal(err)
		}
		return a
	}
	directory := grant(org.ID, false, true)
	external := grant(other.ID, true, false)
	in := IDManifestInstallation{Issuer: apiTestIssuer, ProtocolKey: bytes.Repeat([]byte{7}, 32)}
	url := s.pool.Config().ConnString()
	check := func(a ApplicationIdentity, eligible bool) {
		t.Helper()
		data, _, err := PlanIDReassignment(ctx, url, in, "create", nil)
		if err != nil {
			t.Fatal(err)
		}
		manifest, err := decodeIDManifest(data, in.ProtocolKey)
		if err != nil {
			t.Fatal(err)
		}
		entry := manifest.exportIndex()[exportKey{"applicationIdentity", a.ID}]
		want := "unassigned"
		if a.Assigned || a.DirectoryProvisioning {
			want = "assigned"
		}
		if entry.State != want {
			t.Errorf("inventory state %q, want %q", entry.State, want)
		}
		req := IDExportRequest{Issuer: in.Issuer, OrganizationID: a.OrganizationID, ClientID: app.ClientID, SubjectKind: "applicationIdentity", Subjects: []string{a.ID}}
		out, err := ExportIDMapping(ctx, url, in, data, req)
		if !eligible {
			if err != errExport || out != nil {
				t.Errorf("ineligible subject export succeeded=%v, error %v", out != nil, err)
			}
		} else if err != nil || out == nil || len(out.Accounts) != 1 || out.Accounts[0].From != a.ID || out.Accounts[0].To != entry.TargetUUID {
			t.Errorf("missing or incorrect application subject mapping, error %v", err)
		}
	}
	check(directory, true)
	check(external, true)
	if _, err := s.pool.Exec(ctx, "UPDATE oidc_clients SET published=false,revision=revision+1 WHERE client_id=$1", keyOf[OIDCApplication](app.ClientID)); err != nil {
		t.Fatal(err)
	}
	check(external, false)
	check(directory, true)
	check(grant(org.ID, false, false), false)
	grant(org.ID, false, true)
	status := "disabled"
	if _, err := s.UpdateOrganization(ctx, OperatorPrincipal(), org.ID, OrganizationChange{Status: &status}); err != nil {
		t.Fatal(err)
	}
	check(directory, false)
}

func TestIDExportDelegation(t *testing.T) {
	ctx, s := t.Context(), Schema52Fixture(t)
	org, member := organizationAndMember(t, s)
	admin, factor := administratorMember(t, s, org.ID, 87)
	principal := administratorActor(t, s, admin, factor).Principal()
	svc := NewManagementService(s, nil, nil, 0)
	app, err := s.CreateOIDCClient(ctx, OperatorPrincipal(), OIDCClientRegistration{OwnerOrganizationID: org.ID, Client: OIDCClient{SubjectKind: "member", SecretSHA256: strings.Repeat("c", 64), RedirectURIs: []string{"https://app.example.test/callback"}}}, OIDCURLPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	// The administrator fixture supplies a synthetic client key. Bind its
	// grant to this registration for the inventory's reference checks.
	if _, err := s.pool.Exec(ctx, "UPDATE oidc_grants SET client_id=$1", keyOf[OIDCApplication](app.ClientID)); err != nil {
		t.Fatal(err)
	}
	api := func(uri string) string {
		t.Helper()
		r, err := svc.CreateAPIResource(ctx, principal, org.ID, apiTestIssuer, apiTestInput(uri))
		if err != nil {
			t.Fatal(err)
		}
		return r.ID
	}
	source, target := api("https://source.example.test"), api("https://target.example.test")
	review, err := svc.APIAccess(ctx, principal, org.ID, app.ClientID, source)
	if err != nil {
		t.Fatal(err)
	}
	access := APIAccessChange{ExpectedReview: review.Review}
	for _, authority := range []string{"resource", "client", "consumer"} {
		access.Decisions = append(access.Decisions, APIDecision{Authority: authority, Scopes: []string{"read"}})
	}
	if err := svc.SetAPIAccess(ctx, principal, org.ID, app.ClientID, source, access); err != nil {
		t.Fatal(err)
	}
	d, err := svc.ProposeDelegation(ctx, principal, org.ID, DelegationInput{ClientID: app.ClientID, SourceID: source, SourceScope: "read", TargetID: target, TargetScopes: []string{"read"}})
	if err != nil {
		t.Fatal(err)
	}
	d, err = svc.DecideDelegation(ctx, principal, org.ID, d.ID, DelegationDecision{ExpectedRevision: d.Revision, Operation: "approve"}, strings.Repeat("d", 64))
	if err != nil {
		t.Fatal(err)
	}
	installation := IDManifestInstallation{Issuer: apiTestIssuer, ProtocolKey: bytes.Repeat([]byte{8}, 32)}
	url := s.pool.Config().ConnString()
	data, _, err := PlanIDReassignment(ctx, url, installation, "create", nil)
	if err != nil {
		t.Fatal(err)
	}
	req := IDExportRequest{Issuer: apiTestIssuer, ClientID: app.ClientID, OrganizationID: org.ID, SubjectKind: "member", Subjects: []string{member.ID}, ResourceID: source, Scopes: []string{"read"}}
	direct, err := ExportIDMapping(ctx, url, installation, data, req)
	if err != nil || direct.Configuration.ActorClient != nil || direct.Configuration.Scopes[0].From != source+"/read" {
		t.Fatal("direct scope", err)
	}
	req.ResourceID = target
	if _, err := ExportIDMapping(ctx, url, installation, data, req); err == nil {
		t.Fatal("unapproved direct target")
	}
	req.DelegationID = d.ID
	actor, err := ExportIDMapping(ctx, url, installation, data, req)
	if err != nil {
		t.Fatal(err)
	}
	cfg := actor.Configuration
	if cfg.ActorClient.From != "_delegate."+d.ID || cfg.ActorSubject.To != direct.Configuration.Resource.To || cfg.Client.To != direct.Configuration.Client.To || cfg.Scopes[0].To != cfg.Resource.To+"/read" || len(cfg.Scopes) != 1 || actor.Accounts[0] != direct.Accounts[0] {
		t.Fatal("incorrect delegated actor or qualified scope")
	}
	req.Scopes = []string{"publish"}
	if _, err := ExportIDMapping(ctx, url, installation, data, req); err == nil {
		t.Fatal("unapproved scope")
	}

	database := s.pool.Config().ConnConfig.Database
	s.Close()
	currentFormat = canonical
	waitForFixtureDisconnect(t, database, nil)
	if _, err := UpgradeDatabase(ctx, url, cutoverBackup(installation, data)); err != nil {
		t.Fatal(err)
	}
	live, err := Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer live.Close()
	for _, old := range []string{app.ClientID, cfg.ActorClient.From} {
		if _, err := live.ResolveOAuthClient(ctx, old); err == nil {
			t.Fatal("source client still resolved")
		}
	}
	client, err := live.ResolveOAuthClient(ctx, cfg.ActorClient.To)
	if err != nil || client.Kind != DelegationClient {
		t.Fatal("exported actor did not resolve", err)
	}
	active, err := ActiveDelegation(ctx, live.pool, client.DelegationID())
	if err != nil || active.ClientID != cfg.Client.To || active.OrganizationID != cfg.Organization.To ||
		active.SourceID != cfg.ActorSubject.To || active.TargetID != cfg.Resource.To || !active.Authenticate(strings.Repeat("d", 64)) ||
		active.Authenticate(strings.Repeat("a", 64)) {
		t.Fatal("approved delegation no longer matches the verified export", err)
	}
}
