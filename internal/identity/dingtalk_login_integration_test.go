//go:build integration

package identity

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/zhizhun-tech/memberid/internal/dingtalk"
	"github.com/zhizhun-tech/memberid/internal/directory"
)

type loginDingTalkFunc func(context.Context, string, string, string, string) (dingtalk.Member, error)

func (fn loginDingTalkFunc) Login(ctx context.Context, corp, client, secret, code string, _ *directory.Username) (dingtalk.Member, error) {
	return fn(ctx, corp, client, secret, code)
}

func verifierFixture(t *testing.T) (*Store, *DingTalkApplications, *DingTalkVerifier, DingTalkApplication) {
	t.Helper()
	return admissionFixture(t, true)
}

func admissionFixture(t *testing.T, autoCreate bool) (*Store, *DingTalkApplications, *DingTalkVerifier, DingTalkApplication) {
	t.Helper()
	store, apps, organization, _ := applicationFixture(t)
	app, err := apps.Configure(t.Context(), OperatorPrincipal(), organization.ID, DingTalkApplicationInput{CorpID: "example-corp", ClientID: "example-client", ClientSecret: rand.Text()})
	if err != nil {
		t.Fatal(err)
	}
	if autoCreate {
		if _, err := store.pool.Exec(t.Context(), "UPDATE dingtalk_applications SET auto_create_members=true WHERE provider_id=$1", app.ProviderID); err != nil {
			t.Fatal(err)
		}
		app.AutoCreateMembers = true
	}
	verifier, err := NewDingTalkVerifier(apps, loginDingTalkFunc(func(_ context.Context, corp, client, secret, code string) (dingtalk.Member, error) {
		if corp != "example-corp" || client != "example-client" || secret == "" || code != "synthetic-code" {
			return dingtalk.Member{}, errors.New("invalid fixture request")
		}
		return dingtalk.Member{UnionID: "example-union", UserID: "example-employee", DisplayName: "Example person", DepartmentIDs: []string{"17"}}, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	return store, apps, verifier, app
}

func verifiedLogin(t *testing.T, verifier *DingTalkVerifier, app DingTalkApplication) DingTalkLoginProof {
	t.Helper()
	proof, err := verifier.Verify(t.Context(), app.LoginContext(), "synthetic-code")
	if err != nil {
		t.Fatal(err)
	}
	return proof
}
func admitLogin(ctx context.Context, verifier *DingTalkVerifier, proof DingTalkLoginProof) (Verification, error) {
	var result MemberAdmission
	err := pgx.BeginFunc(ctx, verifier.applications.store.pool, func(tx pgx.Tx) error { var err error; result, err = verifier.Admit(ctx, tx, proof); return err })
	return result.Verification, err
}

func TestBoundMemberCutover(t *testing.T) {
	ctx, source := t.Context(), Schema52Fixture(t)
	org, _ := organizationAndMember(t, source)
	input := DingTalkApplicationInput{CorpID: "example-corp", ClientID: "example-client", ClientSecret: rand.Text()}
	applications := func(store *Store) *DingTalkApplications {
		t.Helper()
		apps, err := NewDingTalkApplications(store, make([]byte, 32), checkDingTalkFunc(func(context.Context, string, string, string) error { return nil }))
		if err != nil {
			t.Fatal(err)
		}
		return apps
	}
	login := func(store *Store, organization string) (Member, string) {
		t.Helper()
		apps := applications(store)
		app, err := apps.Inspect(ctx, organization)
		if err != nil {
			t.Fatal(err)
		}
		verifier, err := NewDingTalkVerifier(apps, loginDingTalkFunc(func(_ context.Context, corp, client, secret, code string) (dingtalk.Member, error) {
			if corp != input.CorpID || client != input.ClientID || secret != input.ClientSecret || code != "synthetic-code" {
				return dingtalk.Member{}, errors.New("invalid provider request")
			}
			return dingtalk.Member{UserID: "example-employee", UnionID: "example-union", DisplayName: "Example person", DepartmentIDs: []string{"17"}}, nil
		}))
		if err != nil {
			t.Fatal(err)
		}
		v, err := admitLogin(ctx, verifier, verifiedLogin(t, verifier, app))
		if err != nil {
			t.Fatal(err)
		}
		members, err := store.EligibleMembers(ctx, v.Factor.ID)
		if err != nil || len(members) != 1 || members[0].OrganizationID != organization {
			t.Fatal("expected a single bound member", err)
		}
		return members[0], v.Factor.ID
	}
	// Seed the frozen schema with its original credential envelope and binding.
	provider, err := newResourceKey[Provider]()
	if err != nil {
		t.Fatal(err)
	}
	aad, err := credentialAAD("dingtalk", ParseKey[Organization](org.ID), provider, input.CorpID, input.ClientID, 1)
	if err != nil {
		t.Fatal(err)
	}
	ciphertext := applications(source).cipher.Seal(nil, nil, []byte(input.ClientSecret), aad)
	if _, err = source.pool.Exec(ctx, `INSERT INTO dingtalk_applications(organization_id,provider_id,corp_id,client_id,revision,secret_ciphertext,auto_create_members)
    VALUES($1,$2,$3,$4,1,$5,true)`, ParseKey[Organization](org.ID), provider, input.CorpID, input.ClientID, ciphertext); err != nil {
		t.Fatal(err)
	}
	var member Member
	member.OrganizationID = org.ID
	if err = source.pool.QueryRow(ctx, `INSERT INTO members(id,organization_id,display_name) VALUES(uuidv7(),$1,'Example person') RETURNING id`, ParseKey[Organization](org.ID)).Scan(ScanKey[Member](&member.ID)); err != nil {
		t.Fatal(err)
	}
	f, err := source.EnsureFactor(ctx, "dingtalk", provider.String(), "example-union")
	if err != nil {
		t.Fatal(err)
	}
	factor := f.ID
	if _, err = source.BindFactor(ctx, OperatorPrincipal(), org.ID, member.ID, factor); err != nil {
		t.Fatal(err)
	}
	if _, err = source.pool.Exec(ctx, `INSERT INTO dingtalk_identities(member_id,organization_id,provider_id,union_id,external_member_id,verified_at)
    VALUES($1,$2,$3,'example-union','example-employee',now())`, ParseKey[Member](member.ID), ParseKey[Organization](org.ID), provider); err != nil {
		t.Fatal(err)
	}
	const update = "abcd0000-abcd-4abc-8abc-000000000001"
	name := "Updated person"
	change := MemberChange{DisplayName: &name}
	first, created, err := source.UpdateMemberOnce(ctx, OperatorPrincipal(), org.ID, member.ID, update, change)
	if err != nil || !created {
		t.Fatal("source update", err)
	}
	url := source.pool.Config().ConnString()
	database := source.pool.Config().ConnConfig.Database
	source.Close()
	currentFormat = canonical
	in := IDManifestInstallation{Issuer: apiTestIssuer, ProtocolKey: make([]byte, 32)}
	plan, _, err := PlanIDReassignment(ctx, url, in, "create", nil)
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := decodeIDManifest(plan, in.ProtocolKey)
	if err != nil {
		t.Fatal(err)
	}
	index := manifest.exportIndex()
	targetOrg := index[exportKey{"organization", org.ID}].TargetUUID
	targetMember := index[exportKey{"member", member.ID}].TargetUUID
	waitForFixtureDisconnect(t, database, nil)
	if _, err := UpgradeDatabase(ctx, url, cutoverBackup(in, plan)); err != nil {
		t.Fatal(err)
	}
	live, err := Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer live.Close()
	got, bound := login(live, targetOrg)
	if got.ID != targetMember || bound != index[exportKey{"authenticationFactor", factor}].TargetUUID {
		t.Fatal("provider login lost the original binding")
	}
	replay, created, err := live.UpdateMemberOnce(ctx, OperatorPrincipal(), targetOrg, targetMember, update, change)
	if err != nil || created || replay.Member.ID != targetMember || replay.Member.OrganizationID != targetOrg || replay.Member.DisplayName != name || !replay.CreatedAt.Equal(first.CreatedAt) {
		t.Fatal("lost original receipt", err)
	}
	other := "Different name"
	if _, _, err := live.UpdateMemberOnce(ctx, OperatorPrincipal(), targetOrg, targetMember, update, MemberChange{DisplayName: &other}); !errors.Is(err, ErrConflict) {
		t.Fatal("conflicting retry", err)
	}
	history, err := live.ManagementEvents(ctx, targetOrg, targetMember, 0)
	if err != nil {
		t.Fatal(err)
	}
	updates := 0
	for _, e := range history {
		if e.Action == "member.update" {
			updates++
			if e.MemberID != member.ID || e.OrganizationID != org.ID || e.Links.MemberID != targetMember || e.Links.OrganizationID != targetOrg {
				t.Fatal("lost historical evidence or current links")
			}
		}
	}
	if updates != 1 {
		t.Fatalf("found %d updates after retry", updates)
	}
}

func TestDingTalkAdmissionPreservesIdentityAndIndependentBlocks(t *testing.T) {
	store, _, verifier, app := verifierFixture(t)
	if _, err := store.pool.Exec(t.Context(), "UPDATE dingtalk_applications SET auto_reactivate_members=true WHERE provider_id=$1", app.ProviderID); err != nil {
		t.Fatal(err)
	}
	verified, err := admitLogin(t.Context(), verifier, verifiedLogin(t, verifier, app))
	if err != nil {
		t.Fatal(err)
	}
	members, err := store.EligibleMembers(t.Context(), verified.Factor.ID)
	if err != nil || len(members) != 1 || members[0].OrganizationID != app.OrganizationID || members[0].DisplayName != "Example person" || verified.Method != "dingtalk" {
		t.Fatal("invalid admission", err)
	}
	member := members[0]
	second, err := admitLogin(t.Context(), verifier, verifiedLogin(t, verifier, app))
	if err != nil || second.Factor.ID != verified.Factor.ID {
		t.Fatal("repeated login changed factor", err)
	}
	if _, err := store.SetManualBlock(t.Context(), OperatorPrincipal(), app.OrganizationID, member.ID, true); err != nil {
		t.Fatal(err)
	}
	if _, err := admitLogin(t.Context(), verifier, verifiedLogin(t, verifier, app)); !errors.Is(err, ErrIneligible) {
		t.Fatal("login cleared manual block", err)
	}
	if _, err := store.SetExternalDeparture(t.Context(), app.OrganizationID, member.ID, true); err != nil {
		t.Fatal(err)
	}
	if _, err := store.SetManualBlock(t.Context(), OperatorPrincipal(), app.OrganizationID, member.ID, false); err != nil {
		t.Fatal(err)
	}
	if _, err := admitLogin(t.Context(), verifier, verifiedLogin(t, verifier, app)); err != nil {
		t.Fatal("fresh verified return failed", err)
	}
	current, err := store.Member(t.Context(), ParseKey[Organization](app.OrganizationID), ParseKey[Member](member.ID))
	if err != nil || current.Status != "active" {
		t.Fatal("verified return lost identity", err)
	}
	if err := store.RevokeBinding(t.Context(), OperatorPrincipal(), app.OrganizationID, member.ID, verified.Factor.ID); !errors.Is(err, ErrConflict) {
		t.Fatal("unlinked current authority", err)
	}
	if _, err := store.pool.Exec(t.Context(), "UPDATE members SET authority_binding_id=NULL,authority_kind='local', eligibility_revision=eligibility_revision+1 WHERE id=$1", member.ID); err != nil {
		t.Fatal(err)
	}
	stale := verifiedLogin(t, verifier, app)
	revoke := func() {
		t.Helper()
		if err := store.RevokeBinding(t.Context(), OperatorPrincipal(), app.OrganizationID, member.ID, verified.Factor.ID); err != nil {
			t.Fatal(err)
		}
	}
	revoke()
	if _, err := admitLogin(t.Context(), verifier, stale); !errors.Is(err, ErrStaleVerification) {
		t.Fatal("old proof crossed a revocation", err)
	}
	if _, err := store.pool.Exec(t.Context(), "UPDATE dingtalk_applications SET auto_create_members=false WHERE provider_id=$1", app.ProviderID); err != nil {
		t.Fatal(err)
	}
	if _, err := admitLogin(t.Context(), verifier, verifiedLogin(t, verifier, app)); !errors.Is(err, ErrMemberCreationDisabled) {
		t.Fatal("released identity ignored creation policy", err)
	}
	if _, err := store.pool.Exec(t.Context(), "UPDATE dingtalk_applications SET auto_create_members=true WHERE provider_id=$1", app.ProviderID); err != nil {
		t.Fatal(err)
	}
	fresh, err := admitLogin(t.Context(), verifier, verifiedLogin(t, verifier, app))
	if err != nil || fresh.Factor.ID == verified.Factor.ID {
		t.Fatal("missing fresh factor", err)
	}
	revoke()
	members, err = store.EligibleMembers(t.Context(), fresh.Factor.ID)
	if err != nil || len(members) != 1 || members[0].ID == member.ID {
		t.Fatal("expected a separate Member", err)
	}
	if old, err := store.EligibleMembers(t.Context(), verified.Factor.ID); err != nil || len(old) != 0 {
		t.Fatal("revived old access", err)
	}
}

func TestDingTalkAdmissionCollisionAndAttributeEvidence(t *testing.T) {
	store, _, verifier, app := verifierFixture(t)
	first, err := admitLogin(t.Context(), verifier, verifiedLogin(t, verifier, app))
	if err != nil {
		t.Fatal(err)
	}
	proof := verifiedLogin(t, verifier, app)
	proof.member.UserID = "new-employee-id"
	proof.member.DisplayName = "Renamed external account"
	proof.member.DepartmentIDs = nil
	if _, err := admitLogin(t.Context(), verifier, proof); err != nil {
		t.Fatal("stable union identity lost after employee ID change", err)
	}
	var memberID, name, external string
	var departments []byte
	if err := store.pool.QueryRow(t.Context(), "SELECT resource_id(m.id,'mbr'),m.display_name,i.external_member_id,i.department_ids FROM members m JOIN dingtalk_identities i ON i.member_id=m.id WHERE i.organization_id=resource_uuid($1,'org') AND i.union_id=$2", app.OrganizationID, proof.member.UnionID).Scan(&memberID, &name, &external, &departments); err != nil {
		t.Fatal(err)
	}
	if external != "new-employee-id" || name != "Example person" || string(departments) != `["17"]` {
		t.Fatal("identity or optional evidence was overwritten")
	}
	proof.member.UnionID = "different-union"
	if _, err := admitLogin(t.Context(), verifier, proof); !errors.Is(err, ErrConflict) {
		t.Fatal("reused employee ID transferred identity", err)
	}
	proof.member.UserID = "second-employee"
	if _, err := admitLogin(t.Context(), verifier, proof); err != nil {
		t.Fatal(err)
	}
	proof.member.UnionID = "example-union"
	if _, err := admitLogin(t.Context(), verifier, proof); !errors.Is(err, ErrConflict) {
		t.Fatal("two existing identities merged", err)
	}
	members, err := store.EligibleMembers(t.Context(), first.Factor.ID)
	if err != nil || len(members) != 1 || members[0].ID != memberID {
		t.Fatal("collision reassigned original Member", err)
	}
	proof.member.UserID = "new-employee-id"
	proof.member.DepartmentIDs = []string{}
	if _, err := admitLogin(t.Context(), verifier, proof); err != nil {
		t.Fatal(err)
	}
	if err := store.pool.QueryRow(t.Context(), "SELECT department_ids FROM dingtalk_identities WHERE member_id=resource_uuid($1,'mbr')", memberID).Scan(&departments); err != nil || string(departments) != "[]" {
		t.Fatal("verified empty evidence was not retained", err)
	}
}

func TestDingTalkAdmissionOrganizationIsolationAndExplicitProvisioning(t *testing.T) {
	store, apps, verifier, firstApp := verifierFixture(t)
	first, err := admitLogin(t.Context(), verifier, verifiedLogin(t, verifier, firstApp))
	if err != nil {
		t.Fatal(err)
	}
	organization, member := organizationAndMember(t, store)
	secondApp, err := apps.Configure(t.Context(), OperatorPrincipal(), organization.ID, DingTalkApplicationInput{CorpID: "example-corp", ClientID: "second-client", ClientSecret: rand.Text()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.BindFactor(t.Context(), OperatorPrincipal(), organization.ID, member.ID, first.Factor.ID); !errors.Is(err, ErrIneligible) {
		t.Fatal("foreign provider factor bound across organizations", err)
	}
	verifier.provider = loginDingTalkFunc(func(context.Context, string, string, string, string) (dingtalk.Member, error) {
		return dingtalk.Member{UnionID: "example-union", UserID: "example-employee", DisplayName: "Example person"}, nil
	})
	// An explicit operator binding can choose an existing local Member; contact matching cannot.
	factor, err := store.EnsureFactor(t.Context(), "dingtalk", secondApp.ProviderID, "example-union")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.BindFactor(t.Context(), OperatorPrincipal(), organization.ID, member.ID, factor.ID); err != nil {
		t.Fatal(err)
	}
	second, err := admitLogin(t.Context(), verifier, verifiedLogin(t, verifier, secondApp))
	if err != nil || second.Factor.ID == first.Factor.ID {
		t.Fatal("organizations shared factor identity", err)
	}
	members, err := store.EligibleMembers(t.Context(), second.Factor.ID)
	if err != nil || len(members) != 1 || members[0].ID != member.ID {
		t.Fatal("explicit Member binding was not preserved", err)
	}
	firstMembers, err := store.EligibleMembers(t.Context(), first.Factor.ID)
	if err != nil || len(firstMembers) != 1 || firstMembers[0].ID == member.ID {
		t.Fatal("organizations merged Members", err)
	}
}

func TestDingTalkAdmissionRollsBackWithAuthenticationTransaction(t *testing.T) {
	store, _, verifier, app := verifierFixture(t)
	proof := verifiedLogin(t, verifier, app)
	aborted := errors.New("synthetic session failure")
	err := pgx.BeginFunc(t.Context(), store.pool, func(tx pgx.Tx) error {
		if _, err := verifier.Admit(t.Context(), tx, proof); err != nil {
			return err
		}
		return aborted
	})
	if !errors.Is(err, aborted) {
		t.Fatal(err)
	}
	var count int
	if err := store.pool.QueryRow(t.Context(), "SELECT count(*) FROM dingtalk_identities WHERE organization_id=resource_uuid($1,'org')", app.OrganizationID).Scan(&count); err != nil || count != 0 {
		t.Fatal("aborted login retained external identity", err)
	}
	if err := store.pool.QueryRow(t.Context(), "SELECT count(*) FROM authentication_factors WHERE provider_id=$1", app.ProviderID).Scan(&count); err != nil || count != 0 {
		t.Fatal("aborted login retained factor", err)
	}
	if _, err := admitLogin(t.Context(), verifier, DingTalkLoginProof{}); !errors.Is(err, ErrIneligible) {
		t.Fatal("empty proof admitted", err)
	}
	encoded, err := json.Marshal(proof)
	if err != nil || string(encoded) != "{}" {
		t.Fatal("local proof became serializable credential", err)
	}
}

func TestDingTalkAdmissionRejectsStaleConfigurationAndExpiredProof(t *testing.T) {
	store, apps, verifier, app := verifierFixture(t)
	proof := verifiedLogin(t, verifier, app)
	_, err := apps.Configure(t.Context(), OperatorPrincipal(), app.OrganizationID, DingTalkApplicationInput{CorpID: app.CorpID, ClientID: app.ClientID, ClientSecret: rand.Text(), ExpectedRevision: app.Revision})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := admitLogin(t.Context(), verifier, proof); !errors.Is(err, ErrConflict) {
		t.Fatal("stale application proof accepted", err)
	}
	if _, err := verifier.Verify(t.Context(), app.LoginContext(), "synthetic-code"); !errors.Is(err, ErrConflict) {
		t.Fatal("stale callback exchanged code", err)
	}
	current, err := apps.Inspect(t.Context(), app.OrganizationID)
	if err != nil {
		t.Fatal(err)
	}
	proof = verifiedLogin(t, verifier, current)
	verifier.now = func() time.Time { return proof.authenticatedAt.Add(5 * time.Minute) }
	if _, err := admitLogin(t.Context(), verifier, proof); !errors.Is(err, ErrIneligible) {
		t.Fatal("expired proof accepted", err)
	}
	verifier.now = time.Now
	disabled := "disabled"
	if _, err := store.UpdateOrganization(t.Context(), OperatorPrincipal(), app.OrganizationID, OrganizationChange{Status: &disabled}); err != nil {
		t.Fatal(err)
	}
	if _, err := admitLogin(t.Context(), verifier, proof); !errors.Is(err, ErrIneligible) {
		t.Fatal("disabled organization admitted login", err)
	}
}

func TestConcurrentDingTalkAdmissionCreatesOneMember(t *testing.T) {
	store, _, verifier, app := verifierFixture(t)
	proof := verifiedLogin(t, verifier, app)
	var group sync.WaitGroup
	results := make(chan Verification, 8)
	failures := make(chan error, 8)
	for range 8 {
		group.Go(func() {
			verified, err := admitLogin(t.Context(), verifier, proof)
			results <- verified
			failures <- err
		})
	}
	group.Wait()
	close(results)
	close(failures)
	for err := range failures {
		if err != nil {
			t.Fatal(err)
		}
	}
	id := ""
	for result := range results {
		if id != "" && result.Factor.ID != id {
			t.Fatal("concurrent admission created multiple factors")
		}
		id = result.Factor.ID
	}
	members, err := store.EligibleMembers(t.Context(), id)
	if err != nil || len(members) != 1 {
		t.Fatal("concurrent admission created multiple Members", err)
	}
}
