//go:build integration

package oidcprovider

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/identity"
	"github.com/zhizhun-tech/memberid/internal/testdb"
)

// Rehearse the operator-to-administrator handoff without a portal. The operator
// runs in a separate process and exits before the two HTTPS services start.
func TestWorkstationDirectoryMigration(t *testing.T) {
	ctx, op := t.Context(), identity.OperatorPrincipal()
	dir := t.TempDir()
	installation := filepath.Join(dir, "installation")
	server := httptest.NewUnstartedServer(nil)
	t.Cleanup(server.Close)
	if err := config.Initialize(installation, "https://"+server.Listener.Addr().String(), false, true); err != nil {
		t.Fatal(err)
	}
	legacy := identity.Schema58Fixture(t)
	db := legacy.Database()
	dsn := db.Config().ConnString()
	owner, err := legacy.CreateOrganization(ctx, op, "Publisher")
	if err != nil {
		t.Fatal(err)
	}
	team, err := legacy.CreateOrganization(ctx, op, "Tenant")
	if err != nil {
		t.Fatal(err)
	}
	register := func(name string) string {
		t.Helper()
		app, err := legacy.CreateOIDCClient(ctx, op, identity.OIDCClientRegistration{
			DisplayName: name, OwnerOrganizationID: owner.ID, Published: true,
			Client: identity.OIDCClient{SubjectKind: "member", ClientCredentials: true, SecretSHA256: config.SecretHash(config.RandomSecret())},
		}, identity.OIDCURLPolicy{})
		if err != nil {
			t.Fatal(err)
		}
		return app.ClientID
	}
	reader, existing, disabled, retained := register("Reader"), register("Existing"), register("Disabled"), register("Retained")
	seed := func(sql string, args ...any) {
		t.Helper()
		if _, err := db.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	seed("UPDATE oidc_clients SET enabled=false WHERE client_id=$1", disabled)
	seed("INSERT INTO oidc_application_enablements(organization_id,client_id,allow_sign_in) VALUES($1,$2,true)", team.ID, retained)
	// The last client has a valid Member grant alongside an invalid owner-only
	// grant. Discarding the pending right must preserve the valid grant.
	seed(`INSERT INTO management_application_identities
 (id,organization_id,client_id,assigned,revision,member_directory_read,enrollment_read_grant)
 VALUES (gen_random_uuid(),$1,$2,false,1,true,NULL),(gen_random_uuid(),$1,$3,false,1,true,NULL),
 (gen_random_uuid(),$1,$4,false,1,true,NULL),(gen_random_uuid(),$1,$5,false,1,true,gen_random_uuid())`,
		team.ID, reader, existing, disabled, retained)
	legacy.Close()
	executable := filepath.Join(dir, "memberid-operator.exe")
	if output, err := exec.CommandContext(ctx, "go", "build", "-o", executable, "../../cmd/memberid-operator").CombinedOutput(); err != nil {
		t.Fatalf("build operator: %v: %s", err, output)
	}
	operator := func(args ...string) []byte {
		t.Helper()
		command := exec.CommandContext(ctx, executable, append([]string{"database"}, args...)...)
		command.Env = append(os.Environ(), "MEMBERID_DATABASE_URL="+dsn)
		data, err := command.CombinedOutput()
		if err != nil {
			t.Fatalf("operator %s: %v: %s", args[0], err, data)
		}
		return data
	}
	report := operator("directory-preflight", "--directory", installation)
	var reviewed identity.DirectoryPreflight
	if err := json.Unmarshal(report, &reviewed); err != nil || reviewed.SchemaVersion != 58 ||
		reviewed.Counts["memberRead"]["pendingReview"] != 3 || reviewed.Counts["enrollmentRead"]["invalid"] != 1 {
		t.Fatal("wrong legacy inventory", err, reviewed.Counts)
	}
	file := filepath.Join(dir, "directory.json")
	if err := os.WriteFile(file, report, 0600); err != nil {
		t.Fatal(err)
	}
	backup := filepath.Join(dir, "backup")
	upgraded := operator("upgrade", "--maintenance-confirmed", "--directory", installation, "--backup-directory", backup, "--directory-preflight", file)
	var result struct {
		Directory identity.DirectoryMigrationCounts
	}
	if err := json.Unmarshal(upgraded, &result); err != nil || result.Directory.SourceVersion != 58 || result.Directory.PendingPairs != 4 {
		t.Fatal("migration did not reconcile the inventory", err, result.Directory)
	}
	operator("backup-check", "--backup-directory", backup)
	open := func(url string) *identity.Store {
		t.Helper()
		s, err := identity.Open(ctx, url)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(s.Close)
		return s
	}
	store := open(dsn)
	admin, err := store.CreateMember(ctx, op, team.ID, "Reviewer")
	if err != nil {
		t.Fatal(err)
	}
	factor, err := store.EnsureFactor(ctx, "phone", "", "+8619900000001")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.BindFactor(ctx, op, team.ID, admin.ID, factor.ID); err != nil {
		t.Fatal(err)
	}
	issuer, management := store, store
	if a, b := testdb.RuntimeRoles(t, dsn, store.Database()); a != "" {
		issuer, management = open(a), open(b)
	}
	settings, err := config.Load(installation)
	if err != nil {
		t.Fatal(err)
	}
	key, err := base64.StdEncoding.DecodeString(settings.Secrets.PhoneCodeKey)
	if err != nil {
		t.Fatal(err)
	}
	sender := new(testSender)
	phone, err := identity.NewPhoneVerifier(issuer, key, sender, settings.PhoneSendLimitsPerHour)
	if err != nil {
		t.Fatal(err)
	}
	service, err := New(settings, issuer, phone, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{t: t, store: store, server: server, member: admin, service: service, sender: sender, browser: browserClient()}
	invoke, workstationID := signInWorkstation(t, f, management, false)
	grants := func(exit int, action, id string, flags ...string) map[string]any {
		t.Helper()
		return invoke(exit, "", append([]string{"directory", action, "--organization", team.ID, "--client", id}, flags...)...)
	}
	inspect := func(id string) map[string]any {
		return grants(0, "inspect", id)["result"].(map[string]any)
	}
	invoke(4, "", "directory", "list", "--organization", owner.ID)
	page := invoke(0, "", "directory", "list", "--organization", team.ID, "--status", "pendingReview")["result"].(map[string]any)
	if len(page["items"].([]any)) != 4 {
		t.Fatal(page)
	}
	before := grants(0, "inspect", reader)
	view := before["result"].(map[string]any)
	if view["relationship"] != "none" || view["effective"].(map[string]any)["memberAccess"] != "none" ||
		view["ownerOrganizationId"] != owner.ID || !strings.Contains(fmt.Sprint(before["review"]), "reveals") {
		t.Fatal("missing disclosure review or automatic approval", before)
	}
	enroll := []string{"--revision", "1", "--decision", "enroll", "--sign-in-policy", "block", "--member-access", "lookup"}
	resolved := grants(0, "resolve", reader, enroll...)
	after := inspect(reader)
	if after["pending"] != nil || after["relationship"] != "consumer" || after["signInPolicy"] != "block" ||
		after["policyAllowsSignIn"] != false || after["effective"].(map[string]any)["memberAccess"] != "lookup" {
		t.Fatal(after)
	}
	events, err := store.ManagementEvents(ctx, team.ID, "", 0)
	if err != nil || len(events) == 0 || events[0].Actor != admin.ID || events[0].Snapshot.CallingClientID != workstationID ||
		events[0].Action != "oidc.application.directoryGrant.enroll" || events[0].Links.ApplicationID != reader || events[0].Snapshot.RequestID != resolved["requestId"] {
		t.Fatal("wrong decision audit", err)
	}
	grants(5, "resolve", reader, enroll...)
	grants(0, "replace", reader, "--revision", "2", "--member-access", "none", "--group-read=false")
	if grant := inspect(reader); grant["effective"].(map[string]any)["memberAccess"] != "none" || grant["signInPolicy"] != "block" {
		t.Fatal(grant)
	}

	// Establish a relationship separately between inspection and submission.
	if prior := inspect(existing); prior["relationship"] != "none" || prior["revision"] != float64(1) {
		t.Fatal(prior)
	}
	path := "/api/v1/organizations/" + team.ID + "/oidc-applications/" + existing
	invoke(0, `{"enabled":true}`, "request", "PUT", path+"/enablement")
	invoke(0, `{"policy":"allow"}`, "request", "PUT", path+"/sign-in-policy")
	grants(5, "resolve", existing, enroll...)
	review := inspect(existing)
	if review["signInPolicy"] != "allow" || review["policyAllowsSignIn"] != true {
		t.Fatal(review)
	}
	grants(0, "resolve", existing, "--revision", fmt.Sprint(review["revision"]), "--decision", "grant", "--member-access", "read")
	if granted := inspect(existing); granted["signInPolicy"] != review["signInPolicy"] || granted["effective"].(map[string]any)["memberAccess"] != "read" {
		t.Fatal(granted)
	}
	if prior := inspect(disabled); prior["reason"] != "clientDisabled" || fmt.Sprint(prior["pending"].(map[string]any)["decisions"]) != "[revoke]" {
		t.Fatal(prior)
	}
	grants(4, "resolve", disabled, enroll...)
	grants(0, "resolve", disabled, "--revision", "1", "--decision", "revoke")
	if prior := inspect(retained); prior["effective"].(map[string]any)["memberAccess"] != "read" ||
		prior["pending"].(map[string]any)["enrollmentRead"].(map[string]any)["reason"] != "ownerRequired" {
		t.Fatal(prior)
	}
	grants(0, "resolve", retained, "--revision", "1", "--decision", "revoke")
	if kept := inspect(retained); kept["pending"] != nil || kept["effective"].(map[string]any)["memberAccess"] != "read" {
		t.Fatal(kept)
	}
	page = invoke(0, "", "directory", "list", "--organization", team.ID, "--status", "pendingReview")["result"].(map[string]any)
	if len(page["items"].([]any)) != 0 {
		t.Fatal("unresolved pending decisions", page)
	}
	invoke(0, "", "logout")
}
