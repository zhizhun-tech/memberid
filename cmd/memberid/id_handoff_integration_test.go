//go:build integration

package main

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/console"
	"github.com/zhizhun-tech/memberid/internal/identity"
)

func TestDatabaseIDHandoff(t *testing.T) {
	ctx := t.Context()
	store := identity.Schema52Fixture(t)
	db := store.Database().Config().ConnString()
	t.Setenv("MEMBERID_DATABASE_URL", db)
	const issuer = "https://issuer.example.test"
	const origin = "https://console.example.test"
	const secret = "test-only-console-credential"
	root := t.TempDir()
	path := func(name string) string { return filepath.Join(root, name) }
	dir, stage, plan, selection, mapping := path("active"), path("staged"), path("plan"), path("selection"), path("mapping")
	if err := config.Initialize(dir, issuer, false, false); err != nil {
		t.Fatal(err)
	}
	app, err := store.CreateOIDCClient(ctx, identity.OperatorPrincipal(), identity.OIDCClientRegistration{
		OwnerOrganizationID: store.SystemOrganizationID(), System: true,
		Client: identity.OIDCClient{SubjectKind: "member", SecretSHA256: config.SecretHash(secret), RedirectURIs: []string{origin + "/auth/callback"}},
	}, identity.OIDCURLPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	client := console.Settings{Origin: origin, ClientID: app.ClientID, ClientSecretFile: "console-credential"}
	active := filepath.Join(dir, "console.json")
	credential := filepath.Join(dir, client.ClientSecretFile)
	write := func(name string, data []byte) {
		t.Helper()
		if err := os.WriteFile(name, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	read := func(name string) []byte {
		t.Helper()
		st, err := os.Stat(name)
		if err != nil || runtime.GOOS != "windows" && st.Mode().Perm()&0077 != 0 {
			t.Fatal("missing or unprotected handoff file", err)
		}
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	call := func(ok bool, action string, flags ...string) string {
		t.Helper()
		var stdout, stderr bytes.Buffer
		args := []string{"database", "id-migration-plan", action, "--directory", dir}
		err := run(ctx, append(args, flags...), &stdout, &stderr)
		if (err == nil) != ok || stderr.Len() != 0 || !ok && stdout.Len() != 0 {
			t.Fatal(action, "unexpected output or status", err)
		}
		for _, value := range []string{secret, config.SecretHash(secret), app.ClientID, issuer, "private-fixture"} {
			if strings.Contains(stdout.String()+fmt.Sprint(err), value) {
				t.Fatal("sensitive output")
			}
		}
		return stdout.String()
	}
	// Upgrades from older installations can retain a retired verifier.
	settings, err := config.ReadInstallation(dir)
	if err != nil {
		t.Fatal(err)
	}
	keys := filepath.Join(dir, settings.SecretsFile)
	write(keys, bytes.Replace(read(keys), []byte("{"), []byte(`{"managementSecretSha256":"retired",`), 1))
	call(true, "create", "--output-file", plan)
	digest := idDigest(read(plan))
	invoke := func(ok bool, action string, flags ...string) string {
		t.Helper()
		return call(ok, action, append([]string{"--manifest", plan, "--manifest-sha256", digest}, flags...)...)
	}
	configArgs := []string{"--stage-directory", stage}
	invoke(false, "stage-config", configArgs...)
	live, err := json.Marshal(client)
	if err != nil {
		t.Fatal(err)
	}
	write(active, live)
	invoke(false, "stage-config", configArgs...)
	write(credential, []byte("wrong"))
	invoke(false, "stage-config", configArgs...)
	write(credential, []byte(secret+"\n"))
	write(active, bytes.Replace(live, []byte(origin), []byte("https://wrong.example.test"), 1))
	invoke(false, "stage-config", configArgs...)
	write(active, live)
	invoke(false, "stage-config", "--stage-directory", dir)
	invoke(true, "stage-config", configArgs...)
	invoke(true, "verify-config", configArgs...)
	invoke(false, "stage-config", configArgs...)
	if !bytes.Equal(read(active), live) || string(read(credential)) != secret+"\n" {
		t.Fatal("live installation modified")
	}
	files, err := os.ReadDir(stage)
	if err != nil || len(files) != 2 {
		t.Fatal("unexpected staged files")
	}
	staged := filepath.Join(stage, "console.json")
	stagedClient := read(staged)
	if bytes.Contains(stagedClient, []byte(secret)) || bytes.Contains(stagedClient, []byte(app.ClientID)) || bytes.Contains(read(filepath.Join(stage, "memberid.json")), []byte("protocolKey")) {
		t.Fatal("staged secret or stale client")
	}
	write(staged, live)
	invoke(false, "verify-config", configArgs...)
	write(staged, stagedClient)
	write(credential, []byte("changed"))
	invoke(false, "verify-config", configArgs...)
	write(credential, []byte(secret))
	req := []byte(fmt.Sprintf(`{"issuer":%q,"clientId":%q}`, issuer, app.ClientID))
	exportArgs := []string{"--request", selection, "--mapping-file", mapping}
	for _, field := range []string{"phone", "email", "username", "clientId", "CLIENTID"} {
		write(selection, []byte(fmt.Sprintf(`{"%s":"private-fixture",%s`, field, req[1:])))
		invoke(false, "export", exportArgs...)
	}
	write(selection, req)
	call(false, "export", "--request", selection, "--mapping-file", mapping, "--manifest", plan, "--manifest-sha256", strings.Repeat("0", 64))
	invoke(false, "export", append(exportArgs, "--request", selection)...)
	summary := invoke(true, "export", exportArgs...)
	if summary != invoke(true, "verify-export", exportArgs...) {
		t.Fatal("verification changed summary")
	}
	invoke(false, "export", exportArgs...)
	mapped := read(mapping)
	var out identity.IDExport
	if json.Unmarshal(mapped, &out) != nil || out.Configuration.Client == nil || !bytes.Contains(stagedClient, []byte(out.Configuration.Client.To)) || bytes.Contains(mapped, []byte(secret)) || !strings.Contains(summary, idDigest(mapped)) {
		t.Fatal("mapping does not match staged configuration")
	}
	write(mapping, []byte(`{"configuration":{}}`))
	invoke(false, "verify-export", exportArgs...)
	write(mapping, mapped)
	if _, err := store.CreateOrganization(ctx, identity.OperatorPrincipal(), "new org"); err != nil {
		t.Fatal(err)
	}
	invoke(false, "verify-export", exportArgs...)
	invoke(false, "verify-config", configArgs...)

	// Review the changed source again, then exercise the actual upgrade CLI.
	client.IssuerCAFile = "issuer-ca.pem"
	caPath := filepath.Join(dir, client.IssuerCAFile)
	server := httptest.NewTLSServer(nil)
	trusted := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	server.Close()
	write(caPath, trusted)
	live, err = json.Marshal(client)
	if err != nil {
		t.Fatal(err)
	}
	write(active, live)
	plan, stage = path("reviewed"), path("accepted")
	call(true, "create", "--output-file", plan)
	digest = idDigest(read(plan))
	invoke(true, "stage-config", "--stage-directory", stage)
	staged = filepath.Join(stage, "console.json")
	stagedClient = read(staged)
	var target console.Settings
	if json.Unmarshal(stagedClient, &target) != nil || target.ClientID == app.ClientID {
		t.Fatal("unchanged console settings")
	}
	upgrade := func(backup, pin string) error {
		t.Helper()
		args := []string{"database", "upgrade", "--directory", dir, "--backup-directory", path(backup), "--maintenance-confirmed", "--manifest", plan, "--manifest-sha256", pin, "--quiet-since", time.Now().Add(-time.Hour).UTC().Format(time.RFC3339), "--stage-directory", stage}
		var out, diagnostic bytes.Buffer
		return run(ctx, args, &out, &diagnostic)
	}
	store.Close()
	if err := upgrade("bad-pin", strings.Repeat("0", 64)); err == nil {
		t.Fatal("accepted a different digest")
	}
	if _, err := os.Stat(path("bad-pin")); !os.IsNotExist(err) {
		t.Fatal("invalid digest started a backup")
	}
	write(staged, live)
	if err := upgrade("bad-settings", digest); err == nil {
		t.Fatal("accepted source settings")
	}
	write(staged, stagedClient)
	invoke(true, "verify-config", "--stage-directory", stage)

	// A previously verified pair is insufficient if its referenced CA is lost.
	if err := os.Remove(caPath); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"missing-ca", "invalid-ca"} {
		if name == "invalid-ca" {
			write(caPath, []byte("private-fixture"))
		}
		invoke(false, "verify-config", "--stage-directory", stage)
		err := upgrade(name, digest)
		if err == nil || !strings.Contains(err.Error(), client.IssuerCAFile) || !strings.Contains(err.Error(), "restore") {
			t.Fatal("expected CA recovery instructions before upgrade", err)
		}
		if strings.Contains(err.Error(), dir) || strings.Contains(err.Error(), "private-fixture") || strings.Contains(err.Error(), secret) {
			t.Fatal("sensitive CA diagnostic")
		}
		if _, err := os.Stat(path(name)); !os.IsNotExist(err) {
			t.Fatal("unusable issuer CA started a backup")
		}
	}
	write(caPath, trusted)
	invoke(true, "verify-config", "--stage-directory", stage)
	if err := upgrade("backup", digest); err != nil {
		t.Fatal(err)
	}
	if err := run(ctx, []string{"database", "backup-check", "--backup-directory", path("backup")}, &bytes.Buffer{}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(read(active), live) || !bytes.Equal(read(filepath.Join(path("backup"), "installation", "console.json")), live) {
		t.Fatal("replaced original settings")
	}
	var matched bool
	conn, err := pgx.Connect(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	if err := conn.QueryRow(ctx, "SELECT version=$2 AND EXISTS (SELECT FROM oidc_clients WHERE system AND client_id=$1) FROM memberid_schema", target.ClientID, identity.SchemaVersion).Scan(&matched); err != nil || !matched {
		t.Fatal("staged settings disagree with upgraded database", err)
	}
	if err := conn.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if err := upgrade("retry", digest); err != nil {
		t.Fatal("retry", err)
	}
}
