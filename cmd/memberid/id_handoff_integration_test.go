//go:build integration

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/console"
	"github.com/zhizhun-tech/memberid/internal/identity"
	"github.com/zhizhun-tech/memberid/internal/testdb"
)

func TestDatabaseIDHandoff(t *testing.T) {
	ctx := t.Context()
	db := testdb.Create(t)
	if err := identity.Initialize(ctx, db); err != nil {
		t.Fatal(err)
	}
	store, err := identity.Open(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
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
}
