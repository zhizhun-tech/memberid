//go:build integration

package operatorcli

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/identity"
	"github.com/zhizhun-tech/memberid/internal/testdb"
)

func TestConfigurationCommands(t *testing.T) {
	databaseURL := testdb.Create(t)
	if err := identity.Initialize(t.Context(), databaseURL); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MEMBERID_DATABASE_URL", databaseURL)
	store, err := identity.Open(t.Context(), databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	directory := filepath.Join(t.TempDir(), "installation")
	var stdout, stderr bytes.Buffer
	execute := func(args ...string) {
		t.Helper()
		stdout.Reset()
		stderr.Reset()
		if err := run(t.Context(), args, &stdout, &stderr); err != nil {
			t.Fatal(err)
		}
	}
	execute("config", "init", "--directory", directory, "--issuer", "https://login.example.invalid")
	if strings.Contains(stdout.String(), "PRIVATE KEY") || strings.Contains(stdout.String(), "protocolKey") {
		t.Fatal("initialization exposed private material")
	}
	execute("client", "add", "--directory", directory, "--name", "example", "--redirect", "https://app.example.invalid/callback", "--refresh",
		"--backchannel-logout-uri", "https://app.example.invalid/logout", "--backchannel-logout-session-required")
	var first map[string]string
	if json.Unmarshal(stdout.Bytes(), &first) != nil || len(first["client_secret"]) != 43 {
		t.Fatal("missing one-time client credential")
	}
	loaded, err := store.OIDCClient(t.Context(), first["client_id"])
	if err != nil || loaded.Client.SecretSHA256 != config.SecretHash(first["client_secret"]) {
		t.Fatal("invalid client registry")
	}
	if err := run(t.Context(), []string{"client", "add", "--directory", directory, "--id", "example", "--redirect", "https://app.example.invalid/callback"}, &stdout, &stderr); err == nil {
		t.Fatal("caller-supplied registration ID accepted")
	}
	execute("client", "rotate-secret", "--directory", directory, "--id", first["client_id"])
	var next map[string]string
	if json.Unmarshal(stdout.Bytes(), &next) != nil || next["client_secret"] == first["client_secret"] {
		t.Fatal("rotation reused secret")
	}
	loaded, err = store.OIDCClient(t.Context(), first["client_id"])
	if err != nil || loaded.Client.SecretSHA256 != config.SecretHash(next["client_secret"]) || !loaded.Client.Refresh || loaded.Client.SubjectKind != "member" {
		t.Fatal("rotation changed client policy or failed")
	}
	execute("client", "set-audience", "--directory", directory, "--id", first["client_id"], "--expected-revision", "2", "--audience", "enrollable")
	var app identity.OIDCApplication
	if json.Unmarshal(stdout.Bytes(), &app) != nil || app.Audience != identity.OIDCEnrollable || app.OwnerOrganizationID != store.SystemOrganizationID() {
		t.Fatal("audience change not returned")
	}
	if app.BackchannelLogoutURI != "https://app.example.invalid/logout" || !app.BackchannelLogoutSessionRequired {
		t.Fatal("registration did not survive edits")
	}
	execute("client", "set-backchannel-logout", "--directory", directory, "--id", first["client_id"], "--expected-revision", "3", "--disable")
	loaded, err = store.OIDCClient(t.Context(), first["client_id"])
	if err != nil || loaded.Client.BackchannelLogoutURI != "" || loaded.Client.BackchannelLogoutSessionRequired || !loaded.Client.Refresh {
		t.Fatal("removing back-channel logout changed other settings or failed")
	}
	execute("client", "add", "--directory", directory, "--system", "--name", "Console", "--redirect", "https://console.example.invalid/callback",
		"--grant-idle-minutes", "240", "--grant-max-age-minutes", "1440")
	var console map[string]string
	if err := json.Unmarshal(stdout.Bytes(), &console); err != nil {
		t.Fatal(err)
	}
	execute("client", "show", "--directory", directory, "--id", console["client_id"])
	var system identity.OIDCApplication
	if json.Unmarshal(stdout.Bytes(), &system) != nil || !system.System || system.GrantIdleMinutes != 240 || system.GrantMaxAgeMinutes != 1440 ||
		strings.Contains(stdout.String(), config.SecretHash(console["client_secret"])) || strings.Contains(stdout.String(), console["client_secret"]) {
		t.Fatal("invalid console client projection")
	}
	set := []string{"client", "set-grant-limits", "--directory", directory, "--id", console["client_id"], "--expected-revision", "1", "--grant-idle-minutes", "0"}
	if err := run(t.Context(), set, &stdout, &stderr); err == nil {
		t.Fatal("omitted maximum age silently reset the registration")
	}
	execute(append(set, "--grant-max-age-minutes", "0")...)
	loaded, err = store.OIDCClient(t.Context(), console["client_id"])
	if err != nil || loaded.Revision != 2 || !loaded.System || loaded.Client.OIDCGrantLimits != (identity.OIDCGrantLimits{}) {
		t.Fatal("operator could not reset the protected client's limits", err)
	}
	execute("config", "check", "--directory", directory)
	if strings.Contains(stdout.String(), next["client_secret"]) {
		t.Fatal("validation leaked client credential")
	}
}
