//go:build integration

package operatorcli

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/identity"
	"github.com/zhizhun-tech/memberid/internal/testdb"
)

const operatorIssuer = "https://id.example.test"
const managementResource = operatorIssuer + "/management"

func TestExplicitConsoleAdoption(t *testing.T) {
	store, dir := registrationFixture(t)
	ctx := t.Context()
	const origin = "https://admin.example.test"
	const redirect = origin + "/auth/callback"
	secret := config.RandomSecret()
	verifier := config.SecretHash(secret)
	create := func(system bool, redirects ...string) string {
		t.Helper()
		app, err := store.CreateOIDCClient(ctx, identity.OperatorPrincipal(), identity.OIDCClientRegistration{
			DisplayName: "Console", OwnerOrganizationID: store.SystemOrganizationID(), System: system,
			Client: identity.OIDCClient{SubjectKind: "member", SecretSHA256: verifier, RedirectURIs: redirects, Preauthorized: true},
		}, identity.OIDCURLPolicy{})
		if err != nil {
			t.Fatal(err)
		}
		return app.ClientID
	}
	configured := create(true, redirect)
	unrelated := create(true, redirect)
	inspect := func(id, credential string, eligible bool) {
		t.Helper()
		settings := config.ConsoleSettings{Origin: origin, ClientID: id, ClientSecretFile: "console-credential"}
		data, err := json.Marshal(settings)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "console.json"), data, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, settings.ClientSecretFile), []byte(credential+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		var report identity.ConsoleInspection
		out := clientCommand(t, dir, true, "inspect-console")
		if bytes.Contains(out, []byte(credential)) || bytes.Contains(out, []byte(verifier)) || json.Unmarshal(out, &report) != nil ||
			report.Application.ClientID != id || report.Eligible != eligible || report.SecretMatches != (credential == secret) || report.ManagementAccess {
			t.Fatal("incorrect console inspection")
		}
	}
	register := []string{"register", "--profile", "web", "--name", "Console", "--resource", managementResource,
		"--redirect", redirect, "--refresh", "--preauthorized", "--reference", "migrating"}
	adopt := func(id, rev string) []string {
		return append(slices.Clone(register), "--adopt-console", id, "--expected-revision", rev)
	}
	for _, id := range []string{create(false, redirect), create(true, redirect, "https://other.example.test/cb")} {
		inspect(id, secret, false)
		clientCommand(t, dir, false, adopt(id, "1")...)
	}
	inspect(configured, config.RandomSecret(), false)
	clientCommand(t, dir, false, adopt(configured, "1")...)
	inspect(configured, secret, true)
	clientCommand(t, dir, false, adopt(unrelated, "1")...)
	clientCommand(t, dir, false, adopt(configured, "2")...)
	clientCommand(t, dir, false, append(adopt(configured, "1"), "--preauthorized=false")...)
	clientCommand(t, dir, false, append(adopt(configured, "1"), "--redirect", "https://other.example.test/cb")...)
	if _, err := store.RegisterOperatorClient(ctx, identity.Principal{}, identity.OperatorClientRequest{}, "", nil); !errors.Is(err, identity.ErrForbidden) {
		t.Fatal("missing operator authorization")
	}
	replacement := registrationResult(t, dir, "created", append(register, "--reference", "replacement", "--secret-file", filepath.Join(dir, "replacement"))...)
	if replacement.ClientID == configured || replacement.ClientID == unrelated {
		t.Fatal("matched a replacement by name")
	}
	inspect(configured, secret, true)
	adopted := registrationResult(t, dir, "adopted", adopt(configured, "1")...)
	if adopted.ClientID != configured || adopted.Revision != 2 {
		t.Fatal("incorrect adopted client")
	}
	registrationResult(t, dir, "unchanged", adopt(configured, "1")...)
	registrationResult(t, dir, "unchanged", register...)
	reg, err := store.OIDCClient(ctx, configured)
	if err != nil || !reg.Client.ManagementAccess || !reg.Client.Refresh || reg.Client.SecretSHA256 != verifier ||
		reg.Revision != 2 || reg.LoginRevision != 2 || !reg.Client.Preauthorized {
		t.Fatal("adoption changed the wrong settings", err)
	}
	other, err := store.OIDCClient(ctx, unrelated)
	if err != nil || other.Client.ManagementAccess || other.Client.Refresh || other.Revision != 1 {
		t.Fatal("unrelated registration was promoted", err)
	}
	var events int
	if err := store.Database().QueryRow(ctx, `SELECT count(*) FROM management_events WHERE action='oidc.application.adopt'
 AND changes->>'clientId'=$1 AND changes->>'managementAccess'='true' AND previous->>'managementAccess'='false'`, configured).Scan(&events); err != nil || events != 1 {
		t.Fatal("expected one adoption event", err)
	}
}

func registrationFixture(t *testing.T) (*identity.Store, string) {
	t.Helper()
	dsn := testdb.Create(t)
	t.Setenv("MEMBERID_DATABASE_URL", dsn)
	dir := filepath.Join(t.TempDir(), "installation")
	if err := config.Initialize(dir, operatorIssuer, false, false); err != nil {
		t.Fatal(err)
	}
	if err := identity.Initialize(t.Context(), dsn); err != nil {
		t.Fatal(err)
	}
	store, err := identity.Open(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(store.Close)
	return store, dir
}

func clientCommand(t *testing.T, dir string, success bool, args ...string) []byte {
	t.Helper()
	var out, diagnostic bytes.Buffer
	err := run(t.Context(), append([]string{"client", args[0], "--directory", dir}, args[1:]...), &out, &diagnostic)
	if (err == nil) != success || diagnostic.Len() != 0 {
		t.Fatalf("unexpected client %s outcome: %v", args[0], err)
	}
	return out.Bytes()
}

func registrationResult(t *testing.T, dir, status string, args ...string) identity.OperatorClientResult {
	t.Helper()
	output := clientCommand(t, dir, status != "drift", args...)
	var result identity.OperatorClientResult
	decoder := json.NewDecoder(bytes.NewReader(output))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&result) != nil || decoder.Decode(new(any)) != io.EOF || result.Status != status ||
		result.Revision < 1 || !identity.ValidID(result.ClientID, identity.ApplicationKind) {
		t.Fatalf("expected a safe %s result from client %s", status, args[0])
	}
	return result
}

func readSecret(t *testing.T, file string) string {
	t.Helper()
	data, err := os.ReadFile(file)
	if err != nil || len(data) != 44 || data[43] != '\n' {
		t.Fatal("missing protected credential", err)
	}
	return strings.TrimSpace(string(data))
}

func TestPortalClientRegistration(t *testing.T) {
	store, dir := registrationFixture(t)
	const origin = "https://admin.example.test:8443"
	setup := func(reference, host string, extra ...string) []string {
		return append([]string{"register", "--profile", "web", "--name", "Administration", "--reference", reference,
			"--resource", managementResource, "--refresh", "--portal-origin", host}, extra...)
	}
	const disable = "--portal-backchannel-logout=false"
	for _, test := range []struct {
		ref     string
		enabled bool
	}{{"original", false}, {"replacement", true}} {
		args, opposite := setup(test.ref, origin), setup(test.ref, origin, disable)
		if !test.enabled {
			args, opposite = opposite, args
		}
		file := filepath.Join(dir, test.ref)
		first := registrationResult(t, dir, "created", append(args, "--secret-file", file)...)
		secret := readSecret(t, file)
		drift := registrationResult(t, dir, "drift", opposite...)
		if !slices.Equal(drift.Differences, []string{"backchannelLogout"}) || drift.ClientID != first.ClientID {
			t.Fatal("missing portal logout drift", drift)
		}
		again := registrationResult(t, dir, "unchanged", args...)
		reg, err := store.OIDCClient(t.Context(), first.ClientID)
		destination := ""
		if test.enabled {
			destination = origin + "/auth/backchannel-logout"
		}
		if err != nil || again.ClientID != first.ClientID || again.Revision != first.Revision || !reg.System ||
			!reg.Client.Refresh || !slices.Equal(reg.Client.RedirectURIs, []string{origin + "/auth/callback"}) ||
			reg.Client.SecretSHA256 != config.SecretHash(secret) || reg.Client.BackchannelLogoutURI != destination ||
			reg.Client.BackchannelLogoutSessionRequired != test.enabled {
			t.Fatal("unexpected portal registration or mutation", err)
		}
	}
	changed := registrationResult(t, dir, "drift", setup("replacement", "https://other.example.test")...)
	if !slices.Contains(changed.Differences, "backchannelLogout") || !slices.Contains(changed.Differences, "redirectUris") {
		t.Fatal("did not detect changed gateway", changed)
	}
	for i, args := range [][]string{
		setup("invalid", origin+"/"), setup("invalid", origin+"?x"), setup("invalid", "https://portal.localhost"),
		setup("invalid", operatorIssuer), setup("invalid", origin, "--redirect", origin+"/auth/callback"),
		setup("invalid", origin, "--backchannel-logout-uri", origin+"/other"),
		{"register", "--profile", "web", "--name", "App", "--reference", "invalid", "--resource", managementResource, "--redirect", origin + "/auth/callback", disable},
	} {
		file := filepath.Join(dir, "bad"+strconv.Itoa(i))
		clientCommand(t, dir, false, append(args, "--secret-file", file)...)
		if _, err := os.Stat(file); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("delivered a secret for invalid portal settings")
		}
	}
}

func TestOperatorClientRegistration(t *testing.T) {
	store, dir := registrationFixture(t)
	ctx := t.Context()
	credential := filepath.Join(dir, "credential")
	webClient := func(reference, resource, callback string) []string {
		return []string{"register", "--profile", "web", "--reference", reference, "--name", "Administration",
			"--resource", resource, "--redirect", callback}
	}
	const callback = "https://admin.example.test/auth/callback"
	web := append(webClient("portal", managementResource, callback), "--refresh", "--preauthorized")
	clientCommand(t, dir, false, web...)
	clientCommand(t, dir, false, append(web, "--secret-file", filepath.Join(dir, "missing", "secret"))...)
	clientCommand(t, dir, false, append(web, "--secret-file", filepath.Join(dir, "memberid.json"))...)
	var count int
	if err := store.Database().QueryRow(ctx, `SELECT (SELECT count(*) FROM oidc_clients) +
 (SELECT count(*) FROM operator_client_registrations) + (SELECT count(*) FROM management_events WHERE action='oidc.application.create')`).Scan(&count); err != nil || count != 0 {
		t.Fatal("failed delivery committed a registration or audit event", err)
	}

	first := registrationResult(t, dir, "created", append(web, "--secret-file", credential)...)
	original := readSecret(t, credential)
	again := registrationResult(t, dir, "unchanged", append(web, "--secret-file", credential)...)
	if again.ClientID != first.ClientID || again.Revision != first.Revision || readSecret(t, credential) != original {
		t.Fatal("repeat changed the credential or registration")
	}
	other := append(webClient("customer", managementResource, "https://customer.example.test/callback"), "--refresh", "--preauthorized")
	const destination = "https://customer.example.test/auth/backchannel-logout"
	customerFile := filepath.Join(dir, "customer")
	withoutLogout := other
	other = append(other, "--backchannel-logout-uri", destination)
	customer := registrationResult(t, dir, "created", append(other, "--secret-file", customerFile)...)
	if customer.ClientID == first.ClientID {
		t.Fatal("combined clients by name")
	}
	clientCommand(t, dir, false, append(web, "--backchannel-logout-uri", "http://localhost/logout")...)
	if drift := registrationResult(t, dir, "drift", withoutLogout...); !slices.Equal(drift.Differences, []string{"backchannelLogout"}) {
		t.Fatal("missing logout policy drift", drift.Differences)
	}
	registrationResult(t, dir, "unchanged", other...)
	for id, file := range map[string]string{customer.ClientID: customerFile, first.ClientID: credential} {
		reg, err := store.OIDCClient(ctx, id)
		if err != nil || !reg.System || !reg.Client.ManagementAccess || reg.Client.ManagementCLI || reg.Client.ClientCredentials ||
			!reg.Client.Refresh || !reg.Client.Preauthorized || reg.Client.SecretSHA256 != config.SecretHash(readSecret(t, file)) {
			t.Fatal("incorrect web registration", err)
		}
		if id == customer.ClientID {
			if reg.Client.BackchannelLogoutURI != destination || !reg.Client.BackchannelLogoutSessionRequired {
				t.Fatal("missing logout registration")
			}
		} else if reg.Client.BackchannelLogoutURI != "" || reg.Client.BackchannelLogoutSessionRequired {
			t.Fatal("unexpected logout registration")
		}
	}

	changed := webClient("portal", managementResource, "https://other.example.test/callback")
	drift := registrationResult(t, dir, "drift", changed...)
	if drift.ClientID != first.ClientID || !slices.Equal(drift.Differences, []string{"redirectUris", "refresh", "preauthorized"}) {
		t.Fatal("drift report missing changed settings", drift.Differences)
	}
	clientCommand(t, dir, false, webClient("portal", "https://admin.example.test/management", callback)...)
	clientCommand(t, dir, false, webClient("portal", managementResource, "http://127.0.0.1/callback")...)
	clientCommand(t, dir, false, append(web, "--redirect", callback)...)
	registrationResult(t, dir, "unchanged", web...)

	rotate := []string{"rotate-secret", "--id", first.ClientID, "--expected-revision", "1", "--secret-file"}
	clientCommand(t, dir, false, "rotate-secret", "--id", first.ClientID, "--secret-file=")
	clientCommand(t, dir, false, "rotate-secret", "--id", first.ClientID, "--expected-revision", "1")
	clientCommand(t, dir, false, append(rotate, credential)...)
	reg, err := store.OIDCClient(ctx, first.ClientID)
	if err != nil || reg.Revision != 1 || reg.Client.SecretSHA256 != config.SecretHash(original) {
		t.Fatal("failed delivery changed registration", err)
	}
	rotatedFile := filepath.Join(dir, "replacement")
	rotated := registrationResult(t, dir, "rotated", append(rotate, rotatedFile)...)
	if rotated.Revision != 2 || rotated.ClientID != first.ClientID || readSecret(t, rotatedFile) == original {
		t.Fatal("no rotation")
	}
	stale := filepath.Join(dir, "stale")
	clientCommand(t, dir, false, append(rotate, stale)...)
	if _, err := os.Stat(stale); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("delivered a stale rotation")
	}
	registrationResult(t, dir, "unchanged", web...)
	reg, err = store.OIDCClient(ctx, first.ClientID)
	if err != nil || reg.Client.SecretSHA256 != config.SecretHash(readSecret(t, rotatedFile)) || reg.Revision != 2 {
		t.Fatal("repeat replaced explicitly rotated credential")
	}

	native := []string{"register", "--profile", "native", "--reference", "workstation", "--name", "Workstation", "--resource", managementResource}
	for _, extra := range [][]string{{"--refresh"}, {"--preauthorized"}, {"--redirect", "http://localhost/memberid/callback"}, {"--secret-file", stale}, {"--backchannel-logout-uri", destination}} {
		clientCommand(t, dir, false, append(native, extra...)...)
	}
	cli := registrationResult(t, dir, "created", native...)
	reg, err = store.OIDCClient(ctx, cli.ClientID)
	if err != nil || !reg.System || !reg.Client.ManagementCLI || !reg.Client.ManagementAccess || reg.Client.SecretSHA256 != "" ||
		!slices.Equal(reg.Client.RedirectURIs, []string{identity.ManagementCLIRedirect}) {
		t.Fatal("incorrect native registration", err)
	}
	clientCommand(t, dir, false, "rotate-secret", "--id", cli.ClientID, "--expected-revision", "1", "--secret-file", stale)
	if _, err := os.Stat(stale); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("issued a public-client credential")
	}

	org, err := store.CreateOrganization(ctx, identity.OperatorPrincipal(), "Customer")
	if err != nil {
		t.Fatal(err)
	}
	app := []string{"register", "--profile", "application", "--reference", "batch", "--name", "Batch", "--owner-organization", org.ID, "--secret-file", stale}
	clientCommand(t, dir, false, app...)
	clientCommand(t, dir, false, append(app, "--client-credentials", "--backchannel-logout-uri", destination)...)
	clientCommand(t, dir, false, append(app, "--client-credentials", "--redirect", "https://app.example.test/cb")...)
	backend := registrationResult(t, dir, "created", append(app, "--client-credentials")...)
	reg, err = store.OIDCClient(ctx, backend.ClientID)
	if err != nil || reg.System || reg.OwnerOrganizationID != org.ID || !reg.Client.ClientCredentials || reg.Client.ManagementAccess ||
		len(reg.Client.RedirectURIs) != 0 || reg.Client.SecretSHA256 != config.SecretHash(readSecret(t, stale)) {
		t.Fatal("incorrect application registration", err)
	}
	if _, err := store.AssignedApplicationIdentity(ctx, backend.ClientID, org.ID); !errors.Is(err, identity.ErrNotFound) {
		t.Fatal("registration alone authorized application", err)
	}
	if err := store.Database().QueryRow(ctx, `SELECT count(*) FROM administrators`).Scan(&count); err != nil || count != 0 {
		t.Fatal("registration granted administrator access", err)
	}
}

func TestConcurrentOperatorRegistration(t *testing.T) {
	store, dir := registrationFixture(t)
	ctx := t.Context()
	type reply struct {
		result identity.OperatorClientResult
		err    error
	}
	done := make(chan reply, 2)
	for range 2 {
		go func() {
			var out bytes.Buffer
			err := run(ctx, []string{"client", "register", "--directory", dir, "--profile", "web", "--name", "Concurrent", "--reference", "same",
				"--resource", managementResource, "--redirect", "https://app.example.test/cb", "--secret-file", filepath.Join(dir, "one")}, &out, io.Discard)
			var reg identity.OperatorClientResult
			if err == nil {
				err = json.Unmarshal(out.Bytes(), &reg)
			}
			done <- reply{reg, err}
		}()
	}
	a, b := <-done, <-done
	statuses := []string{a.result.Status, b.result.Status}
	slices.Sort(statuses)
	if a.err != nil || b.err != nil || a.result.ClientID != b.result.ClientID || !slices.Equal(statuses, []string{"created", "unchanged"}) {
		t.Fatal("concurrent registration did not converge", a.err, b.err)
	}
	reg, err := store.OIDCClient(ctx, a.result.ClientID)
	if err != nil || reg.Client.SecretSHA256 != config.SecretHash(readSecret(t, filepath.Join(dir, "one"))) {
		t.Fatal("incorrect credential after concurrent creation", err)
	}
}
