//go:build integration && grafana

package oidcprovider

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/identity"
)

// Run an installed Grafana with an empty configuration and private SQLite
// database. Login uses the stock Generic OAuth callback and session cookie.
func TestGrafanaManagedEmail(t *testing.T) {
	binary := os.Getenv("MEMBERID_TEST_GRAFANA")
	if binary == "" {
		t.Fatal("set MEMBERID_TEST_GRAFANA to the absolute path of the Grafana binary")
	}
	f := newFixture(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	endpoint := "http://" + listener.Addr().String()
	port := listener.Addr().(*net.TCPAddr).Port
	listener.Close()
	callbackURL := endpoint + "/login/generic_oauth"
	f.updateClient(exampleClientID, func(c *config.Client) { c.RedirectURIs = []string{callbackURL} })
	f.shareExampleApplication(true)
	dir := t.TempDir()
	ini := filepath.Join(dir, "grafana.ini")
	if err := os.WriteFile(ini, nil, 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, "server", "--homepath", filepath.Dir(filepath.Dir(binary)), "--config", ini)
	for _, entry := range os.Environ() {
		if !strings.HasPrefix(strings.ToUpper(entry), "GF_") {
			cmd.Env = append(cmd.Env, entry)
		}
	}
	cmd.Env = append(cmd.Env,
		"GF_PATHS_BUNDLED_PLUGINS="+filepath.Join(dir, "bundled"),
		"GF_PATHS_DATA="+dir, "GF_PATHS_LOGS="+dir, "GF_PATHS_PLUGINS="+filepath.Join(dir, "plugins"),
		"GF_PATHS_PROVISIONING="+filepath.Join(dir, "provisioning"), "GF_DATABASE_TYPE=sqlite3",
		"GF_SERVER_HTTP_ADDR=127.0.0.1", fmt.Sprintf("GF_SERVER_HTTP_PORT=%d", port), "GF_SERVER_ROOT_URL="+endpoint+"/",
		"GF_SECURITY_ADMIN_PASSWORD="+config.RandomSecret(), "GF_SECURITY_SECRET_KEY="+config.RandomSecret(),
		"GF_ANALYTICS_REPORTING_ENABLED=false", "GF_ANALYTICS_CHECK_FOR_UPDATES=false",
		"GF_ANALYTICS_CHECK_FOR_PLUGIN_UPDATES=false", "GF_PLUGINS_PREINSTALL_DISABLED=true",
		"GF_AUTH_OAUTH_ALLOW_INSECURE_EMAIL_LOOKUP=false", "GF_AUTH_GENERIC_OAUTH_ENABLED=true",
		"GF_AUTH_GENERIC_OAUTH_ALLOW_SIGN_UP=true", "GF_AUTH_GENERIC_OAUTH_USE_PKCE=true",
		"GF_AUTH_GENERIC_OAUTH_AUTH_STYLE=InHeader", "GF_AUTH_GENERIC_OAUTH_LOGIN_ATTRIBUTE_PATH=sub",
		"GF_AUTH_GENERIC_OAUTH_CLIENT_ID="+exampleClientID, "GF_AUTH_GENERIC_OAUTH_CLIENT_SECRET="+f.secret,
		"GF_AUTH_GENERIC_OAUTH_SCOPES=openid profile email", "GF_AUTH_GENERIC_OAUTH_AUTH_URL="+f.server.URL+"/oauth/authorize",
		"GF_AUTH_GENERIC_OAUTH_TOKEN_URL="+f.server.URL+"/oauth/token", "GF_AUTH_GENERIC_OAUTH_API_URL="+f.server.URL+"/oauth/userinfo",
		"GF_AUTH_GENERIC_OAUTH_VALIDATE_ID_TOKEN=true", "GF_AUTH_GENERIC_OAUTH_JWK_SET_URL="+f.server.URL+"/.well-known/jwks.json")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { defer close(done); done <- cmd.Wait() }()
	defer func() { cancel(); <-done }()
	health := &http.Client{Timeout: 2 * time.Second}
	for deadline := time.Now().Add(time.Minute); ; {
		res, err := health.Get(endpoint + "/api/health")
		if err == nil {
			res.Body.Close()
			if res.StatusCode == 200 {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("Grafana did not become ready")
		}
		select {
		case err := <-done:
			t.Fatal("Grafana exited", err)
		case <-time.After(250 * time.Millisecond):
		}
	}
	set := func(member identity.Member, address string, revision int64) {
		t.Helper()
		if _, err := f.store.PutMemberEmail(t.Context(), identity.OperatorPrincipal(), member.OrganizationID, member.ID, identity.MemberEmailInput{Address: address, Revision: revision}); err != nil {
			t.Fatal(err)
		}
	}
	passwords := map[string]string{}
	for _, member := range []identity.Member{f.member, f.otherMember} {
		password, err := f.store.SetMemberPassword(t.Context(), identity.OperatorPrincipal(), member.OrganizationID, member.ID, "example")
		if err != nil {
			t.Fatal(err)
		}
		passwords[member.ID] = password
	}
	login := func(m identity.Member, email string, refuse bool) any {
		t.Helper()
		f.browser = browserClient()
		who := func() reply { return f.call(f.browser, "GET", endpoint+"/api/user", nil, nil) }
		f.status(who(), 401)
		begin := f.call(f.browser, "GET", callbackURL, nil, nil)
		auth := begin.header.Get("Location")
		if !strings.HasPrefix(auth, f.server.URL+"/oauth/authorize?") || !strings.Contains(auth, "code_challenge_method=S256") {
			t.Fatalf("unexpected authorization request, HTTP %d", begin.status)
		}
		redirect := f.call(f.browser, "GET", auth, nil, nil)
		f.status(redirect, 302)
		page := f.call(f.browser, "GET", redirect.header.Get("Location"), nil, nil)
		f.status(page, 200)
		page = f.selectOrganization(page, m.OrganizationID)
		page = f.submit(page.body, "password", url.Values{"username": {"example"}, "password": {passwords[m.ID]}})
		if refuse {
			f.status(page, 200)
			if !strings.Contains(page.body, `name="consent"`) {
				t.Fatal("missing consent decision")
			}
			denied := f.submit(page.body, "decline", nil)
			f.status(denied, http.StatusFound)
			request, err := url.Parse(auth)
			if err != nil {
				t.Fatal("invalid Grafana authorization URL")
			}
			back, err := url.Parse(denied.header.Get("Location"))
			if err != nil || back.Scheme+"://"+back.Host+back.Path != callbackURL || back.Query().Get("error") != "access_denied" ||
				back.Query().Has("code") || back.Query().Get("state") == "" || back.Query().Get("state") != request.Query().Get("state") {
				t.Fatal("wrong refusal callback")
			}
			f.call(f.browser, "GET", back.String(), nil, nil)
			f.status(who(), 401)
			return nil
		}
		result := page
		if page.status == 200 && strings.Contains(page.body, `name="consent"`) {
			result = f.submit(page.body, "continue", url.Values{"member": {m.ID}, "consent": {"yes"}})
		}
		if result.status != 303 {
			t.Fatalf("expected sign-in completion, HTTP %d", result.status)
		}
		back := f.call(f.browser, "GET", result.header.Get("Location"), nil, nil)
		if !strings.HasPrefix(back.header.Get("Location"), callbackURL+"?") || !strings.Contains(back.header.Get("Location"), "code=") {
			t.Fatalf("wrong callback, HTTP %d", back.status)
		}
		end := f.call(f.browser, "GET", back.header.Get("Location"), nil, nil)
		user := who()
		if email == "" {
			if end.status != http.StatusFound {
				t.Fatalf("expected Grafana login failure redirect, HTTP %d", end.status)
			}
			f.status(user, 401)
			return nil
		}
		if user.status != 200 {
			t.Fatalf("callback HTTP %d, Grafana session HTTP %d", end.status, user.status)
		}
		profile := jsonObject(t, user)
		if profile["email"] != email || profile["login"] != m.ID || profile["id"] == nil {
			t.Fatal("wrong account profile")
		}
		return profile["id"]
	}
	const original, changed = "first@example.test", "changed@example.test"
	set(f.member, original, 0)
	login(f.member, "", true)
	id := login(f.member, original, false)
	if login(f.member, original, false) != id {
		t.Fatal("repeat login changed account")
	}
	set(f.otherMember, original, 0)
	login(f.otherMember, "", false)
	set(f.member, changed, 1)
	if login(f.member, changed, false) != id {
		t.Fatal("email update changed account")
	}
	if login(f.otherMember, original, false) == id {
		t.Fatal("reassigned address inherited account")
	}
	set(f.member, "", 2)
	login(f.member, "", false)
	set(f.member, changed, 3)
	if _, err := identity.NewManagementService(f.store, nil, nil, 0).OIDCEmailSharing(t.Context(), identity.OperatorPrincipal(), f.member.OrganizationID, exampleClientID, &identity.EmailSharing{Policy: "disabled"}); err != nil {
		t.Fatal(err)
	}
	login(f.member, "", false)
}
