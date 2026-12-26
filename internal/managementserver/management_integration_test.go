//go:build integration

package managementserver

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/identity"
	"github.com/zhizhun-tech/memberid/internal/identityserver"
	"github.com/zhizhun-tech/memberid/internal/managementapi"
	"github.com/zhizhun-tech/memberid/internal/oidcprovider"
	"github.com/zhizhun-tech/memberid/internal/server"
	"github.com/zhizhun-tech/memberid/internal/testdb"
)

func TestIndependentServices(t *testing.T) {
	ctx := t.Context()
	ownerURL := testdb.Create(t)
	if err := identity.Initialize(ctx, ownerURL); err != nil {
		t.Fatal(err)
	}
	owner, err := identity.Open(ctx, ownerURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(owner.Close)
	issuerURL, apiURL := testdb.RuntimeRoles(t, ownerURL, owner.Database())
	if issuerURL == "" {
		t.Skip("requires disposable PostgreSQL with CREATEROLE")
	}
	for _, pair := range []struct {
		db   string
		role identity.RuntimeRole
		sql  string
	}{
		{issuerURL, identity.ManagementRuntime, "INSERT INTO administrators DEFAULT VALUES"},
		{issuerURL, identity.ManagementRuntime, "INSERT INTO password_credentials DEFAULT VALUES"},
		{issuerURL, identity.ManagementRuntime, "UPDATE password_credentials SET authentication_factor_id=authentication_factor_id WHERE false"},
		{apiURL, identity.IdentityRuntime, "INSERT INTO oidc_access_tokens DEFAULT VALUES"},
		{apiURL, identity.IdentityRuntime, "SELECT * FROM console_sessions"},
		{issuerURL, identity.ManagementRuntime, "SELECT * FROM operator_client_registrations"},
		{apiURL, identity.IdentityRuntime, "INSERT INTO operator_client_registrations DEFAULT VALUES"},
		{apiURL, identity.IdentityRuntime, "SELECT digest FROM password_credentials"},
		{apiURL, identity.IdentityRuntime, "UPDATE oidc_grants SET data='{}' WHERE false"},
	} {
		store, err := identity.Open(ctx, pair.db)
		if err != nil {
			t.Fatal(err)
		}
		if err := store.CheckRuntimeRole(ctx, pair.role); err == nil {
			t.Error("accepted another service's role")
		}
		var denied *pgconn.PgError
		if _, err := store.Database().Exec(ctx, pair.sql); !errors.As(err, &denied) || denied.Code != "42501" {
			t.Errorf("want insufficient privilege for %s, got %v", pair.sql, err)
		}
		store.Close()
	}
	if err := owner.CheckRuntimeRole(ctx, identity.IdentityRuntime); err == nil {
		t.Fatal("accepted the owner as a runtime role")
	}

	op := identity.OperatorPrincipal()
	org, err := owner.CreateOrganization(ctx, op, "Synthetic organization")
	if err != nil {
		t.Fatal(err)
	}
	secret := config.RandomSecret()
	app, err := owner.CreateOIDCClient(ctx, op, identity.OIDCClientRegistration{OwnerOrganizationID: org.ID,
		Client: identity.OIDCClient{SubjectKind: "member", ClientCredentials: true, SecretSHA256: config.SecretHash(secret)}}, identity.OIDCURLPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := owner.Database().Exec(ctx, `UPDATE management_application_identities SET assigned=true
 WHERE organization_id=$1 AND client_id=$2`, org.ID, app.ClientID); err != nil {
		t.Fatal(err)
	}

	const issuer = "https://issuer.example.test"
	const public = "public.example.test"
	const restricted = "restricted.example.test"
	dir := filepath.Join(t.TempDir(), "identity")
	management := t.TempDir()
	if err := config.Initialize(dir, issuer, false, false); err != nil {
		t.Fatal(err)
	}
	installation, err := config.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(config.Management{Issuer: issuer, ProviderKey: installation.Secrets.ProviderKey,
		PublicKeysFile: "verification.pem", Origins: []string{"https://" + public, "https://" + restricted}})
	if err != nil {
		t.Fatal(err)
	}
	write := func(file string, b []byte) {
		t.Helper()
		if err := os.WriteFile(file, b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	read := func(file string) []byte {
		t.Helper()
		b, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	write(filepath.Join(management, "management.json"), data)
	bundle := filepath.Join(management, "verification.pem")
	old := read(filepath.Join(dir, "public-keys.pem"))
	write(bundle, old)
	t.Setenv("MEMBERID_PHONE_ENABLED", "false")
	t.Setenv("MEMBERID_DINGTALK_ENABLED", "false")
	t.Setenv("MEMBERID_FEISHU_ENABLED", "false")
	start := func(open server.OpenHandler, db, directory string) *httptest.Server {
		t.Helper()
		t.Setenv("MEMBERID_DATABASE_URL", db)
		h, stop, err := open(ctx, directory)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(stop)
		s := httptest.NewTLSServer(h)
		t.Cleanup(s.Close)
		return s
	}
	api := start(Open, apiURL, management)
	id := start(identityserver.Open, issuerURL, dir)
	issue := func(s *httptest.Server) string {
		t.Helper()
		body := url.Values{"grant_type": {"client_credentials"}, "memberid_organization": {org.ID},
			"scope": {identity.ManagementScope}, "resource": {issuer + identity.ManagementResourcePath}}
		r, err := http.NewRequestWithContext(ctx, "POST", s.URL+"/oauth/token", strings.NewReader(body.Encode()))
		if err != nil {
			t.Fatal(err)
		}
		r.Host = "issuer.example.test"
		r.SetBasicAuth(app.ClientID, secret)
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		res, err := s.Client().Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		var result struct {
			Token string `json:"access_token"`
		}
		if err := json.NewDecoder(res.Body).Decode(&result); err != nil || res.StatusCode != 200 || result.Token == "" {
			t.Fatalf("token endpoint returned %d, %v", res.StatusCode, err)
		}
		return result.Token
	}
	check := func(s *httptest.Server, host, path, token string, want int) {
		t.Helper()
		var body io.Reader
		method := "GET"
		if strings.HasSuffix(path, "/members") {
			method = "POST"
			body = strings.NewReader(`{"displayName":"Synthetic Member"}`)
		}
		req, err := http.NewRequestWithContext(ctx, method, s.URL+path, body)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = host
		req.Header.Set("X-Forwarded-Host", public)
		req.Header.Set("Content-Type", "application/json")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		res, err := s.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		if res.StatusCode != want {
			t.Fatalf("%s %s%s returned %d, want %d", method, host, path, res.StatusCode, want)
		}
		if want == 503 && res.Header.Get("WWW-Authenticate") != "" {
			t.Fatal("outage invalidated credentials")
		}
	}
	const orgs = "/api/v1/organizations/"
	token := issue(id)
	check(id, "issuer.example.test", orgs+org.ID, token, 404)
	check(id, public, "/.well-known/openid-configuration", "", 421)
	check(api, "issuer.example.test", "/healthz", token, 421)
	check(api, public, "/oauth/authorize", token, 404)
	for _, host := range []string{public, restricted} {
		check(api, host, "/healthz", "", 401)
		check(api, host, "/api/v1/me", "", 401)
		check(api, host, "/api/v1/me", token, 403)
		check(api, host, "/healthz", token, 200)
		check(api, host, "/healthz?access_token="+token, token, 400)
		check(api, host, orgs+org.ID+"/members", token, 201)
		check(api, host, orgs+owner.SystemOrganizationID()+"/members", token, 403)
	}
	// Prepublish a new verification key, rotate the signer, then retire the old key.
	next := filepath.Join(t.TempDir(), "next")
	if err := config.Initialize(next, issuer, false, false); err != nil {
		t.Fatal(err)
	}
	current := read(filepath.Join(next, "public-keys.pem"))
	write(bundle, append(old, current...))
	both := start(Open, apiURL, management)
	write(filepath.Join(dir, "public-keys.pem"), append(old, current...))
	write(filepath.Join(dir, "signing-key.pem"), read(filepath.Join(next, "signing-key.pem")))
	rotated := issue(start(identityserver.Open, issuerURL, dir))
	check(api, public, "/healthz", rotated, 401)
	check(both, public, "/healthz", rotated, 200)
	check(both, restricted, "/healthz", token, 200)
	write(bundle, current)
	active := start(Open, apiURL, management)
	check(active, public, "/healthz", token, 401)
	check(active, restricted, "/healthz", rotated, 200)

	// A live lookup failure is retryable. The same token still works after recovery.
	u, err := url.Parse(apiURL)
	if err != nil {
		t.Fatal(err)
	}
	role := pgx.Identifier{u.User.Username()}.Sanitize()
	change := func(sql string) {
		t.Helper()
		if _, err := owner.Database().Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	change("REVOKE SELECT ON management_application_tokens FROM " + role)
	check(active, public, "/healthz", rotated, 503)
	check(active, public, "/api/v1/me", rotated, 503)
	change("GRANT SELECT ON management_application_tokens TO " + role)
	check(active, public, "/healthz", rotated, 200)
	check(active, public, "/api/v1/me", rotated, 403)

	// Withdraw the assignment after admission and before the operation starts.
	settings, _, err := config.LoadManagement(management)
	if err != nil {
		t.Fatal(err)
	}
	store, err := identity.Open(ctx, apiURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(store.Close)
	verify := oidcprovider.ManagementTokenVerifier(settings, store)
	h := managementapi.BearerHandler(identity.NewManagementService(store, nil, nil, 0), settings, func(ctx context.Context, token string) (identity.Principal, error) {
		p, err := verify(ctx, token)
		if err == nil {
			_, err = owner.Database().Exec(ctx, "UPDATE management_application_identities SET assigned=false,revision=revision+1 WHERE client_id=$1", app.ClientID)
		}
		return p, err
	})
	interrupted := httptest.NewTLSServer(h)
	t.Cleanup(interrupted.Close)
	check(interrupted, public, orgs+org.ID+"/members", rotated, 403)
	check(active, restricted, "/healthz", rotated, 401)
	var count int
	if err := owner.Database().QueryRow(ctx, "SELECT count(*) FROM members WHERE organization_id=$1", org.ID).Scan(&count); err != nil || count != 2 {
		t.Fatalf("committed %d members: %v", count, err)
	}
}
