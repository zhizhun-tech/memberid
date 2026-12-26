//go:build integration

package oidcprovider

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/zhizhun-tech/memberid/internal/identity"
	"github.com/zhizhun-tech/memberid/internal/pgtools"
	"github.com/zhizhun-tech/memberid/internal/testdb"
	"github.com/zitadel/oidc/v3/pkg/oidc"
)

type serviceCaller struct {
	*fixture
	identity.ServicePath
	key    *testServiceKey
	secret string
}

func (c serviceCaller) form(resource string, scopes ...string) url.Values {
	f := url.Values{"grant_type": {"client_credentials"}, "memberid_service": {c.Use}, "memberid_organization": {c.OrganizationID}, "resource": {resource}, "scope": {strings.Join(scopes, " ")}}
	if c.BindingID != "" {
		f.Set("memberid_binding", c.BindingID)
	}
	return f
}

func (c serviceCaller) post(endpoint string, form url.Values, want int) map[string]any {
	t := c.t
	t.Helper()
	headers := map[string]string{}
	if c.key != nil {
		form.Set("client_id", c.ClientID)
		form.Set("client_assertion_type", assertionType)
		form.Set("client_assertion", c.key.assertion(t, c.ClientID, c.server.URL, nil, false))
	} else {
		headers["Authorization"] = basicCredential(c.ClientID, c.secret)
	}
	r := c.call(browserClient(), "POST", "/oauth/"+endpoint, form, headers)
	if r.status != want || r.header.Get("Cache-Control") != "no-store" {
		t.Fatalf("service %s status %d want %d", endpoint, r.status, want)
	}
	if endpoint == "revoke" {
		return nil
	}
	result := jsonObject(t, r)
	if result["refresh_token"] != nil || result["id_token"] != nil || want != 200 && result["access_token"] != nil {
		t.Fatal("unexpected service response")
	}
	return result
}

func (c serviceCaller) issue(uri string, scopes ...string) string {
	c.t.Helper()
	result := c.post("token", c.form(uri, scopes...), 200)
	if result["token_type"] != "Bearer" {
		c.t.Fatal("incorrect access response")
	}
	c.checkRemainingLifetime(result, 3600)
	return result["access_token"].(string)
}

func (c serviceCaller) inspect(raw string, want bool) map[string]any {
	c.t.Helper()
	view := c.post("introspect", url.Values{"token": {raw}}, 200)
	if view["active"] != want || !want && len(view) != 1 {
		c.t.Fatal("incorrect active state", want)
	}
	return view
}

func TestServiceApplicationSuspension(t *testing.T) {
	a := newApplicationAPI(t)
	id, org := a.catalog(), a.consumer.OrganizationID
	const uri = "https://catalog.example.test"
	const read = uri + "/read"
	app, secret := a.serviceApplication()
	path := appRoot + a.owner.OrganizationID + "/oidc-applications/" + app
	worker := a.accountFor(a.consumer, "Indexer", newID())
	local := a.trust(a.consumer, app, "", true)["applicationIdentityId"].(string)
	foreign := a.trust(a.third, app, "", true)["applicationIdentityId"].(string)
	binding := a.trust(a.consumer, app, worker, true)["bindingId"].(string)
	a.approveService(a.owner, a.consumer, app, id, "read")
	a.decideService(a.third, app, id, "consumer", "read")
	a.decideService(a.third, foreign, id, "subject", "read")
	a.decideService(a.consumer, local, id, "subject", "read")
	a.decideService(a.consumer, worker, id, "subject", "read")
	direct := serviceCaller{a.fixture, identity.ServicePath{OrganizationID: org, ClientID: app, Use: "application"}, nil, secret}
	other, hosted := direct, direct
	other.OrganizationID = a.third.OrganizationID
	hosted.Use, hosted.BindingID = "host", binding
	backupID, backupSecret := a.serviceApplication()
	backup := hosted
	backup.ClientID, backup.secret = backupID, backupSecret
	backup.BindingID = a.trust(a.consumer, backupID, worker, true)["bindingId"].(string)
	a.approveService(a.owner, a.consumer, backupID, id, "read")
	own, viaHost, remote := direct.issue(uri, read), hosted.issue(uri, read), other.issue(uri, read)
	independent := backup.issue(uri, read)
	revoked := direct.issue(uri, read)
	direct.post("revoke", url.Values{"token": {revoked}}, 200)
	verifier := a.request(a.third, "POST", appRoot+a.third.OrganizationID+"/api-resources/"+id+"/verifiers",
		fmt.Sprintf(`{"operation":"issue","displayName":"Catalog verifier","organizationIds":[%q],"expectedResourceRevision":1}`, org), 200)
	auth := basicCredential(verifier["credentialId"].(string), verifier["secret"].(string))
	check := func(token string, active bool) {
		t.Helper()
		if a.introspect(auth, token, 200, false)["active"] != active {
			t.Fatal("unexpected service token status, expected active =", active)
		}
	}
	check(own, true)

	a.request(a.owner, "PUT", path+"/status", `{"expectedRevision":1,"enabled":false}`, 200)
	check(own, false)
	check(viaHost, false)
	check(independent, true)
	direct.post("introspect", url.Values{"token": {own}}, 401)
	for _, caller := range []serviceCaller{direct, hosted, other} {
		caller.post("token", caller.form(uri, read), 401)
	}
	backup.issue(uri, read)
	a.decideService(a.third, app, id, "consumer")
	a.request(a.owner, "PUT", path+"/status", `{"expectedRevision":2,"enabled":true}`, 200)
	check(own, true)
	hosted.inspect(viaHost, true)
	direct.inspect(revoked, false)
	other.inspect(remote, false)
	other.post("token", other.form(uri, read), 400)
	direct.issue(uri, read)
	hosted.issue(uri, read)

	key := makeServiceKey(t)
	a.changeKey(a.owner, path+"/service-keys", "register", &key, 0, 200)
	hosted.key = &key
	signed := hosted.issue(uri, read)
	a.request(a.owner, "PUT", path+"/status", `{"expectedRevision":3,"enabled":false}`, 200)
	a.changeKey(a.owner, path+"/service-keys", "compromise", &key, 0, 200)
	replacement := makeServiceKey(t)
	a.changeKey(a.owner, path+"/service-keys", "register", &replacement, 0, 409)
	a.request(a.owner, "PUT", path+"/status", `{"expectedRevision":4,"enabled":true}`, 200)
	hosted.post("token", hosted.form(uri, read), 401)
	a.changeKey(a.owner, path+"/service-keys", "register", &replacement, 0, 200)
	hosted.key = &replacement
	hosted.inspect(signed, false)
	hosted.inspect(viaHost, true)
	expired := time.Unix(int64(a.signedClaims(viaHost)["exp"].(float64)), 0)
	a.service.now = func() time.Time { return expired }
	check(viaHost, false)
}

func TestAutonomousServiceTokens(t *testing.T) {
	a := newApplicationAPI(t)
	org := a.consumer.OrganizationID
	id := a.catalog()
	data, _ := json.Marshal(a.request(a.third, "GET", appRoot+a.third.OrganizationID+"/api-resources/"+id, "", 200))
	var api identity.APIResource
	if err := json.Unmarshal(data, &api); err != nil {
		t.Fatal(err)
	}
	read, publish := api.ScopeToken("read"), api.ScopeToken("publish")
	app, secret := a.serviceApplication()
	local := a.trust(a.consumer, app, "", true)["applicationIdentityId"].(string)
	foreign := a.trust(a.third, app, "", true)["applicationIdentityId"].(string)
	a.approveService(a.owner, a.consumer, app, id, "read", "publish")
	a.decideService(a.third, app, id, "consumer", "read")
	a.decideService(a.third, foreign, id, "subject", "read")
	c := serviceCaller{a.fixture, identity.ServicePath{OrganizationID: org, ClientID: app, Use: "application"}, nil, secret}
	other := c
	other.OrganizationID = a.third.OrganizationID
	c.post("token", c.form(api.ResourceURI, read), 400)
	a.decideService(a.consumer, local, id, "subject", "read", "publish")
	first := c.issue(api.ResourceURI, read)
	a.checkAPILifetime(first, api, time.Hour)
	second := other.issue(api.ResourceURI, read)
	domains := appRoot + a.third.OrganizationID + "/domains"
	list := a.request(a.third, "GET", domains, "", 200)["items"].([]any)
	reviewPath := domains + "/" + list[0].(map[string]any)["id"].(string) + "/review"
	current := a.request(a.platform, "GET", reviewPath, "", 200)
	paused := a.request(a.platform, "POST", reviewPath, domainDecision(current, "suspend"), 200)
	c.post("token", c.form(api.ResourceURI, read), 400)
	c.post("token", c.form(api.DefaultURI, api.ResourceURI+"/read"), 400)
	c.inspect(first, true)
	a.request(a.platform, "POST", reviewPath, domainDecision(paused, "dismiss"), 200)
	if c.inspect(first, true)["sub"] != local || other.inspect(second, true)["sub"] != foreign || local == foreign {
		t.Fatal("cross-organization subject")
	}
	if _, err := verifyAPIJWT(first, a.fixture.server.URL, a.service.configuration.JWKS(), api, a.service.now()); err == nil {
		t.Fatal("accepted as Member")
	}
	for _, scopes := range [][]string{{}, {"read"}, {read, read}, {read, id + "/personal"}, {read, newID() + "/read"}, {read, "openid"}} {
		c.post("token", c.form(api.ResourceURI, scopes...), 400)
	}
	for _, field := range []string{"subject_token", "memberid_delegation", "memberid_binding", "actor_token", "subject"} {
		f := c.form(api.ResourceURI, read)
		f.Set(field, newID())
		c.post("token", f, 400)
	}
	c.post("token", c.form("https://other.example.test", read), 400)
	multi := c.form(api.ResourceURI, read)
	multi.Add("resource", api.ResourceURI)
	c.post("token", multi, 400)
	other.post("token", other.form(api.ResourceURI, publish), 400)
	c.post("revoke", url.Values{"token": {first}}, 200)
	c.inspect(first, false)
	other.inspect(second, true)
	activity := a.request(a.consumer, "GET", appRoot+org+"/service-activity/"+local, "", 200)
	history := activity["recent"].([]any)
	if len(history) != 1 || history[0].(map[string]any)["revokedAt"] == nil || history[0].(map[string]any)["clientId"] != app || activity["kind"] != "applicationIdentity" {
		t.Fatal("incorrect local service history")
	}
	a.request(a.owner, "GET", appRoot+a.owner.OrganizationID+"/service-activity/"+local, "", 404)
	a.installation(a.consumer, makeServiceKey(t), "Pending installation", "")
	verifyRestoredTokens(t, a.fixture, api, first, second)
	qualified := api.ResourceURI + "/read"
	implicit := c.form(api.ResourceURI, qualified)
	implicit.Del("resource")
	for _, form := range []url.Values{implicit, c.form("api://"+api.ID, qualified), c.form(api.ResourceURI, read)} {
		tokens := c.post("token", form, 200)
		if tokens["scope"] != qualified {
			t.Fatal("wrong client scope", tokens["scope"])
		}
		claims := c.signedClaims(tokens["access_token"].(string))
		if claims["scope"] != "read" || claims["aud"].([]any)[0] != api.ID {
			t.Fatal("wrong service projection")
		}
		if info := c.inspect(tokens["access_token"].(string), true); info["scope"] != qualified || info["aud"].([]any)[0] != api.ID {
			t.Fatal("service client introspection disagrees with issuance")
		}
	}
	path := appRoot + a.third.OrganizationID + "/api-resources/" + id
	alias := api.ResourceURI + "/v2"
	a.request(a.third, "PATCH", path, fmt.Sprintf(`{"expectedRevision":1,"customUris":[%q,%q]}`, api.ResourceURI, alias), 200)
	viaAlias := c.issue(alias, alias+"/read")
	a.request(a.third, "PATCH", path, fmt.Sprintf(`{"expectedRevision":2,"customUris":[%q]}`, api.ResourceURI), 200)
	if c.inspect(viaAlias, true)["scope"] != alias+"/read" {
		t.Fatal("removed URI changed the issued scope")
	}
	c.post("token", c.form(alias, alias+"/read"), 400)
	c.issue("api://"+id, qualified)
	c.post("token", c.form(api.ResourceURI, "api://"+newID()+"/read"), 400)
	c.post("token", c.form("api://"+newID(), qualified), 400)
	if _, err := verifyAPIProfile(first, a.fixture.server.URL, a.service.configuration.JWKS(), api, a.service.now(), true); err != nil {
		t.Fatal("unexpected offline revocation", err)
	}
	if _, err := verifyAPIProfile(first, a.fixture.server.URL, a.service.configuration.JWKS(), api, a.service.now().Add(time.Hour), true); err == nil {
		t.Fatal("expired offline access")
	}
	worker := a.accountFor(a.consumer, "Assistant", "11111111-1111-4111-8111-111111111111")
	host := a.trust(a.consumer, app, worker, true)
	a.decideService(a.consumer, worker, id, "subject", "read")
	hosted := c
	hosted.Use, hosted.BindingID = "host", host["bindingId"].(string)
	hosted.post("token", hosted.form(api.ResourceURI, read, publish), 400)
	x := hosted.issue(api.ResourceURI, read)
	a.checkAPILifetime(x, api, time.Hour)
	v := hosted.inspect(x, true)
	if v["tokenUse"] != "service" || v["sub"] != worker || v["service"].(map[string]any)["binding_id"] != hosted.BindingID || v["auth_time"] != nil {
		t.Fatal("incorrect service actor")
	}
	a.trust(a.consumer, app, worker, false)
	hosted.inspect(x, false)
	hosted.post("token", hosted.form(api.ResourceURI, read), 400)
	a.trust(a.consumer, app, worker, true)
	hosted.inspect(x, false)
	y := hosted.issue(api.ResourceURI, read)
	key := makeServiceKey(t)
	path = appRoot + a.owner.OrganizationID + "/oidc-applications/" + app + "/service-keys"
	a.changeKey(a.owner, path, "register", &key, 0, 200)
	c.post("token", c.form(api.ResourceURI, read), 401)
	hosted.key = &key
	hosted.inspect(y, true)
	fresh := hosted.issue(api.ResourceURI, read)
	next := makeServiceKey(t)
	a.changeKey(a.owner, path, "stage", &next, 10, 200)
	a.changeKey(a.owner, path, "retire", &key, 0, 200)
	hosted.post("token", hosted.form(api.ResourceURI, read), 401)
	hosted.key = &next
	hosted.inspect(fresh, true)
	a.changeKey(a.owner, path, "compromise", &key, 0, 200)
	hosted.inspect(fresh, false)
	hosted.inspect(y, true)
	a.restartWithSigningKeyRollover()
	hosted.inspect(y, true)
	resourcePath := appRoot + a.third.OrganizationID + "/api-resources/" + id
	a.request(a.third, "PATCH", resourcePath, `{"expectedRevision":3,"enabled":false}`, 200)
	a.decideService(a.consumer, worker, id, "subject")
	a.request(a.third, "PATCH", resourcePath, `{"expectedRevision":4,"enabled":true}`, 200)
	hosted.inspect(y, false)
	a.decideService(a.consumer, worker, id, "subject", "read")
	hosted.inspect(y, false)
}

func verifyRestoredTokens(t *testing.T, f *fixture, api identity.APIResource, revoked, live string) {
	t.Helper()
	run := func(dsn string, data []byte, tool string, flags ...string) []byte {
		t.Helper()
		cfg, err := pgx.ParseConfig(dsn)
		if err != nil {
			t.Fatal(err)
		}
		env, cleanup, err := pgtools.DumpEnvironment(dsn)
		if err != nil {
			t.Fatal(err)
		}
		defer cleanup()
		cmd := exec.CommandContext(t.Context(), tool, append([]string{"--dbname", cfg.Database, "--no-owner", "--no-acl"}, flags...)...)
		cmd.Env, cmd.Stdin = env, bytes.NewReader(data)
		output, err := cmd.Output()
		if err != nil {
			t.Fatal(tool, err)
		}
		return output
	}
	dump := run(f.store.Database().Config().ConnString(), nil, "pg_dump", "--format=custom")
	dsn := testdb.Create(t)
	run(dsn, dump, "pg_restore", "--exit-on-error")
	db, err := identity.Open(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	s, err := New(f.service.configuration, db, f.service.phone, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = s.activeAPIClaims(t.Context(), live, api); err != nil {
		t.Fatal("lost service authority", err)
	}
	if _, _, err = s.activeAPIClaims(t.Context(), revoked, api); err != errAPIJWT {
		t.Fatal("unexpected revocation state", err)
	}
	// The raw restore must be faithful. Before serving traffic, invalidate
	// transient authority that might have been withdrawn after the snapshot.
	db.Close()
	script, err := os.ReadFile("../../docs/recovery-sessions.sql")
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	deadline := time.Now().Add(5 * time.Second)
	for {
		var ready bool
		if err := conn.QueryRow(ctx, `SELECT NOT EXISTS(SELECT FROM pg_stat_activity WHERE datname=current_database()
 AND pid<>pg_backend_pid() AND backend_type='client backend')`).Scan(&ready); err != nil {
			t.Fatal(err)
		}
		if ready {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("restore clients still connected")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, err := conn.Exec(ctx, string(script)); err != nil {
		t.Fatal(err)
	}
	var protected bool
	if err := conn.QueryRow(ctx, `SELECT (SELECT count(*)=2 AND bool_and(revoked_at IS NOT NULL) FROM service_tokens)
 AND CASE WHEN EXISTS(SELECT FROM service_tokens WHERE continuing_policy_id IS NOT NULL) THEN
    (SELECT bool_and(withdrawn_at IS NOT NULL) FROM continuing_grants)
    AND (SELECT bool_and(withdrawn) FROM continuing_policies)
 ELSE EXISTS(SELECT FROM service_enrollments WHERE status='cancelled' AND challenge_digest IS NULL)
    AND EXISTS(SELECT FROM service_grants WHERE approved) END`).Scan(&protected); err != nil || !protected {
		t.Fatal("restored service tokens or pending installation remain usable", err)
	}
	clean, err := identity.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer clean.Close()
	issuer, err := New(f.service.configuration, clean, f.service.phone, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{live, revoked} {
		if _, _, err := issuer.activeAPIClaims(ctx, raw, api); err != errAPIJWT {
			t.Fatal("accepted a recovered token", err)
		}
	}
}

func TestIndependentJobTokens(t *testing.T) {
	a := newApplicationAPI(t)
	org := a.consumer.OrganizationID
	id := a.catalog()
	uri, scope := "https://catalog.example.test", id+"/read"
	job := a.installation(a.consumer, makeServiceKey(t), "Importer", "")
	receipt := a.request(a.consumer, "POST", job.path, job.activation, 200)
	job.key.id = receipt["keyId"].(string)
	c := serviceCaller{a.fixture, identity.ServicePath{OrganizationID: org, Use: "account", ClientID: receipt["clientId"].(string)}, &job.key, ""}
	c.post("token", c.form(uri, scope), 400)
	a.approveService(a.consumer, a.consumer, c.ClientID, id, "read")
	account := receipt["serviceAccountId"].(string)
	a.decideService(a.consumer, account, id, "subject", "read")
	token := c.issue(uri, scope)
	if c.inspect(token, true)["sub"] != account {
		t.Fatal("wrong job")
	}
	issueVerifier := func(consumer string) string {
		v := a.request(a.third, "POST", appRoot+a.third.OrganizationID+"/api-resources/"+id+"/verifiers", fmt.Sprintf(`{"operation":"issue","displayName":"Reader","organizationIds":[%q],"expectedResourceRevision":1,"expectedRevision":0}`, consumer), 200)
		return basicCredential(v["credentialId"].(string), v["secret"].(string))
	}
	verifier := issueVerifier(org)
	check := &accessFixture{fixture: a.fixture}
	view := check.introspect(verifier, token, 200, true)
	claims := c.signedClaims(token)
	if claims["exp"].(float64)-claims["iat"].(float64) != 3600 || view["exp"] != claims["exp"] ||
		view["active"] != true || view["auth_time"] != nil || view["sub"] != account {
		t.Fatal("wrong projection")
	}
	if check.introspect(issueVerifier(a.owner.OrganizationID), token, 200, false)["active"] != false {
		t.Fatal("foreign verifier")
	}
	c.post("revoke", url.Values{"token": {token}}, 200)
	c.inspect(token, false)
	token = c.issue(uri, scope)
	item := appRoot + org + "/service-accounts/" + account
	a.request(a.consumer, "PATCH", item, `{"expectedRevision":2,"status":"suspended"}`, 200)
	c.post("token", c.form(uri, scope), 401)
	if check.introspect(verifier, token, 200, false)["active"] != false {
		t.Fatal("suspended job")
	}
	a.request(a.consumer, "PATCH", item, `{"expectedRevision":3,"status":"active"}`, 200)
	c.inspect(token, false)
	c.issue(uri, scope)
}

func (c serviceCaller) exchangeService(policy, source string, target identity.APIResource, want int) string {
	c.t.Helper()
	f := c.form(target.ResourceURI, target.ScopeToken("read"))
	f.Set("grant_type", string(oidc.GrantTypeTokenExchange))
	f.Set("memberid_delegation", policy)
	f.Set("subject_token", source)
	f.Set("subject_token_type", string(oidc.AccessTokenType))
	r := c.post("token", f, want)
	if want != 200 {
		return ""
	}
	if r["issued_token_type"] != string(oidc.AccessTokenType) {
		c.t.Fatal("delegation lifetime")
	}
	c.checkRemainingLifetime(r, 300)
	return r["access_token"].(string)
}
