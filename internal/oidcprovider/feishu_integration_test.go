//go:build integration

package oidcprovider

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/dingtalk"
	"github.com/zhizhun-tech/memberid/internal/directory"
	"github.com/zhizhun-tech/memberid/internal/feishu"
	"github.com/zhizhun-tech/memberid/internal/identity"
)

type testFeishu struct {
	directoryEmployee feishu.Employee
	directoryError    error
	searchError       error
	directoryBefore   func()

	jobNumber            string
	revoked, wrongTenant atomic.Bool
	calls                atomic.Int64
	before               func()
	membershipDeparted   atomic.Bool
	membershipCalls      atomic.Int64
	membershipError      error
	membershipBefore     func()
	membershipResult     func(string, string) (bool, error)
}

func (provider *testFeishu) Membership(ctx context.Context, clientID, secret, openID string, field *directory.Fields) (bool, error) {
	provider.membershipCalls.Add(1)
	field.SelectName("Directory Name", "Mapped Name")
	if field != nil && field.Source == "jobNumber" {
		field.Value = provider.jobNumber
	}
	if provider.membershipBefore != nil {
		provider.membershipBefore()
	}
	if err := provider.CheckAuthorization(ctx, clientID, secret); err != nil {
		return false, err
	}
	if provider.membershipResult != nil {
		return provider.membershipResult(clientID, openID)
	}
	if openID != "ou_example" {
		return false, feishu.ErrMembershipUnknown
	}
	return provider.membershipDeparted.Load(), provider.membershipError
}

func (provider *testFeishu) CheckAuthorization(_ context.Context, clientID, _ string) error {
	if clientID == "cli_first" && provider.revoked.Load() {
		return feishu.ErrAuthorizationDenied
	}
	return nil
}

func (provider *testFeishu) Login(_ context.Context, clientID, secret, callback, code, verifier string) (feishu.Profile, error) {
	provider.calls.Add(1)
	if provider.CheckAuthorization(context.Background(), clientID, secret) != nil {
		return feishu.Profile{}, feishu.ErrAuthorizationDenied
	}
	if code != "synthetic-code" || len(verifier) != 43 || (!strings.HasSuffix(callback, feishuCallbackPath) && !strings.HasSuffix(callback, feishuAccountCallbackPath)) || len(secret) < 16 {
		return feishu.Profile{}, feishu.ErrUnavailable
	}
	if provider.before != nil {
		provider.before()
	}
	tenant := "example-tenant"
	if provider.wrongTenant.Load() {
		tenant = "other-tenant"
	}
	return feishu.Profile{TenantKey: tenant, OpenID: "ou_example", Name: "Example Member"}, nil
}

func externalProviderFixture(t *testing.T) (*fixture, *testDingTalk, *testFeishu, *identity.DingTalkApplications, *managementTest) {
	t.Helper()
	f := newConfiguredFixture(t, true)
	dingTalk := new(testDingTalk)
	provider := new(testFeishu)
	key, _ := base64.StdEncoding.DecodeString(f.service.configuration.Secrets.ProviderKey)
	apps, err := identity.NewFeishuApplications(f.store, key, provider)
	if err != nil {
		t.Fatal(err)
	}
	dingTalkApps, err := identity.NewDingTalkApplications(f.store, key, dingTalk)
	if err != nil {
		t.Fatal(err)
	}
	f.service.dingtalk, err = identity.NewDingTalkVerifier(dingTalkApps, dingTalk)
	if err != nil {
		t.Fatal(err)
	}
	f.directory, err = identity.NewDingTalkDirectory(dingTalkApps, dingTalk)
	if err != nil {
		t.Fatal(err)
	}
	f.service.feishu = apps
	if err := f.store.SetAdministrator(t.Context(), identity.OperatorPrincipal(), f.member.OrganizationID, f.member.ID, true); err != nil {
		t.Fatal(err)
	}
	server := managementFixture(t, f, f.store, dingTalk, provider)
	server.signIn(f, f.member.ID)
	return f, dingTalk, provider, dingTalkApps, server
}

func TestOrganizationProviderManagementAndFeishuOIDC(t *testing.T) {
	f, dingTalk, provider, dingTalkApps, server := externalProviderFixture(t)
	apps := f.service.feishu
	base := "/api/v1/organizations/" + f.member.OrganizationID + "/providers"
	foreign := "/api/v1/organizations/" + f.otherMember.OrganizationID + "/providers"
	secret := config.RandomSecret()
	create := func(name, clientID, tenant string) string {
		return `{"displayName":"` + name + `","clientId":"` + clientID + `","tenantId":"` + tenant + `","clientSecret":"` + secret + `","expectedRevision":0,"enabled":true,"autoCreateMembers":true}`
	}
	visible := server.request("GET", base, "", 200)
	if visible["feishuCallback"] != f.server.URL+"/auth/feishu/callback" || visible["dingTalkCallback"] != f.server.URL+"/auth/dingtalk/callback" {
		t.Fatal("API advertised incorrect provider sign-in callbacks")
	}
	for _, provider := range []string{"dingtalk", "feishu"} {
		f.status(f.call(f.browser, "GET", "/auth/"+provider+"/callback?state=unknown&code=synthetic", nil, nil), 400)
		f.status(f.call(f.browser, "GET", "/login/"+provider+"/callback?state=unknown&code=synthetic", nil, nil), 404)
	}
	server.request("GET", foreign, "", 403)
	server.request("POST", foreign+"/feishu", create("Forbidden", "cli_other", "example-tenant"), 403)
	server.call("POST", base+"/feishu", "invalid", create("Feishu A", "cli_first", "example-tenant"), 401)
	first := server.request("POST", base+"/feishu", create("Feishu A", "cli_first", "example-tenant"), 200)["id"].(string)
	second := server.request("POST", base+"/feishu", create("Feishu B", "cli_second", "example-tenant"), 200)["id"].(string)
	ding := server.request("POST", base+"/dingtalk", create("DingTalk A", "example-client", "example-corp"), 200)["id"].(string)
	dingB := server.request("POST", base+"/dingtalk", create("DingTalk B", "second-dingtalk", "example-corp"), 200)["id"].(string)
	server.request("POST", base+"/feishu", create("Duplicate app", "cli_first", "example-tenant"), 409)
	list := server.request("GET", base, "", 200)
	if len(list["items"].([]any)) != 4 || list["feishuCallback"] != f.server.URL+feishuCallbackPath {
		t.Fatal("organization provider directory is incomplete")
	}
	for _, item := range list["items"].([]any) {
		if _, ok := item.(map[string]any)["clientSecret"]; ok {
			t.Fatal("provider secret returned to the browser")
		}
	}
	edit := `{"displayName":"Renamed Feishu B","profileMapping":{"revision":0,"email":"none","displayName":"englishName"},"clientId":"cli_second","tenantId":"example-tenant","expectedRevision":1,"enabled":true}`
	if result := server.request("PUT", base+"/feishu/"+second, edit, 200); result["autoCreateMembers"] != true {
		t.Fatal("edit reset admission policy")
	}
	server.request("PUT", base+"/feishu/"+second, edit, 409)
	events := server.request("GET", "/api/v1/events", "", 200)["items"].([]any)
	changes := events[0].(map[string]any)["changes"].(map[string]any)
	if changes["displayName"] != "Renamed Feishu B" || changes["clientSecret"] != nil {
		t.Fatal("missing effective audited provider change")
	}

	adminBrowser := f.browser
	f.browser = browserClient()
	factorClient, _ := f.loginPage(registrationClientID, "openid registration_identity")
	if strings.Contains(factorClient.body, "Sign in with Feishu") {
		t.Fatal("factor client offered Feishu")
	}
	foreignPage, _ := f.loginPage(secondClientID, "openid")
	f.status(f.submit(foreignPage.body, "feishu", url.Values{"organization": {f.member.OrganizationID}, "provider": {first}}), 400)

	start := func(id, clientID string) (string, string) {
		t.Helper()
		f.browser = browserClient()
		page, verifier := f.loginPage(exampleClientID, "openid profile offline_access")
		for _, label := range []string{"Sign in with DingTalk", "Feishu A", "Renamed Feishu B"} {
			if !strings.Contains(page.body, label) && !provider.revoked.Load() {
				t.Fatal("organization login options missing", label)
			}
		}
		r := f.submit(page.body, "feishu", url.Values{"organization": {f.member.OrganizationID}, "provider": {id}})
		location, err := url.Parse(f.externalDestination(r, "feishu"))
		if err != nil {
			t.Fatal(err)
		}
		q := location.Query()
		if location.Host != "accounts.feishu.cn" || q.Get("client_id") != clientID || q.Get("redirect_uri") != f.server.URL+feishuCallbackPath ||
			q.Get("code_challenge_method") != "S256" || len(q.Get("code_challenge")) != 43 || len(q.Get("state")) != 43 || q.Has("client_secret") {
			t.Fatal("invalid Feishu authorization request")
		}
		return feishuCallbackPath + "?" + url.Values{"state": {q.Get("state")}, "code": {"synthetic-code"}}.Encode(), verifier
	}
	signIn := func(id, clientID string) (string, map[string]any) {
		t.Helper()
		path, verifier := start(id, clientID)
		f.status(f.call(browserClient(), http.MethodGet, path, nil, nil), 400)
		r := f.call(f.browser, http.MethodGet, path, nil, nil)
		f.status(r, 303)
		f.status(f.call(f.browser, http.MethodGet, path, nil, nil), 400)
		page := f.call(f.browser, http.MethodGet, r.header.Get("Location"), nil, nil)
		f.status(page, 200)
		if !strings.Contains(page.body, "Feishu verified") || !strings.Contains(page.body, "<bdi>Example Member</bdi>") || strings.Contains(page.body, "ou_example") {
			t.Fatal("expected the verified Feishu name without the provider identifier")
		}
		var memberID string
		if err := f.store.Database().QueryRow(t.Context(), `SELECT resource_id(b.member_id,'mbr') FROM member_auth_factor_bindings b
 JOIN authentication_factors f ON f.id=b.authentication_factor_id WHERE f.type='feishu' AND f.provider_id=$1 AND f.subject='ou_example'`, id).Scan(&memberID); err != nil {
			t.Fatal(err)
		}
		code := f.complete(page, memberID)
		r = f.exchange(exampleClientID, code, verifier)
		f.status(r, 200)
		tokens := jsonObject(t, r)
		claims := f.signedClaims(tokens["id_token"].(string))
		if claims["sub"] != memberID || claims["amr"].([]any)[0] != "feishu" {
			t.Fatal("Feishu OIDC subject or authentication method is wrong")
		}
		return memberID, tokens
	}
	path, _ := start(first, "cli_first")
	provider.wrongTenant.Store(true)
	rejected := f.call(f.browser, http.MethodGet, path, nil, nil)
	f.status(rejected, 200)
	if !strings.Contains(rejected.body, "Unable to verify the Feishu identity") {
		t.Fatal("wrong Feishu tenant was accepted")
	}
	provider.wrongTenant.Store(false)
	memberA, tokensA := signIn(first, "cli_first")
	memberB, tokensB := signIn(second, "cli_second")
	repeat, _ := signIn(second, "cli_second")
	if memberA == memberB || memberA == f.member.ID || memberB == f.member.ID || memberB != repeat {
		t.Fatal("provider application identities were merged or became unstable")
	}
	if calls := provider.calls.Load(); calls != 4 {
		t.Fatalf("unexpected number of provider code exchanges: %d", calls)
	}

	orgPath := "/api/v1/organizations/" + f.member.OrganizationID
	syncPath := orgPath + "/members/" + memberB + "/directory-sync"
	reviewSync := func() map[string]any {
		t.Helper()
		for _, raw := range server.request("GET", orgPath+"/directory-sync", "", 200)["items"].([]any) {
			if item := raw.(map[string]any); item["memberId"] == memberB && item["providerId"] == second && item["missingUsername"] == true {
				return item
			}
		}
		t.Fatal("missing primary provider")
		return nil
	}
	row := reviewSync()
	body, err := json.Marshal(map[string]any{"action": "retryProfile", "bindingId": row["bindingId"], "mappingRevision": row["mappingRevision"], "usernameSource": row["usernameSource"]})
	if err != nil {
		t.Fatal(err)
	}
	provider.membershipError = feishu.ErrPermissionDenied
	server.request("POST", syncPath, string(body), 503)
	if problem := reviewSync()["problems"].([]any); len(problem) != 1 || problem[0].(map[string]any)["reason"] != "permission_denied" {
		t.Fatal("missing reason", problem)
	}
	provider.membershipError = nil
	if result := server.request("POST", syncPath, string(body), 200); result["outcome"] != "retried" || len(reviewSync()["problems"].([]any)) != 0 {
		t.Fatal("retry", result)
	}

	info := f.userinfo(tokensB["access_token"].(string))
	f.status(info, 200)
	if claims := jsonObject(t, info); claims["name"] != "Mapped Name" || claims["sub"] != memberB {
		t.Fatal("OIDC mapped name or subject")
	}
	sp := enableSAML(t, f)
	samlLogin := samlPage(t, f, sp)
	response := verifySAMLResponse(t, f, sp, f.submit(samlLogin.body, "continue", url.Values{"member": {memberB}, "consent": {"yes"}}))
	var mapped string
	for _, statement := range response.Assertion.AttributeStatements {
		for _, attribute := range statement.Attributes {
			if attribute.Name == "name" && len(attribute.Values) == 1 {
				mapped = attribute.Values[0].Value
			}
		}
	}
	if mapped != "Mapped Name" {
		t.Fatal("SAML mapped name")
	}

	f.browser = adminBrowser
	phonePage, phoneVerifier := f.loginPage(exampleClientID, "openid profile phone offline_access")
	phoneResponse := f.exchange(exampleClientID, f.complete(phonePage, f.member.ID), phoneVerifier)
	f.status(phoneResponse, 200)
	phone := jsonObject(t, phoneResponse)
	provider.revoked.Store(true)
	if err := apps.CheckApplications(t.Context()); err != nil {
		t.Fatal(err)
	}
	f.status(f.userinfo(tokensA["access_token"].(string)), 401)
	f.invalidRefresh(exampleClientID, tokensA["refresh_token"].(string))
	f.status(f.userinfo(tokensB["access_token"].(string)), 200)
	f.status(f.refresh(exampleClientID, tokensB["refresh_token"].(string), ""), 200)
	f.status(f.refresh(exampleClientID, phone["refresh_token"].(string), ""), 200)

	dingTalk.authorizationError = dingtalk.ErrAuthorizationDenied
	if app, err := dingTalkApps.SynchronizeSource(t.Context(), f.member.OrganizationID, ding); err != nil || app.AuthorizationStatus != "revoked" {
		t.Fatal("could not revoke the selected DingTalk application", err)
	}
	f.browser = browserClient()
	page, verifier := f.loginPage(exampleClientID, "openid")
	if strings.Contains(page.body, "Feishu A") || strings.Contains(page.body, "DingTalk A") || !strings.Contains(page.body, "DingTalk B") || !strings.Contains(page.body, "Renamed Feishu B") {
		t.Fatal("revocation modified the wrong login options")
	}
	dingTalk.authorizationError = nil
	r := f.submit(page.body, "dingtalk", url.Values{"organization": {f.member.OrganizationID}, "provider": {dingB}})
	f.status(r, 303)
	location, _ := url.Parse(r.header.Get("Location"))
	r = f.call(f.browser, "GET", "/auth/dingtalk/callback?"+url.Values{"state": {location.Query().Get("state")}, "authCode": {"synthetic-code"}}.Encode(), nil, nil)
	f.status(r, 303)
	page = f.call(f.browser, "GET", r.header.Get("Location"), nil, nil)
	f.status(page, 200)
	f.status(f.exchange(exampleClientID, f.complete(page, admittedMember(t, f, f.member.OrganizationID)), verifier), 200)

	f.browser = adminBrowser
	disable := `{"displayName":"Renamed Feishu B","clientId":"cli_second","tenantId":"example-tenant","expectedRevision":2,"enabled":false}`
	review := server.request("PUT", base+"/feishu/"+second, disable, 409)["impact"].(map[string]any)
	server.request("PUT", base+"/feishu/"+second, disable, 200, review["confirmation"].(string))
	f.status(f.userinfo(tokensB["access_token"].(string)), 401)
	enable := strings.NewReplacer(`"expectedRevision":2`, `"expectedRevision":3`, `"enabled":false`, `"enabled":true`).Replace(disable)
	server.request("PUT", base+"/feishu/"+second, enable, 200)
	f.status(f.userinfo(tokensB["access_token"].(string)), 401)
	if _, err := apps.ReconcileMemberships(t.Context()); err != nil {
		t.Fatal(err)
	}
	f.status(f.userinfo(tokensB["access_token"].(string)), 200)
	dingMember := admittedMember(t, f, f.member.OrganizationID)
	for _, source := range []struct{ kind, id, member string }{{"feishu", second, memberB}, {"dingtalk", dingB, dingMember}} {
		verifyExternalSourceDeletion(t, f, server, base, source.kind, source.id, source.member, adminBrowser)
	}
	f.status(f.userinfo(phone["access_token"].(string)), 200)
}

func startExternalLogin(t *testing.T, f *fixture, kind, id string) (string, string) {
	t.Helper()
	f.browser = browserClient()
	page, verifier := f.loginPage(exampleClientID, "openid profile offline_access")
	r := f.submit(page.body, kind, url.Values{"organization": {f.member.OrganizationID}, "provider": {id}})
	upstream, err := url.Parse(f.externalDestination(r, kind))
	if err != nil {
		t.Fatal(err)
	}
	q := url.Values{"state": {upstream.Query().Get("state")}, "code": {"synthetic-code"}}
	return "/auth/" + kind + "/callback?" + q.Encode(), verifier
}

func verifyExternalSourceDeletion(t *testing.T, f *fixture, server *managementTest, base, kind, id, memberID string, adminBrowser *http.Client) {
	t.Helper()
	code := func() (string, string) {
		t.Helper()
		callback, verifier := startExternalLogin(t, f, kind, id)
		r := f.call(f.browser, "GET", callback, nil, nil)
		f.status(r, 303)
		page := f.call(f.browser, "GET", r.header.Get("Location"), nil, nil)
		f.status(page, 200)
		return f.complete(page, memberID), verifier
	}
	c, v := code()
	r := f.exchange(exampleClientID, c, v)
	f.status(r, 200)
	tokens := jsonObject(t, r)
	signedIn := f.browser
	c, v = code()
	callback, _ := startExternalLogin(t, f, kind, id)
	pending := f.browser
	f.browser = adminBrowser
	path := base + "/" + kind + "/" + id
	impact := server.request("GET", path+"/deletion-impact", "", 200)
	if impact["affectedMembers"] != float64(1) || impact["managedMembers"] != float64(1) || impact["losingLastSignIn"] != float64(1) || impact["losesLastAdministrator"] != false {
		t.Fatal("unexpected deletion preview", impact)
	}
	body, _ := json.Marshal(map[string]any{"expectedRevision": impact["revision"], "affectedMembers": 1, "losingLastSignIn": 1})
	server.call("DELETE", path, "invalid", string(body), 401)
	server.request("DELETE", path, string(body), 409)
	server.request("DELETE", path, string(body), 200, impact["confirmation"].(string))
	server.request("DELETE", path, string(body), 200)
	f.status(f.exchange(exampleClientID, c, v), 400)
	f.status(f.userinfo(tokens["access_token"].(string)), 401)
	f.invalidRefresh(exampleClientID, tokens["refresh_token"].(string))
	f.browser = pending
	r = f.call(f.browser, "GET", callback, nil, nil)
	if r.status == 303 || r.status >= 500 || !strings.Contains(r.body, "Unable to verify") {
		t.Fatal("pending callback did not fail closed", kind, r.status)
	}
	f.browser = signedIn
	r, _ = f.authorization(exampleClientID, "openid", url.Values{"prompt": {"none"}})
	f.status(r, 302)
	r = f.call(f.browser, "GET", r.header.Get("Location"), nil, nil)
	if !strings.Contains(r.header.Get("Location"), "error=login_required") {
		t.Fatal("reused deleted source session", kind, r.status)
	}
	f.browser = adminBrowser
}

func TestProviderAdmissionPolicy(t *testing.T) {
	for _, kind := range []string{"dingtalk", "feishu"} {
		t.Run(kind, func(t *testing.T) {
			f, ding, fs, _, server := externalProviderFixture(t)
			admin := f.browser
			input := map[string]any{"displayName": "Example", "tenantId": "example-corp", "clientId": "example-client", "clientSecret": config.RandomSecret(), "enabled": true}
			if kind == "feishu" {
				input["tenantId"], input["clientId"] = "example-tenant", "cli_first"
			}
			path := "/api/v1/organizations/" + f.member.OrganizationID + "/providers/" + kind
			body, _ := json.Marshal(input)
			created := server.request("POST", path, string(body), 200)
			if created["autoCreateMembers"] != false {
				t.Fatal("enabled source opted in to automatic creation")
			}
			id := created["id"].(string)
			delete(input, "clientSecret")
			revision := created["revision"].(float64)
			set := func(on bool) {
				t.Helper()
				f.browser = admin
				input["expectedRevision"] = revision
				input["autoCreateMembers"] = on
				body, _ := json.Marshal(input)
				result := server.request("PUT", path+"/"+id, string(body), 200)
				if result["autoCreateMembers"] != on || result["revision"] != revision+1 {
					t.Fatal("did not persist policy revision", result)
				}
				revision++
			}
			snapshot := func() [5]int {
				t.Helper()
				var n [5]int
				if err := f.store.Database().QueryRow(t.Context(), `SELECT (SELECT count(*) FROM members),(SELECT count(*) FROM authentication_factors),
 (SELECT count(*) FROM member_auth_factor_bindings),(SELECT count(*) FROM authentication_sessions),(SELECT count(*) FROM oidc_grants)`).Scan(&n[0], &n[1], &n[2], &n[3], &n[4]); err != nil {
					t.Fatal(err)
				}
				return n
			}
			before := snapshot()
			callback, _ := startExternalLogin(t, f, kind, id)
			denied := f.call(f.browser, "GET", callback, nil, nil)
			f.status(denied, 403)
			if !strings.Contains(denied.body, "organization administrator") || snapshot() != before {
				t.Fatal("unexpected admission or missing administrator guidance")
			}
			set(true)
			callback, _ = startExternalLogin(t, f, kind, id)
			started, release := make(chan struct{}), make(chan struct{})
			pause := func() { close(started); <-release }
			ding.before, fs.before = pause, pause
			result := make(chan reply, 1)
			go func(client *http.Client) { result <- f.call(client, "GET", callback, nil, nil) }(f.browser)
			select {
			case <-started:
				func() { defer close(release); set(false) }()
			case r := <-result:
				t.Fatal("callback failed before verification", r.status)
			}
			f.status(<-result, 403)
			if snapshot() != before {
				t.Fatal("stale callback admitted a Member")
			}
			ding.before, fs.before = nil, nil
			set(true)
			for i := range 2 {
				if i == 1 {
					set(false)
				}
				path, _ := startExternalLogin(t, f, kind, id)
				f.status(f.call(f.browser, "GET", path, nil, nil), 303)
				if got := snapshot(); got[0] != before[0]+1 || got[2] != before[2]+1 || got[3] != before[3]+1+i {
					t.Fatal("expected one Member and one binding across both logins", before, got)
				}
			}
		})
	}
}

func TestExternalInitialUsername(t *testing.T) {
	for _, kind := range []string{"dingtalk", "feishu"} {
		t.Run(kind, func(t *testing.T) {
			f, ding, fs, _, server := externalProviderFixture(t)
			admin := f.browser
			input := map[string]any{"displayName": "Example", "tenantId": "example-corp", "clientId": "example-client", "clientSecret": config.RandomSecret(), "enabled": true, "autoCreateMembers": true, "usernameSource": "jobNumber", "rejectMissingUsername": true}
			if kind == "feishu" {
				input["tenantId"], input["clientId"] = "example-tenant", "cli_first"
			}
			base := "/api/v1/organizations/" + f.member.OrganizationID + "/providers/" + kind
			save := func(method, path string) map[string]any {
				f.browser = admin
				body, _ := json.Marshal(input)
				return server.request(method, path, string(body), 200)
			}
			created := save("POST", base)
			id := created["id"].(string)
			if created["usernameSource"] != "jobNumber" || created["rejectMissingUsername"] != true {
				t.Fatal("rule not returned")
			}
			login := func(code int) {
				callback, _ := startExternalLogin(t, f, kind, id)
				f.status(f.call(f.browser, "GET", callback, nil, nil), code)
			}
			login(403)
			ding.jobNumber, fs.jobNumber = "A-045", "A-045"
			login(303)
			var member string
			check := func() {
				var got string
				var password bool
				err := f.store.Database().QueryRow(t.Context(), `SELECT b.member_id::text,EXISTS(SELECT FROM password_credentials WHERE authentication_factor_id=f.id)
 FROM authentication_factors f JOIN member_auth_factor_bindings b ON b.authentication_factor_id=f.id
 WHERE f.organization_id=$1 AND f.type='password' AND f.subject='a-045'`, f.member.OrganizationID).Scan(&got, &password)
				if err != nil || password || member != "" && member != got {
					t.Fatal("unexpected login name or password", err)
				}
				member = got
			}
			check()
			delete(input, "clientSecret")
			input["expectedRevision"] = created["revision"]
			input["usernameSource"] = "enterpriseEmail"
			save("PUT", base+"/"+id)
			login(303)
			check()
		})
	}
}
