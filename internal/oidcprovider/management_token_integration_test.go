//go:build integration

package oidcprovider

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"

	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/contracts"
	"github.com/zhizhun-tech/memberid/internal/identity"
	"github.com/zhizhun-tech/memberid/internal/managementapi"
)

func TestRefreshedManagementTokenRequiresRecentAuthentication(t *testing.T) {
	f := newFixture(t)
	ctx, op := t.Context(), identity.OperatorPrincipal()
	org := f.member.OrganizationID
	if err := f.store.SetAdministrator(ctx, op, org, f.member.ID, true); err != nil {
		t.Fatal(err)
	}
	client := config.Client{SecretSHA256: config.SecretHash(f.secret), RedirectURIs: []string{callback}, SubjectKind: "member", ManagementAccess: true, Refresh: true}
	app, err := f.store.CreateOIDCClient(ctx, op, identity.OIDCClientRegistration{Client: client, OwnerOrganizationID: f.store.SystemOrganizationID(), System: true}, f.service.configuration.OIDCURLPolicy())
	if err != nil {
		t.Fatal(err)
	}
	dingTalk, err := identity.NewDingTalkApplications(f.store, make([]byte, 32), new(testDingTalk))
	if err != nil {
		t.Fatal(err)
	}
	ops := identity.NewManagementService(f.store, dingTalk, nil, 0)
	api := httptest.NewServer(managementapi.BearerHandler(ops, f.service.configuration, ManagementTokenVerifier(f.service.configuration, f.store)))
	t.Cleanup(api.Close)
	auth, verifier := f.authorization(app.ClientID, "openid offline_access "+identity.ManagementScope, url.Values{"resource": {f.server.URL + identity.ManagementResourcePath}})
	f.status(auth, 302)
	page := f.selectOrganization(f.call(f.browser, "GET", auth.header.Get("Location"), nil, nil), org)
	code := f.complete(f.verifyPhone(page), f.member.ID)
	response := f.exchange(app.ClientID, code, verifier)
	f.status(response, 200)
	ageManagementLogin(t, f)
	refreshed := f.refresh(app.ClientID, jsonObject(t, response)["refresh_token"].(string), "")
	f.status(refreshed, 200)
	for _, result := range []reply{response, refreshed} {
		tokens := jsonObject(t, result)
		access, id := f.signedClaims(tokens["access_token"].(string)), f.signedClaims(tokens["id_token"].(string))
		if access["exp"].(float64)-access["iat"].(float64) != 600 || id["exp"].(float64)-id["iat"].(float64) != 3600 {
			t.Fatal("management access and ID token lifetimes must be independent")
		}
	}
	token := jsonObject(t, refreshed)["access_token"].(string)
	current := f.call(api.Client(), "GET", api.URL+"/api/v1/me", nil, map[string]string{"Authorization": "Bearer " + token})
	f.status(current, 200)
	if jsonObject(t, current)["recentlyAuthenticated"] != false {
		t.Fatal("refresh reset management freshness")
	}
	base := "/api/v1/organizations/" + org
	directoryRequests(t, f)(token, "POST", base+"/members/"+f.member.ID+"/sign-ins/revoke", "{}", 401)
	f.status(f.call(api.Client(), "GET", api.URL+base, nil, map[string]string{"Authorization": "Bearer " + token}), 200)
	for path, body := range map[string]string{
		base + "/members/" + f.member.ID + "/administrator": `{"enabled":false}`,

		"/api/v1/organizations/" + org + "/dingtalk-application": `{"corpId":"example-corp","clientId":"example-client","clientSecret":"synthetic-provider-secret","expectedRevision":0}`,
	} {
		req, err := http.NewRequestWithContext(ctx, "PUT", api.URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		res, err := api.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		if res.StatusCode != 401 || res.Header.Get("WWW-Authenticate") != `Bearer error="insufficient_user_authentication", max_age="300"` {
			t.Fatalf("%s with refreshed token got %d instead of a challenge", path, res.StatusCode)
		}
	}
	var before, after int
	count := func(n *int) {
		t.Helper()
		if err := f.store.Database().QueryRow(ctx, "SELECT count(*) FROM management_events WHERE actor=$1", f.member.ID).Scan(n); err != nil {
			t.Fatal(err)
		}
	}
	count(&before)
	f.status(f.refresh(app.ClientID, jsonObject(t, refreshed)["refresh_token"].(string), ""), 200)
	count(&after)
	if before != 0 || after != before {
		t.Fatal("sensitive write committed or replayed after refresh")
	}
}

type managementTest struct {
	routes       http.ServeMux
	operations   map[string]*openapi3.Operation
	f            *fixture
	store        *identity.Store
	api          *httptest.Server
	clientID     string
	clientSecret string
	access       string
	platform     identity.Member
	factor       identity.Factor
}

func newManagementTest(t *testing.T) *managementTest {
	t.Helper()
	return newManagementTestWithProviders(t, new(testDingTalk), new(testFeishu))
}

func newManagementTestWithProviders(t *testing.T, dingTalk identity.DingTalkAuthorizationChecker, feishu identity.FeishuProvider) *managementTest {
	t.Helper()
	f, managementStore := newServiceFixture(t, false, identity.Initialize, true)
	ctx, operator := t.Context(), identity.OperatorPrincipal()
	platform, err := f.store.CreateMember(ctx, operator, f.store.SystemOrganizationID(), "Platform administrator")
	if err != nil {
		t.Fatal(err)
	}
	factor, err := f.store.EnsureFactor(ctx, "phone", "", "+8619900000001")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.BindFactor(ctx, operator, platform.OrganizationID, platform.ID, factor.ID); err != nil {
		t.Fatal(err)
	}
	if err := f.store.SetAdministrator(ctx, operator, platform.OrganizationID, platform.ID, true); err != nil {
		t.Fatal(err)
	}
	m := managementFixture(t, f, managementStore, dingTalk, feishu)
	m.platform, m.factor = platform, factor
	return m
}

func adminFixture(t *testing.T, f *fixture) *managementTest {
	t.Helper()
	return managementFixture(t, f, f.store, new(testDingTalk), new(testFeishu))
}

func managementFixture(t *testing.T, f *fixture, managementStore *identity.Store, dingTalk identity.DingTalkAuthorizationChecker, feishu identity.FeishuProvider) *managementTest {
	t.Helper()
	ctx, operator := t.Context(), identity.OperatorPrincipal()
	client := config.Client{SecretSHA256: config.SecretHash(f.secret), RedirectURIs: []string{callback}, SubjectKind: "member", ManagementAccess: true}
	app, err := f.store.CreateOIDCClient(ctx, operator, identity.OIDCClientRegistration{Client: client, OwnerOrganizationID: f.store.SystemOrganizationID(), System: true}, f.service.configuration.OIDCURLPolicy())
	if err != nil {
		t.Fatal(err)
	}
	key, err := base64.StdEncoding.DecodeString(f.service.configuration.Secrets.ProviderKey)
	if err != nil {
		t.Fatal(err)
	}
	dingTalkApps, err := identity.NewDingTalkApplications(managementStore, key, dingTalk)
	if err != nil {
		t.Fatal(err)
	}
	feishuApps, err := identity.NewFeishuApplications(managementStore, key, feishu)
	if err != nil {
		t.Fatal(err)
	}
	ops := identity.NewManagementService(managementStore, dingTalkApps, feishuApps, f.service.configuration.AuthenticationEventRetention()).WithGrantScopeEvaluator(GrantScopeEvaluator(f.service.configuration))
	api := httptest.NewServer(managementapi.BearerHandler(ops, f.service.configuration, ManagementTokenVerifier(f.service.configuration, managementStore)))
	t.Cleanup(api.Close)

	m := &managementTest{operations: map[string]*openapi3.Operation{}, f: f, store: managementStore, api: api, clientID: app.ClientID, clientSecret: f.secret}
	data, err := contracts.Management.Document()
	if err != nil {
		t.Fatal(err)
	}
	doc, err := openapi3.NewLoader().LoadFromData(data)
	if err != nil {
		t.Fatal(err)
	}
	for pattern, item := range doc.Paths.Map() {
		for method, operation := range item.Operations() {
			key := method + " " + pattern
			m.routes.Handle(key, http.NotFoundHandler())
			m.operations[key] = operation
		}
	}
	return m
}

// signIn exercises the management resource with a real phone login. The
// application under test may rotate its own credentials independently.
func (m *managementTest) signIn(f *fixture, member string) {
	t := f.t
	t.Helper()
	var org string
	if err := f.store.Database().QueryRow(t.Context(), "SELECT organization_id FROM members WHERE id=$1", member).Scan(&org); err != nil {
		t.Fatal(err)
	}
	auth, verifier := f.authorization(m.clientID, "openid "+identity.ManagementScope, url.Values{"resource": {f.server.URL + identity.ManagementResourcePath}})
	f.status(auth, 302)
	page := f.selectOrganization(f.call(f.browser, "GET", auth.header.Get("Location"), nil, nil), org)
	if strings.Contains(page.body, `id="phone"`) {
		page = f.verifyPhone(page)
	}
	client := *f
	client.secret = m.clientSecret
	res := client.exchange(m.clientID, client.complete(page, member), verifier)
	f.status(res, 200)
	m.access = jsonObject(t, res)["access_token"].(string)
}

func (m *managementTest) request(method, path, body string, status int, impact ...string) map[string]any {
	m.f.t.Helper()
	return m.call(method, path, m.access, body, status, impact...)
}

func (m *managementTest) call(method, path, token, body string, status int, confirmation ...string) map[string]any {
	t, api := m.f.t, m.api
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, api.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	if len(confirmation) == 1 {
		req.Header.Set("MemberID-Confirm-Impact", confirmation[0])
	}
	res, err := api.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != status {
		t.Fatalf("%s %s: HTTP %d, want %d", method, path, res.StatusCode, status)
	}
	if res.Header.Get("Cache-Control") != "no-store" || res.Header.Get("X-Request-ID") == "" {
		t.Fatal("missing response headers", path)
	}
	if status == http.StatusNoContent {
		if data, err := io.ReadAll(res.Body); err != nil || len(data) != 0 {
			t.Fatal("expected empty response", path, err)
		}
		return nil
	}
	var result map[string]any
	if err := json.NewDecoder(res.Body).Decode(&result); err != nil {
		t.Fatal(path, err)
	}
	if status >= 400 && (res.Header.Get("Content-Type") != "application/problem+json" || result["requestId"] != res.Header.Get("X-Request-ID") || result["status"] != float64(status) || result["code"] == nil) {
		t.Fatal("missing problem details", path)
	}
	if method == "PUT" && status == 201 && strings.Contains(path, "/updates/") && res.Header.Get("Location") != strings.ToLower(path) {
		t.Fatal("unexpected receipt location", path)
	}
	_, pattern := m.routes.Handler(req)
	operation := m.operations[pattern]
	if operation == nil {
		t.Fatal("missing operation", method, path)
	}
	response := operation.Responses.Value(strconv.Itoa(status))
	if response == nil {
		t.Fatal("undocumented response", pattern, status)
	}
	content := response.Value.Content.Get(res.Header.Get("Content-Type"))
	if content == nil {
		t.Fatal("undocumented media type", pattern)
	}
	if err := content.Schema.Value.VisitJSON(result); err != nil {
		// Credential responses must not appear in test output.
		if strings.Contains(path, "/password") || result["clientSecret"] != nil || strings.Contains(path, "/providers") || strings.Contains(path, "directory/") {
			t.Fatal("invalid sensitive response shape", pattern, status)
		}
		t.Fatalf("%s HTTP %d: %v", pattern, status, err)
	}
	return result
}

func (test *managementTest) authorize(m identity.Member) (access, id string) {
	f, t := test.f, test.f.t
	ctx, operator := t.Context(), identity.OperatorPrincipal()
	t.Helper()
	password, err := f.store.SetMemberPassword(ctx, operator, m.OrganizationID, m.ID, "management-test")
	if err != nil {
		t.Fatal(err)
	}
	f.browser = browserClient()
	r, verifier := f.authorization(test.clientID, "openid "+identity.ManagementScope, url.Values{"resource": {f.server.URL + identity.ManagementResourcePath}})
	f.status(r, 302)
	page := f.selectOrganization(f.call(f.browser, "GET", r.header.Get("Location"), nil, nil), m.OrganizationID)
	page = f.submit(page.body, "password", url.Values{"username": {"management-test"}, "password": {password}})
	f.status(page, 200)
	res := f.exchange(test.clientID, f.complete(page, m.ID), verifier)
	f.status(res, 200)
	tokens := jsonObject(t, res)
	return tokens["access_token"].(string), tokens["id_token"].(string)
}

func TestMemberManagementAPI(t *testing.T) {
	m := newManagementTest(t)
	f, platform, factor := m.f, m.platform, m.factor
	call, authorize := m.call, m.authorize
	ctx, operator := t.Context(), identity.OperatorPrincipal()
	const orgs = "/api/v1/organizations"
	ordinary := f.tokens()
	call("GET", orgs, ordinary["access_token"].(string), "", 401)
	root, id := authorize(platform)
	if actor := call("GET", "/api/v1/me", root, "", 200); actor["platform"] != true || actor["memberId"] != platform.ID {
		t.Fatal("missing platform administrator context")
	}
	if identities := call("GET", "/api/v1/me/identities", root, "", 200); len(identities["items"].([]any)) != 0 {
		t.Fatal("password login disclosed shared-phone identities")
	}
	call("PUT", orgs+"/"+platform.OrganizationID+"/members/"+platform.ID+"/administrator", root, `{"enabled":false}`, 403)
	call("GET", orgs, id, "", 401)
	wrongOrg := f.signedClaims(root)
	wrongOrg["org_id"] = f.member.OrganizationID
	call("GET", orgs, f.signClaims(wrongOrg), "", 401)
	checkName := func(record map[string]any, want string) string {
		t.Helper()
		if _, legacy := record["name"]; legacy || record["displayName"] != want {
			t.Fatalf("unexpected organization representation: %v", record)
		}
		return record["id"].(string)
	}
	const create = `{"displayName":"Same name"}`
	first := checkName(call("POST", orgs, root, create, 201), "Same name")
	second := checkName(call("POST", "/api/v1/organizations", root, create, 201), "Same name")
	if first == second {
		t.Fatal("organization names must not identify an organization")
	}
	checkName(call("PATCH", orgs+"/"+first, root, `{"displayName":"Renamed"}`, 200), "Renamed")
	checkName(call("GET", "/api/v1/organizations/"+second, root, "", 200), "Same name")
	checkName(call("PATCH", "/api/v1/organizations/"+first, root, `{"displayName":"Updated"}`, 200), "Updated")
	{
		const prefix = "/api/v1"
		path := prefix + "/organizations"
		before := call("GET", path, root, "", 200)["items"].([]any)
		for _, fields := range []string{`"name":"Legacy"`, `"displayName":"New","name":"Old"`} {
			call("POST", path, root, "{"+fields+"}", 400)
			call("PATCH", path+"/"+first, root, "{"+fields+"}", 400)
			call("POST", prefix+"/organization-enrollments", root, `{"idempotencyKey":"`+newID()+`","authenticationFactorId":"`+factor.ID+`",`+fields+"}", 400)
		}
		after := call("GET", path, root, "", 200)["items"].([]any)
		if len(after) != len(before) {
			t.Fatal("rejected request changed the directory")
		}
		want := map[string]string{first: "Updated", second: "Same name"}
		for _, entry := range after {
			row := entry.(map[string]any)
			if name, ok := want[row["id"].(string)]; ok {
				id := checkName(row, name)
				if checkName(call("GET", path+"/"+id, root, "", 200), name) != id {
					t.Fatal("wrong organization in detail response")
				}
				delete(want, id)
			}
		}
		if len(want) != 0 {
			t.Fatal("missing organizations in directory", want)
		}
	}
	enrollment := `{"idempotencyKey":"` + newID() + `","displayName":"Enrolled organization","authenticationFactorId":"` + factor.ID + `"}`
	const enroll = "/api/v1/organization-enrollments"
	receipt := call("POST", enroll, root, enrollment, 200)
	org := receipt["organizationId"].(string)
	if call("POST", enroll, root, enrollment, 200)["organizationId"] != org ||
		call("GET", orgs+"/"+org+"/enrollment", root, "", 200)["memberId"] != receipt["memberId"] {
		t.Fatal("enrollment replay or lookup changed the receipt")
	}
	var events int
	if err := f.store.Database().QueryRow(ctx, "SELECT count(*) FROM management_events WHERE actor=$1 AND organization_id=$2 AND action='organization.enroll'", platform.ID, org).Scan(&events); err != nil || events != 1 {
		t.Fatal("expected one enrollment event for the signed-in Member", events, err)
	}
	local, _ := authorize(f.member)
	own := orgs + "/" + f.member.OrganizationID
	call("GET", own, local, "", 403)
	call("POST", own+"/groups", local, create, 403)
	if err := f.store.SetAdministrator(ctx, operator, f.member.OrganizationID, f.member.ID, true); err != nil {
		t.Fatal(err)
	}
	call("GET", own, local, "", 200)
	groupID := call("POST", own+"/groups", local, create, 200)["id"].(string)
	group := own + "/groups/" + groupID
	call("GET", orgs+"/"+org+"/groups", local, "", 403)
	call("PUT", group+"/members/"+f.member.ID, root, `{"revision":1}`, 200)
	if call("GET", group, local, "", 200)["memberCount"] != float64(1) {
		t.Fatal("missing Member on private management API")
	}
	filtered := "/api/v1/events?groupId=" + groupID + "&memberId=" + f.member.ID + "&action=group.member.add"
	for _, reader := range []string{root, local} {
		rows := call("GET", filtered, reader, "", 200)["items"].([]any)
		if len(rows) != 1 || rows[0].(map[string]any)["actor"] != platform.ID || rows[0].(map[string]any)["groupId"] != groupID {
			t.Fatal(rows)
		}
	}
	call("GET", filtered+"&organizationId="+org, local, "", 403)
	if rows := call("GET", filtered+"&organizationId="+org, root, "", 200)["items"].([]any); len(rows) != 0 {
		t.Fatal(rows)
	}
	call("PATCH", own, local, `{"displayName":"Renamed by administrator"}`, 200)
	call("GET", orgs+"/"+org, local, "", 403)
	call("POST", orgs, local, `{"displayName":"Denied"}`, 403)
	call("POST", enroll, local, enrollment, 403)
	call("GET", orgs+"/"+org+"/enrollment", local, "", 403)
	// Retain another eligible administrator while removing this Member's role.
	backup, err := f.store.CreateMember(ctx, operator, f.member.OrganizationID, "Backup administrator")
	if err != nil {
		t.Fatal(err)
	}
	passwordPath := own + "/members/" + backup.ID + "/password"
	call("POST", passwordPath, local, `{"username":"backup"}`, 403)
	call("POST", passwordPath, root, `{"username":"backup"}`, 200)
	call("POST", passwordPath+"/reset", root, `{}`, 200)
	if err := f.store.SetAdministrator(ctx, operator, backup.OrganizationID, backup.ID, true); err != nil {
		t.Fatal(err)
	}
	call("PUT", own+"/members/"+f.member.ID+"/administrator", local, `{"enabled":false}`, 403)
	if err := f.store.SetAdministrator(ctx, operator, f.member.OrganizationID, f.member.ID, false); err != nil {
		t.Fatal(err)
	}
	call("GET", group, local, "", 403)
	call("DELETE", group, local, `{"revision":2,"memberCount":1}`, 403)
	call("DELETE", group, root, `{"revision":2,"memberCount":1}`, 200)
	call("GET", own, local, "", 403)
	// Only explicit confirmation may remove the final administrator.
	revoke := own + "/members/" + backup.ID + "/administrator"
	const disable = `{"enabled":false}`
	impact := call("PUT", revoke, root, disable, 409)["impact"].(map[string]any)
	if impact["losesLastAdministrator"] != true || impact["losesOwnAccess"] == true {
		t.Fatal("administrator impact", impact)
	}
	call("PUT", revoke, root, disable, 200, impact["confirmation"].(string))
	call("PUT", revoke, root, `{"enabled":true}`, 200)
	// Losing the current binding ends this session even with a second usable method.
	bindings, err := f.store.Bindings(ctx, platform.OrganizationID, platform.ID)
	if err != nil {
		t.Fatal(err)
	}
	var passwordFactor string
	for _, binding := range bindings {
		if binding.FactorType == "password" {
			passwordFactor = binding.FactorID
		}
	}
	remove := orgs + "/" + platform.OrganizationID + "/members/" + platform.ID + "/bindings/" + passwordFactor
	impact = call("DELETE", remove, root, "", 409)["impact"].(map[string]any)
	if impact["losesOwnAccess"] != true || impact["losesLastAdministrator"] == true || impact["remainingAdministrators"] != float64(1) {
		t.Fatal("binding impact", impact)
	}
	call("DELETE", remove, root, "", 204, impact["confirmation"].(string))
	call("GET", orgs, root, "", 401)
}
