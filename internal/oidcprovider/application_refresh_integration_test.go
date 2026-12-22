//go:build integration

package oidcprovider

import (
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/identity"
)

func (a *accessFixture) approveAPI(scopes string) map[string]any {
	a.t.Helper()
	code, proof := a.apiCodeWithPolicy(a.member, scopes, nil, "", []string{"earlier sign-ins", "another device"})
	result := a.exchange(exampleClientID, code, proof)
	a.status(result, 200)
	return jsonObject(a.t, result)
}

func (a *accessFixture) apiRefresh(rt, scope, target string, status int) map[string]any {
	a.t.Helper()
	form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}}
	if scope != "" {
		form.Set("scope", scope)
	}
	if target != "" {
		form.Set("resource", target)
	}
	result := a.call(browserClient(), "POST", "/oauth/token", form, map[string]string{"Authorization": basicCredential(exampleClientID, a.secret)})
	a.status(result, status)
	return jsonObject(a.t, result)
}

func (a *accessFixture) assertAPIResponse(tokens map[string]any, r identity.APIResource, qualified, local string) string {
	a.t.Helper()
	raw := tokens["access_token"].(string)
	claims := a.signedClaims(raw)
	if tokens["scope"] != qualified || !slices.Equal(claims["aud"].([]any), []any{r.ID}) || claims["scope"] != local || claims["sub"] != a.member.ID || claims["org_id"] != a.member.OrganizationID {
		a.t.Fatalf("wrong API projection %v %v %v", tokens["scope"], claims["aud"], claims["scope"])
	}
	return raw
}

func TestApplicationRefreshAcrossDevices(t *testing.T) {
	a := newAccessFixture(t)
	org := a.member.OrganizationID
	orders := a.register(org, "https://api.example.test/orders")
	invoices := a.register(org, "https://api.example.test/invoices")
	for _, id := range []string{orders.ID, invoices.ID} {
		a.decide(org, id, bothAPIScopes, 200)
	}
	read, write, invoice := orders.ResourceURI+"/read", orders.ResourceURI+"/write", invoices.ResourceURI+"/read"
	initial := a.approveAPI(read)
	rt := initial["refresh_token"].(string)
	a.assertAPIResponse(initial, orders, read, "read")
	a.apiRefresh(rt, invoice, "", 400)
	// A valid earlier offline identity grant is also bound to this application.
	login, loginProof := a.scopeLogin(org, "offline_access", "consent")
	signIn := a.exchange(exampleClientID, a.complete(login, a.member.ID), loginProof)
	a.status(signIn, 200)
	identityRT := jsonObject(t, signIn)["refresh_token"].(string)
	a.apiRefresh(identityRT, invoice, "", 400)
	a.apiRefresh(rt, write, "", 400)

	// A separate browser and sign-in session. Refusal leaves the earlier
	// credential intact but confers no additional permissions.
	a.browser = browserClient()
	eventSQL(t, a.fixture, "UPDATE phone_challenges SET created_at=created_at-interval '2 minutes' WHERE consumed_at IS NOT NULL")
	page, proof := a.scopeLogin(org, "offline_access "+invoice, "consent")
	page = a.verifyPhone(page)
	refused := a.submit(page.body, "continue", url.Values{"member": {a.member.ID}})
	a.status(refused, 200)
	if !strings.Contains(refused.body, "earlier sign-ins") {
		t.Fatal("missing offline disclosure")
	}
	a.apiRefresh(rt, invoice, "", 400)
	other := a.exchange(exampleClientID, a.complete(refused, a.member.ID), proof)
	a.status(other, 200)
	otherID := a.signedClaims(jsonObject(t, other)["id_token"].(string))
	firstID := a.signedClaims(initial["id_token"].(string))
	if otherID["sid"] == firstID["sid"] {
		t.Fatal("expected independent sign-ins")
	}
	result := a.apiRefresh(rt, invoice, "api://"+invoices.ID, 200)
	fromLogin := a.apiRefresh(identityRT, invoice, "", 200)
	a.assertAPIResponse(fromLogin, invoices, invoice, "read")
	// Both credentials can now obtain Invoices. Grant inspection reports
	// only the scopes present when each credential was originally issued.
	original := func(secret string) []any {
		t.Helper()
		_, id := a.grantTarget(secret)
		view := a.manage("GET", appRoot+org+"/members/"+a.member.ID+"/grants/"+id+"/api-scopes", "", 200)
		if view["status"] != "checked" {
			t.Fatal("could not inspect grant", view)
		}
		return view["resources"].([]any)
	}
	if rows := original(rt); len(rows) != 1 || rows[0].(map[string]any)["resourceId"] != orders.ID || len(original(identityRT)) != 0 {
		t.Fatal("later consent changed the original grant view")
	}
	fallback := a.apiRefresh(fromLogin["refresh_token"].(string), "", "", 200)
	if strings.Contains(fallback["scope"].(string), "invoices") {
		t.Fatal("projection expanded identity grant")
	}
	raw := a.assertAPIResponse(result, invoices, invoice, "read")
	id := a.signedClaims(result["id_token"].(string))
	if id["auth_time"] != firstID["auth_time"] || id["sid"] != firstID["sid"] {
		t.Fatal("replaced authentication context")
	}
	verifier := a.verifierFor(invoices, org)
	if info := a.introspect(verifier, raw, 200, false); info["active"] != true || info["scope"] != "read" {
		t.Fatal("inactive new access", info)
	}
	a.apiRefresh(rt, invoice, orders.ResourceURI, 400)
	a.status(a.scopeRequest(apiRefreshForm(rt), "", invoice), 400)
	a.apiRefresh(rt, invoice+" api://"+invoices.ID+"/read", "", 400)
	a.apiRefresh(rt, "api://"+orders.ID+"/read", invoices.ResourceURI, 400)
	a.apiRefresh(rt, invoice+" "+read, "", 400)
	a.apiRefresh(rt, invoice+" openid", "", 400)
	a.apiRefresh(rt, "", invoices.ResourceURI, 400)
	a.apiRefresh(rt, "read", "", 400)
	a.status(a.refresh(secondClientID, rt, invoice), 400)
	a.approveAPI(read + " " + write)
	a.assertAPIResponse(a.apiRefresh(rt, write, "", 200), orders, write, "write")
	for _, credential := range []string{rt, result["refresh_token"].(string)} {
		a.assertAPIResponse(a.apiRefresh(credential, "", "", 200), orders, read, "read")
	}
	a.assertAPIResponse(initial, orders, read, "read")
	a.withdrawPersonal(invoices.ScopeToken("read"))
	a.apiRefresh(rt, invoice, "", 400)
	if a.introspect(verifier, raw, 200, false)["active"] != false {
		t.Fatal("withdrawal missed the incremental token")
	}
	a.approveAPI(invoice)
	a.apiRefresh(rt, invoice, "", 200)
	if a.introspect(verifier, raw, 200, false)["active"] != false {
		t.Fatal("new approval revived an issued token")
	}
}

func TestApplicationRefreshDefinitions(t *testing.T) {
	a := newAccessFixture(t)
	org := a.member.OrganizationID
	base := a.register(org, "https://api.example.test/base")
	api := a.register(org, "https://api.example.test/reports")
	for _, id := range []string{base.ID, api.ID} {
		a.decide(org, id, bothAPIScopes, 200)
	}
	rt := a.approveAPI(base.ResourceURI + "/read")["refresh_token"].(string)
	read := api.ResourceURI + "/read"
	original := a.approveAPI(read)
	verifier := a.verifierFor(api, org)
	client := basicCredential(exampleClientID, a.secret)
	raw := original["access_token"].(string)
	originalRT := original["refresh_token"].(string)
	a.apiRefresh(rt, read, "", 200)
	next := "https://api.example.test/renamed"
	old := api.ResourceURI
	api = a.setURIs(api, []string{next}, 200)
	a.apiRefresh(rt, read, "", 400)
	a.apiRefresh(originalRT, "", old, 400)
	a.assertAPIResponse(a.apiRefresh(originalRT, "", "", 200), api, "api://"+api.ID+"/read", "read")
	a.assertAPIResponse(a.apiRefresh(originalRT, "", next, 200), api, next+"/read", "read")
	a.assertAPIResponse(a.apiRefresh(rt, next+"/read", "", 200), api, next+"/read", "read")
	replacement := a.register(org, old)
	a.decide(org, replacement.ID, bothAPIScopes, 200)
	a.apiRefresh(rt, read, "", 400)
	a.apiRefresh(originalRT, read, "", 400)
	definition := func() string {
		var id string
		if err := a.store.Database().QueryRow(t.Context(), "SELECT id FROM oauth_api_scope_identities WHERE resource_id=$1 AND name='read' AND NOT retired", identity.ParseKey[identity.APIResource](api.ID)).Scan(identity.ScanKey[identity.APIScope](&id)); err != nil {
			t.Fatal(err)
		}
		return id
	}
	previous := definition()
	for _, key := range []string{verifier, client} {
		if got := a.introspect(key, raw, 200, false); got["active"] != true {
			t.Fatal("URI reassignment invalidated original token")
		}
	}
	scopes := api.Scopes
	api = a.editAPI(api, api.DisplayName, scopes[1])
	scopes[0].ID = ""
	api = a.editAPI(api, api.DisplayName, scopes...)
	if previous == definition() {
		t.Fatal("recreated permission reused its identity")
	}
	a.decide(org, api.ID, bothAPIScopes, 200)
	permanent := "api://" + api.ID + "/read"
	a.apiRefresh(rt, permanent, "", 400)
	a.approveAPI(permanent)
	for _, key := range []string{verifier, client} {
		if got := a.introspect(key, raw, 200, false); got["active"] != false || len(got) != 1 {
			t.Fatal("new approval for a recreated permission revived original token")
		}
	}
	a.assertAPIResponse(a.apiRefresh(rt, permanent, next, 200), api, permanent, "read")
	a.apiRefresh(originalRT, permanent, "", 400)
}

func TestApplicationRefreshBoundaries(t *testing.T) {
	a := newAccessFixture(t)
	org := a.member.OrganizationID
	base := a.register(org, "https://api.example.test/base")
	api := a.register(org, "https://api.example.test/billing")
	for _, id := range []string{base.ID, api.ID} {
		a.decide(org, id, bothAPIScopes, 200)
	}
	read, write := base.ResourceURI+"/read", base.ResourceURI+"/write"
	initial := a.approveAPI(read + " " + write)
	rt := initial["refresh_token"].(string)
	narrow := a.apiRefresh(rt, read, "", 200)
	next := narrow["refresh_token"].(string)
	a.assertAPIResponse(a.apiRefresh(next, "", "", 200), base, read+" "+write, "read write")
	a.withdrawPersonal(base.ScopeToken("write"))
	for _, secret := range []string{rt, next} {
		a.apiRefresh(secret, write, "", 400)
		a.assertAPIResponse(a.apiRefresh(secret, "", "", 200), base, read, "read")
	}
	billing := api.ResourceURI + "/read"
	// Even the same verified phone and the same client in a second
	// organization cannot approve Billing on behalf of this Member.
	a.decide(a.otherMember.OrganizationID, api.ID, `[{"authority":"consumer","scopes":["read"]}]`, 200)
	code, proof := a.apiCode(a.otherMember, billing)
	a.status(a.exchange(exampleClientID, code, proof), 200)
	a.apiRefresh(rt, billing, "", 400)
	// A different Member in the original organization approves the same API.
	m, err := a.store.CreateMember(t.Context(), identity.OperatorPrincipal(), org, "Another Member")
	if err != nil {
		t.Fatal(err)
	}
	password, err := a.store.SetMemberPassword(t.Context(), identity.OperatorPrincipal(), org, m.ID, "another")
	if err != nil {
		t.Fatal(err)
	}
	a.browser = browserClient()
	page, proof := a.scopeLogin(org, "offline_access "+billing, "consent")
	page = a.submit(page.body, "password", url.Values{"username": {"another"}, "password": {password}})
	a.status(page, 200)
	a.status(a.exchange(exampleClientID, a.complete(page, m.ID), proof), 200)
	a.apiRefresh(rt, billing, "", 400)
	a.decide(org, api.ID, `[{"authority":"consumer","scopes":["read","write"],"preauthorized":true}]`, 200)
	a.apiRefresh(rt, billing, "", 400)
	a.decide(org, api.ID, `[{"authority":"consumer","scopes":["read","write"],"preauthorized":true,"offlineConsent":true}]`, 200)
	a.assertAPIResponse(a.apiRefresh(rt, billing, "", 200), api, billing, "read")
	a.selectScope(org, api, "read", []string{m.ID}, nil)
	a.apiRefresh(rt, billing, "", 400)
	a.assertAPIResponse(a.apiRefresh(rt, "", "", 200), base, read, "read")
}
