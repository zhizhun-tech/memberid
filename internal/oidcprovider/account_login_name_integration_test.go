//go:build integration

package oidcprovider

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/zhizhun-tech/memberid/internal/identity"
)

func setUsernamePolicy(t *testing.T, f *fixture, org string, allowed bool) {
	t.Helper()
	if _, err := f.store.UpdateOrganization(t.Context(), identity.OperatorPrincipal(), org, identity.OrganizationChange{AllowSelfServiceUsername: &allowed}); err != nil {
		t.Fatal(err)
	}
}

func TestAccountFirstLoginNameJourney(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	op := identity.OperatorPrincipal()
	m := f.member
	// Both test Members have an independent binding to the same verified phone.
	if err := f.store.SetAdministrator(ctx, op, m.OrganizationID, m.ID, true); err != nil {
		t.Fatal(err)
	}
	page, _ := f.loginPage(exampleClientID, "openid")
	f.verifyPhone(page)
	home := func(member string) reply { return f.call(f.browser, "GET", "/account?memberId="+member, nil, nil) }
	if page := home(m.ID); page.status != 200 || strings.Contains(page.body, `name="username"`) || strings.Contains(page.body, `name="csrf"`) {
		t.Fatal("default policy exposed self-service form")
	}
	setUsernamePolicy(t, f, m.OrganizationID, true)
	f.switchPhoneMember("Second Team")
	other := home(f.otherMember.ID)
	f.status(other, 200)
	if strings.Contains(other.body, `name="username"`) {
		t.Fatal("other organization inherited self-service")
	}
	f.switchPhoneMember("Example Team")
	form := home(m.ID)
	f.status(form, 200)
	csrf := hidden(t, form.body, "csrf")
	post := func(member, token, name, origin string) reply {
		return f.call(f.browser, "POST", "/account", url.Values{"memberId": {member}, "csrf": {token}, "username": {name}}, map[string]string{"Origin": origin})
	}
	setUsernamePolicy(t, f, m.OrganizationID, false)
	f.status(post(m.ID, csrf, "alpha", f.server.URL), 403)
	if page := home(m.ID); page.status != 200 || strings.Contains(page.body, `name="username"`) || strings.Contains(page.body, ">alpha<") {
		t.Fatal("stale form bypassed policy")
	}
	setUsernamePolicy(t, f, m.OrganizationID, true)
	f.status(post(m.ID, csrf, "alpha", "https://example.invalid"), 403)
	f.status(post(f.otherMember.ID, csrf, "alpha", f.server.URL), 403)
	f.status(post(m.ID, "missing", "alpha", f.server.URL), 403)
	at := time.Now()
	f.service.now = func() time.Time { return at.Add(accountLifetime + time.Second) }
	stale := post(m.ID, csrf, "alpha", f.server.URL)
	f.status(stale, 401)
	if strings.Contains(stale.body, "Used for this sign-in") || !strings.Contains(stale.body, "/login/"+m.OrganizationID+"?reauth=1") {
		t.Fatal("stale session should offer fresh authentication without exposing methods")
	}
	f.service.now = time.Now
	taken, err := f.store.CreateMember(ctx, op, m.OrganizationID, "Another member")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.store.SetMemberPassword(ctx, op, m.OrganizationID, taken.ID, "taken"); err != nil {
		t.Fatal(err)
	}
	occupied := post(m.ID, csrf, "TAKEN", f.server.URL)
	f.status(occupied, 409)
	if !strings.Contains(occupied.body, "Choose another") || !strings.Contains(occupied.body, `value="TAKEN"`) {
		t.Fatal("missing occupied-name feedback")
	}
	outcomes := make(chan reply, 2)
	for range 2 {
		go func() { outcomes <- post(m.ID, csrf, "Casey", f.server.URL) }()
	}
	a, b := <-outcomes, <-outcomes
	if !(a.status == 303 && b.status == 409 || a.status == 409 && b.status == 303) {
		t.Fatal("concurrent self-service outcomes", a.status, b.status)
	}
	f.status(post(m.ID, csrf, "replacement", f.server.URL), 409)
	setUsernamePolicy(t, f, m.OrganizationID, false)
	current := home(m.ID)
	f.status(current, 200)
	if !strings.Contains(current.body, ">casey<") || !strings.Contains(current.body, ">Not set<") || strings.Contains(current.body, `name="username"`) {
		t.Fatal("account page did not display read-only canonical username")
	}
	setUsernamePolicy(t, f, f.otherMember.OrganizationID, true)
	f.switchPhoneMember("Second Team")
	other = home(f.otherMember.ID)
	f.status(post(f.otherMember.ID, hidden(t, other.body, "csrf"), "Casey", f.server.URL), 303)
	bindings, err := f.store.Bindings(ctx, m.OrganizationID, m.ID)
	if err != nil || len(bindings) != 1 || bindings[0].FactorType != "phone" {
		t.Fatal("first assignment changed external sign-in methods", err)
	}
	password, err := f.store.SetMemberPassword(ctx, op, m.OrganizationID, m.ID, "casey")
	if err != nil {
		t.Fatal(err)
	}
	f.browser = browserClient()
	page, verifier := f.loginPage(exampleClientID, "openid")
	verified := f.submit(page.body, "password", url.Values{"username": {"Casey"}, "password": {password}})
	f.status(verified, http.StatusOK)
	tokens := f.exchange(exampleClientID, f.complete(verified, m.ID), verifier)
	f.status(tokens, 200)
	if f.signedClaims(jsonObject(t, tokens)["id_token"].(string))["sub"] != m.ID {
		t.Fatal("first password changed OIDC subject")
	}
}

func TestDingTalkFirstLoginNameKeepsOIDCSubject(t *testing.T) {
	f := newFixture(t)
	enableDingTalk(t, f, false)
	org := f.member.OrganizationID
	_, verifier, callbackPath := beginDingTalk(t, f, exampleClientID, "openid", org)
	callback := f.call(f.browser, "GET", callbackPath, nil, nil)
	f.status(callback, 303)
	consent := f.call(f.browser, "GET", callback.header.Get("Location"), nil, nil)
	member := admittedMember(t, f, org)
	subject := func(code, v string) string {
		tokens := f.exchange(exampleClientID, code, v)
		f.status(tokens, 200)
		return f.signedClaims(jsonObject(t, tokens)["id_token"].(string))["sub"].(string)
	}
	before := subject(f.complete(consent, member), verifier)
	setUsernamePolicy(t, f, org, true)
	account := f.call(f.browser, "GET", "/account?memberId="+member, nil, nil)
	f.status(account, 200)
	f.status(f.call(f.browser, "POST", "/account", url.Values{"memberId": {member}, "csrf": {hidden(t, account.body, "csrf")}, "username": {"Casey"}}, map[string]string{"Origin": f.server.URL}), 303)
	bindings, err := f.store.Bindings(t.Context(), org, member)
	if err != nil || len(bindings) != 1 || bindings[0].FactorType != "dingtalk" {
		t.Fatal("DingTalk binding changed", err)
	}
	password, err := f.store.SetMemberPassword(t.Context(), identity.OperatorPrincipal(), org, member, "casey")
	if err != nil {
		t.Fatal(err)
	}
	f.browser = browserClient()
	page, verifier := f.loginPage(exampleClientID, "openid")
	confirmed := f.submit(page.body, "password", url.Values{"username": {"casey"}, "password": {password}})
	if after := subject(f.rememberedCode(confirmed), verifier); before != member || after != before {
		t.Fatal("different OIDC subject after password provisioning")
	}
}

func TestManagementUsernamePolicy(t *testing.T) {
	f := newFixture(t)
	if err := f.store.SetAdministrator(t.Context(), identity.OperatorPrincipal(), f.member.OrganizationID, f.member.ID, true); err != nil {
		t.Fatal(err)
	}
	server := adminFixture(t, f)
	server.signIn(f, f.member.ID)
	base := "/api/v1/organizations/" + f.member.OrganizationID
	if server.request("GET", base, "", 200)["allowSelfServiceUsername"] != false {
		t.Fatal("new organization did not default to off")
	}
	const enable = `{"allowSelfServiceUsername":true}`
	server.request("PATCH", "/api/v1/organizations/"+f.otherMember.OrganizationID, enable, 403)
	server.request("PATCH", base, `{"allowSelfServiceUsername":true,"status":"enabled"}`, 403)
	server.request("PATCH", base, enable, 200)
	if server.request("PATCH", base, `{"displayName":"Renamed organization"}`, 200)["allowSelfServiceUsername"] != true {
		t.Fatal("rename lost policy")
	}
	server.request("PATCH", base, `{"allowSelfServiceUsername":false}`, 200)
	events := server.request("GET", "/api/v1/events", "", 200)["items"].([]any)
	latest := events[0].(map[string]any)
	if latest["action"] != "organization.update" || latest["previous"].(map[string]any)["allowSelfServiceUsername"] != true || latest["changes"].(map[string]any)["allowSelfServiceUsername"] != false {
		t.Fatal("missing policy audit")
	}
}
