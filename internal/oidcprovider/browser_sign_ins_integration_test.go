//go:build integration

package oidcprovider

import (
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/zhizhun-tech/memberid/internal/identity"
)

func (f *fixture) signInChoice(page reply, method string) url.Values {
	f.t.Helper()
	for _, form := range strings.Split(page.body, "</button>") {
		if strings.Contains(form, `name="choice"`) && strings.Contains(form, method) {
			return url.Values{"choice": {hidden(f.t, form, "choice")}}
		}
	}
	f.t.Fatal("No choice for", method)
	return nil
}

func (f *fixture) chooseSignIn(page reply, method string) reply {
	f.t.Helper()
	next := f.submit(page.body, "choose-sign-in", f.signInChoice(page, method))
	f.status(next, 303)
	selected := f.call(f.browser, "GET", next.header.Get("Location"), nil, nil)
	f.status(selected, 200)
	if !strings.Contains(selected.body, method) || !strings.Contains(selected.body, `value="continue"`) {
		f.t.Fatal("Selected method missing from confirmation")
	}
	return selected
}

func (s *samlIdentityFixture) addDingTalk(page reply) reply {
	s.t.Helper()
	result := s.call(s.browser, "GET", s.externalCallback(page, "dingtalk"), nil, nil)
	s.status(result, 303)
	selected := s.call(s.browser, "GET", result.header.Get("Location"), nil, nil)
	s.status(selected, 200)
	return selected
}

func TestBrowserSignInChoices(t *testing.T) {
	s := newSAMLIdentityFixture(t)
	s.authenticate("phone")
	first, verifier := s.loginPage(exampleClientID, "openid")
	if strings.Contains(first.body, "DingTalk verified") || !strings.Contains(first.body, "Add account") {
		t.Fatal("Unverified credential in chooser or no Add account")
	}
	phoneExpiry := func() time.Time {
		t.Helper()
		var value time.Time
		if err := s.store.Database().QueryRow(t.Context(), "SELECT expires_at FROM authentication_sessions WHERE verification->'factor'->>'type'='phone'").Scan(&value); err != nil {
			t.Fatal(err)
		}
		return value
	}
	expiry := phoneExpiry()
	second, _ := s.loginPage(exampleClientID, "openid")
	add := s.submit(second.body, "cancel", nil)
	s.status(add, 200)
	s.addDingTalk(add)
	if !phoneExpiry().Equal(expiry) {
		t.Fatal("Adding a sign-in changed the first expiry")
	}
	// Finish the older tab after the second account became current.
	s.status(s.exchange(exampleClientID, s.complete(first, s.member.ID), verifier), 200)
	first, v1 := s.loginPage(exampleClientID, "openid")
	second, v2 := s.loginPage(exampleClientID, "openid")
	if strings.Count(first.body, "Example Team — Example Member") != 1 || strings.Contains(first.body, "Second Team") || strings.Contains(first.body, s.otherMember.ID) || strings.Contains(first.body, "19900000001") {
		t.Fatal("Duplicated or disclosed an unrelated Member")
	}
	s.status(s.submit(second.body, "choose-sign-in", s.signInChoice(first, "DingTalk verified")), 403)
	phone := s.chooseSignIn(first, "Phone verified by SMS")
	ding := s.chooseSignIn(second, "DingTalk verified")
	s.status(s.exchange(exampleClientID, s.complete(ding, s.member.ID), v2), 200)
	s.status(s.exchange(exampleClientID, s.complete(phone, s.member.ID), v1), 200)
	var sessions int
	if err := s.store.Database().QueryRow(t.Context(), `SELECT count(DISTINCT session_id) FROM oidc_grants
 WHERE data->>'memberId'=$1 AND data->>'factorType' IN ('phone','dingtalk')`, s.member.ID).Scan(&sessions); err != nil || sessions != 2 {
		t.Fatal("Grants did not use separate sign-ins", sessions, err)
	}
	inventory := s.call(s.browser, "GET", "/login", nil, nil)
	if !strings.Contains(inventory.body, "199****0001") || !strings.Contains(inventory.body, "DingTalk verified") || strings.Contains(inventory.body, "Feishu verified") {
		t.Fatal("Incorrect browser inventory")
	}
	saml := s.chooseSignIn(samlPage(t, s.fixture, s.sp), "Phone verified by SMS")
	if verifySAMLResponse(t, s.fixture, s.sp, s.completeSAML(saml)).Assertion == nil {
		t.Fatal("SAML choice lost")
	}
	pending, _ := s.loginPage(exampleClientID, "openid")
	stale, _ := s.loginPage(exampleClientID, "openid")
	selected := s.chooseSignIn(pending, "DingTalk verified")
	s.invalidate("binding", "dingtalk")
	s.status(s.submit(stale.body, "choose-sign-in", s.signInChoice(stale, "DingTalk verified")), 403)
	s.status(s.submit(selected.body, "continue", url.Values{"member": {s.member.ID}, "consent": {"yes"}}), 400)
}

func TestBrowserSharedMemberChoices(t *testing.T) {
	f := newFixture(t)
	f.tokens()
	f.shareExampleApplication(true)
	start := func() (reply, string) {
		r, v := f.authorization(exampleClientID, "openid", nil)
		f.status(r, 302)
		page := f.call(f.browser, "GET", r.header.Get("Location"), nil, nil)
		f.status(page, 200)
		return page, v
	}
	first, v1 := start()
	second, v2 := start()
	if strings.Count(first.body, "Phone verified by SMS") != 2 {
		t.Fatal("Expected one phone choice per eligible organization")
	}
	choose := func(page reply, org string) reply {
		_, section, ok := strings.Cut(page.body, org+" — Example Member")
		if !ok {
			t.Fatal("Missing", org)
		}
		page.body = strings.Split(page.body, `<section class="sign-in">`)[0] + section
		return f.chooseSignIn(page, "Phone verified by SMS")
	}
	one := choose(first, "Example Team")
	two := choose(second, "Second Team")
	for _, tc := range []struct {
		page             reply
		member, verifier string
	}{{two, f.otherMember.ID, v2}, {one, f.member.ID, v1}} {
		result := f.exchange(exampleClientID, f.complete(tc.page, tc.member), tc.verifier)
		f.status(result, 200)
		info := f.userinfo(jsonObject(t, result)["access_token"].(string))
		f.status(info, 200)
		if jsonObject(t, info)["sub"] != tc.member {
			t.Fatal("Tab returned another Member")
		}
	}
}

func (s *samlIdentityFixture) signInOtherAdmin() func() any {
	t := s.t
	t.Helper()
	server := consoleProviderFixture(t, s.fixture, s.ding, s.feishu)
	m := s.otherMember
	op := identity.OperatorPrincipal()
	if err := s.store.SetAdministrator(t.Context(), op, m.OrganizationID, m.ID, true); err != nil {
		t.Fatal(err)
	}
	password, err := s.store.SetMemberPassword(t.Context(), op, m.OrganizationID, m.ID, "another-admin")
	if err != nil {
		t.Fatal(err)
	}
	start := s.call(s.browser, "GET", server.URL+"/auth/login", nil, nil)
	s.status(start, 303)
	next := s.call(s.browser, "GET", start.header.Get("Location"), nil, nil)
	s.status(next, 302)
	page := s.call(s.browser, "GET", next.header.Get("Location"), nil, nil)
	signed := s.submit(page.body, "password", url.Values{"username": {"another-admin@" + m.OrganizationID}, "password": {password}})
	s.status(signed, 303)
	callback := s.call(s.browser, "GET", signed.header.Get("Location"), nil, nil)
	s.status(callback, 302)
	s.status(s.call(s.browser, "GET", callback.header.Get("Location"), nil, nil), 303)
	return func() any { return consoleJSON(t, s.fixture, server, "GET", "/api/session", "", "", 200)["actor"] }
}

func TestBrowserSignInPreservesConsole(t *testing.T) {
	s := newSAMLIdentityFixture(t)
	actor := s.signInOtherAdmin()
	before := actor()
	page, v := s.loginPage(exampleClientID, "openid")
	if strings.Contains(page.body, "another-admin") || strings.Contains(page.body, "Second Team") {
		t.Fatal("Another organization's admin was disclosed")
	}
	ding := s.addDingTalk(page)
	s.status(s.exchange(exampleClientID, s.complete(ding, s.member.ID), v), 200)
	if !reflect.DeepEqual(before, actor()) {
		t.Fatal("Adding another Member switched the console")
	}
	inventory := s.call(s.browser, "GET", "/login", nil, nil)
	if !strings.Contains(inventory.body, "another-admin@") || !strings.Contains(inventory.body, "DingTalk verified") {
		t.Fatal("Existing administrator sign-in lost")
	}
}
