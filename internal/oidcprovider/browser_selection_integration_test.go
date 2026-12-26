//go:build integration

package oidcprovider

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/identity"
)

func (f *fixture) accountChoice(page reply, label, method string) url.Values {
	f.t.Helper()
	for _, group := range strings.Split(page.body, `<section class="sign-in">`)[1:] {
		group, _, _ = strings.Cut(group, "</section>")
		if !strings.Contains(group, label) {
			continue
		}
		for _, row := range strings.Split(group, `<div class="sign-in-row">`)[1:] {
			row, _, _ = strings.Cut(row, "</div>")
			if strings.Contains(row, method) {
				return url.Values{"choice": {hidden(f.t, row, "choice")}}
			}
		}
	}
	f.t.Fatal("missing account method", label, method)
	return nil
}

func TestPersonalReauthenticationCannotAddAnotherPhone(t *testing.T) {
	f := newFixture(t)
	f.tokens()
	path := "/login/" + f.member.OrganizationID
	page := f.call(f.browser, "GET", path+"?reauth=1", nil, nil)
	sent := f.submitDirect(page, path, "send", url.Values{"phone": {"19900000002"}})
	f.status(sent, 200)
	wrong := f.submitDirect(sent, path, "verify", url.Values{"code": {f.sender.latest()}})
	f.status(wrong, 403)
	f.checkInventory(f.inventoryRequest(f.browser), 1)
	if active, ok := f.service.activeMember(f.inventoryRequest(f.browser)); !ok || active.ID != f.member.ID {
		t.Fatal("failed reauthentication replaced the active identity")
	}
}

func TestPersonalReauthenticationKeepsMember(t *testing.T) {
	f := newFixture(t)
	f.tokens()
	op := identity.OperatorPrincipal()
	// Equal names and an organization match still do not identify the same Member.
	other, err := f.store.CreateMember(t.Context(), op, f.member.OrganizationID, f.member.DisplayName)
	if err != nil {
		t.Fatal(err)
	}
	credentials := func(member identity.Member, username string) url.Values {
		t.Helper()
		password, err := f.store.SetMemberPassword(t.Context(), op, member.OrganizationID, member.ID, username)
		if err != nil {
			t.Fatal(err)
		}
		return url.Values{"username": {username}, "password": {password}}
	}
	wrong, right := credentials(other, "another"), credentials(f.member, "original")
	path := "/login/" + f.member.OrganizationID
	fresh := func() reply { return f.call(f.browser, "GET", path+"?reauth=1", nil, nil) }
	page := fresh()
	f.status(page, 200)
	if !strings.Contains(page.body, "Verify your account") || !strings.Contains(page.body, f.member.ID) ||
		strings.Contains(page.body, other.ID) || strings.Contains(page.body, "Switch account") {
		t.Fatal("expected the fixed personal identity")
	}
	failed := f.submitDirect(page, path, "password", wrong)
	f.status(failed, 200)
	if !strings.Contains(failed.body, "Use the password for the account shown above") {
		t.Fatal("verification accepted the wrong identity")
	}
	f.checkInventory(f.inventoryRequest(f.browser), 1)
	f.status(f.submitDirect(failed, path, "password", right), 303)
	f.checkSelection(f.member.ID)
	list := f.openDirectLogin("/login")
	if !strings.Contains(list.body, "Manage sign-in methods") || len(accountHeadings(list, f.member.DisplayName, "Example Team")) != 1 {
		t.Fatal("reverification lost or duplicated the current Member")
	}
	stale := fresh()
	f.switchPhoneMember("Second Team")
	f.status(f.submitDirect(stale, path, "password", right), 403)
	f.status(f.call(f.browser, "GET", "/account?memberId="+f.otherMember.ID, nil, nil), 200)
}

func (f *fixture) switchPhoneMember(label string) {
	f.t.Helper()
	page := f.openDirectLogin("/login")
	f.status(f.submit(page.body, "choose-sign-in", f.accountChoice(page, label, "Phone verified by SMS")), 303)
}

func (f *fixture) copySignInCookies() *http.Client {
	f.t.Helper()
	r := f.inventoryRequest(f.browser)
	copied := browserClient()
	for _, c := range r.Cookies() {
		if c.Name == f.service.cookieName("session") || strings.HasPrefix(c.Name, f.service.cookieName("signin_set_")) {
			copied.Jar.SetCookies(r.URL, []*http.Cookie{c})
		}
	}
	f.checkInventory(f.inventoryRequest(copied), 1)
	return copied
}

func (f *fixture) checkSelection(member string) {
	f.t.Helper()
	r := f.inventoryRequest(f.browser)
	c, err := r.Cookie(f.service.cookieName("session"))
	if err != nil || !strings.HasPrefix(c.Value, "selected.") || f.service.selection(r).memberID != member {
		f.t.Fatal("missing encrypted selection for the active Member")
	}
	copy := browserClient()
	copy.Jar.SetCookies(r.URL, []*http.Cookie{c})
	f.status(f.call(copy, "GET", "/account?memberId="+member, nil, nil), 401)
}

func legacyDefault(t *testing.T) *fixture {
	t.Helper()
	f := newFixture(t)
	f.tokens()
	r := f.inventoryRequest(f.browser)
	session := f.checkInventory(r, 1)[0]
	secret := config.RandomSecret()
	if _, err := f.store.Database().Exec(t.Context(), "UPDATE authentication_sessions SET secret_hash=$1 WHERE id=$2", config.SecretHash(secret), identity.ParseRuntimeUUID(session.id)); err != nil {
		t.Fatal(err)
	}
	f.browser = browserClient()
	f.browser.Jar.SetCookies(r.URL, []*http.Cookie{{Name: f.service.cookieName("session"), Value: secret}})
	return f
}

func TestLegacyDefaultSilentRenewal(t *testing.T) {
	f := legacyDefault(t)
	consentedCode(t, f.silentSignIn("openid", nil))
	f.checkSelection(f.member.ID)
	f.checkInventory(f.inventoryRequest(f.browser), 1)
}

func TestSwitchFromLegacyDefaultOnly(t *testing.T) {
	f := legacyDefault(t)
	f.status(f.call(f.browser, "GET", "/account?memberId="+f.member.ID, nil, nil), 200)
	f.openDirectLogin("/login")
	f.checkSelection(f.member.ID)
	f.switchPhoneMember("Second Team")
	f.status(f.call(f.browser, "GET", "/account?memberId="+f.otherMember.ID, nil, nil), 200)
	current := f.inventoryRequest(f.browser)
	if len(f.service.browserProof(current).inventories) != 1 {
		t.Fatal("switch lost the legacy credential")
	}
	f.checkSelection(f.otherMember.ID)
}

func TestActiveBrowserMember(t *testing.T) {
	f := newFixture(t)
	f.tokens()
	f.checkSelection(f.member.ID)
	home := func(member string, want int) {
		t.Helper()
		f.status(f.call(f.browser, "GET", "/account?memberId="+member, nil, nil), want)
	}
	home(f.member.ID, 200)
	home(f.otherMember.ID, 403)
	pending, verifier := f.loginPage(exampleClientID, "openid")
	page := f.openDirectLogin("/login")
	if strings.Count(page.body, " · Active") != 1 || strings.Count(page.body, "Phone verified by SMS") != 2 {
		t.Fatal("expected two independent Members and exactly one selection")
	}
	choice := f.accountChoice(page, "Second Team", "Phone verified by SMS")
	f.status(f.submit(page.body, "choose-sign-in", url.Values{"choice": {"stale"}}), 403)
	home(f.member.ID, 200)
	f.status(f.submit(page.body, "choose-sign-in", choice), 303)
	home(f.otherMember.ID, 200)
	home(f.member.ID, 403)
	response := f.exchange(exampleClientID, f.complete(pending, f.member.ID), verifier)
	f.status(response, 200)
	info := f.userinfo(jsonObject(t, response)["access_token"].(string))
	f.status(info, 200)
	if jsonObject(t, info)["sub"] != f.member.ID {
		t.Fatal("switch changed the pending application's subject")
	}
	home(f.otherMember.ID, 200)
	again := f.openDirectLogin("/login")
	f.status(f.submit(again.body, "choose-sign-in", f.accountChoice(again, "Example Team", "Phone verified by SMS")), 303)
	home(f.member.ID, 200)
}

func accountHeadings(page reply, name, organization string) []string {
	var matches []string
	for _, section := range strings.Split(page.body, "<h2 ")[1:] {
		heading, _, _ := strings.Cut(section, "</h2>")
		if strings.Contains(heading, name) && strings.Contains(heading, organization) {
			matches = append(matches, heading)
		}
	}
	return matches
}

func TestPersonalAccountsWithMatchingNames(t *testing.T) {
	f := newFixture(t)
	f.tokens()
	op := identity.OperatorPrincipal()
	other, err := f.store.CreateMember(t.Context(), op, f.member.OrganizationID, f.member.DisplayName)
	if err != nil {
		t.Fatal(err)
	}
	password, err := f.store.SetMemberPassword(t.Context(), op, other.OrganizationID, other.ID, "another")
	if err != nil {
		t.Fatal(err)
	}
	page := f.openDirectLogin("/login")
	f.status(f.submit(page.body, "password", url.Values{"username": {"another@" + other.OrganizationID}, "password": {password}}), 303)
	list := f.openDirectLogin("/login")
	headings := accountHeadings(list, f.member.DisplayName, "Example Team")
	if len(headings) != 2 || !strings.Contains(headings[0], f.member.ID) || !strings.Contains(headings[1], other.ID) {
		t.Fatal("matching names need distinct visible Member IDs before switching")
	}
	f.status(f.submit(list.body, "choose-sign-in", f.accountChoice(list, other.ID, "Password verified")), 303)
	f.status(f.call(f.browser, "GET", "/account?memberId="+other.ID, nil, nil), 200)
}

func TestAddingAnotherPersonalAccountKeepsSelection(t *testing.T) {
	f := newFixture(t)
	f.tokens()
	password, err := f.store.SetMemberPassword(t.Context(), identity.OperatorPrincipal(), f.otherMember.OrganizationID, f.otherMember.ID, "separate")
	if err != nil {
		t.Fatal(err)
	}
	page := f.openDirectLogin("/login")
	added := f.submit(page.body, "password", url.Values{"username": {"separate@" + f.otherMember.OrganizationID}, "password": {password}})
	f.status(added, 303)
	if added.header.Get("Location") != "/login" {
		t.Fatal("adding an account opened the wrong Member")
	}
	f.status(f.call(f.browser, "GET", "/account?memberId="+f.member.ID, nil, nil), 200)
	f.status(f.call(f.browser, "GET", "/account?memberId="+f.otherMember.ID, nil, nil), 403)
	list := f.openDirectLogin("/login")
	f.status(f.submit(list.body, "choose-sign-in", f.accountChoice(list, "Second Team", "Password verified")), 303)
	f.status(f.call(f.browser, "GET", "/account?memberId="+f.otherMember.ID, nil, nil), 200)
	current := f.inventoryRequest(f.browser)
	actor, err := f.service.accountSession(current, f.store.Database(), false)
	if err != nil {
		t.Fatal(err)
	}
	signIns := f.call(f.browser, "GET", signInsPath+"?memberId="+f.otherMember.ID, nil, nil)
	f.status(signIns, 200)
	form := url.Values{"memberId": {f.otherMember.ID}, "csrf": {hidden(t, signIns.body, "csrf")}, "sessionId": {actor.id}}
	ended := f.call(f.browser, "POST", signInsPath, form, map[string]string{"Origin": f.server.URL})
	f.status(ended, 200)
	for _, c := range (&http.Response{Header: ended.header}).Cookies() {
		if strings.HasPrefix(c.Name, f.service.cookieName("signin_")) {
			t.Fatal("ending a switched sign-in cleared an unrelated cookie")
		}
	}
	if f.service.cookieValue(f.inventoryRequest(f.browser), "session") != "" {
		t.Fatal("ended selection still present")
	}
	f.checkInventory(current, 1)
	f.switchPhoneMember("Example Team")
	f.status(f.call(f.browser, "GET", "/account?memberId="+f.member.ID, nil, nil), 200)
}

func TestPersonalSelectionRequiresItsOwnLiveEvidence(t *testing.T) {
	s := newSAMLIdentityFixture(t)
	s.authenticate("phone")
	page, _ := s.loginPage(exampleClientID, "openid")
	s.addDingTalk(s.submit(page.body, "cancel", nil))
	active := func() string {
		t.Helper()
		actor, err := s.service.accountSession(s.inventoryRequest(s.browser), s.store.Database(), false)
		if err != nil {
			t.Fatal(err)
		}
		return actor.verified.Factor.Type
	}
	if active() != "phone" {
		t.Fatal("adding another method replaced the selection")
	}
	list := s.openDirectLogin("/login")
	if len(accountHeadings(list, s.member.DisplayName, "Example Team")) != 1 {
		t.Fatal("two methods duplicated the Member")
	}
	choice := s.accountChoice(list, "Example Team", "DingTalk verified")
	s.status(s.submit(list.body, "choose-sign-in", choice), 303)
	if active() != "dingtalk" {
		t.Fatal("switch failed")
	}
	if _, err := s.store.Database().Exec(t.Context(), `UPDATE authentication_sessions SET revoked_at=now() WHERE verification->'factor'->>'type'='dingtalk'`); err != nil {
		t.Fatal(err)
	}
	s.status(s.submit(list.body, "choose-sign-in", choice), 403)
	s.status(s.call(s.browser, "GET", "/account?memberId="+s.member.ID, nil, nil), 401)
	remaining := s.openDirectLogin("/login")
	if strings.Contains(remaining.body, " · Active") || !strings.Contains(remaining.body, "Phone verified by SMS") {
		t.Fatal("lost selection fell back to a different sign-in")
	}
}
