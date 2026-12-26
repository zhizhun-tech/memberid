//go:build integration

package oidcprovider

import (
	"net/url"
	"strings"
	"testing"
)

func (f *fixture) reviewAccountLogout(label string) reply {
	f.t.Helper()
	page := f.openDirectLogin("/login")
	form := url.Values{"signOutAll": {"all"}}
	if label != "" {
		for _, group := range strings.Split(page.body, `<section class="sign-in">`)[1:] {
			group, _, _ = strings.Cut(group, "</section>")
			if strings.Contains(group, label) {
				form = url.Values{"signOutAccount": {hidden(f.t, group, "signOutAccount")}}
				break
			}
		}
		if !form.Has("signOutAccount") {
			f.t.Fatal("no matching Member", label)
		}
	}
	result := f.submit(page.body, "choose-sign-in", form)
	f.status(result, 200)
	return result
}

func TestEndOneBrowserMember(t *testing.T) {
	f := newConfiguredFixture(t, true)
	f.registerLogout(exampleClientID, true)
	f.registerLogout(secondClientID, true)
	offline := f.refreshTokens()
	grant := func(client, member string) string {
		page, proof := f.loginPage(client, "openid")
		reply := f.exchange(client, f.complete(page, member), proof)
		f.status(reply, 200)
		return jsonObject(t, reply)["access_token"].(string)
	}
	other := grant(secondClientID, f.otherMember.ID)
	pending, proof := f.loginPage(exampleClientID, "openid")
	code := f.complete(pending, f.member.ID)
	f.switchPhoneMember("Second Team")
	f.switchPhoneMember("Example Team")
	review := f.reviewAccountLogout("Example Team")
	if !strings.Contains(review.body, "Offline access continues") || strings.Contains(review.body, "Second Team") || strings.Contains(review.body, secondClientID) {
		t.Fatal("incorrect scope in account review")
	}
	f.status(f.logoutConfirmation(review, "cancel"), 303)
	review = f.reviewAccountLogout("Example Team")
	late := grant(exampleClientID, f.member.ID)
	result := f.logoutConfirmation(review, "confirm")
	f.status(result, 302)
	if result.header.Get("Location") != "/login#signed-out" {
		t.Fatal("expected a refreshed account list with a sign-out notice")
	}
	repeated := f.logoutConfirmation(review, "confirm")
	f.status(repeated, 403)
	if !strings.Contains(repeated.body, "Review sign-out again") || !strings.Contains(repeated.body, "View accounts in this browser") {
		t.Fatal("a repeated action should offer a fresh review")
	}
	f.status(f.userinfo(late), 401)
	f.status(f.userinfo(other), 200)
	f.status(f.refresh(exampleClientID, offline["refresh_token"].(string), ""), 200)
	f.status(f.exchange(exampleClientID, code, proof), 400)
	page := f.openDirectLogin("/login")
	// Recent organizations can still include the signed-out Member's organization.
	_, accounts, found := strings.Cut(page.body, `id="account-list"`)
	accounts, _, closed := strings.Cut(accounts, "</form>")
	if !found || !closed || strings.Count(accounts, `<section class="sign-in">`) != 1 ||
		strings.Contains(accounts, f.member.ID) || !strings.Contains(accounts, f.otherMember.ID) {
		t.Fatal("expected only the other Member in the signed-in account list")
	}
	if _, active := f.service.activeMember(f.inventoryRequest(f.browser)); active || strings.Contains(accounts, " · Active") {
		t.Fatal("sign-out selected another Member")
	}
	login, _ := f.loginPage(exampleClientID, "openid")
	if strings.Contains(login.body, `value="continue"`) {
		t.Fatal("account silently signed back in")
	}
	var queued, untouched int
	if err := f.store.Database().QueryRow(t.Context(), `SELECT count(*) FILTER(WHERE subject=$1 AND next_attempt_at IS NOT NULL),count(*) FILTER(WHERE subject=$2 AND logged_out_at IS NULL) FROM oidc_logout_sessions`, f.member.ID, f.otherMember.ID).Scan(&queued, &untouched); err != nil || queued != 1 || untouched != 1 {
		t.Fatal("wrong back-channel recipients", err, queued, untouched)
	}
	f.switchPhoneMember("Second Team")
	f.status(f.call(f.browser, "GET", "/account?memberId="+f.otherMember.ID, nil, nil), 200)
}

func TestEndAllBrowserAccounts(t *testing.T) {
	s := newSAMLIdentityFixture(t)
	first := s.tokens()
	review := s.reviewAccountLogout("")
	page, proof := s.loginPage(exampleClientID, "openid")
	signed := s.addDingTalk(s.submit(page.body, "cancel", nil))
	response := s.exchange(exampleClientID, s.complete(signed, s.member.ID), proof)
	s.status(response, 200)
	second := jsonObject(t, response)
	s.status(s.logoutConfirmation(review, "confirm"), 403)
	s.status(s.userinfo(first["access_token"].(string)), 200)
	s.status(s.userinfo(second["access_token"].(string)), 200)
	s.status(s.logoutConfirmation(s.reviewAccountLogout("Second Team"), "confirm"), 302)
	s.status(s.call(s.browser, "GET", "/account?memberId="+s.member.ID, nil, nil), 200)
	list := s.openDirectLogin("/login")
	s.status(s.submit(list.body, "choose-sign-in", s.accountChoice(list, "Example Team", "DingTalk verified")), 303)
	all := s.reviewAccountLogout("")
	if !strings.Contains(all.body, "All accounts in this browser") || !strings.Contains(all.body, "Example Team") {
		t.Fatal("missing sign-out scope")
	}
	s.status(s.logoutConfirmation(all, "confirm"), 302)
	s.status(s.userinfo(first["access_token"].(string)), 401)
	s.status(s.userinfo(second["access_token"].(string)), 401)
	s.checkInventory(s.inventoryRequest(s.browser), 0)
}

func TestEndRepeatedBrowserMethod(t *testing.T) {
	f := newFixture(t)
	initial, _ := f.loginPage(exampleClientID, "openid")
	f.verifyPhone(initial)
	eventSQL(t, f, "UPDATE phone_challenges SET created_at=created_at-interval '2 minutes' WHERE consumed_at IS NOT NULL")
	another, _ := f.loginPage(exampleClientID, "openid")
	f.verifyPhone(f.submit(another.body, "cancel", nil))
	f.checkInventory(f.inventoryRequest(f.browser), 2)
	f.switchPhoneMember("Second Team")
	page := f.openDirectLogin("/login")
	review := f.reviewSignOut(page, "Phone verified by SMS")
	if !strings.Contains(review.body, "Sign out this method?") || !strings.Contains(review.body, "2 sign-ins") {
		t.Fatal("method review did not explain the scope of repeated verification")
	}
	f.status(f.logoutConfirmation(review, "confirm"), 302)
	f.checkInventory(f.inventoryRequest(f.browser), 0)
}
