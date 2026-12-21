//go:build integration

package oidcprovider

import (
	"net/url"
	"reflect"
	"strings"
	"testing"
)

func (f *fixture) reviewSignOut(page reply, method string) reply {
	f.t.Helper()
	for _, row := range strings.Split(page.body, `<div class="sign-in-row">`)[1:] {
		row, _, _ = strings.Cut(row, "</div>")
		if strings.Contains(row, method) {
			result := f.submit(page.body, "choose-sign-in", url.Values{"signOut": {hidden(f.t, row, "signOut")}})
			f.status(result, 200)
			if !strings.Contains(result.body, method) || !strings.Contains(result.body, "This browser") {
				f.t.Fatal("Missing sign-in identity")
			}
			return result
		}
	}
	f.t.Fatal("Missing sign-out option for", method)
	return reply{}
}

func TestBrowserSignOutOneMethod(t *testing.T) {
	s := newSAMLIdentityFixture(t)
	// Another device uses the same upstream account.
	page, verifier := s.loginPage(exampleClientID, "openid")
	remote := s.exchange(exampleClientID, s.complete(s.addDingTalk(page), s.member.ID), verifier)
	s.status(remote, 200)
	remoteBrowser := s.browser
	s.browser = browserClient()
	actor := s.signInOtherAdmin()
	before := actor()
	phone := s.refreshTokens()
	page, verifier = s.loginPage(exampleClientID, "openid offline_access")
	add := s.submit(page.body, "cancel", nil)
	s.status(add, 200)
	signed := s.addDingTalk(add)
	local := s.exchange(exampleClientID, s.complete(signed, s.member.ID), verifier)
	s.status(local, 200)
	ding := jsonObject(t, local)
	tab, _ := s.loginPage(exampleClientID, "openid")
	choice := s.signInChoice(tab, "DingTalk verified")
	other, _ := s.loginPage(exampleClientID, "openid")
	pending := s.chooseSignIn(other, "DingTalk verified")
	saml := s.chooseSignIn(samlPage(t, s.fixture, s.sp), "DingTalk verified")
	review := s.reviewSignOut(tab, "DingTalk verified")
	for _, label := range []string{"Example Team — Example Member", "Also verified here: Phone verified by SMS", exampleClientID, "Offline access continues", "Offline validation", "Apps may keep", "upstream provider"} {
		if !strings.Contains(review.body, label) {
			t.Fatal("Missing effect", label)
		}
	}
	if strings.Contains(review.body, "Second Team") || strings.Contains(review.body, "another-admin") || strings.Contains(review.body, "example-union") {
		t.Fatal("Unrelated identity disclosed")
	}
	form := url.Values{"request": {hidden(t, review.body, "request")}, "action": {"confirm"}}
	s.status(s.call(remoteBrowser, "POST", "/logout/confirm", form, map[string]string{"Origin": s.server.URL}), 403)
	s.status(s.logoutConfirmation(review, "cancel"), 303)
	s.status(s.userinfo(ding["access_token"].(string)), 200)
	ended := s.logoutConfirmation(review, "confirm")
	s.status(ended, 302)
	result := s.call(s.browser, "GET", ended.header.Get("Location"), nil, nil)
	s.status(result, 200)
	if !strings.Contains(result.body, "Phone verified by SMS") || !strings.Contains(result.body, s.member.ID) || strings.Contains(result.body, "DingTalk verified") {
		t.Fatal("Chooser did not retain the eligible phone")
	}
	s.status(s.logoutConfirmation(review, "confirm"), 403)
	s.status(s.submit(tab.body, "choose-sign-in", choice), 403)
	s.status(s.submit(pending.body, "continue", url.Values{"member": {s.member.ID}, "consent": {"yes"}}), 400)
	if response := s.completeSAML(saml); strings.Contains(response.body, `name="SAMLResponse"`) {
		t.Fatal("Stale SAML authorization completed")
	}
	s.status(s.userinfo(ding["access_token"].(string)), 200)
	s.status(s.refresh(exampleClientID, ding["refresh_token"].(string), ""), 200)
	s.status(s.userinfo(jsonObject(t, remote)["access_token"].(string)), 200)
	s.status(s.userinfo(phone["access_token"].(string)), 200)
	s.status(s.refresh(exampleClientID, phone["refresh_token"].(string), ""), 200)
	if !reflect.DeepEqual(before, actor()) {
		t.Fatal("Administrator session changed")
	}

	inventory := s.call(s.browser, "GET", "/login", nil, nil)
	if strings.Contains(inventory.body, "DingTalk verified") || !strings.Contains(inventory.body, "another-admin@") {
		t.Fatal("Wrong browser session removed")
	}
	review = s.reviewSignOut(inventory, "Phone verified by SMS")
	if !strings.Contains(review.body, "Second Team") || !strings.Contains(review.body, "No other verified sign-in") {
		t.Fatal("Full review did not identify affected Members")
	}
	s.status(s.logoutConfirmation(review, "confirm"), 302)
	page, _ = s.loginPage(exampleClientID, "openid")
	if strings.Contains(page.body, s.member.ID) || strings.Contains(page.body, "Phone verified by SMS") || !reflect.DeepEqual(before, actor()) {
		t.Fatal("Last method was retained or administrator changed")
	}
	// The underlying account remains explicitly bound.
	signed = s.addDingTalk(page)
	if !strings.Contains(signed.body, s.member.ID) {
		t.Fatal("Signing out broke the original binding")
	}
}

func TestBrowserLogoutGrantOrganizationScope(t *testing.T) {
	s := newSAMLIdentityFixture(t)
	s.refreshTokens()
	page, verifier := s.loginPage(secondClientID, "openid")
	s.status(s.exchange(secondClientID, s.complete(page, s.otherMember.ID), verifier), 200)
	page, verifier = s.loginPage(registrationClientID, "openid phone registration_identity")
	s.status(s.exchange(registrationClientID, s.complete(page, ""), verifier), 200)

	// A second sign-in opens the chooser for the first organization.
	page, _ = s.loginPage(exampleClientID, "openid")
	s.addDingTalk(s.submit(page.body, "cancel", nil))
	page, _ = s.loginPage(exampleClientID, "openid")
	scoped := s.reviewSignOut(page, "Phone verified by SMS")
	if !strings.Contains(scoped.body, exampleClientID) || strings.Contains(scoped.body, secondClientID) || strings.Contains(scoped.body, registrationClientID) {
		t.Fatal("organization review included grants outside its scope or lost its own grant")
	}
	inventory := s.call(s.browser, "GET", "/login", nil, nil)
	all := s.reviewSignOut(inventory, "Phone verified by SMS")
	for _, label := range []string{exampleClientID, secondClientID, registrationClientID, "Example Team — Example Member", "Second Team — Example Member"} {
		if !strings.Contains(all.body, label) {
			t.Fatal("full sign-out review missing", label)
		}
	}
}

func TestBrowserLogoutDuringFreshConsent(t *testing.T) {
	f := newFixture(t)
	page, _ := f.loginPage(exampleClientID, "openid")
	pending := f.verifyPhone(page)
	inventory := f.call(f.browser, "GET", "/login", nil, nil)
	review := f.reviewSignOut(inventory, "Phone verified by SMS")
	f.status(f.logoutConfirmation(review, "confirm"), 302)
	f.status(f.submit(pending.body, "continue", url.Values{"member": {f.member.ID}, "consent": {"yes"}}), 400)
}

func TestBrowserLogoutHintTargetsEarlierSignIn(t *testing.T) {
	s := newSAMLIdentityFixture(t)
	phone := s.refreshTokens()
	page, v := s.loginPage(exampleClientID, "openid")
	add := s.submit(page.body, "cancel", nil)
	s.status(add, 200)
	result := s.exchange(exampleClientID, s.complete(s.addDingTalk(add), s.member.ID), v)
	s.status(result, 200)
	query := url.Values{"id_token_hint": {phone["id_token"].(string)}}
	s.status(s.call(s.browser, "GET", "/oauth/logout?"+query.Encode(), nil, nil), 302)
	s.status(s.userinfo(phone["access_token"].(string)), 200)
	s.status(s.userinfo(jsonObject(t, result)["access_token"].(string)), 200)
	page, _ = s.loginPage(exampleClientID, "openid")
	if !strings.Contains(page.body, "DingTalk verified") || strings.Contains(page.body, "Phone verified by SMS") {
		t.Fatal("Hint logged out the wrong sign-in")
	}
}
