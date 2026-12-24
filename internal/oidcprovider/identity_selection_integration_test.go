//go:build integration

package oidcprovider

import (
	"net/url"
	"strings"
	"testing"
)

func TestDeclineBoundAuthorization(t *testing.T) {
	f := newFixture(t)
	page, _ := f.loginPage(exampleClientID, "openid")
	if !strings.Contains(page.body, "Cancel sign-in") {
		t.Fatal("no application cancellation")
	}
	requireAuthorizationError(t, f.submit(page.body, "decline", nil), "access_denied")
	f.status(f.submit(page.body, "send", url.Values{"phone": {"19900000001"}}), 400)
	page, _ = f.loginPage(exampleClientID, "openid")
	verified := f.verifyPhone(page)
	if !strings.Contains(verified.body, "Decline access") || !strings.Contains(verified.body, "Approve and continue") {
		t.Fatal("missing approval decision")
	}
	next, _ := f.loginPage(exampleClientID, "openid")
	for _, review := range []reply{verified, next} {
		requireAuthorizationError(t, f.submit(review.body, "decline", nil), "access_denied")
		f.status(f.submit(review.body, "continue", url.Values{"member": {f.member.ID}, "consent": {"yes"}}), 400)
	}
	again, proof := f.loginPage(exampleClientID, "openid")
	if !strings.Contains(again.body, `name="consent"`) || !strings.Contains(again.body, "Phone verified") {
		t.Fatal("decline granted consent or signed out the Member")
	}
	f.status(f.exchange(exampleClientID, f.complete(again, f.member.ID), proof), 200)
}

func TestOIDCIdentityPreselectionKeepsConsentExplicit(t *testing.T) {
	t.Run("sole eligible Member", func(t *testing.T) {
		f := newFixture(t)
		page, verifier := f.loginPage(exampleClientID, "openid profile")
		selected := `<option value="` + f.member.ID + `" selected>`
		if strings.Contains(page.body, selected) {
			t.Fatal("identity selected before verification")
		}

		page = f.verifyPhone(page)
		if !strings.Contains(page.body, selected) {
			t.Fatal("sole eligible identity is not selected after verification")
		}
		if !strings.Contains(page.body, `name="consent" type="checkbox" value="yes" required`) {
			t.Fatal("consent control must require explicit confirmation")
		}
		refused := f.submit(page.body, "continue", url.Values{"member": {f.member.ID}})
		f.status(refused, 200)
		if !strings.Contains(refused.body, "Approve the requested identity information before continuing.") {
			t.Fatal("preselected Member proceeded without consent")
		}

		code := f.complete(refused, f.member.ID)
		f.status(f.exchange(exampleClientID, code, verifier), 200)
	})

}
