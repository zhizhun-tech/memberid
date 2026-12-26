//go:build integration

package oidcprovider

import (
	"net/url"
	"strings"
	"testing"
	"time"
)

func (f *fixture) revokeAll(page reply) reply {
	f.t.Helper()
	return f.call(f.browser, "POST", signInsPath, url.Values{"memberId": {f.member.ID}, "csrf": {hidden(f.t, page.body, "csrf")}, "revokeAll": {"confirm"}}, map[string]string{"Origin": f.server.URL})
}

func TestRevokeAllSignIns(t *testing.T) {
	f := newConfiguredFixture(t, true)
	expense, attendance, phone := f.officeAndPhoneGrants()
	old, _ := f.grantTarget(expense)
	if _, err := f.store.Database().Exec(t.Context(), "UPDATE authentication_sessions SET expires_at=now()-interval '1 hour' WHERE id=$1", old); err != nil {
		t.Fatal(err)
	}
	page := f.signIns()
	f.status(page, 200)
	for _, label := range []string{"Confirm and revoke all sign-ins", "Cancel", "offline app access", f.member.ID, f.member.OrganizationID} {
		if !strings.Contains(page.body, label) {
			t.Fatal("missing confirmation detail", label)
		}
	}
	form := url.Values{"memberId": {f.member.ID}, "csrf": {hidden(t, page.body, "csrf")}, "revokeAll": {"confirm"}}
	send := func(origin string) reply {
		return f.call(f.browser, "POST", signInsPath, form, map[string]string{"Origin": origin})
	}
	f.status(send("https://foreign.example.test"), 403)
	form.Set("memberId", f.otherMember.ID)
	f.status(send(f.server.URL), 401)
	form.Set("memberId", f.member.ID)
	form.Set("revokeAll", "no")
	f.status(send(f.server.URL), 400)
	form.Set("revokeAll", "confirm")
	form.Set("csrf", "wrong")
	f.status(send(f.server.URL), 403)
	future := time.Now().Add(6 * time.Minute)
	f.service.now = func() time.Time { return future }
	f.status(f.revokeAll(page), 401)
	f.service.now = time.Now
	// Cancel returns to the inventory without mutating either device.
	if again := f.signIns(); strings.Count(again.body, "Revoke this app grant</button>") != 3 {
		t.Fatal("unexpected access changes before confirmation")
	}
	login, verifier := f.loginPage(exampleClientID, "openid offline_access")
	code := f.complete(login, f.member.ID)
	// This request has not selected or authenticated a Member yet.
	pending := *f
	pending.browser = browserClient()
	started, proof := pending.loginPage(exampleClientID, "openid")
	rotated := make(chan reply, 1)
	go func() { rotated <- f.refresh(exampleClientID, expense, "") }()
	receipt := f.revokeAll(page)
	f.status(receipt, 200)
	if !strings.Contains(receipt.body, "Revoked all sign-ins") || strings.Contains(receipt.body, "Other devices are unaffected") {
		t.Fatal("incorrect receipt")
	}
	if r := <-rotated; r.status == 200 {
		f.invalidRefresh(exampleClientID, jsonObject(t, r)["refresh_token"].(string))
	} else {
		f.status(r, 400)
	}
	f.invalidRefresh(exampleClientID, expense)
	f.invalidRefresh(attendanceClientID, attendance)
	f.invalidRefresh(exampleClientID, phone)
	f.status(f.exchange(exampleClientID, code, verifier), 400)
	f.status(f.revokeAll(page), 401)
	if stale := f.signIns(); stale.status != 401 || !strings.Contains(stale.body, "/login?reauth=1") {
		t.Fatal("revoked sign-in should offer fresh authentication")
	}
	events, err := f.store.ManagementEvents(t.Context(), f.member.OrganizationID, f.member.ID, 0)
	if err != nil || len(events) == 0 || events[0].Actor != f.member.ID || events[0].Action != "member.signIns.revoke" {
		t.Fatal("missing Member revocation audit", err)
	}
	late := pending.complete(pending.verifyPhone(started), f.member.ID)
	pending.status(pending.exchange(exampleClientID, late, proof), 400)
	eventSQL(t, f, "UPDATE phone_challenges SET created_at=created_at-interval '2 minutes' WHERE consumed_at IS NOT NULL")
	f.refreshTokens()
	// Only the two fresh authentications should still be visible.
	again := f.signIns()
	f.status(again, 200)
	if strings.Count(again.body, "Current browser") != 1 || strings.Count(again.body, `<section class="panel">`) != 2 || strings.Contains(again.body, old) {
		t.Fatal("wrong sign-in inventory after revocation")
	}
}

func TestRevokeAllSignInsSharedBrowser(t *testing.T) {
	f := newConfiguredFixture(t, true)
	f.registerLogout(exampleClientID, true)
	f.registerLogout(secondClientID, true)
	first := f.refreshTokens()
	session, _ := f.grantTarget(first["refresh_token"].(string))
	page, verifier := f.loginPage(secondClientID, "openid offline_access")
	response := f.exchange(secondClientID, f.complete(page, f.otherMember.ID), verifier)
	f.status(response, 200)
	other := jsonObject(t, response)
	if mixed, _ := f.grantTarget(other["refresh_token"].(string)); mixed != session {
		t.Fatal("expected shared sign-in")
	}
	// SMS verification uses wall time. Freeze the issuer only after sign-in
	// so the account freshness check cannot see a future authentication.
	now := time.Now().Truncate(time.Microsecond)
	f.service.now = func() time.Time { return now }
	inventory := f.signIns()
	f.status(inventory, 200)
	f.status(f.revokeAll(inventory), 200)
	f.status(f.userinfo(first["access_token"].(string)), 401)
	f.status(f.userinfo(other["access_token"].(string)), 200)
	f.status(f.refresh(secondClientID, other["refresh_token"].(string), ""), 200)
	var queued, untouched int
	err := f.store.Database().QueryRow(t.Context(), `SELECT count(*) FILTER(WHERE subject=$1 AND next_attempt_at IS NOT NULL),
 count(*) FILTER(WHERE subject=$2 AND logged_out_at IS NULL) FROM oidc_logout_sessions`, f.member.ID, f.otherMember.ID).Scan(&queued, &untouched)
	if err != nil || queued != 1 || untouched != 1 {
		t.Fatal("wrong logout recipients", queued, untouched, err)
	}
	// Age only the synthetic SMS cooldown. A fresh verification can
	// succeed at the same issuer clock reading as the cutoff.
	eventSQL(t, f, "UPDATE phone_challenges SET created_at=created_at-interval '2 minutes' WHERE consumed_at IS NOT NULL")
	f.refreshTokens()
}
