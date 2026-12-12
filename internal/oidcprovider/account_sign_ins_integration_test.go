//go:build integration

package oidcprovider

import (
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/zhizhun-tech/memberid/internal/config"
)

func (f *fixture) grantTarget(refresh string) (sessionID, grantID string) {
	f.t.Helper()
	err := f.store.Database().QueryRow(f.t.Context(), `SELECT g.session_id,g.id FROM oidc_grants g
		JOIN oidc_refresh_tokens t ON t.grant_id=g.id WHERE t.secret_hash=$1`, config.SecretHash(refresh)).Scan(&sessionID, &grantID)
	if err != nil {
		f.t.Fatal(err)
	}
	return sessionID, grantID
}

func (f *fixture) signIns() reply {
	f.t.Helper()
	return f.call(f.browser, "GET", signInsPath+"?memberId="+f.member.ID, nil, nil)
}

func (f *fixture) revokeFromPage(page reply, session, grant string) reply {
	f.t.Helper()
	form := url.Values{"memberId": {f.member.ID}, "csrf": {hidden(f.t, page.body, "csrf")}, "sessionId": {session}}
	if grant != "" {
		form.Set("grantId", grant)
	}
	return f.call(f.browser, "POST", signInsPath, form, map[string]string{"Origin": f.server.URL})
}

func TestAccountSignInRevocation(t *testing.T) {
	for _, mode := range []string{"expired-office", "single-app", "current-browser"} {
		t.Run(mode, func(t *testing.T) {
			f := newConfiguredFixture(t, true)
			expense, attendance, phone := f.officeAndPhoneGrants()
			officeID, expenseID := f.grantTarget(expense)
			_, attendanceID := f.grantTarget(attendance)
			phoneID, phoneGrant := f.grantTarget(phone)
			if mode == "expired-office" {
				if _, err := f.store.Database().Exec(t.Context(), "UPDATE authentication_sessions SET expires_at=now()-interval '1 hour' WHERE id=$1", officeID); err != nil {
					t.Fatal(err)
				}
			}
			page := f.signIns()
			f.status(page, 200)
			for _, label := range []string{"Current browser", exampleClientID, attendanceClientID, expenseID, attendanceID, phoneGrant} {
				if !strings.Contains(page.body, label) {
					t.Fatalf("missing sign-in detail %q", label)
				}
			}
			if strings.Count(page.body, "Current browser") != 1 || strings.Count(page.body, "<section>") != 2 ||
				strings.Contains(page.body, "Browser sign-in expired.") != (mode == "expired-office") {
				t.Fatal("incorrect session grouping, current browser or expiry state")
			}
			switch mode {
			case "expired-office":
				recorder := enableAuthenticationEvents(t, f)
				result := f.revokeFromPage(page, officeID, "")
				f.status(result, 200)
				if !strings.Contains(result.body, "Ended the selected sign-in") || !strings.Contains(result.body, "This browser is still signed in as Example Member in Example Team") {
					t.Fatal("missing sign-out scope or remaining browser identity")
				}
				recorder.Close(3 * time.Second)
				events := authenticationEvents(t, f)
				if len(events) != 3 {
					t.Fatalf("expected a session event and two grant events, got %d", len(events))
				}
				for _, event := range events {
					if event.Trigger != "memberRequest" || event.Actor.ID != f.member.ID || event.SessionID != officeID || event.Outcome != "succeeded" {
						t.Fatal("incorrect Member revocation evidence", event)
					}
				}
				f.invalidRefresh(exampleClientID, expense)
				f.invalidRefresh(attendanceClientID, attendance)
				f.status(f.refresh(exampleClientID, phone, ""), 200)
				f.status(f.signIns(), 200)
			case "single-app":
				f.status(f.revokeFromPage(page, officeID, expenseID), 200)
				f.invalidRefresh(exampleClientID, expense)
				f.status(f.refresh(attendanceClientID, attendance, ""), 200)
				f.status(f.refresh(exampleClientID, phone, ""), 200)
				after := f.signIns()
				f.status(after, 200)
				if strings.Contains(after.body, expenseID) || !strings.Contains(after.body, attendanceID) {
					t.Fatal("unrelated grants changed after revoking one app")
				}
			case "current-browser":
				result := f.revokeFromPage(page, phoneID, "")
				f.status(result, 200)
				if !strings.Contains(result.body, "This browser has signed out") || !strings.Contains(result.body, f.member.ID) {
					t.Fatal("missing identity on current-browser sign-out receipt")
				}
				f.status(f.signIns(), 401)
				f.invalidRefresh(exampleClientID, phone)
				f.status(f.refresh(exampleClientID, expense, ""), 200)
			}
		})
	}
}

func TestAccountSignInsSharedFactorOwnership(t *testing.T) {
	f := newConfiguredFixture(t, true)
	first := f.refreshTokens()
	initial := f.signIns()
	f.status(initial, 200)
	if strings.Contains(initial.body, f.otherMember.ID) || strings.Contains(initial.body, "Second Team") {
		t.Fatal("a shared phone binding alone disclosed another Member")
	}
	ownerID, ownGrant := f.grantTarget(first["refresh_token"].(string))
	page, verifier := f.loginPage(secondClientID, "openid offline_access")
	// Both organizations explicitly bind the same phone, and both clients
	// use the same SSO here. Only the selected Member's grants are visible.
	code := f.complete(page, f.otherMember.ID)
	response := f.exchange(secondClientID, code, verifier)
	f.status(response, 200)
	otherRefresh := jsonObject(t, response)["refresh_token"].(string)
	mixedID, otherGrant := f.grantTarget(otherRefresh)
	if mixedID != ownerID {
		t.Fatal("expected grants for two Members under one SSO session")
	}
	inventory := f.signIns()
	f.status(inventory, 200)
	if !strings.Contains(inventory.body, ownGrant) || strings.Contains(inventory.body, otherGrant) ||
		strings.Contains(inventory.body, secondClientID) || strings.Contains(inventory.body, "End this sign-in") {
		t.Fatal("mixed session exposed another Member or offered whole-session revocation")
	}
	wrong := f.call(f.browser, "GET", signInsPath+"?memberId="+f.otherMember.ID, nil, nil)
	f.status(wrong, 401)
	if strings.Contains(wrong.body, f.otherMember.OrganizationID) || strings.Contains(wrong.body, otherGrant) {
		t.Fatal("changing the Member ID disclosed another Member's organization or grant")
	}
	f.status(f.revokeFromPage(inventory, mixedID, otherGrant), 403)
	f.status(f.revokeFromPage(inventory, mixedID, ""), 403)
	form := url.Values{"memberId": {f.member.ID}, "sessionId": {mixedID}, "grantId": {ownGrant}, "csrf": {hidden(t, inventory.body, "csrf")}}
	f.status(f.call(f.browser, "POST", signInsPath, form, map[string]string{"Origin": "https://foreign.example.test"}), 403)
	result := f.revokeFromPage(inventory, mixedID, ownGrant)
	f.status(result, 200)
	for _, label := range []string{"Revoked the app grant", "Example Team", f.member.ID, "Other Members still signed in on this browser", "Second Team", f.otherMember.ID} {
		if !strings.Contains(result.body, label) {
			t.Fatalf("revocation receipt missing %q", label)
		}
	}
	if strings.Contains(result.body, otherGrant) || strings.Contains(result.body, secondClientID) {
		t.Fatal("receipt disclosed another Member's app grant")
	}
	f.status(f.refresh(secondClientID, otherRefresh, ""), 200)
}

func TestAccountSignInsFreshnessAndLegacyGrants(t *testing.T) {
	f := newConfiguredFixture(t, true)
	expense, attendance, _ := f.officeAndPhoneGrants()
	old, _ := f.grantTarget(expense)
	// An upgrade leaves the origin of pre-existing sessions unknown.
	if _, err := f.store.Database().Exec(t.Context(), "UPDATE authentication_sessions SET account_member_id=NULL WHERE id=$1", old); err != nil {
		t.Fatal(err)
	}
	page := f.signIns()
	f.status(page, 200)
	f.status(f.revokeFromPage(page, old, ""), 403)
	future := time.Now().Add(6 * time.Minute)
	f.service.now = func() time.Time { return future }
	f.status(f.revokeFromPage(page, old, ""), 401)
	again := f.signIns()
	f.status(again, 401)
	link := "/login/" + f.member.OrganizationID + "?reauth=1"
	if !strings.Contains(again.body, link) {
		t.Fatal("stale account page did not offer fresh organization sign-in")
	}
	login := f.call(f.browser, "GET", link, nil, nil)
	f.status(login, 200)
	if !strings.Contains(login.body, `name="password"`) || strings.Contains(login.body, `value="continue"`) {
		t.Fatal("fresh login offered continuation through the old session")
	}
	f.service.now = time.Now
	if _, err := f.store.Database().Exec(t.Context(), "UPDATE authentication_sessions SET expires_at=now()-interval '1 hour' WHERE id=$1", old); err != nil {
		t.Fatal(err)
	}
	f.status(f.revokeFromPage(page, old, ""), 200)
	f.invalidRefresh(exampleClientID, expense)
	f.invalidRefresh(attendanceClientID, attendance)
}
