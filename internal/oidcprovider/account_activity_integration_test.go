//go:build integration

package oidcprovider

import (
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/zhizhun-tech/memberid/internal/authevent"
	"github.com/zhizhun-tech/memberid/internal/identity"
)

func TestPasswordAttemptHistory(t *testing.T) {
	f := newFixture(t)
	ctx, op := t.Context(), identity.OperatorPrincipal()
	m := f.member
	password, err := f.store.SetMemberPassword(ctx, op, m.OrganizationID, m.ID, "casey")
	if err != nil {
		t.Fatal(err)
	}
	recorder := enableAuthenticationEvents(t, f)
	path := "/login/" + m.OrganizationID
	login := f.openDirectLogin(path)
	for _, name := range []string{"unknown", "CASEY"} {
		login = f.submitDirect(login, path, "password", url.Values{"username": {name}, "password": {"wrong"}})
		f.status(login, 200)
		if !strings.Contains(login.body, "password is incorrect") {
			t.Fatal("public rejection differed")
		}
	}
	f.status(f.submitDirect(login, path, "password", url.Values{"username": {"casey"}, "password": {password}}), 303)
	recorder.Close(time.Second)
	events := authenticationEvents(t, f)
	if len(events) != 3 || events[0].MemberID != "" || events[1].MemberID != m.ID || events[1].OrganizationID != m.OrganizationID || events[1].Actor.Kind != "" || events[1].SessionID != "" || events[1].Outcome != "rejected" {
		t.Fatal("incorrect password target or actor", events)
	}
	if err := f.store.SetAdministrator(ctx, op, m.OrganizationID, m.ID, true); err != nil {
		t.Fatal(err)
	}
	server := adminFixture(t, f)
	manager := *f
	manager.browser = browserClient()
	server.signIn(&manager, m.ID)
	server.request("PUT", appRoot+m.OrganizationID+"/members/"+m.ID+"/login-name", `{"expectedUsername":"casey","username":"renamed"}`, 200)
	other, err := f.store.CreateMember(ctx, op, m.OrganizationID, "New holder")
	if err != nil {
		t.Fatal(err)
	}
	replacement, err := f.store.SetMemberPassword(ctx, op, m.OrganizationID, other.ID, "casey")
	if err != nil {
		t.Fatal(err)
	}
	page := f.signIns()
	f.status(page, 200)
	if strings.Count(page.body, "Incorrect password") != 1 || strings.Count(page.body, "Sign-in verification") != 2 || !strings.Contains(page.body, "Succeeded") || strings.Contains(page.body, "invalidCredential") {
		t.Fatal("incorrect password history", page.body)
	}
	// History survives the sign-in itself. Reauthenticate with the new name.
	sessionID := hidden(t, page.body, "sessionId")
	f.status(f.revokeFromPage(page, sessionID, ""), 200)
	f.status(f.signIns(), 401)
	f.browser = browserClient()
	f.status(f.submitDirect(f.openDirectLogin(path), path, "password", url.Values{"username": {"renamed"}, "password": {password}}), 303)
	if !strings.Contains(f.signIns().body, "Incorrect password") {
		t.Fatal("ending the session erased history")
	}
	f.browser = browserClient()
	f.status(f.submitDirect(f.openDirectLogin(path), path, "password", url.Values{"username": {"casey"}, "password": {replacement}}), 303)
	page = f.call(f.browser, "GET", signInsPath+"?memberId="+other.ID, nil, nil)
	f.status(page, 200)
	if !strings.Contains(page.body, "No recent activity recorded.") {
		t.Fatal("name reuse transferred history")
	}
}

func TestRecentActivityIsolationAndPaging(t *testing.T) {
	f := newConfiguredFixture(t, true)
	f.shareExampleApplication(true)
	recorder := enableAuthenticationEvents(t, f)
	tokens := f.refreshTokens()
	session, grant := f.grantTarget(tokens["refresh_token"].(string))
	add := func(m identity.Member, kind, name string, at time.Time) {
		recorder.Offer(authevent.Event{Type: kind, OccurredAt: at, Outcome: "rejected", ReasonCode: "ineligible", OrganizationID: m.OrganizationID, MemberID: m.ID, SessionID: session, ClientID: exampleClientID, ClientName: name, Method: "sms", Purpose: "login"})
	}
	now := time.Now()
	add(f.otherMember, "oidc.grant.issue", "Private other app", now)
	f.service.configuration.AuthenticationEventRetentionDays = 1
	add(f.member, "oidc.grant.issue", "Expired app", now.Add(-48*time.Hour))
	add(f.member, "saml.assertion.issue", "", now)
	for range 20 {
		add(f.member, "oidc.grant.issue", "Denied app", now.Add(time.Minute))
	}
	recorder.Close(time.Second)
	page := f.signIns()
	f.status(page, 200)
	if strings.Count(page.body, "Denied app") != 20 || strings.Contains(page.body, "Private other app") || strings.Contains(page.body, "ineligible") {
		t.Fatal("wrong first page", page.body)
	}
	_, rest, ok := strings.Cut(page.body, "&amp;after=")
	if !ok {
		t.Fatal("missing next page")
	}
	cursor, _, _ := strings.Cut(rest, "#recent")
	get := func(m identity.Member, after string, status int) string {
		t.Helper()
		result := f.call(f.browser, "GET", signInsPath+"?memberId="+m.ID+"&after="+after, nil, nil)
		f.status(result, status)
		return result.body
	}
	get(f.member, cursor+"x", 400)
	get(f.otherMember, cursor, 401)
	tail := get(f.member, cursor, 200)
	if !strings.Contains(tail, "SAML assertion issuance") || !strings.Contains(tail, "OIDC grant issuance") || strings.Contains(tail, "Expired app") || strings.Contains(tail, "Private other app") || strings.Contains(tail, "Denied app") || strings.Contains(tail, "Older activity") {
		t.Fatal("wrong second page", tail)
	}
	f.status(f.userinfo(tokens["access_token"].(string)), 200)
	f.status(f.revokeFromPage(page, session, grant), 200)
	if !strings.Contains(get(f.member, cursor, 200), "OIDC grant issuance") {
		t.Fatal("grant revocation erased history")
	}
	f.switchPhoneMember("Second Team")
	get(f.otherMember, cursor, 400)
	get(f.member, cursor, 401)
	eventSQL(t, f, "ALTER TABLE authentication_events RENAME TO unavailable_events")
	unavailable := f.call(f.browser, "GET", signInsPath+"?memberId="+f.otherMember.ID, nil, nil)
	f.status(unavailable, 200)
	if !strings.Contains(unavailable.body, "Recent activity is temporarily unavailable") || !strings.Contains(unavailable.body, "Revoke all sign-ins") {
		t.Fatal("lost session controls or showed empty history")
	}
}
