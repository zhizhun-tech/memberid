//go:build integration

package oidcprovider

import (
	"testing"

	"github.com/zhizhun-tech/memberid/internal/identity"
)

func TestManagementRevokeSignIns(t *testing.T) {
	m := newManagementTest(t)
	f := m.f
	ctx := t.Context()
	path := func(target identity.Member) string {
		return "/api/v1/organizations/" + target.OrganizationID + "/members/" + target.ID + "/sign-ins/revoke"
	}
	if err := f.store.SetAdministrator(ctx, identity.OperatorPrincipal(), f.member.OrganizationID, f.member.ID, true); err != nil {
		t.Fatal(err)
	}
	m.signIn(f, f.member.ID)
	adminAccess := m.access
	m.request("POST", path(f.otherMember), "{}", 403)
	m.request("POST", path(m.platform), "{}", 403)
	m.request("POST", path(f.member), `{"target":"other"}`, 400)
	page, verifier := f.loginPage(exampleClientID, "openid")
	code := f.complete(page, f.member.ID)
	m.request("POST", path(f.member), "{}", 200)
	m.request("GET", "/api/v1/me", "", 401)
	f.status(f.exchange(exampleClientID, code, verifier), 400)
	// A separate administrator on the shared phone retains authority.
	m.signIn(f, m.platform.ID)
	m.request("POST", path(f.otherMember), "{}", 200)
	for range 2 {
		receipt := m.request("POST", path(f.member), "{}", 200)
		if receipt["memberId"] != f.member.ID || receipt["organizationId"] != f.member.OrganizationID {
			t.Fatal("wrong revocation receipt")
		}
	}
	m.call("GET", "/api/v1/me", adminAccess, "", 401)
	events, err := f.store.ManagementEvents(ctx, f.member.OrganizationID, f.member.ID, 0)
	if err != nil || len(events) < 2 || events[0].Actor != m.platform.ID || events[0].Action != "member.signIns.revoke" || events[0].Snapshot.CallingClientID != m.clientID {
		t.Fatal("missing administrator audit", err)
	}
	m.request("POST", path(m.platform), "{}", 200)
	m.request("GET", "/api/v1/me", "", 401)
	eventSQL(t, f, "UPDATE phone_challenges SET created_at=created_at-interval '2 minutes' WHERE consumed_at IS NOT NULL")
	m.signIn(f, f.member.ID)
	m.request("GET", "/api/v1/me", "", 200)
}
