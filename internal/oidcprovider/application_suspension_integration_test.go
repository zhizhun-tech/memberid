//go:build integration

package oidcprovider

import (
	"fmt"
	"testing"
	"time"

	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/identity"
)

// Exercise both administrator routes. A stale revision must still fail even
// when a repeated status would otherwise be a no-op.
func (a *accessFixture) setApplicationEnabled(ownerRoute, enabled bool) {
	a.t.Helper()
	before, err := a.store.OIDCClient(a.t.Context(), exampleClientID)
	if err != nil {
		a.t.Fatal(err)
	}
	method, path := "PATCH", "/api/v1/oidc-applications/"+exampleClientID
	if ownerRoute {
		method, path = "PUT", "/api/v1/organizations/"+a.member.OrganizationID+"/oidc-applications/"+exampleClientID+"/status"
	}
	body := fmt.Sprintf(`{"expectedRevision":%d,"enabled":%t}`, before.Revision, enabled)
	a.manage(method, path, body, 200)
	after, err := a.store.OIDCClient(a.t.Context(), exampleClientID)
	want := before.Revision
	if before.Enabled != enabled {
		want++
		a.manage(method, path, body, 409)
	}
	if err != nil || after.Revision != want || after.Enabled != enabled {
		a.t.Fatal("incorrect status or edit revision", err)
	}
}

func TestApplicationSuspension(t *testing.T) {
	a := newAccessFixture(t)
	org := a.member.OrganizationID
	r := a.register(org, "https://api.example.test/reports")
	a.decide(org, r.ID, bothAPIScopes, 200)
	read := r.ResourceURI + "/read"
	initial := a.approveAPI(read)
	rt := initial["refresh_token"].(string)
	next := a.apiRefresh(rt, "", "", 200)["refresh_token"].(string)
	key := a.verifierFor(r, org)
	check := func(active bool) {
		t.Helper()
		if got := a.introspect(key, initial["access_token"].(string), 200, false)["active"]; got != active {
			t.Fatalf("online access %v, want %v", got, active)
		}
	}
	check(true)
	code, proof := a.apiCode(a.member, read)
	deadlines := func() [3]time.Time {
		t.Helper()
		var d [3]time.Time
		if err := a.store.Database().QueryRow(t.Context(), `SELECT g.expires_at,x.expires_at,y.expires_at
   FROM oidc_grants g JOIN oidc_refresh_tokens x ON x.grant_id=g.id JOIN oidc_refresh_tokens y ON y.grant_id=g.id
   WHERE x.secret_hash=$1 AND y.secret_hash=$2 AND g.revoked_at IS NULL`, config.SecretHash(rt), config.SecretHash(next)).Scan(&d[0], &d[1], &d[2]); err != nil {
			t.Fatal(err)
		}
		return d
	}
	original := deadlines()
	a.setApplicationEnabled(true, false)
	a.setApplicationEnabled(false, false)
	check(false)
	a.status(a.exchange(exampleClientID, code, proof), 401)
	attempt, _ := a.scopeLogin(org, "offline_access "+read, "none")
	if attempt.status != 400 {
		t.Fatalf("disabled authorization returned %d", attempt.status)
	}
	for _, secret := range []string{rt, next} {
		a.apiRefresh(secret, read, "", 401)
	}
	a.setApplicationEnabled(false, true)
	a.setApplicationEnabled(true, true)
	if deadlines() != original {
		t.Fatal("suspension or rejected exchange changed a deadline")
	}
	var transitions, events int
	if err := a.store.Database().QueryRow(t.Context(), `SELECT count(*),count(*) FILTER(WHERE changes->'enabled'<>previous->'enabled'
  AND (changes-'enabled'-'revision'-'clientId'-'displayName')='{}'::jsonb)
  FROM management_events WHERE action='oidc.application.status.update' AND changes->>'clientId'=$1`, exampleClientID).Scan(&events, &transitions); err != nil || transitions != 2 || events != 2 {
		t.Fatal("missing or duplicate audited transition", transitions, err)
	}
	check(true)
	for _, secret := range []string{rt, next} {
		a.assertAPIResponse(a.apiRefresh(secret, read, "", 200), r, read, "read")
		a.apiRefresh(secret, r.ResourceURI+"/write", "", 400)
	}
	a.status(a.exchange(exampleClientID, code, proof), 200)
	silent, _ := a.scopeLogin(org, "offline_access "+read, "none")
	consentedCode(t, silent)
	// A local block ends just this organization's grants, even after unblocking.
	other := a.otherMember.OrganizationID
	a.decide(other, r.ID, `[{"authority":"consumer","scopes":["read"]}]`, 200)
	code, proof = a.apiCode(a.otherMember, read)
	issued := a.exchange(exampleClientID, code, proof)
	a.status(issued, 200)
	unaffected := jsonObject(t, issued)["refresh_token"].(string)
	manager := identity.NewManagementService(a.store, nil, nil, 0)
	for _, policy := range []string{"block", "inherit"} {
		if err := manager.SetOIDCSignInPolicy(t.Context(), identity.OperatorPrincipal(), org, exampleClientID, policy); err != nil {
			t.Fatal(err)
		}
		a.invalidRefresh(exampleClientID, rt)
		a.status(a.refresh(exampleClientID, unaffected, ""), 200)
	}
}

func TestSuspendedApplicationApprovalWithdrawal(t *testing.T) {
	a := newAccessFixture(t)
	org := a.member.OrganizationID
	api := a.register(org, "https://api.example.test/reports")
	a.decide(org, api.ID, bothAPIScopes, 200)
	read, write := api.ResourceURI+"/read", api.ResourceURI+"/write"
	rt := a.approveAPI(read)["refresh_token"].(string)
	writer := a.approveAPI(read + " " + write)["refresh_token"].(string)
	a.setApplicationEnabled(false, false)
	path := appRoot + org + "/api-access/" + exampleClientID
	page := a.manage("GET", path, "", 200)
	if row := page["items"].([]any)[0].(map[string]any); row["applicationPaused"] != true || row["enabled"] != true {
		t.Fatal("permission list lost the application pause", row)
	}
	a.decide(org, api.ID, `[{"authority":"consumer","scopes":["read"]}]`, 200)
	a.decide(org, api.ID, bothAPIScopes, 200)
	a.decide(org, api.ID, `[{"authority":"consumer","scopes":["read"],"preauthorized":true,"offlineConsent":true}]`, 200)
	a.decide(org, api.ID, `[{"authority":"consumer","scopes":["read"]}]`, 200)
	a.apiRefresh(rt, read, "", 401)
	a.setApplicationEnabled(false, true)
	a.invalidRefresh(exampleClientID, writer)
	a.apiRefresh(rt, write, "", 400)
	renewed := a.apiRefresh(rt, "", "", 200)
	a.assertAPIResponse(renewed, api, read, "read")
	a.setApplicationEnabled(true, false)
	a.decide(org, api.ID, `[{"authority":"consumer","scopes":[]}]`, 200)
	a.setApplicationEnabled(true, true)
	a.invalidRefresh(exampleClientID, renewed["refresh_token"].(string))
}

func TestSuspendedPermissionSelections(t *testing.T) {
	a := newAccessFixture(t)
	org := a.member.OrganizationID
	api := a.register(org, "https://api.example.test/reports")
	a.decide(org, api.ID, bothAPIScopes, 200)
	group := a.manage("POST", appRoot+org+"/groups", `{"displayName":"Readers"}`, 200)["id"].(string)
	a.manage("PUT", appRoot+org+"/groups/"+group+"/members/"+a.member.ID, `{"revision":1}`, 200)
	path := appRoot + org + "/api-access/" + exampleClientID + "/" + api.ID
	a.setApplicationEnabled(false, false)
	api = a.enableAPI(api, false)
	view := a.manage("GET", path, "", 200)
	if view["applicationPaused"] != true || view["resourceEnabled"] != false {
		t.Fatal("missing pause state", view)
	}
	const selected = `[{"authority":"consumer","scopes":["read"],"selections":[{"scope":"read","mode":"selected",%s}]}]`
	member := func(id string) string {
		return fmt.Sprintf(selected, fmt.Sprintf(`"memberIds":[%q],"groupIds":[]`, id))
	}
	a.decide(org, api.ID, member(a.member.ID), 200)
	a.decide(org, api.ID, fmt.Sprintf(selected, `"memberIds":[],"groupIds":[]`), 200)
	a.decide(org, api.ID, member(a.otherMember.ID), 404)
	add := fmt.Sprintf(selected, fmt.Sprintf(`"memberIds":[],"groupIds":[%q]`, group))
	preview := func(want bool) {
		t.Helper()
		body := fmt.Sprintf(`{"expectedReview":%q,"decisions":%s}`, a.review(org, api.ID, 200), add)
		result := a.manage("POST", path+"/preview/"+a.member.ID, body, 200)
		if result["after"].([]any)[0].(map[string]any)["eligible"] != want {
			t.Fatal(result)
		}
	}
	preview(false)
	a.decide(org, api.ID, add, 200)
	a.setApplicationEnabled(false, true)
	preview(false)
	a.enableAPI(api, true)
	preview(true)
	a.approveAPI(api.ResourceURI + "/read")
}

func TestApplicationSuspensionInterveningChanges(t *testing.T) {
	a := newAccessFixture(t)
	org := a.member.OrganizationID
	api := a.register(org, "https://api.example.test/transactions")
	a.decide(org, api.ID, bothAPIScopes, 200)
	read, write := api.ResourceURI+"/read", api.ResourceURI+"/write"
	issue := func() string { return a.approveAPI(read + " " + write)["refresh_token"].(string) }
	earlier, revoked := issue(), issue()
	replacement := a.apiRefresh(earlier, "", "", 200)["refresh_token"].(string)
	revokedNext := a.apiRefresh(revoked, "", "", 200)["refresh_token"].(string)
	session, grant := a.grantTarget(revoked)
	a.setApplicationEnabled(false, false)
	a.status(a.revokeFromPage(a.signIns(), session, grant), 200)
	a.withdrawPersonal(api.ScopeToken("write"))
	// Move only the first credential past its deadline while paused.
	if _, err := a.store.Database().Exec(t.Context(), `UPDATE oidc_refresh_tokens SET created_at=now()-interval '91 days',
  expires_at=now()-interval '1 day' WHERE secret_hash=$1`, config.SecretHash(earlier)); err != nil {
		t.Fatal(err)
	}
	a.setApplicationEnabled(true, true)
	for _, rt := range []string{earlier, revoked, revokedNext} {
		a.invalidRefresh(exampleClientID, rt)
	}
	initialAccess := a.assertAPIResponse(a.apiRefresh(replacement, "", "", 200), api, read, "read")
	a.apiRefresh(replacement, write, "", 400)
	m := a.otherMember
	a.decide(m.OrganizationID, api.ID, `[{"authority":"consumer","scopes":["read"]}]`, 200)
	code, proof := a.apiCode(m, read)
	second := a.exchange(exampleClientID, code, proof)
	a.status(second, 200)
	a.setApplicationEnabled(true, false)
	for _, blocked := range []bool{true, false} {
		if _, err := a.store.SetManualBlock(t.Context(), identity.OperatorPrincipal(), m.OrganizationID, m.ID, blocked); err != nil {
			t.Fatal(err)
		}
	}
	a.setApplicationEnabled(true, true)
	a.invalidRefresh(exampleClientID, jsonObject(t, second)["refresh_token"].(string))
	a.assertAPIResponse(a.apiRefresh(replacement, "", "", 200), api, read, "read")

	// Explicit retirement during suspension is irreversible.
	a.setApplicationEnabled(true, false)
	reg, err := a.store.OIDCClient(t.Context(), exampleClientID)
	if err != nil {
		t.Fatal(err)
	}
	path := "/api/v1/organizations/" + org + "/oidc-applications/" + exampleClientID
	a.manage("PATCH", path, fmt.Sprintf(`{"expectedRevision":%d,"retire":true}`, reg.Revision), 200)
	a.manage("PUT", path+"/status", fmt.Sprintf(`{"expectedRevision":%d,"enabled":true}`, reg.Revision+1), 409)
	a.requireAPIGrantRevoked(initialAccess)
}

func TestApplicationSuspensionConcurrentRenewal(t *testing.T) {
	f := newConfiguredFixture(t, true)
	rt, independent, _ := f.officeAndPhoneGrants()
	manager := identity.NewManagementService(f.store, nil, nil, 0)
	set := func(enabled bool) {
		t.Helper()
		reg, err := f.store.OIDCClient(t.Context(), exampleClientID)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := manager.UpdateOIDCApplication(t.Context(), identity.OperatorPrincipal(), "", exampleClientID, identity.OIDCApplicationChange{ExpectedRevision: reg.Revision, Enabled: &enabled}, f.service.configuration.OIDCURLPolicy()); err != nil {
			t.Fatal(err)
		}
	}
	done := make(chan reply, 1)
	go func() { done <- f.refresh(exampleClientID, rt, "") }()
	set(false)
	raced := <-done
	secrets := []string{rt}
	if raced.status == 200 {
		secrets = append(secrets, jsonObject(t, raced)["refresh_token"].(string))
	} else {
		f.status(raced, 401)
	}
	for _, secret := range secrets {
		f.status(f.refresh(exampleClientID, secret, ""), 401)
	}
	f.status(f.refresh(attendanceClientID, independent, ""), 200)
	set(true)
	for _, secret := range secrets {
		f.status(f.refresh(exampleClientID, secret, ""), 200)
	}
}
