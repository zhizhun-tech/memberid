//go:build integration

package oidcprovider

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/identity"
)

func TestOIDCMemberAdmission(t *testing.T) {
	f := newConfiguredFixture(t, true)
	ctx, op := t.Context(), identity.OperatorPrincipal()
	f.shareExampleApplication(true)
	f.updateClient(exampleClientID, func(c *config.Client) { c.Preauthorized = true })
	m := f.otherMember
	if err := f.store.SetAdministrator(ctx, op, m.OrganizationID, m.ID, true); err != nil {
		t.Fatal(err)
	}
	server := adminFixture(t, f)
	server.signIn(f, m.ID)
	base := "/api/v1/organizations/" + m.OrganizationID
	path := base + "/oidc-applications/" + exampleClientID + "/member-admission"
	call := func(method, route, body string, status int) map[string]any {
		t.Helper()
		return server.request(method, route, body, status)
	}
	call("GET", "/api/v1/organizations/"+f.member.OrganizationID+"/oidc-applications/"+exampleClientID+"/member-admission", "", 403)
	call("GET", base+"/oidc-applications/"+registrationClientID+"/member-admission", "", 404)
	before := call("GET", path, "", 200)
	if before["mode"] != "all" || before["revision"] != float64(1) {
		t.Fatal(before)
	}
	change := func(rev int, mode string, members, groups []string, status int) map[string]any {
		t.Helper()
		data, err := json.Marshal(identity.AdmissionChange{Mode: mode, Revision: int64(rev), ActivationID: before["activationId"].(string), MemberIDs: members, GroupIDs: groups})
		if err != nil {
			t.Fatal(err)
		}
		return call("PUT", path, string(data), status)
	}
	none := []string{}
	change(1, "selected", []string{f.member.ID}, none, 404)
	change(1, "selected", []string{m.ID, m.ID}, none, 400)
	change(1, "all", []string{m.ID}, none, 400)
	change(1, "selected", nil, none, 400)
	call("GET", path+"/members/"+f.member.ID, "", 404)
	joiner, err := f.store.CreateMember(ctx, op, m.OrganizationID, "New joiner")
	if err != nil {
		t.Fatal(err)
	}
	if match := call("GET", path+"/members/"+joiner.ID, "", 200); match["mode"] != "all" {
		t.Fatal(match)
	}
	page := func(client string, member identity.Member) (reply, string) {
		t.Helper()
		start, pkce := f.authorization(client, "openid profile offline_access", url.Values{"memberid_organization": {member.OrganizationID}})
		f.status(start, 302)
		r := f.call(f.browser, "GET", start.header.Get("Location"), nil, nil)
		if r.status == 303 {
			r = f.call(f.browser, "GET", r.header.Get("Location"), nil, nil)
		}
		f.status(r, 200)
		return r, pkce
	}
	grant := func(client string, member identity.Member) (string, string) {
		t.Helper()
		r, pkce := page(client, member)
		if strings.Contains(r.body, `id="phone"`) {
			r = f.verifyPhone(r)
		}
		token := f.exchange(client, f.complete(r, member.ID), pkce)
		f.status(token, 200)
		tokens := jsonObject(t, token)
		claims := f.signedClaims(tokens["id_token"].(string))
		if claims["sub"] != member.ID || claims["groups"] != nil {
			t.Fatal("unexpected identity disclosure")
		}
		return tokens["access_token"].(string), tokens["refresh_token"].(string)
	}
	access, refresh := grant(exampleClientID, m)
	ownerAccess, ownerRefresh := grant(exampleClientID, f.member)
	otherAccess, otherRefresh := grant(secondClientID, m)

	makeGroup := func() string {
		id := call("POST", base+"/groups", `{"displayName":"On duty"}`, 200)["id"].(string)
		call("PUT", base+"/groups/"+id+"/members/"+m.ID, `{"revision":1}`, 200)
		return id
	}
	g1, g2 := makeGroup(), makeGroup()
	change(1, "selected", []string{m.ID}, []string{g1, g2}, 200)
	if match := call("GET", path+"/members/"+joiner.ID, "", 200); match["mode"] != "selected" || match["direct"] != false || len(match["groups"].([]any)) > 0 {
		t.Fatal(match)
	}
	change(1, "all", none, none, 409)
	match := call("GET", path+"/members/"+m.ID, "", 200)
	if match["direct"] != true || len(match["groups"].([]any)) != 2 {
		t.Fatal(match)
	}
	diagnosis := checkApplication(t, f, server, m.OrganizationID, m.ID, exampleClientID, "clear")
	if diagnosis.Owner || !diagnosis.Admission.Direct || len(diagnosis.Admission.Groups) != 2 {
		t.Fatal(diagnosis.Admission)
	}
	change(2, "selected", none, []string{g1, g2}, 200)
	call("DELETE", base+"/groups/"+g1+"/members/"+m.ID, `{"revision":2}`, 200)
	f.status(f.userinfo(access), 200)
	rotated := f.refresh(exampleClientID, refresh, "")
	f.status(rotated, 200)
	refresh = jsonObject(t, rotated)["refresh_token"].(string)

	// Losing the final path must invalidate both an unfinished interaction
	// and a code even if the Member is already eligible again at redemption.
	pendingAttempts := func() func() {
		t.Helper()
		pending, _ := page(exampleClientID, m)
		r, pkce := page(exampleClientID, m)
		code := f.complete(r, m.ID)
		return func() {
			t.Helper()
			f.status(f.exchange(exampleClientID, code, pkce), 400)
			retry := f.submit(pending.body, "continue", url.Values{"member": {m.ID}, "consent": {"yes"}})
			if retry.status != 200 || !strings.Contains(retry.body, "cannot currently sign in") {
				t.Fatal("pending request revived", retry.status)
			}
		}
	}
	assertInvalid := pendingAttempts()
	silent := func() reply {
		start, _ := f.authorization(exampleClientID, "openid", url.Values{"prompt": {"none"}, "memberid_organization": {m.OrganizationID}})
		f.status(start, 302)
		r := f.call(f.browser, "GET", start.header.Get("Location"), nil, nil)
		if r.status == 303 && strings.HasPrefix(r.header.Get("Location"), "/login/") {
			r = f.call(f.browser, "GET", r.header.Get("Location"), nil, nil)
		}
		return r
	}
	f.status(silent(), 303)
	call("DELETE", base+"/groups/"+g2+"/members/"+m.ID, `{"revision":2}`, 200)
	f.status(f.userinfo(access), 401)
	requireAuthorizationError(t, silent(), "interaction_required")
	denied, _ := page(exampleClientID, m)
	if !strings.Contains(denied.body, "Ask your administrator") || strings.Contains(denied.body, "On duty") {
		t.Fatal("expected a private, actionable denial")
	}
	call("PUT", base+"/groups/"+g2+"/members/"+m.ID, `{"revision":3}`, 200)
	f.invalidRefresh(exampleClientID, refresh)
	assertInvalid()
	f.status(silent(), 303)
	access, refresh = grant(exampleClientID, m)
	// Deletion requires an up-to-date impact preview and preserves unrelated selections.
	remove := func(id string, rev, count int) {
		t.Helper()
		group := base + "/groups/" + id
		preview := call("GET", group, "", 200)
		if apps := preview["applications"].([]any); len(apps) != 1 || apps[0].(map[string]any)["id"] != exampleClientID {
			t.Fatal(preview)
		}
		call("DELETE", group, fmt.Sprintf(`{"revision":%d,"memberCount":%d}`, rev, count), 409)
		call("DELETE", group, fmt.Sprintf(`{"revision":%d,"memberCount":%d,"applicationImpact":%q}`, rev, count, preview["applicationImpact"]), 200)
	}
	remove(g1, 3, 0)
	f.status(f.userinfo(access), 200)
	assertInvalid = pendingAttempts()
	remove(g2, 4, 1)
	f.status(f.userinfo(access), 401)
	policy := call("GET", path, "", 200)
	if policy["mode"] != "selected" || len(policy["groups"].([]any)) != 0 || policy["revision"] != float64(5) {
		t.Fatal(policy)
	}
	replacement := makeGroup()
	requireAuthorizationError(t, silent(), "interaction_required")
	change(3, "all", none, none, 409)
	change(5, "selected", []string{m.ID}, []string{replacement}, 200)
	f.invalidRefresh(exampleClientID, refresh)
	assertInvalid()
	access, refresh = grant(exampleClientID, m)
	remove(replacement, 2, 1)
	f.status(f.userinfo(access), 200)
	if direct := call("GET", path+"/members/"+m.ID, "", 200); direct["direct"] != true || len(direct["groups"].([]any)) != 0 {
		t.Fatal(direct)
	}
	assertInvalid = pendingAttempts()
	rotating := make(chan reply, 1)
	go func(token string) { rotating <- f.refresh(exampleClientID, token, "") }(refresh)
	change(7, "selected", none, none, 200)
	check := base + "/applications/" + exampleClientID + "/configuration-check"
	if got := call("GET", check, "", 200); got["admission"] != "empty" || got["blockers"].([]any)[0] != "emptyAdmission" {
		t.Fatal(got)
	}
	change(8, "all", none, none, 200)
	if got := call("GET", check, "", 200); got["admission"] != "all" || len(got["blockers"].([]any)) != 0 {
		t.Fatal(got)
	}
	switch result := <-rotating; result.status {
	case 200:
		f.invalidRefresh(exampleClientID, jsonObject(t, result)["refresh_token"].(string))
	case 400:
		if jsonObject(t, result)["error"] != "invalid_grant" {
			t.Fatal("unexpected refresh failure during admission change")
		}
	default:
		t.Fatal("concurrent admission change and refresh", result.status)
	}
	assertInvalid()
	f.invalidRefresh(exampleClientID, refresh)
	f.status(f.userinfo(access), 401)
	f.status(f.userinfo(ownerAccess), 200)
	f.status(f.userinfo(otherAccess), 200)
	f.status(f.refresh(exampleClientID, ownerRefresh, ""), 200)
	f.status(f.refresh(secondClientID, otherRefresh, ""), 200)
	var count int
	if err := f.store.Database().QueryRow(ctx, `SELECT count(*) FROM management_events WHERE organization_id=$1 AND actor=$2 AND action LIKE 'oidc.application.admission.%' AND changes->>'clientId'=$3`, m.OrganizationID, m.ID, exampleClientID).Scan(&count); err != nil || count != 8 {
		t.Fatal("unexpected admission history", count, err)
	}
}
