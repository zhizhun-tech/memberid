//go:build integration

package oidcprovider

import (
	"net/url"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/identity"
)

func TestConsoleMemberGroups(t *testing.T) {
	f := newConfiguredFixture(t, true)
	ctx, operator := t.Context(), identity.OperatorPrincipal()
	org, member := f.otherMember.OrganizationID, f.otherMember.ID
	if err := f.store.SetAdministrator(ctx, operator, org, member, true); err != nil {
		t.Fatal(err)
	}
	server := consoleFixture(t, f)
	consoleLogin(t, f, server, member)
	csrf := consoleJSON(t, f, server, "GET", "/api/session", "", "", 200)["csrf"].(string)
	path := "/api/organizations/" + org + "/groups"
	call := func(method, suffix, body string, want int) map[string]any {
		t.Helper()
		return consoleJSON(t, f, server, method, path+suffix, csrf, body, want)
	}
	consoleJSON(t, f, server, "GET", "/api/organizations/"+f.member.OrganizationID+"/groups", "", "", 403)
	const create = `{"displayName":"Support","description":"On call"}`
	consoleJSON(t, f, server, "POST", path, "", create, 403)
	for _, invalid := range []string{`{"displayName":" "}`, `{"displayName":"A","displayName":"B"}`, `{"displayName":"X","id":"supplied"}`, `{"displayName":"X","description":null}`} {
		call("POST", "", invalid, 400)
	}
	one := "/" + call("POST", "", create, 200)["id"].(string)
	two := "/" + call("POST", "", create, 200)["id"].(string)
	memberships := func(organization, id, suffix string, status int) []any {
		t.Helper()
		body := consoleJSON(t, f, server, "GET", "/api/organizations/"+organization+"/members/"+id+"/groups"+suffix, "", "", status)
		items, _ := body["items"].([]any)
		return items
	}
	memberships(org, f.member.ID, "", 404)
	memberships(f.member.OrganizationID, f.member.ID, "/candidates", 403)
	memberships(org, member, "?q=a&q=b", 400)
	if len(memberships(org, member, "", 200)) != 0 || len(memberships(org, member, "/candidates?q=SUPPORT", 200)) != 2 {
		t.Fatal("initial membership or candidate list")
	}
	if one == two || len(call("GET", "?q=SUPPORT", "", 200)["items"].([]any)) != 2 {
		t.Fatal("namesakes collapsed")
	}
	call("GET", "?after=invalid", "", 400)
	call("GET", "/00000000-0000-4000-8000-00000000000A", "", 400)
	call("PUT", one+"/members/"+f.member.ID, `{"revision":1}`, 404)
	if items := call("GET", one+"/candidates?q="+member, "", 200)["items"].([]any); len(items) != 1 || items[0].(map[string]any)["id"] != member {
		t.Fatal("missing candidate", items)
	}
	for _, group := range []string{one, two} {
		call("PUT", group+"/members/"+member, `{"revision":1}`, 200)
	}
	removal := `{"revision":2,"remove":["` + member + `"]}`
	consoleJSON(t, f, server, "POST", path+one+"/members/preview", "", removal, 403)
	consoleJSON(t, f, server, "POST", "/api/organizations/"+f.member.OrganizationID+"/groups"+one+"/members/preview", csrf, removal, 403)
	call("POST", one+"/members/preview?after=a", removal, 400)
	call("POST", one+"/members/preview", `{"revision":2,"remove":[]}`, 400)
	review := call("POST", one+"/members/preview", removal, 200)["review"].(string)
	call("DELETE", two+"/members/"+member, `{"revision":2,"removalReview":"`+review+`"}`, 409)
	call("DELETE", one+"/members/"+member, `{"revision":2,"removalReview":"`+review+`"}`, 200)
	for suffix, expected := range map[string]string{"": two, "/candidates": one} {
		items := memberships(org, member, suffix, 200)
		if len(items) != 1 || "/"+items[0].(map[string]any)["id"].(string) != expected {
			t.Fatal("wrong groups for Member", items)
		}
	}
	call("PUT", one+"/members/"+member, `{"revision":2}`, 409)
	batch := `{"revision":3,"add":["` + member + `","` + member + `"]}`
	consoleJSON(t, f, server, "PATCH", path+one+"/members", "", batch, 403)
	call("PATCH", one+"/members", `{"revision":3,"add":[]}`, 400)
	call("PATCH", one+"/members", `{"revision":3,"add":["`+member+`","`+f.member.ID+`"]}`, 404)
	if added := call("PATCH", one+"/members", batch, 200)["added"].([]any); len(added) != 1 || added[0] != member {
		t.Fatal(added)
	}
	call("PATCH", one+"/members", batch, 409)
	if members := call("GET", one+"/members?q="+member, "", 200)["items"].([]any); len(members) != 1 || members[0].(map[string]any)["id"] != member {
		t.Fatal(members)
	}
	call("PATCH", one+"/members", `{"revision":4,"remove":["`+member+`"]}`, 200)
	if items := call("GET", two+"/candidates?q="+member, "", 200)["items"].([]any); len(items) != 0 {
		t.Fatal("Member still offered for addition", items)
	}
	call("PUT", two, `{"displayName":"Renamed","revision":1}`, 409)
	call("PUT", two, `{"displayName":"Renamed","revision":2}`, 200)
	call("DELETE", two, `{"revision":3,"memberCount":0}`, 409)
	call("DELETE", two, `{"revision":2,"memberCount":1}`, 409)
	// Use a separate browser to sign in to the same Member with a second binding.
	password, err := f.store.SetMemberPassword(ctx, operator, org, member, "Example")
	if err != nil {
		t.Fatal(err)
	}
	consoleBrowser := f.browser
	f.browser = browserClient()
	page, verifier := f.loginPage(secondClientID, "openid")
	login := f.submit(page.body, "password", url.Values{"username": {"Example"}, "password": {password}})
	f.status(login, 303)
	login = f.call(f.browser, "GET", login.header.Get("Location"), nil, nil)
	f.status(login, 302)
	redirect, err := url.Parse(login.header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	tokens := f.exchange(secondClientID, redirect.Query().Get("code"), verifier)
	f.status(tokens, 200)
	claims := f.signedClaims(jsonObject(t, tokens)["id_token"].(string))
	if claims["sub"] != member || claims["groups"] != nil {
		t.Fatal("identity or claim changed")
	}
	f.browser = consoleBrowser
	if call("GET", one, "", 200)["memberCount"] != float64(0) {
		t.Fatal("removal failed")
	}
	g := call("GET", two, "", 200)
	roster := g["members"].(map[string]any)["items"].([]any)
	if g["displayName"] != "Renamed" || len(roster) != 1 || roster[0].(map[string]any)["id"] != member {
		t.Fatal("unexpected roster", g)
	}
	call("DELETE", two, `{"revision":3,"memberCount":1}`, 200)
	call("GET", two, "", 404)
	fresh := call("POST", "", `{"displayName":"Renamed"}`, 200)
	if "/"+fresh["id"].(string) == two || fresh["memberCount"] != float64(0) || fresh["revision"] != float64(1) {
		t.Fatal("recreated group inherited identity or members")
	}
	history := func(query string, n int) []any {
		t.Helper()
		items := consoleJSON(t, f, server, "GET", "/api/events?organizationId="+org+"&"+query, "", "", 200)["items"].([]any)
		if len(items) != n {
			t.Fatal(query, len(items), n)
		}
		return items
	}
	retired := "groupId=" + two[1:]
	timeline := history(retired, 4)
	for i, action := range []string{"group.delete", "group.update", "group.member.add", "group.create"} {
		row := timeline[i].(map[string]any)
		if row["action"] != action || row["groupId"] != two[1:] || row["actor"] != member {
			t.Fatal(row)
		}
	}
	if timeline[0].(map[string]any)["snapshot"].(map[string]any)["targetName"] != "Renamed" || timeline[3].(map[string]any)["snapshot"].(map[string]any)["targetName"] != "Support" {
		t.Fatal("group names were not preserved")
	}
	history(retired+"&memberId="+member, 1)
	history(retired+"&action=group.member.remove", 0)
	history("groupId="+one[1:]+"&action=group.member.add&memberId="+member, 2)
	history("groupId="+fresh["id"].(string), 1)
	for _, query := range []string{"groupId=bad", "action=unknown", retired + "&groupId=" + one[1:]} {
		consoleJSON(t, f, server, "GET", "/api/events?"+query, "", "", 400)
	}
	call("GET", one, "", 200)
	consoleJSON(t, f, server, "GET", "/api/organizations/"+org+"/members/"+member, "", "", 200)
}
