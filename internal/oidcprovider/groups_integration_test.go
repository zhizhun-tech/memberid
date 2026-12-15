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
	call("DELETE", one+"/members/"+member, `{"revision":2}`, 200)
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
	call("GET", one, "", 200)
	consoleJSON(t, f, server, "GET", "/api/organizations/"+org+"/members/"+member, "", "", 200)
}
