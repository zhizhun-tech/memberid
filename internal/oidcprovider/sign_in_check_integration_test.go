//go:build integration

package oidcprovider

import (
	"encoding/json"
	"github.com/zhizhun-tech/memberid/internal/identity"
	"testing"
)

func checkApplication(t *testing.T, f *fixture, server *managementTest, org, member, app, result string) identity.SignInCheck {
	t.Helper()
	response := server.request("GET", "/api/v1/organizations/"+org+"/members/"+member+"/sign-in-checks?applicationId="+app, "", 200)
	var page identity.Page[identity.SignInCheck]
	raw, _ := json.Marshal(response)
	if err := json.Unmarshal(raw, &page); err != nil || len(page.Items) != 1 || page.Items[0].Result != result || page.Items[0].Member.ID != member || page.Items[0].Application.ID != app {
		t.Fatal("unexpected check", err, response)
	}
	return page.Items[0]
}

func TestMemberApplicationAccess(t *testing.T) {
	f := newAccessFixture(t)
	org, member := f.member.OrganizationID, f.member.ID
	base := "/api/v1/organizations/" + org
	path := base + "/members/" + member + "/sign-in-checks?includeAccess=true"
	f.manage("GET", path, "", 400)
	path += "&applicationId=" + exampleClientID
	f.manage("GET", path+"&resourceAfter=invalid", "", 400)
	get := func(suffix string) identity.SignInCheck {
		t.Helper()
		raw, err := json.Marshal(f.manage("GET", path+suffix, "", 200))
		if err != nil {
			t.Fatal(err)
		}
		var page identity.Page[identity.SignInCheck]
		if err := json.Unmarshal(raw, &page); err != nil || len(page.Items) != 1 || page.Items[0].Access == nil {
			t.Fatal(err, string(raw))
		}
		return page.Items[0]
	}
	if r := get(""); r.Result != "clear" || len(r.Access.Resources.Items) != 0 {
		t.Fatal(r)
	}
	one := f.register(org, "https://purchases.example.test")
	two := f.register(org, "https://catalog.example.test")
	f.decide(org, one.ID, bothAPIScopes, 200)
	f.decide(org, two.ID, bothAPIScopes, 200)
	group := f.manage("POST", base+"/groups", `{"displayName":"Editors"}`, 200)["id"].(string)
	roster := base + "/groups/" + group + "/members/" + member
	f.manage("PUT", roster, `{"revision":1}`, 200)
	f.selectScope(org, one, "read", []string{member}, []string{group})
	f.selectScope(org, one, "write", nil, nil)
	f.selectScope(org, two, "write", nil, []string{group})
	view := get("").Access
	if len(view.Resources.Items) != 2 || len(view.VisibleGroups) != 0 {
		t.Fatal(view)
	}
	for _, r := range view.Resources.Items {
		if len(r.Scopes) != 2 || r.Scopes[0].Scope != "read" || r.Scopes[1].Scope != "write" {
			t.Fatal(r)
		}
		read, write := r.Scopes[0], r.Scopes[1]
		if r.ID == one.ID {
			if !read.Direct || len(read.Groups) != 1 || read.Groups[0].ID != group || write.Mode != "selected" || write.Direct || len(write.Groups) != 0 {
				t.Fatal(r)
			}
		} else if r.ID != two.ID || read.Mode != "all" || len(write.Groups) != 1 {
			t.Fatal(r)
		}
	}
	first := view.Resources.Items[0].ID
	if r := get("&resourceAfter=" + first); len(r.Access.Resources.Items) != 1 || r.Access.Resources.Items[0].ID == first {
		t.Fatal(r)
	}
	read, write := one.ScopeToken("read"), one.ScopeToken("write")
	page, proof := f.scopeLogin(org, read+" "+write, "consent", one.ResourceURI)
	f.status(page, 200)
	form := apiCodeForm(f.complete(page, member), proof)
	f.expectSelectionError(form, one.ResourceURI, write, "invalid_scope")
	f.selectToken(form, one.ResourceURI, "", read)
	f.manage("DELETE", roster, `{"revision":2}`, 200)
	for _, r := range get("").Access.Resources.Items {
		for _, scope := range r.Scopes {
			if len(scope.Groups) != 0 {
				t.Fatal("stale group", scope)
			}
		}
	}
}

func TestSignInCheck(t *testing.T) {
	f := newConfiguredFixture(t, true)
	m := f.member
	ctx, op := t.Context(), identity.OperatorPrincipal()
	sp := registerSAML(t, f, false)
	if err := f.store.SetAdministrator(ctx, op, m.OrganizationID, m.ID, true); err != nil {
		t.Fatal(err)
	}
	server := adminFixture(t, f)
	server.signIn(f, m.ID)
	base := "/api/v1/organizations/" + m.OrganizationID + "/members/"
	path := base + m.ID + "/sign-in-checks"
	get := func(route string, status int) map[string]any {
		return server.request("GET", route, "", status)
	}
	get(base+f.otherMember.ID+"/sign-in-checks", 404)
	get("/api/v1/organizations/"+f.otherMember.OrganizationID+"/members/"+f.otherMember.ID+"/sign-in-checks", 403)
	get("/api/v1/organizations/"+f.otherMember.OrganizationID+"/members/"+f.otherMember.ID+"/sign-in-checks?includeAccess=true&applicationId="+exampleClientID, 403)
	if row := get(path+"?includeAccess=true&applicationId="+sp.ID, 200)["items"].([]any)[0].(map[string]any); row["access"] != nil {
		t.Fatal("OIDC access on SAML", row)
	}
	get(path+"?result=invalid", 400)
	if rows := get(path+"?q="+sp.ID+"&result=blocked", 200)["items"].([]any); len(rows) != 1 {
		t.Fatal(rows)
	}
	check := func(want string) identity.SignInCheck {
		return checkApplication(t, f, server, m.OrganizationID, m.ID, sp.ID, want)
	}
	if check("blocked").Username != "missingMapping" {
		t.Fatal("absent mapping")
	}
	config := appRoot + m.OrganizationID + "/applications/" + sp.ID + "/configuration-check"
	get(config+"?after="+exampleClientID, 400)
	if got := get(config, 200); got["username"] != "missing" || got["blockers"].([]any)[0] != "missingMapping" || got["permissions"] != nil {
		t.Fatal(got)
	}
	sp.UsernameTemplates = identity.SAMLUsernameTemplates{m.OrganizationID: "{username}"}
	put := func() {
		var err error
		sp, err = f.store.PutSAMLServiceProvider(ctx, op, sp, false)
		if err != nil {
			t.Fatal(err)
		}
	}
	put()
	if check("blocked").Username != "missingUsername" {
		t.Fatal("missing username")
	}
	if got := get(config, 200); got["username"] != "required" || len(got["blockers"].([]any)) != 0 || len(got["uncertain"].([]any)) == 0 {
		t.Fatal(got)
	}
	sp.AllowMissingUsername = true
	put()
	if !check("clear").Optional {
		t.Fatal("optional")
	}
	if rows := get(path+"?q="+sp.ID+"&result=clear", 200)["items"].([]any); len(rows) != 1 {
		t.Fatal(rows)
	}
	if rows := get(path+"?q="+sp.ID+"&result=undetermined", 200)["items"].([]any); len(rows) != 0 {
		t.Fatal(rows)
	}
	sp.Enabled = false
	put()
	check("blocked")
	if got := get(config, 200); got["username"] != "optional" || got["enabled"] != false || got["blockers"].([]any)[0] != "applicationDisabled" {
		t.Fatal(got)
	}
	for range 21 {
		server.request("POST", "/api/v1/organizations/"+m.OrganizationID+"/oidc-applications", `{"displayName":"Paging test","redirectUris":["https://example.test/callback"]}`, 200)
	}
	first := get(path+"?q=Paging&result=clear", 200)
	if len(first["items"].([]any)) != 20 || first["nextAfter"] == nil {
		t.Fatal("first page", len(first["items"].([]any)))
	}
	last := get(path+"?q=Paging&result=clear&after="+first["nextAfter"].(string), 200)
	if len(last["items"].([]any)) != 1 || last["nextAfter"] != nil {
		t.Fatal("second page")
	}
	var allocated bool
	if err := f.store.Database().QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM saml_name_ids WHERE service_provider_id=$1)", sp.ID).Scan(&allocated); err != nil || allocated {
		t.Fatal("allocated NameID", err)
	}
}
