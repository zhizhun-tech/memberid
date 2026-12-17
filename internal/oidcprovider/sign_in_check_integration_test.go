//go:build integration

package oidcprovider

import (
	"encoding/json"
	"github.com/zhizhun-tech/memberid/internal/identity"
	"net/http/httptest"
	"testing"
)

func checkApplication(t *testing.T, f *fixture, server *httptest.Server, org, member, app, result string) identity.SignInCheck {
	t.Helper()
	response := consoleJSON(t, f, server, "GET", "/api/organizations/"+org+"/members/"+member+"/sign-in-checks?applicationId="+app, "", "", 200)
	var page identity.Page[identity.SignInCheck]
	raw, _ := json.Marshal(response)
	if err := json.Unmarshal(raw, &page); err != nil || len(page.Items) != 1 || page.Items[0].Result != result || page.Items[0].Member.ID != member || page.Items[0].Application.ID != app {
		t.Fatal("unexpected check", err, response)
	}
	return page.Items[0]
}

func TestSignInCheck(t *testing.T) {
	f := newConfiguredFixture(t, true)
	m := f.member
	ctx, op := t.Context(), identity.OperatorPrincipal()
	sp := registerSAML(t, f, false)
	if err := f.store.SetAdministrator(ctx, op, m.OrganizationID, m.ID, true); err != nil {
		t.Fatal(err)
	}
	server := consoleFixture(t, f)
	consoleLogin(t, f, server, m.ID)
	base := "/api/organizations/" + m.OrganizationID + "/members/"
	path := base + m.ID + "/sign-in-checks"
	get := func(route string, status int) map[string]any {
		return consoleJSON(t, f, server, "GET", route, "", "", status)
	}
	get(base+f.otherMember.ID+"/sign-in-checks", 404)
	get("/api/organizations/"+f.otherMember.OrganizationID+"/members/"+f.otherMember.ID+"/sign-in-checks", 403)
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
	csrf := get("/api/session", 200)["csrf"].(string)
	for range 21 {
		consoleJSON(t, f, server, "POST", "/api/organizations/"+m.OrganizationID+"/oidc-applications", csrf, `{"displayName":"Paging test","redirectUris":["https://example.test/callback"]}`, 200)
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
