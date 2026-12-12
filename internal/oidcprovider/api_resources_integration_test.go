//go:build integration

package oidcprovider

import (
	"net/url"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/identity"
)

func TestConsoleAPIResourceRegistration(t *testing.T) {
	f := newFixture(t)
	owner := f.member.OrganizationID
	if err := f.store.SetAdministrator(t.Context(), identity.OperatorPrincipal(), owner, f.member.ID, true); err != nil {
		t.Fatal(err)
	}
	server := consoleFixture(t, f)
	consoleLogin(t, f, server, f.member.ID)
	csrf := consoleJSON(t, f, server, "GET", "/api/session", "", "", 200)["csrf"].(string)
	base := "/api/organizations/" + owner + "/api-resources"
	other := "/api/organizations/" + f.otherMember.OrganizationID + "/api-resources"
	const body = `{"resourceUri":"https://reports.example.test/v1","displayName":"Reports","scopes":[{"name":"read","description":"Read reports"},{"name":"write","description":"Write reports"}]}`
	consoleJSON(t, f, server, "POST", base, "", body, 403)
	consoleJSON(t, f, server, "POST", other, csrf, body, 403)
	resource := consoleJSON(t, f, server, "POST", base, csrf, body, 200)
	id := resource["id"].(string)
	if resource["ownerOrganizationId"] != owner || len(resource["scopes"].([]any)) != 2 {
		t.Fatal(resource)
	}
	consoleJSON(t, f, server, "POST", base, csrf, body, 409)
	consoleJSON(t, f, server, "GET", other+"/"+id, "", "", 403)
	if len(consoleJSON(t, f, server, "GET", base, "", "", 200)["items"].([]any)) != 1 {
		t.Fatal("missing registration")
	}
	item := base + "/" + id
	consoleJSON(t, f, server, "PATCH", item, csrf, `{"expectedRevision":1,"resourceUri":"https://changed.example.test"}`, 400)
	consoleJSON(t, f, server, "PATCH", item, csrf, `{"expectedRevision":1,"clientId":"example-web"}`, 400)
	consoleJSON(t, f, server, "PATCH", item, csrf, `{"expectedRevision":1,"displayName":"Published","scopes":[{"name":"read","description":"Read public reports"}]}`, 200)
	r, _ := f.authorization(exampleClientID, "openid "+id+"/read", url.Values{"resource": {resource["resourceUri"].(string)}})
	redirect, err := url.Parse(r.header.Get("Location"))
	if err != nil || (redirect.Query().Get("error") != "invalid_target" && redirect.Query().Get("error") != "invalid_scope") {
		t.Fatalf("registration granted access: HTTP %d %v", r.status, redirect)
	}
	const disable = `{"expectedRevision":2,"enabled":false}`
	consoleJSON(t, f, server, "PATCH", other+"/"+id, csrf, disable, 403)
	consoleJSON(t, f, server, "PATCH", item, csrf, disable, 200)
	got := consoleJSON(t, f, server, "GET", item, "", "", 200)
	if got["enabled"] != false || got["displayName"] != "Published" || got["revision"] != float64(3) || len(got["scopes"].([]any)) != 1 {
		t.Fatal(got)
	}
}
