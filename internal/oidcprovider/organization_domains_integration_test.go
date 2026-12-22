//go:build integration

package oidcprovider

import (
	"net/http/httptest"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/identity"
)

func TestPortalOrganizationDomains(t *testing.T) {
	runPortalBFF(t, func(f *fixture, portal *httptest.Server, csrf string) {
		call := func(method, path, body string, want int) map[string]any {
			t.Helper()
			return portalAction(t, f, portal, method, path, csrf, body, want)
		}
		path := "organizations/" + f.member.OrganizationID + "/domains"
		d := call("POST", path, `{"name":"portal.example.test"}`, 200)
		items := call("GET", path, "", 200)["items"].([]any)
		if len(items) != 1 || items[0].(map[string]any)["txtValue"] != d["txtValue"] || d["txtName"] != "_memberid.portal.example.test" || d["txtValue"] == nil {
			t.Fatal("portal did not receive the current DNS challenge")
		}
		item := path + "/" + d["id"].(string)
		if call("POST", item, `{"operation":"discard"}`, 200)["outcome"] != "removed" {
			t.Fatal("could not discard pending proof")
		}
		next := call("POST", path, `{"name":"portal.example.test"}`, 200)
		if next["txtValue"] == d["txtValue"] {
			t.Fatal("discarded proof was reused")
		}
		csrf = consumingPortal(t, f, portal, csrf)
		call("GET", path, "", 403)
		call("POST", path+"/"+next["id"].(string), `{"operation":"discard"}`, 403)
	})
}

func TestManagementOrganizationDomains(t *testing.T) {
	f := newFixture(t)
	owner := f.member.OrganizationID
	if err := f.store.SetAdministrator(t.Context(), identity.OperatorPrincipal(), owner, f.member.ID, true); err != nil {
		t.Fatal(err)
	}
	server := adminFixture(t, f)
	server.signIn(f, f.member.ID)
	path := "/api/v1/organizations/" + owner + "/domains"
	other := "/api/v1/organizations/" + f.otherMember.OrganizationID + "/domains"
	const body = `{"name":"Example.Test."}`
	server.call("GET", path, "invalid", "", 401)
	server.request("POST", other, body, 403)
	server.request("POST", path, `{"name":"*.example.test"}`, 400)
	server.request("POST", path, `{"name":"https://example.test"}`, 400)
	result := server.request("POST", path, body, 200)
	if result["name"] != "example.test" || result["verified"] != false || result["txtName"] != "_memberid.example.test" || result["expiresAt"] == nil || result["txtValue"] == nil {
		t.Fatal("missing proof instructions")
	}
	server.request("POST", path, body, 409)
	items := server.request("GET", path, "", 200)["items"].([]any)
	if len(items) != 1 || items[0].(map[string]any)["id"] != result["id"] {
		t.Fatal("missing claim")
	}
	item := path + "/" + result["id"].(string)
	server.request("POST", item, `{"operation":"remove"}`, 409)
	server.request("POST", item, `{"operation":"verify","verified":true}`, 400)
	server.request("POST", item, `{"operation":"discard"}`, 200)
	server.request("POST", item, `{"operation":"verify"}`, 404)
	if len(server.request("GET", path, "", 200)["items"].([]any)) != 0 {
		t.Fatal("discarded claim remained visible")
	}
}
