//go:build integration

package oidcprovider

import (
	"net/http/httptest"
	"testing"
)

func TestPortalPeople(t *testing.T) {
	runPortalBFF(t, func(f *fixture, portal *httptest.Server, csrf string) {
		org := "organizations/" + f.member.OrganizationID
		list := org + "/members"
		call := func(method, path, body string, want int) map[string]any {
			t.Helper()
			return portalAction(t, f, portal, method, path, csrf, body, want)
		}
		if items := call("GET", "organizations?limit=1", "", 200)["items"].([]any); len(items) != 1 || items[0].(map[string]any)["id"] != f.member.OrganizationID {
			t.Fatal("unexpected administrator scope")
		}
		call("GET", "organizations/"+f.otherMember.OrganizationID, "", 403)
		call("GET", "members", "", 403)
		call("POST", "organizations", `{"displayName":"Forbidden"}`, 403)
		call("GET", list+"?view=detail", "", 400)
		call("GET", list+"?q=valid&q=again", "", 400)
		call("GET", list+"?limit=101", "", 400)
		portalAction(t, f, portal, "GET", list, "stale", "", 403)
		for _, body := range []string{`{"displayName":"Test","status":"active"}`, `{"displayName":null}`, `{"DisplayName":"Test"}`, `{"displayName":"Test","displayName":"Test"}`, `{}`, `{"displayName":"Test"}{}`} {
			call("POST", list, body, 400)
		}
		target := call("POST", list, `{"displayName":"Selected"}`, 200)
		path := list + "/" + target["id"].(string)
		check := func(expected string) {
			t.Helper()
			page := call("GET", list+"?q="+expected+"&limit=1&administrator=no&status=active", "", 200)
			if len(page["items"].([]any)) != 1 || page["administratorIds"] == nil {
				t.Fatal("unexpected assignments")
			}
			detail := call("GET", path, "", 200)
			if detail["member"].(map[string]any)["displayName"] != expected || detail["bindings"] == nil {
				t.Fatal("incorrect detail")
			}
		}
		check("Selected")
		portalAction(t, f, portal, "PATCH", path, "stale", `{"displayName":"Blocked"}`, 403)
		call("PATCH", path, `{"displayName":"Renamed"}`, 200)
		check("Renamed")
		call("POST", path+"/password", `{"username":"private"}`, 403)
		revoke := path + "/sign-ins/revoke"
		portalAction(t, f, portal, "POST", revoke, "stale", "{}", 403)
		call("POST", revoke, `{"memberId":"other"}`, 400)
		if receipt := call("POST", revoke, "{}", 200); receipt["memberId"] != target["id"] || receipt["organizationId"] != f.member.OrganizationID {
			t.Fatal("wrong revocation target")
		}
		call("POST", path+"/password/reset", `{"ignored":false}`, 400)
		call("PUT", path+"/email", `{"address":""}`, 400)
		call("PUT", path+"/email", `{"revision":0,"address":"member@example.test"}`, 200)
		call("PUT", path+"/email", `{"revision":0,"address":""}`, 409)
		if call("GET", path+"/email", "", 200)["address"] != "member@example.test" {
			t.Fatal("stale email change took effect")
		}
		call("GET", list+"/"+f.otherMember.ID, "", 404)
	})
}
