//go:build integration

package oidcprovider

import (
	"fmt"
	"net/http/httptest"
	"testing"
)

func TestPortalFederation(t *testing.T) {
	runPortalBFF(t, func(f *fixture, portal *httptest.Server, csrf string) {
		call := func(method, path, body string, want int) map[string]any {
			t.Helper()
			return portalAction(t, f, portal, method, path, csrf, body, want)
		}
		_, direct := customerAdministration(t, f)
		owner := "organizations/" + f.member.OrganizationID
		consumer := "organizations/" + f.otherMember.OrganizationID
		call("GET", owner+"/saml-identity-provider", "", 200)
		base := owner + "/saml-service-providers"
		const fields = `"entityId":"urn:example:saml","acsUrl":"https://rp.example.test/acs","displayName":"Workspace","allowUnsignedRequests":true,"enabled":true,"enrollmentMode":"open"`
		// Reverse the direction of the later retirement. A customer registers
		// the service provider and the owner retires it through the BFF.
		other := direct("POST", base, `{"entityId":"urn:example:retire","acsUrl":"https://other.example.test/acs","displayName":"Other","allowUnsignedRequests":true,"enabled":true,"enrollmentMode":"open"}`, 201)
		retire := base + "/" + other["id"].(string) + "/retire"
		call("POST", retire, `{"revision":1}`, 200)
		id := call("POST", base, `{"additionalOutputs":{"staff":"staff_no"},"outputNames":{"Email":"User.Email"},`+fields+"}", 200)["id"].(string)
		path := base + "/" + id
		call("GET", base+"?limit=1", "", 200)
		call("GET", base+"?limit=101", "", 400)
		if call("GET", path, "", 200)["outputNames"].(map[string]any)["Email"] != "User.Email" {
			t.Fatal("publisher override missing")
		}
		put := fmt.Sprintf(`{"id":%q,"revision":1,"outputNames":{},"usernameTemplates":{%q:"team-{username}"},%s}`, id, f.member.OrganizationID, fields)
		if call("PUT", path, put, 200)["outputNames"] != nil {
			t.Fatal("empty object must remove the override")
		}
		direct("PUT", path, put, 409)
		csrf = consumingPortal(t, f, portal, csrf)
		call("GET", path, "", 403)
		enrolled := consumer + "/saml-service-providers/" + id
		uses := consumer + "/saml-application-uses"
		call("GET", uses+"/"+id, "", 200)
		call("PUT", enrolled+"/enablement", `{"enabled":true,"attributes":[]}`, 200)
		local := call("GET", uses+"/"+id, "", 200)["disclosure"].(map[string]any)
		if len(local["attributes"].([]any)) != 0 {
			t.Fatal("BFF expanded the disclosure")
		}
		field := call("POST", consumer+"/member-fields", `{"key":"staff_code","label":"Badge"}`, 200)
		change := fmt.Sprintf(`{"enabled":true,"attributes":["DisplayName"],"mappings":[{"output":"staff","source":%q,"operation":"upper"}],"expectedRevision":%.0f}`, field["id"], local["revision"])
		call("PUT", enrolled+"/enablement", change, 200)
		call("PUT", enrolled+"/enablement", change, 409)
		updated := call("GET", uses+"/"+id, "", 200)
		if updated["additionalOutputs"].(map[string]any)["staff"] != "staff_no" || updated["disclosure"].(map[string]any)["mappings"].([]any)[0].(map[string]any)["source"] != field["id"] {
			t.Fatal("BFF lost output or source")
		}
		impact := call("GET", consumer+"/member-fields", "", 200)["items"].([]any)[0].(map[string]any)
		if impact["mappings"].([]any)[0].(map[string]any)["applicationId"] != id {
			t.Fatal("missing impact")
		}
		call("POST", consumer+"/member-fields/delete", fmt.Sprintf(`{"id":%q,"review":%q}`, field["id"], impact["review"]), 200)
		if call("GET", uses+"/"+id, "", 200)["disclosure"].(map[string]any)["mappings"] != nil {
			t.Fatal("retained mapping")
		}
		call("GET", uses, "", 200)
		portalPolicies(t, call, enrolled, f.otherMember.ID)
		name := uses + "/" + id + "/name-ids/" + f.otherMember.ID
		if call("GET", name, "", 200)["value"] != "" {
			t.Fatal("inspection must not allocate a NameID")
		}
		value := call("PUT", name, "{}", 200)["value"]
		call("PUT", enrolled+"/enablement", `{"enabled":false}`, 200)
		call("GET", name, "", 404)
		call("PUT", enrolled+"/enablement", `{"enabled":true}`, 200)
		if value == "" || value == nil || call("PUT", name, "{}", 200)["value"] != value {
			t.Fatal("changed stable subject")
		}
		call("POST", path+"/retire", `{"revision":2}`, 403)
		direct("POST", path+"/retire", `{"revision":2}`, 409)
		state := direct("GET", path, "", 200)
		direct("POST", path+"/retire", fmt.Sprintf(`{"revision":%.0f}`, state["revision"]), 200)
		call("GET", name, "", 404)
	})
}
