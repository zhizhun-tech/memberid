//go:build integration

package oidcprovider

import (
	"net/http/httptest"
	"reflect"
	"testing"
)

func TestPortalMemberAccess(t *testing.T) {
	runPortalBFF(t, func(f *fixture, portal *httptest.Server, csrf string) {
		call := func(method, path, body string, want int) map[string]any {
			t.Helper()
			return portalAction(t, f, portal, method, path, csrf, body, want)
		}
		org := "organizations/" + f.member.OrganizationID
		list := org + "/members"
		id := call("POST", list, `{"displayName":"Selected"}`, 200)["id"].(string)
		path := list + "/" + id
		own := list + "/" + f.member.ID
		update := path + "/updates/" + newID()
		const change = `{"displayName":"Accepted"}`
		first := call("PUT", update, change, 200)
		call("PATCH", path, `{"displayName":"Current"}`, 200)
		if !reflect.DeepEqual(first, call("GET", update, "", 200)) || !reflect.DeepEqual(first, call("PUT", update, change, 200)) {
			t.Fatal("historical acceptance changed")
		}
		call("PUT", update, `{"manualBlocked":true}`, 409)
		if call("GET", path, "", 200)["member"].(map[string]any)["displayName"] != "Current" {
			t.Fatal("receipt replay overwrote the latest name")
		}

		factor, err := f.store.EnsureFactor(t.Context(), "phone", "", "+12025550144")
		if err != nil {
			t.Fatal(err)
		}
		call("GET", "factors/"+factor.ID, "", 403)
		call("POST", path+"/bindings", `{"authenticationFactorId":"`+factor.ID+`"}`, 403)
		call("DELETE", path+"/bindings/"+factor.ID, "", 403)
		if len(call("GET", path+"/bindings", "", 200)["items"].([]any)) != 0 {
			t.Fatal("unapproved factor bound")
		}
		if call("POST", "eligibility", `{"organizationId":"`+f.member.OrganizationID+`","memberId":"`+id+`","authenticationFactorId":"`+factor.ID+`","authenticationFactorType":"phone"}`, 200)["eligible"] != false {
			t.Fatal("unbound factor was eligible")
		}
		ids := call("POST", org+"/member-eligibility", `{"memberIds":["`+id+`","`+f.member.ID+`"]}`, 200)["eligibleMemberIds"].([]any)
		if len(ids) != 1 || ids[0] != f.member.ID {
			t.Fatal("candidate eligibility")
		}

		call("GET", path+"/lifecycle", "", 200)
		if _, err := f.store.Database().Exec(t.Context(), "UPDATE members SET external_departure=true,manual_block=true WHERE id=$1", id); err != nil {
			t.Fatal(err)
		}
		preview := call("POST", path+"/lifecycle/preview", `{"action":"rehire"}`, 200)
		call("PUT", path+"/lifecycle", `{"action":"rehire","confirmation":"stale"}`, 409)
		if call("GET", path+"/lifecycle", "", 200)["departed"] != true {
			t.Fatal("stale confirmation applied")
		}
		reviewed := `{"action":"rehire","confirmation":"` + preview["confirmation"].(string) + `"}`
		call("PUT", path+"/lifecycle", reviewed, 200)
		call("PUT", path+"/lifecycle", reviewed, 409)
		if after := call("GET", path+"/lifecycle", "", 200); after["departed"] != false || after["manualBlock"] != true {
			t.Fatal("independent block lost")
		}

		call("GET", own+"/sign-in-checks?includeAccess=true", "", 400)
		call("GET", own+"/sign-in-checks?applicationId="+exampleClientID+"&includeAccess=true", "", 200)
		grant := call("GET", own+"/grants?limit=1", "", 200)["items"].([]any)[0].(map[string]any)["id"].(string)
		scopes := "/grants/" + grant + "/api-scopes"
		call("GET", path+scopes, "", 404)
		if got := call("GET", own+scopes, "", 200); got["status"] != "checked" || got["resources"] == nil {
			t.Fatal("missing scope evidence")
		}
	})
}
