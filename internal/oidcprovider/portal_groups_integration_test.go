//go:build integration

package oidcprovider

import (
	"fmt"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/zhizhun-tech/memberid/internal/authevent"
)

func TestPortalGroupsAndHistory(t *testing.T) {
	runPortalBFF(t, func(f *fixture, portal *httptest.Server, csrf string) {
		call := func(method, path, body string, want int) map[string]any {
			t.Helper()
			return portalAction(t, f, portal, method, path, csrf, body, want)
		}
		org := "organizations/" + f.member.OrganizationID
		member := f.member.ID
		groups, memberships := org+"/groups", org+"/members/"+member+"/groups"
		foreign := "organizations/" + f.otherMember.OrganizationID
		call("GET", foreign+"/groups", "", 403)
		call("GET", groups+"?q=a&q=b", "", 400)
		id := call("POST", groups, `{"displayName":"Editors"}`, 200)["id"].(string)
		next := call("POST", groups, `{"displayName":"Reviewers"}`, 200)["id"].(string)
		group := groups + "/" + id
		roster := group + "/members"
		one := roster + "/" + member
		call("GET", groups+"?q=Editors", "", 200)
		call("GET", group+"/candidates", "", 200)
		call("PUT", one, `{"revision":1}`, 200)
		call("GET", roster, "", 200)
		call("GET", memberships, "", 200)
		call("GET", memberships+"/candidates", "", 200)
		preview := func(revision int) string {
			t.Helper()
			return call("POST", roster+"/preview", fmt.Sprintf(`{"revision":%d,"remove":[%q]}`, revision, member), 200)["review"].(string)
		}
		stale := preview(2)
		call("PUT", group, `{"displayName":"Authors","revision":2}`, 200)
		call("DELETE", one, fmt.Sprintf(`{"revision":2,"removalReview":%q}`, stale), 409)
		if call("GET", group, "", 200)["memberCount"] != float64(1) {
			t.Fatal("stale removal succeeded")
		}
		remove := fmt.Sprintf(`{"revision":3,"removalReview":%q}`, preview(3))
		call("DELETE", one, remove, 200)
		call("DELETE", one, remove, 409)
		call("PATCH", roster, fmt.Sprintf(`{"revision":4,"add":[%q]}`, member), 200)
		plan := fmt.Sprintf(`{"add":[{"id":%q,"revision":1}],"remove":[{"id":%q,"revision":5}]`, next, id)
		review := call("POST", memberships+"/preview", plan+"}", 200)
		commit := plan + fmt.Sprintf(`,"review":%q}`, review["review"])
		call("PATCH", memberships, commit, 200)
		call("PATCH", memberships, commit, 409)
		call("DELETE", group, `{"revision":6,"memberCount":1}`, 409)
		call("DELETE", group, `{"revision":6,"memberCount":0}`, 200)
		call("GET", group, "", 404)

		call("GET", "events?organizationId="+f.otherMember.OrganizationID, "", 403)
		call("GET", "events?before=0", "", 400)
		call("GET", "events?before=not-an-id", "", 400)
		page := call("GET", "events?groupId="+id+"&action=group.delete", "", 200)
		items := page["items"].([]any)
		if len(items) != 1 || items[0].(map[string]any)["groupId"] != id {
			t.Fatal("missing history for deleted group")
		}
		snapshot := items[0].(map[string]any)["snapshot"].(map[string]any)
		if snapshot["requestId"] == nil || snapshot["callingClientId"] == nil {
			t.Fatal("missing caller attribution")
		}

		seedAuthenticationEventQueries(t, f)
		const global = "authentication-events"
		scoped := org + "/" + global
		call("GET", global, "", 403)
		call("GET", global+"/global", "", 403)
		call("GET", foreign+"/"+global, "", 403)
		for _, q := range []string{"?limit=0", "?limit=1&limit=2", "?from=bad", "?after=bad", "?unknown=1"} {
			call("GET", scoped+q, "", 400)
		}
		page = call("GET", scoped+"?requestId=shared-request&limit=1", "", 200)
		items = page["items"].([]any)
		if len(items) != 1 || page["nextAfter"] != nil {
			t.Fatal("incorrect organization paging")
		}
		event := call("GET", scoped+"/local", "", 200)
		for _, field := range []string{"factorId", "sessionId", "actor", "causationId"} {
			if event[field] != nil || items[0].(map[string]any)[field] != nil {
				t.Fatal("unexpected event field", field)
			}
		}
		reference := authevent.NewID()
		recorder := enableAuthenticationEvents(t, f)
		recorder.Offer(authevent.Event{Type: "authentication.verify", Outcome: "rejected", RequestID: reference, OrganizationID: f.member.OrganizationID, Method: "dingtalk", Purpose: "login", CallbackStage: "provider", CallbackReason: "canceled"})
		recorder.Close(time.Second)
		matches := call("GET", scoped+"?requestId="+reference, "", 200)["items"].([]any)
		if len(matches) != 1 {
			t.Fatal("missing callback in filtered history")
		}
		callback := matches[0].(map[string]any)
		detail := call("GET", scoped+"/"+callback["eventId"].(string), "", 200)
		for _, result := range []map[string]any{callback, detail} {
			if result["callbackStage"] != "provider" || result["callbackReason"] != "canceled" || result["requestId"] != reference {
				t.Fatal("lost callback diagnostics", result)
			}
		}
		for _, key := range []string{"foreign", "global", "expired", "missing"} {
			call("GET", scoped+"/"+key, "", 404)
		}
	})
}
