//go:build integration

package oidcprovider

import (
	"fmt"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/identity"
)

func TestGroupsV1(t *testing.T) {
	m := newManagementTest(t)
	f, call := m.f, m.call
	org, member := f.member.OrganizationID, f.member.ID
	if err := f.store.SetAdministrator(t.Context(), identity.OperatorPrincipal(), org, member, true); err != nil {
		t.Fatal(err)
	}
	root, _ := m.authorize(m.platform)
	local, _ := m.authorize(f.member)
	base := "/api/v1/organizations/" + org
	groups, memberships := base+"/groups", base+"/members/"+member+"/groups"
	foreign := "/api/v1/organizations/" + f.otherMember.OrganizationID
	call("GET", foreign+"/groups", local, "", 403)
	call("GET", foreign+"/groups", root, "", 200)
	call("GET", groups+"?q=a&q=b", local, "", 400)
	first := call("POST", groups, local, `{"displayName":"Editors"}`, 200)["id"].(string)
	second := call("POST", groups, root, `{"displayName":"Reviewers"}`, 200)["id"].(string)
	group := groups + "/" + first
	call("GET", foreign+"/groups/"+first, root, "", 404)
	call("GET", groups+"?q=Editors", local, "", 200)
	call("GET", group+"/candidates", local, "", 200)
	roster := group + "/members"
	call("PUT", roster+"/"+member, local, `{"revision":1}`, 200)
	call("PUT", roster+"/"+member, local, `{"revision":1}`, 409)
	call("GET", roster, local, "", 200)
	call("GET", memberships, local, "", 200)
	call("GET", memberships+"/candidates", local, "", 200)
	call("POST", roster+"/preview", local, fmt.Sprintf(`{"revision":2,"remove":[%q]}`, f.otherMember.ID), 404)
	remove := fmt.Sprintf(`{"revision":2,"remove":[%q]}`, member)
	preview := func() map[string]any {
		t.Helper()
		return call("POST", roster+"/preview", local, remove, 200)
	}
	review := preview()["review"]
	// A second administrator changes visibility without changing the group revision.
	visibility := base + "/oidc-applications/" + exampleClientID + "/group-visibility"
	activation := call("GET", visibility, root, "", 200)["activationId"]
	call("PUT", visibility, root, fmt.Sprintf(`{"revision":1,"activationId":%q,"groupIds":[%q]}`, activation, first), 200)
	call("PATCH", roster, local, fmt.Sprintf(`{"revision":2,"remove":[%q],"removalReview":%q}`, member, review), 409)
	call("DELETE", group, local, `{"revision":2,"memberCount":1}`, 409)
	if detail := call("GET", group, local, "", 200); detail["memberCount"] != float64(1) || detail["applicationImpact"] == nil {
		t.Fatal("stale review changed roster or lost application impact")
	}
	updated := preview()
	if len(updated["effects"].([]any)) != 1 || updated["review"] == review {
		t.Fatal("missing updated visibility effect")
	}
	call("DELETE", roster+"/"+member, local, fmt.Sprintf(`{"revision":2,"removalReview":%q}`, updated["review"]), 200)
	body := fmt.Sprintf(`{"revision":3,"add":[%q]}`, member)
	call("PATCH", roster, local, body, 200)
	call("PATCH", roster, local, body, 409)

	call("POST", memberships+"/preview", local, fmt.Sprintf(`{"add":[{"id":%q,"revision":1,"revision":1}]}`, second), 400)
	plan := fmt.Sprintf(`{"add":[{"id":%q,"revision":1}],"remove":[{"id":%q,"revision":4}]`, second, first)
	transfer := call("POST", memberships+"/preview", local, plan+"}", 200)
	commit := plan + fmt.Sprintf(`,"review":%q}`, transfer["review"])
	call("PATCH", memberships, local, commit, 200)
	call("PATCH", memberships, local, commit, 409)
	call("PUT", group, local, `{"revision":5,"displayName":"Authors"}`, 200)
	detail := call("GET", group, local, "", 200)
	call("DELETE", group, local, fmt.Sprintf(`{"revision":6,"memberCount":0,"applicationImpact":%q}`, detail["applicationImpact"]), 200)
	call("GET", group, local, "", 404)

	const events = "/api/v1/events"
	call("GET", events+"?organizationId="+f.otherMember.OrganizationID, local, "", 403)
	call("GET", events+"?unknown=1", local, "", 400)
	call("GET", events+"?before=0", local, "", 400)
	call("GET", events, root, "", 200)
	page := call("GET", events+"?groupId="+first+"&action=group.delete", local, "", 200)
	items := page["items"].([]any)
	if len(items) != 1 {
		t.Fatal("expected scoped group deletion audit record")
	}
	item := items[0].(map[string]any)
	snapshot := item["snapshot"].(map[string]any)
	if item["organizationId"] != org || snapshot["callingClientId"] != m.clientID || snapshot["requestId"] == nil {
		t.Fatal("missing management caller attribution")
	}

	seedAuthenticationEventQueries(t, f)
	const global = "/api/v1/authentication-events"
	scoped := base + "/authentication-events"
	call("GET", global, local, "", 403)
	call("GET", global+"/global", local, "", 403)
	call("GET", foreign+"/authentication-events", local, "", 403)
	call("GET", global+"?requestId=shared-request", root, "", 200)
	if event := call("GET", global+"/global", root, "", 200); event["factorId"] != "global-factor" {
		t.Fatal("missing platform detail")
	}
	for _, query := range []string{"?limit=0", "?limit=1&limit=2", "?from=bad", "?after=bad", "?unsupported=1"} {
		call("GET", scoped+query, local, "", 400)
	}
	page = call("GET", scoped+"?requestId=shared-request&limit=1", local, "", 200)
	items = page["items"].([]any)
	if len(items) != 1 || page["nextAfter"] != nil || len(page["organizationNames"].(map[string]any)) != 1 {
		t.Fatal("out-of-scope events affected pagination")
	}
	event := call("GET", scoped+"/local", local, "", 200)
	for _, field := range []string{"factorId", "sessionId", "actor", "causationId"} {
		if event[field] != nil || items[0].(map[string]any)[field] != nil {
			t.Fatal("unsafe organization projection", field)
		}
	}
	for _, id := range []string{"foreign", "global", "expired", "missing"} {
		call("GET", scoped+"/"+id, local, "", 404)
	}
}
