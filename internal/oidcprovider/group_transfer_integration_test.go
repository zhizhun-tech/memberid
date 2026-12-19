//go:build integration

package oidcprovider

import (
	"fmt"
	"net/url"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/identity"
)

func TestMemberGroupTransfer(t *testing.T) {
	f := newAccessFixture(t)
	org, member := f.member.OrganizationID, f.member.ID
	base := "/api/v1/organizations/" + org
	path := base + "/members/" + member + "/groups"
	create := func(name string) string {
		return f.manage("POST", base+"/groups", fmt.Sprintf(`{"displayName":%q}`, name), 200)["id"].(string)
	}
	east, west := create("East"), create("West")
	f.manage("PUT", base+"/groups/"+east+"/members/"+member, `{"revision":1}`, 200)
	admission := base + "/oidc-applications/" + exampleClientID + "/member-admission"
	activation := f.manage("GET", admission, "", 200)["activationId"]
	f.manage("PUT", admission, fmt.Sprintf(`{"revision":1,"activationId":%q,"mode":"selected","memberIds":[],"groupIds":[%q,%q]}`, activation, east, west), 200)
	api := f.register(org, "https://east.example.test")
	next := f.register(org, "https://west.example.test")
	for _, r := range []identity.APIResource{api, next} {
		f.decide(org, r.ID, bothAPIScopes, 200)
	}
	f.selectScope(org, api, "read", nil, []string{east, west})
	f.selectScope(org, api, "write", nil, []string{east})
	f.selectScope(org, next, "read", nil, []string{west})
	read, write, newRead := api.ScopeToken("read"), api.ScopeToken("write"), next.ScopeToken("read")
	both := read + " " + write
	pending := apiCodeForm(f.apiCode(f.member, both, api.ResourceURI))
	mixed, refresh := f.selectToken(apiCodeForm(f.apiCode(f.member, both, api.ResourceURI)), api.ResourceURI, "", both)
	shared, refresh := f.selectToken(refresh, api.ResourceURI, read, read)
	verifier := f.verifierFor(api, org)
	plan := fmt.Sprintf(`"add":[{"id":%q,"revision":1}],"remove":[{"id":%q,"revision":2}]`, west, east)
	preview := func() map[string]any { return f.manage("POST", path+"/preview", "{"+plan+"}", 200) }
	apply := func(view map[string]any, status int) {
		t.Helper()
		f.manage("PATCH", path, fmt.Sprintf(`{%s,"review":%q}`, plan, view["review"]), status)
	}
	v := preview()
	effects := v["effects"].([]any)
	if len(effects) != 4 {
		t.Fatal(v)
	}
	for _, item := range effects {
		e := item.(map[string]any)
		switch {
		case e["resourceId"] == next.ID:
			if e["gained"] != true {
				t.Fatal(e)
			}
		case e["scope"] == "write":
			if len(e["remaining"].([]any)) != 0 || e["direct"] != false {
				t.Fatal(e)
			}
		default:
			if paths := e["remaining"].([]any); len(paths) != 1 || paths[0].(map[string]any)["id"] != west || e["gained"] != nil {
				t.Fatal(e)
			}
		}
	}
	f.selectScope(org, api, "write", []string{member}, []string{east})
	apply(v, 409)
	f.selectScope(org, api, "write", nil, []string{east})
	apply(preview(), 200)
	apply(v, 409)
	active := func(token string, want bool) {
		t.Helper()
		if f.introspect(verifier, token, 200, false)["active"] != want {
			t.Fatal("unexpected online status")
		}
	}
	active(shared, true)
	active(mixed, false)
	f.expectSelectionError(pending, next.ResourceURI, newRead, "invalid_target")
	f.expectSelectionError(refresh, next.ResourceURI, newRead, "invalid_scope")
	for _, grant := range []url.Values{pending, refresh} {
		f.expectSelectionError(grant, api.ResourceURI, write, "invalid_scope")
		f.selectToken(grant, api.ResourceURI, "", read)
	}
	f.selectToken(apiCodeForm(f.apiCode(f.member, newRead, next.ResourceURI)), next.ResourceURI, "", newRead)
	// Two separate commits create a real admission gap. Rejoining cannot
	// restore a grant that was revoked by the first commit.
	f.manage("PATCH", path, fmt.Sprintf(`{"remove":[{"id":%q,"revision":2}]}`, west), 200)
	f.manage("PUT", base+"/groups/"+east+"/members/"+member, `{"revision":3}`, 200)
	active(shared, false)
}
