//go:build integration

package oidcprovider

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/identity"
)

func TestMemberGrantScopes(t *testing.T) {
	f := newAccessFixture(t)
	org, member := f.member.OrganizationID, f.member.ID
	base := "/api/v1/organizations/" + org
	path := base + "/members/" + member + "/grants/"
	first := f.register(org, "https://totals.example.test")
	second := f.register(org, "https://catalog.example.test")
	f.decide(org, first.ID, bothAPIScopes, 200)
	f.decide(org, second.ID, bothAPIScopes, 200)
	read, write, other := first.ScopeToken("read"), first.ScopeToken("write"), second.ScopeToken("read")
	group := f.manage("POST", base+"/groups", `{"displayName":"Editors"}`, 200)["id"].(string)
	membership := base + "/groups/" + group + "/members/" + member
	f.manage("PUT", membership, `{"revision":1}`, 200)
	f.selectScope(org, first, "write", nil, []string{group})
	issue := func() (string, string) {
		t.Helper()
		token, refresh := f.selectToken(apiCodeForm(f.apiCode(f.member, read+" "+write+" "+other, first.ResourceURI, second.ResourceURI)), first.ResourceURI, "", read+" "+write)
		return token, refresh.Get("refresh_token")
	}
	full, secret := issue()
	verifier := f.verifierFor(first, org)
	_, old := f.grantTarget(secret)
	inspect := func(id, status string) map[string]identity.GrantResourceScopes {
		t.Helper()
		before, err := InspectGrant(t.Context(), f.store, id)
		if err != nil {
			t.Fatal(err)
		}
		result := f.manage("GET", path+id+"/api-scopes", "", 200)
		raw, _ := json.Marshal(result)
		var view identity.MemberGrantScopeView
		if err := json.Unmarshal(raw, &view); err != nil || view.Status != status {
			t.Fatal(err, string(raw))
		}
		for _, hidden := range []string{secret, full, before.SessionID, before.FactorID, "clientVersion", "consumerRevision", "bindingId"} {
			if hidden != "" && strings.Contains(string(raw), hidden) {
				t.Fatal("private evidence in inspection")
			}
		}
		after, err := InspectGrant(t.Context(), f.store, id)
		if err != nil || !before.ExpiresAt.Equal(after.ExpiresAt) || !before.AbsoluteExpiresAt.Equal(after.AbsoluteExpiresAt) || before.State != after.State || !slices.Equal(before.OriginalScopes, after.OriginalScopes) {
			t.Fatal("inspection changed grant", err)
		}
		out := map[string]identity.GrantResourceScopes{}
		for _, r := range view.Resources {
			out[r.ResourceID] = r
		}
		return out
	}
	check := func(id string, expected ...string) identity.GrantResourceScopes {
		t.Helper()
		resources := inspect(id, "checked")
		r := resources[first.ID]
		if len(resources) != 2 || !slices.Equal(r.Original, []string{"read", "write"}) || !slices.Equal(r.Usable, expected) || !slices.Equal(resources[second.ID].Usable, []string{"read"}) {
			t.Fatal(resources)
		}
		return r
	}
	check(old, "read", "write")
	narrowed, refresh := f.selectToken(apiRefreshForm(secret), first.ResourceURI, read, read)
	first = f.enableAPI(first, false)
	if r := check(old); !slices.Equal(r.Ineligible, r.Original) || len(r.RequiresNewAuthorization) != 0 {
		t.Fatal("suspension must only affect the paused API", r)
	}
	_, refresh = f.selectToken(refresh, second.ResourceURI, "", other)
	first = f.enableAPI(first, true)
	check(old, "read", "write")
	f.manage("DELETE", membership, `{"revision":2}`, 200)
	if r := check(old, "read"); !slices.Equal(r.Ineligible, []string{"write"}) {
		t.Fatal(r)
	}
	f.manage("PUT", membership, `{"revision":3}`, 200)
	if r := check(old, "read"); !slices.Equal(r.RequiresNewAuthorization, []string{"write"}) {
		t.Fatal(r)
	}
	if f.introspect(verifier, full, 200, false)["active"] != false || f.introspect(verifier, narrowed, 200, false)["active"] != true {
		t.Fatal("online access disagrees with grant")
	}
	f.expectSelectionError(refresh, first.ResourceURI, write, "invalid_scope")
	f.selectToken(refresh, first.ResourceURI, "", read)
	_, freshSecret := issue()
	_, fresh := f.grantTarget(freshSecret)
	f.selectScope(org, first, "write", []string{member}, []string{group})
	f.manage("DELETE", membership, `{"revision":4}`, 200)
	check(fresh, "read", "write")
	check(old, "read")
	f.manage("GET", "/api/v1/organizations/"+f.otherMember.OrganizationID+"/members/"+f.otherMember.ID+"/grants/"+old+"/api-scopes", "", 404)
	f.manage("GET", path+"invalid/api-scopes", "", 400)
	f.manage("GET", path+old+"/api-scopes?limit=1", "", 400)
	// A damaged snapshot must not be reported as a successful empty check.
	if _, err := f.store.Database().Exec(t.Context(), `UPDATE oidc_grants SET data=data-'apiAccess' WHERE id=$1`, identity.ParseRuntimeUUID(fresh)); err != nil {
		t.Fatal(err)
	}
	if got := f.manage("GET", path+fresh+"/api-scopes", "", 200); got["status"] != "unavailable" || got["resources"] != nil {
		t.Fatal(got)
	}
	f.decide(org, first.ID, `[{"authority":"consumer","scopes":[]}]`, 200)
	if len(inspect(old, "revoked")) != 0 {
		t.Fatal("revoked scopes disclosed as usable")
	}
}
