//go:build integration

package oidcprovider

import (
	"fmt"
	"net/url"
	"strings"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/identity"
)

func (a *accessFixture) editAPI(r identity.APIResource, label string, scopes ...identity.APIScope) identity.APIResource {
	a.t.Helper()
	service := identity.NewManagementService(a.store, nil, nil, 0)
	change := identity.APIResourceChange{ExpectedRevision: r.Revision, DisplayName: label, Scopes: scopes}
	save := func() (identity.APIResource, error) {
		return service.UpdateAPIResource(a.t.Context(), identity.OperatorPrincipal(), r.OwnerOrganizationID, r.ID, a.server.URL, change)
	}
	next, err := save()
	if err != nil {
		a.t.Fatal(err)
	}
	if _, err := save(); err != identity.ErrConflict {
		a.t.Fatal("stale resource edit", err)
	}
	return next
}

func TestAPIResourceEdits(t *testing.T) {
	a := newAccessFixture(t)
	owner, other := a.member.OrganizationID, a.otherMember.OrganizationID
	r := a.register(owner, "https://totals.example.test")
	read, write := r.ScopeToken("read"), r.ScopeToken("write")
	both := `[{"authority":"resource","scopes":["read","write"]},{"authority":"client","scopes":["read","write"]},{"authority":"consumer","scopes":["read","write"]}]`
	a.decide(owner, r.ID, both, 200)
	a.clientID = secondClientID
	a.decide(owner, r.ID, `[{"authority":"resource","scopes":["read"]}]`, 200)
	a.decide(other, r.ID, `[{"authority":"client","scopes":["read"]},{"authority":"consumer","scopes":["read"]}]`, 200)
	start, v := a.authorization(secondClientID, "openid "+read, url.Values{"resource": {r.ResourceURI}})
	page := a.call(a.browser, "GET", start.header.Get("Location"), nil, nil)
	a.status(page, 200)
	a.clientID = exampleClientID
	issue := func(scopes string) map[string]any {
		t.Helper()
		code, proof := a.apiCode(a.member, scopes, r.ResourceURI)
		result := a.exchange(exampleClientID, code, proof)
		a.status(result, 200)
		return jsonObject(t, result)
	}
	kept, combined := issue(read), issue(read+" "+write)
	pending, proof := a.apiCode(a.member, read, r.ResourceURI)
	lost, oldProof := a.apiCode(a.member, read+" "+write, r.ResourceURI)
	path := "/api/v1/organizations/" + owner + "/api-resources/" + r.ID + "/verifiers"
	original := a.manage("POST", path, fmt.Sprintf(`{"operation":"issue","displayName":"Replica","organizationIds":[%q],"expectedResourceRevision":1}`, owner), 200)
	next := a.manage("POST", path, fmt.Sprintf(`{"operation":"stage","id":%q,"expectedRevision":1,"expectedResourceRevision":1,"overlapMinutes":60}`, original["id"]), 200)
	live := func() {
		t.Helper()
		for _, v := range []map[string]any{original, next} {
			key := basicCredential(v["credentialId"].(string), v["secret"].(string))
			if a.introspect(key, kept["access_token"].(string), 200, false)["active"] != true {
				t.Fatal("lost read access")
			}
		}
	}
	live()
	review := a.review(owner, r.ID, 200)
	r = a.editAPI(r, "Totals", r.Scopes...)
	live()
	if review == a.review(owner, r.ID, 200) {
		t.Fatal("stale approval form accepted")
	}
	r = a.editAPI(r, r.DisplayName, r.Scopes...)
	readScope, writeScope := r.Scopes[0], r.Scopes[1]
	writeScope.Description = "Update totals"
	publish := identity.APIScope{Name: "publish", Description: "Publish totals"}
	r = a.editAPI(r, r.DisplayName, writeScope, readScope, publish)
	deny := func(scope string) {
		t.Helper()
		start, _ := a.authorization(exampleClientID, "openid "+scope, url.Values{"memberid_organization": {owner}, "resource": {r.ResourceURI}})
		requireAuthorizationError(t, start, "invalid_scope")
	}
	deny(r.ScopeToken("publish"))
	issue(read + " " + write)
	r = a.editAPI(r, "Release totals", readScope, publish)
	history, err := a.store.ManagementEvents(t.Context(), owner, "", 0)
	if err != nil || len(history) == 0 || !strings.Contains(string(history[0].Changes), `"removedScopes": ["write"]`) {
		t.Fatal("missing removal impact", err)
	}
	live()
	deny(write)
	deny(r.ScopeToken("publish"))
	a.requireAPIGrantRevoked(combined["access_token"].(string))
	a.invalidRefresh(exampleClientID, combined["refresh_token"].(string))
	a.status(a.refresh(exampleClientID, kept["refresh_token"].(string), ""), 200)
	a.status(a.exchange(exampleClientID, pending, proof), 200)
	a.status(a.exchange(secondClientID, a.complete(page, a.otherMember.ID), v), 200)
	issue(read)
	writeScope.ID = "" // Recreate the removed permission.
	r = a.editAPI(r, r.DisplayName, readScope, writeScope)
	deny(write)
	if a.manage("GET", path, "", 200)["items"].([]any)[0].(map[string]any)["retireAt"] != next["retireAt"] {
		t.Fatal("retirement deadline changed")
	}
	a.decide(owner, r.ID, both, 200)
	a.status(a.exchange(exampleClientID, lost, oldProof), 400)
	a.invalidRefresh(exampleClientID, combined["refresh_token"].(string))
	issue(read + " " + write)
}
