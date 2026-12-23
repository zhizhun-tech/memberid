//go:build integration

package oidcprovider

import (
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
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

func (a *accessFixture) enableAPI(r identity.APIResource, enabled bool) identity.APIResource {
	a.t.Helper()
	path := appRoot + r.OwnerOrganizationID + "/api-resources/" + r.ID
	body := fmt.Sprintf(`{"enabled":%t,"expectedRevision":%d}`, enabled, r.Revision)
	reply := a.manage("PATCH", path, body, 200)
	a.manage("PATCH", path, body, 409)
	var next identity.APIResource
	data, err := json.Marshal(reply)
	if err != nil || json.Unmarshal(data, &next) != nil || next.Enabled != enabled || next.Revision != r.Revision+1 ||
		next.ID != r.ID || next.OwnerOrganizationID != r.OwnerOrganizationID || next.DefaultURI != r.DefaultURI ||
		!slices.Equal(next.CustomURIs, r.CustomURIs) || !slices.Equal(next.Scopes, r.Scopes) {
		a.t.Fatal("incorrect API suspension or restoration", reply)
	}
	return next
}

func TestAPIResourceSuspension(t *testing.T) {
	a := newAccessFixture(t)
	org := a.member.OrganizationID
	orders := a.register(org, "https://api.example.test/orders")
	other := a.register(org, "https://api.example.test/other")
	for _, r := range []identity.APIResource{orders, other} {
		a.decide(org, r.ID, bothAPIScopes, 200)
	}
	first, second := orders.ResourceURI+"/read", other.ResourceURI+"/read"
	domain := a.publisherDomain(org, "other.test")
	alias := "https://other.test/v2"
	orders = a.setURIs(orders, []string{orders.ResourceURI, alias}, 200)
	single := apiCodeForm(a.apiCode(a.member, first))
	combined := apiCodeForm(a.apiCode(a.member, first+" "+second))
	issue := func(form url.Values, r identity.APIResource) map[string]any {
		t.Helper()
		result := a.scopeRequest(form, r.ResourceURI, "")
		a.status(result, 200)
		return jsonObject(t, result)
	}
	pair := issue(apiCodeForm(a.apiCode(a.member, first+" "+second)), other)
	raw := a.assertAPIResponse(pair, other, second, "read")
	verifier := a.verifierFor(other, org)
	orders = a.enableAPI(orders, false)
	orders = a.setURIs(orders, []string{orders.ResourceURI, alias, "https://other.test/v3"}, 200)
	a.setURIs(orders, []string{"https://unverified.test/v3"}, 409)
	orders = a.setURIs(orders, []string{orders.ResourceURI, alias}, 200)
	a.status(a.scopeRequest(single, orders.ResourceURI, ""), 400)
	a.status(a.scopeRequest(combined, orders.ResourceURI, ""), 400)
	a.assertAPIResponse(issue(combined, other), other, second, "read")
	if a.introspect(verifier, raw, 200, false)["active"] != true {
		t.Fatal("suspension blocked an unrelated access token")
	}
	rt := pair["refresh_token"].(string)
	a.apiRefresh(rt, "", orders.ResourceURI, 400)
	path := appRoot + org + "/domains/" + domain + "/review"
	review := a.manage("GET", path, "", 200)
	a.manage("POST", path, domainDecision(review, "release"), 200)
	orders.Revision++
	orders.CustomURIs = []string{orders.ResourceURI}
	active := a.apiRefresh(rt, "", other.ResourceURI, 200)
	a.assertAPIResponse(active, other, second, "read")
	orders = a.enableAPI(orders, true)
	a.apiRefresh(active["refresh_token"].(string), "", alias, 400)
	a.assertAPIResponse(issue(single, orders), orders, first, "read")
	back := a.apiRefresh(active["refresh_token"].(string), "", orders.ResourceURI, 200)
	a.assertAPIResponse(back, orders, first, "read")
	a.status(a.scopeRequest(combined, other.ResourceURI, ""), 400)
	orders = a.enableAPI(orders, false)
	a.decide(org, orders.ID, `[{"authority":"consumer","scopes":[]}]`, 200)
	a.decide(org, orders.ID, `[{"authority":"consumer","scopes":["read"]}]`, 200)
	a.decide(org, orders.ID, `[{"authority":"consumer","scopes":[]}]`, 200)
	a.enableAPI(orders, true)
	a.requireAPIGrantRevoked(back["access_token"].(string))
	a.invalidRefresh(exampleClientID, back["refresh_token"].(string))
	start, _ := a.authorization(exampleClientID, "openid "+first, url.Values{"memberid_organization": {org}})
	requireAuthorizationError(t, start, "invalid_target")
}

func TestDomainReviewAPI(t *testing.T) {
	a := newAccessFixture(t)
	org := a.member.OrganizationID
	domain := a.publisherDomain(org, "orders.test")
	endpoint := appRoot + org + "/domains/" + domain + "/review"
	publisher := appRoot + org + "/oidc-applications/" + exampleClientID + "/publisher-domain"
	checkPublisher := func(id, name string) {
		t.Helper()
		got := a.manage("GET", publisher, "", 200)
		if got["domainId"] != id || got["name"] != name {
			t.Fatal("unexpected publisher", got)
		}
	}
	r := a.register(org, "https://orders.test/api")
	a.decide(org, r.ID, bothAPIScopes, 200)
	extra := "https://keep.test/orders"
	a.seedAPIDomain(org, "keep.test")
	alias := "https://orders.test/v2"
	r = a.setURIs(r, []string{r.ResourceURI, extra, alias}, 200)
	view := a.manage("GET", endpoint, "", 200)
	if len(view["references"].([]any)) != 2 {
		t.Fatal(view)
	}
	a.manage("PUT", publisher, setPublisher("", domain), 200)
	a.manage("POST", endpoint, domainDecision(view, "release"), 409)
	view = a.manage("GET", endpoint, "", 200)
	if refs := view["references"].([]any); len(refs) != 3 || !slices.Contains(refs, any("OIDC "+exampleClientID)) {
		t.Fatal(view)
	}
	checkPublisher(domain, "orders.test")
	code, proof := a.apiCode(a.member, r.ResourceURI+"/read")
	result := a.exchange(exampleClientID, code, proof)
	a.status(result, 200)
	rt := jsonObject(t, result)["refresh_token"].(string)
	paused := a.manage("POST", endpoint, domainDecision(view, "suspend"), 200)
	checkPublisher(domain, "")
	for _, name := range []string{r.ResourceURI, alias} {
		a.apiRefresh(rt, "", name, 400)
		start, _ := a.authorization(exampleClientID, "openid "+name+"/read", url.Values{"memberid_organization": {org}})
		requireAuthorizationError(t, start, "invalid_target")
	}
	next := a.apiRefresh(rt, "", "", 200)
	a.assertAPIResponse(next, r, r.DefaultURI+"/read", "read")
	next = a.apiRefresh(next["refresh_token"].(string), "", extra, 200)
	a.assertAPIResponse(next, r, extra+"/read", "read")
	kept := a.manage("POST", endpoint, domainDecision(paused, "dismiss"), 200)
	checkPublisher(domain, "orders.test")
	next = a.apiRefresh(next["refresh_token"].(string), "", alias, 200)
	a.assertAPIResponse(next, r, alias+"/read", "read")
	path := appRoot + org + "/api-resources/" + r.ID
	a.manage("POST", path+"/lifecycle", fmt.Sprintf(`{"operation":"delete","expectedRevision":%d}`, r.Revision), 200)
	a.manage("POST", endpoint, domainDecision(kept, "release"), 409)
	view = a.manage("GET", endpoint, "", 200)
	a.manage("POST", endpoint, domainDecision(view, "release"), 200)
	restore := func(rev int64, status int) {
		a.manage("POST", path+"/lifecycle", fmt.Sprintf(`{"operation":"restore","expectedRevision":%d}`, rev), status)
	}
	restore(r.Revision+1, 409)
	restore(r.Revision+2, 200)
	checkPublisher("", "")
	got := a.manage("GET", path, "", 200)
	if names := got["customUris"].([]any); len(names) != 1 || names[0] != extra || got["resourceUri"] != r.DefaultURI {
		t.Fatal(got)
	}
	rt = next["refresh_token"].(string)
	a.apiRefresh(rt, "", r.ResourceURI, 400)
	a.apiRefresh(rt, "", alias, 400)
	a.assertAPIResponse(a.apiRefresh(rt, "", extra, 200), r, extra+"/read", "read")
}

func TestAPIResourceRecycleBin(t *testing.T) {
	a := newAccessFixture(t)
	org := a.member.OrganizationID
	r := a.approvedReadAPI()
	other := a.register(org, "https://other.example.test")
	a.decide(org, other.ID, bothAPIScopes, 200)
	first, second := r.ResourceURI+"/read", other.ResourceURI+"/read"
	issue := func(name string) map[string]any {
		t.Helper()
		code, proof := a.apiCode(a.member, name)
		result := a.exchange(exampleClientID, code, proof)
		a.status(result, 200)
		return jsonObject(t, result)
	}
	token, parallel := issue(first), issue(second)
	verifier := a.verifierFor(r, org)
	path := appRoot + org + "/api-resources/" + r.ID
	change := func(op string) {
		t.Helper()
		a.manage("POST", path+"/lifecycle", fmt.Sprintf(`{"operation":%q,"expectedRevision":%d}`, op, r.Revision), 200)
		r.Revision++
	}
	raw, rt := token["access_token"].(string), token["refresh_token"].(string)
	change("delete")
	if got := a.introspect(verifier, raw, 200, false); got["active"] != false {
		t.Fatal("deleted API still active")
	}
	a.apiRefresh(rt, "", r.DefaultURI, 400)
	change("restore")
	if got := a.introspect(verifier, raw, 200, false); got["active"] != true {
		t.Fatal("lost approval on recovery")
	}
	rt = a.apiRefresh(rt, "", r.DefaultURI, 200)["refresh_token"].(string)
	change("delete")
	a.decide(org, r.ID, `[{"authority":"consumer","scopes":[]}]`, 200)
	a.decide(org, r.ID, `[{"authority":"consumer","scopes":["read"]}]`, 409)
	a.setURIs(r, []string{}, 409)
	change("restore")
	a.invalidRefresh(exampleClientID, rt)
	if got := a.introspect(verifier, raw, 200, false); got["active"] != false {
		t.Fatal("recovered a withdrawn approval")
	}
	a.decide(org, r.ID, `[{"authority":"consumer","scopes":["read"]}]`, 200)
	final := issue(first)
	change("delete")
	change("purge")
	a.manage("GET", path, "", 404)
	a.introspect(verifier, final["access_token"].(string), 401, false)
	a.requireAPIGrantRevoked(final["access_token"].(string))
	a.invalidRefresh(exampleClientID, final["refresh_token"].(string))
	replacement := a.register(org, r.ResourceURI)
	if replacement.ID == r.ID || replacement.Scopes[0].ID == r.Scopes[0].ID {
		t.Fatal("reassigned a retired ID")
	}
	// The replacement accepts dynamic requests but inherits no consent.
	start, _ := a.scopeLogin(org, first, "none")
	requireAuthorizationError(t, start, "consent_required")
	a.apiRefresh(parallel["refresh_token"].(string), first, "", 400)
	a.assertAPIResponse(a.apiRefresh(parallel["refresh_token"].(string), "", other.DefaultURI, 200), other, other.DefaultURI+"/read", "read")
}

func TestAPIResourcePriorDisablement(t *testing.T) {
	a := newAccessFixture(t)
	org := a.member.OrganizationID
	r := a.approvedReadAPI()
	key := a.verifierFor(r, org)
	code, proof := a.apiCode(a.member, r.ScopeToken("read"), r.ResourceURI)
	// Older releases advanced the access generation on disablement.
	// Even records that are still present no longer confer authority.
	if _, err := a.store.Database().Exec(t.Context(), "UPDATE oauth_api_resources SET enabled=false,revision=revision+1,access_revision=revision+1 WHERE id=$1", identity.ParseKey[identity.APIResource](r.ID)); err != nil {
		t.Fatal(err)
	}
	r.Revision++
	a.enableAPI(r, true)
	a.status(a.exchange(exampleClientID, code, proof), 400)
	a.introspect(key, "unknown", 401, false)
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
