//go:build integration

package oidcprovider

import (
	"encoding/json"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/identity"
)

func (a *accessFixture) setURIs(r identity.APIResource, uris []string, status int) identity.APIResource {
	a.t.Helper()
	body, err := json.Marshal(map[string]any{"expectedRevision": r.Revision, "customUris": uris})
	if err != nil {
		a.t.Fatal(err)
	}
	path := appRoot + r.OwnerOrganizationID + "/api-resources/" + r.ID
	response := a.manage("PATCH", path, string(body), status)
	if status != 200 {
		response = a.manage("GET", path, "", 200)
		uris = r.CustomURIs
	} else {
		r.Revision++
	}
	raw, err := json.Marshal(response)
	var updated identity.APIResource
	if err != nil || json.Unmarshal(raw, &updated) != nil || updated.ID != r.ID || r.DefaultURI != updated.DefaultURI ||
		r.Revision != updated.Revision || !slices.Equal(updated.Scopes, r.Scopes) || !slices.Equal(updated.CustomURIs, uris) {
		a.t.Fatal("unexpected URI edit result", response, err)
	}
	return updated
}

func TestQualifiedAPISelectors(t *testing.T) {
	a := newAccessFixture(t)
	ctx, org := t.Context(), a.member.OrganizationID
	orders := a.register(org, "https://api.example.test/orders")
	inventory := a.register(org, "https://api.example.test/orders-archive")
	for _, r := range []identity.APIResource{orders, inventory} {
		a.decide(org, r.ID, bothAPIScopes, 200)
	}
	first, second := orders.ResourceURI, "https://orders.example.test/v%2F1/"
	permanent := "api://" + orders.ID
	a.seedAPIDomain(org, "orders.example.test")
	a.seedAPIDomain(a.otherMember.OrganizationID, "foreign.example.test")
	a.setURIs(orders, []string{first, permanent}, 400)
	a.setURIs(orders, []string{first, first}, 400)
	a.setURIs(orders, []string{second, "https://foreign.example.test"}, 409)
	a.setURIs(orders, []string{inventory.ResourceURI}, 409)
	a.setURIs(orders, []string{a.server.URL}, 400)
	orders = a.setURIs(orders, []string{first, second}, 200)
	a.setURIs(inventory, []string{second}, 409)
	for _, bad := range []string{first + "/", first + "-lookalike", strings.TrimSuffix(second, "/"),
		strings.ReplaceAll(second, "%2F", "%2f"), strings.ReplaceAll(second, "%2F", "/"), "https://API.example.test/orders"} {
		start, _ := a.authorization(exampleClientID, "openid "+bad+"/read", nil)
		requireAuthorizationError(t, start, "invalid_target")
	}
	for _, resources := range [][]string{{inventory.ResourceURI}, {first, second}, {first, first}} {
		start, _ := a.authorization(exampleClientID, "openid "+second+"/read", url.Values{"resource": resources})
		requireAuthorizationError(t, start, "invalid_target")
	}
	for _, scope := range []string{first + "/" + orders.Scopes[0].ID, first + "/read " + second + "/read"} {
		start, _ := a.authorization(exampleClientID, "openid "+scope, nil)
		requireAuthorizationError(t, start, "invalid_scope")
	}
	qualified := second + "/read"
	code := apiCodeForm(a.apiCode(a.member, qualified+" "+first+"/write", first))
	a.expectSelectionError(code, inventory.ResourceURI, qualified, "invalid_target")
	a.expectSelectionError(code, first, "read", "invalid_scope")
	reply := a.scopeRequest(code, permanent, qualified)
	a.status(reply, 200)
	initial := jsonObject(t, reply)
	raw := a.assertAPIResponse(initial, orders, qualified, "read")
	client := basicCredential(exampleClientID, a.secret)
	verifier := a.verifierFor(orders, org)
	checkViews := func(token, name string) {
		t.Helper()
		for key, expected := range map[string]string{client: name, verifier: "read"} {
			info := a.introspect(key, token, 200, false)
			if info["active"] != true || info["scope"] != expected || info["aud"].([]any)[0] != orders.ID {
				t.Fatal("wrong introspection scope or recipient", info)
			}
		}
	}
	checkViews(raw, qualified)
	rt := initial["refresh_token"].(string)
	seen := func(prefix string) {
		t.Helper()
		issued := a.apiRefresh(rt, prefix+"/read", second, 200)
		checkViews(a.assertAPIResponse(issued, orders, prefix+"/read", "read"), prefix+"/read")
		grant, err := a.service.storage.accessGrant(ctx, a.signedClaims(issued["access_token"].(string))["jti"].(string), a.member.ID)
		if err != nil || grant.APIAccess[orders.ID].ScopeIDs["read"] != orders.Scopes[0].ID {
			t.Fatal("inconsistent approval identity", err)
		}
	}
	seen(first)
	seen(second)
	seen(permanent)
	// A code for multiple APIs has no implicit first destination. A
	// qualified subset is sufficient to select one granted recipient.
	combined := apiCodeForm(a.apiCode(a.member, first+"/read "+inventory.ResourceURI+"/read"))
	redeem := func(status int) map[string]any {
		t.Helper()
		result := a.call(browserClient(), "POST", "/oauth/token", combined, map[string]string{"Authorization": basicCredential(exampleClientID, a.secret)})
		a.status(result, status)
		return jsonObject(t, result)
	}
	if redeem(400)["error"] != "invalid_target" {
		t.Fatal("ambiguous multi-resource code")
	}
	combined.Set("scope", inventory.ResourceURI+"/read")
	a.assertAPIResponse(redeem(200), inventory, inventory.ResourceURI+"/read", "read")
	a.assertAPIResponse(a.apiRefresh(rt, "", second, 200), orders, qualified+" "+second+"/write", "read write")
	a.assertAPIResponse(a.apiRefresh(rt, "", "", 200), orders, qualified+" "+first+"/write", "read write")
	a.apiRefresh(rt, qualified, inventory.ResourceURI, 400)
	a.apiRefresh(rt, first+"/read "+qualified, first, 400)

	pending := apiCodeForm(a.apiCode(a.member, qualified, second))
	orders = a.setURIs(orders, []string{first}, 200)
	a.expectSelectionError(pending, second, qualified, "invalid_target")
	a.apiRefresh(rt, qualified, "", 400)
	a.apiRefresh(rt, "", second, 400)
	a.assertAPIResponse(a.apiRefresh(rt, "", "", 200), orders, permanent+"/read "+first+"/write", "read write")
	replacement := a.register(org, second)
	a.decide(org, replacement.ID, bothAPIScopes, 200)
	a.expectSelectionError(pending, second, qualified, "invalid_target")
	result := a.scopeRequest(pending, permanent, permanent+"/read")
	a.status(result, 200)
	a.assertAPIResponse(jsonObject(t, result), orders, permanent+"/read", "read")
	if got := a.introspect(a.verifierFor(replacement, org), raw, 200, false); got["active"] != false || len(got) != 1 {
		t.Fatal("verifier authority followed a reassigned URI")
	}
	if _, err := verifyAPIJWT(raw, a.server.URL, a.service.configuration.JWKS(), replacement, a.service.now()); err == nil {
		t.Fatal("new recipient accepted a token issued to the original API")
	}
	a.apiRefresh(rt, qualified, "", 400)
	a.apiRefresh(rt, "", second, 400)
	a.assertAPIResponse(a.apiRefresh(rt, "", "", 200), orders, permanent+"/read "+first+"/write", "read write")
	checkViews(raw, qualified)
	a.decide(org, orders.ID, `[{"authority":"consumer","scopes":["write"]}]`, 200)
	for _, key := range []string{client, verifier} {
		if info := a.introspect(key, raw, 200, false); info["active"] != false || len(info) != 1 {
			t.Fatal("disclosed withdrawn permissions")
		}
	}
}
