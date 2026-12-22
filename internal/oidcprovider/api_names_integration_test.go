//go:build integration

package oidcprovider

import (
	"net/url"
	"strings"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/identity"
)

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
	// Model an additional verified HTTPS binding without a live DNS lookup.
	if _, err := a.store.Database().Exec(ctx, `WITH verified AS (
 INSERT INTO organization_domains(organization_id,name,verified_at) VALUES($1,'orders.example.test',now()) RETURNING id
 ) INSERT INTO oauth_api_domain_bindings(uri,resource_id,domain_id) SELECT $2,$3,id FROM verified`,
		identity.ParseKey[identity.Organization](org), second, identity.ParseKey[identity.APIResource](orders.ID)); err != nil {
		t.Fatal(err)
	}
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

	if _, err := a.store.Database().Exec(ctx, "DELETE FROM oauth_api_domain_bindings WHERE uri=$1", second); err != nil {
		t.Fatal(err)
	}
	a.apiRefresh(rt, qualified, "", 400)
	a.apiRefresh(rt, "", second, 400)
	a.assertAPIResponse(a.apiRefresh(rt, "", "", 200), orders, permanent+"/read "+first+"/write", "read write")
	replacement := a.register(org, second)
	a.decide(org, replacement.ID, bothAPIScopes, 200)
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
