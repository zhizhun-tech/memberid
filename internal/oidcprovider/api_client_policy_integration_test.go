//go:build integration

package oidcprovider

import (
	"net/url"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/identity"
)

func TestAPIClientPolicy(t *testing.T) {
	a := newAccessFixture(t)
	owner, org := a.member.OrganizationID, a.otherMember.OrganizationID
	r := a.register(owner, "https://client-policy.example.test")
	read, write := r.ScopeToken("read"), r.ScopeToken("write")
	path := appRoot + owner + "/api-access/" + exampleClientID + "/" + r.ID
	view := a.manage("GET", path, "", 200)
	policy := view["decisions"].([]any)[0].(map[string]any)
	if policy["useDefaults"] != true || len(policy["scopes"].([]any)) != 2 {
		t.Fatal("missing default request policy")
	}
	const declaration = `[{"authority":"client","scopes":["read","write"]}]`
	const approve = `[{"authority":"consumer","scopes":["read","write"]}]`
	const inherit = `[{"authority":"resource","scopes":["read","write"],"useDefaults":true}]`
	a.decide(owner, r.ID, declaration, 200)
	denied := func(scope, kind string) {
		t.Helper()
		for _, prompt := range []string{"none", "consent"} {
			start, _ := a.authorization(exampleClientID, "openid "+scope, url.Values{"resource": {r.ResourceURI}, "memberid_organization": {org}, "prompt": {prompt}})
			requireAuthorizationError(t, start, kind)
		}
	}
	initial, _ := a.scopeLogin(org, read, "none", r.ResourceURI)
	requireAuthorizationError(t, initial, "consent_required")
	a.decide(org, r.ID, approve, 200)
	var count int
	if err := a.store.Database().QueryRow(t.Context(), "SELECT count(*) FROM oauth_api_decisions WHERE resource_id=$1 AND authority='resource'", identity.ParseKey[identity.APIResource](r.ID)).Scan(&count); err != nil || count != 0 {
		t.Fatal("default required an owner record", err)
	}
	issue := func(scope string) (string, url.Values) {
		t.Helper()
		return a.selectToken(apiCodeForm(a.apiCode(a.otherMember, scope, r.ResourceURI)), r.ResourceURI, "", scope)
	}
	kept, renew := issue(read)
	lost, old := issue(read + " " + write)
	check := a.verifierFor(r, org)
	pending := apiCodeForm(a.apiCode(a.otherMember, read+" "+write, r.ResourceURI))
	keepCode := apiCodeForm(a.apiCode(a.otherMember, read, r.ResourceURI))
	a.decide(owner, r.ID, `[{"authority":"resource","scopes":["read"],"useDefaults":true}]`, 400)
	a.decide(owner, r.ID, `[{"authority":"resource","scopes":["read"]}]`, 200)
	if a.manage("GET", path, "", 200)["clientRestricted"] != true {
		t.Fatal("missing client restriction")
	}
	denied(write, "invalid_scope")
	a.status(a.scopeRequest(pending, r.ResourceURI, ""), 400)
	a.selectToken(keepCode, r.ResourceURI, "", read)
	a.selectToken(renew, r.ResourceURI, "", read)
	a.status(a.scopeRequest(old, r.ResourceURI, ""), 400)
	if a.introspect(check, kept, 200, false)["active"] != true || a.introspect(check, lost, 200, false)["active"] != false {
		t.Fatal("incorrect restriction impact")
	}
	// The second client uses the same Member and API. Its owner can
	// declare and obtain approval for write under the default policy.
	a.clientID = secondClientID
	a.decide(org, r.ID, `[{"authority":"client","scopes":["write"]},{"authority":"consumer","scopes":["write"]}]`, 200)
	start, proof := a.authorization(secondClientID, "openid "+write, url.Values{"resource": {r.ResourceURI}, "prompt": {"consent"}})
	page := a.call(a.browser, "GET", start.header.Get("Location"), nil, nil)
	a.status(page, 200)
	result := a.exchange(secondClientID, a.complete(page, a.otherMember.ID), proof)
	a.status(result, 200)
	second := jsonObject(t, result)["access_token"].(string)
	a.clientID = exampleClientID
	a.decide(owner, r.ID, inherit, 200)
	denied(write, "invalid_scope")
	a.decide(owner, r.ID, declaration, 200)
	a.decide(org, r.ID, approve, 200)
	silent, _ := a.scopeLogin(org, write, "none", r.ResourceURI)
	requireAuthorizationError(t, silent, "consent_required")
	if a.introspect(check, lost, 200, false)["active"] != false {
		t.Fatal("reset revived the original token")
	}
	active, _ := issue(read + " " + write)
	a.decide(owner, r.ID, `[{"authority":"resource","scopes":["read","write"]}]`, 200)
	def := r.Scopes[1]
	def.Mode, def.ClientPolicy = "both", "restricted"
	r = a.editAPI(r, r.DisplayName, r.Scopes[0], def)
	if a.introspect(check, active, 200, false)["active"] != true || a.introspect(check, second, 200, false)["active"] != false {
		t.Fatal("default tightening changed the wrong clients")
	}
	a.decide(owner, r.ID, `[{"authority":"resource","scopes":["read"],"useDefaults":true}]`, 200)
	denied(write, "invalid_scope")
	a.decide(owner, r.ID, `[{"authority":"resource","scopes":[]}]`, 200)
	denied(read, "invalid_target")
	def.ClientPolicy = "open"
	r = a.editAPI(r, r.DisplayName, r.Scopes[0], def)
	a.decide(owner, r.ID, declaration, 400)
	a.decide(owner, r.ID, inherit, 200)
	denied(read, "invalid_target")
	if a.introspect(check, second, 200, false)["active"] != false {
		t.Fatal("default relaxation revived a token")
	}
}
