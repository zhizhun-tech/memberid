//go:build integration

package oidcprovider

import (
	"fmt"
	"net/url"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/identity"
)

func TestAPIPermissionModeManagement(t *testing.T) {
	a := newAccessFixture(t)
	owner := a.member.OrganizationID
	a.seedAPIDomain(owner, "catalog.example.test")
	base := "/api/v1/organizations/" + owner + "/api-resources"
	create := func(fields string, status int) map[string]any {
		t.Helper()
		return a.manage("POST", base, `{"displayName":"Catalog","resourceUri":"https://catalog.example.test","scopes":[{"name":"read","description":"Read totals"},{"name":"write","description":"Publish",`+fields+`}]}`, status)
	}
	for _, fields := range []string{`"mode":null`, `"mode":""`, `"mode":"other"`, `"Mode":"both"`, `"mode":"both","mode":"delegated"`,
		`"consentBy":null`, `"consentBy":""`, `"consentBy":"member","consentBy":"administrator"`, `"mode":"application","consentBy":"member"`} {
		create(fields, 400)
	}
	r := create(`"mode":"application"`, 200)
	id := r["id"].(string)
	path := base + "/" + id
	scopes := a.manage("GET", path, "", 200)["scopes"].([]any)
	if scopes[0].(map[string]any)["mode"] != "delegated" || scopes[1].(map[string]any)["mode"] != "application" {
		t.Fatal(scopes)
	}
	// An old editor may omit the field or the whole entry.
	a.manage("PATCH", path, `{"expectedRevision":1,"displayName":"Edited","scopes":[{"name":"read","description":"Read totals"}]}`, 409)
	a.manage("PATCH", path, `{"expectedRevision":1,"displayName":"Edited","scopes":[{"name":"write","description":"Publish"}]}`, 409)
	start, _ := a.authorization(exampleClientID, "openid "+id+"/write", url.Values{"resource": {r["resourceUri"].(string)}, "memberid_organization": {owner}})
	requireAuthorizationError(t, start, "invalid_scope")
	a.manage("PATCH", path, `{"expectedRevision":1,"displayName":"Edited","scopes":[{"name":"write","description":"Publish","mode":"both"}]}`, 200)
	prompt, _ := a.scopeLogin(owner, id+"/write", "none", r["resourceUri"].(string))
	requireAuthorizationError(t, prompt, "consent_required")
}

func TestAPIPermissionModes(t *testing.T) {
	a := newAccessFixture(t)
	first, second := a.member.OrganizationID, a.otherMember.OrganizationID
	r := a.register(first, "https://catalog.example.test")
	target := a.register(first, "https://index.example.test")
	read, write := r.ScopeToken("read"), r.ScopeToken("write")
	decisions := `[{"authority":"resource","scopes":["read","write"]},{"authority":"client","scopes":["read","write"]},{"authority":"consumer","scopes":["read","write"],"preauthorized":true}]`
	a.decide(first, r.ID, decisions, 200)
	a.decide(second, r.ID, `[{"authority":"consumer","scopes":["read","write"],"preauthorized":true}]`, 200)
	a.decide(first, target.ID, decisions, 200)
	groups := "/api/v1/organizations/" + first + "/groups"
	group := a.manage("POST", groups, `{"displayName":"Editors"}`, 200)["id"].(string)
	a.manage("PUT", groups+"/"+group+"/members/"+a.member.ID, `{"revision":1}`, 200)
	a.selectScope(first, r, "write", nil, []string{group})
	verifier := a.verifierFor(r, first)
	pending, proof := a.apiCode(a.otherMember, read+" "+write, r.ResourceURI)
	issue := func(api identity.APIResource) map[string]any {
		t.Helper()
		code, v := a.apiCode(a.member, api.ScopeToken("read")+" "+api.ScopeToken("write"), api.ResourceURI)
		result := a.exchange(exampleClientID, code, v)
		a.status(result, 200)
		return jsonObject(t, result)
	}
	original, independent := issue(r), issue(target)
	edit := func(mode string) {
		t.Helper()
		s := r.Scopes[1]
		s.Mode = mode
		if mode == "application" {
			s.ConsentBy, s.ClientPolicy = "", ""
		}
		r = a.editAPI(r, r.DisplayName, r.Scopes[0], s)
	}
	edit("both")
	a.status(a.refresh(exampleClientID, original["refresh_token"].(string), ""), 200)
	current := issue(r)
	if a.introspect(verifier, current["access_token"].(string), 200, false)["active"] != true {
		t.Fatal("group approval lost on adding a mode")
	}
	edit("application")
	if a.introspect(verifier, current["access_token"].(string), 200, false)["active"] != false {
		t.Fatal("group membership preserved an application-only permission")
	}
	a.requireAPIGrantRevoked(current["access_token"].(string))
	a.invalidRefresh(exampleClientID, current["refresh_token"].(string))
	a.status(a.refresh(exampleClientID, independent["refresh_token"].(string), ""), 200)
	a.decide(first, r.ID, decisions, 400)
	a.decide(second, r.ID, `[{"authority":"consumer","scopes":["write"],"preauthorized":true}]`, 400)
	// A Member group selection cannot introduce a scope outside the offer.
	a.decide(first, r.ID, fmt.Sprintf(`[{"authority":"consumer","scopes":["write"],"selections":[{"scope":"write","mode":"selected","memberIds":[],"groupIds":[%q]}]}]`, group), 400)
	proposal := fmt.Sprintf(`{"clientId":%q,"sourceId":%q,"targetId":%q,"sourceScope":"read","targetScopes":["write"]}`, exampleClientID, target.ID, r.ID)
	a.manage("POST", "/api/v1/organizations/"+first+"/api-delegations", proposal, 404)
	deny := func() {
		t.Helper()
		for _, org := range []string{first, second} {
			page, _ := a.authorization(exampleClientID, "openid "+read+" "+write, url.Values{"resource": {r.ResourceURI}, "memberid_organization": {org}})
			requireAuthorizationError(t, page, "invalid_scope")
		}
	}
	deny()
	edit("both")
	deny()
	a.decide(first, r.ID, decisions, 200)
	a.decide(second, r.ID, `[{"authority":"consumer","scopes":["read","write"]}]`, 200)
	a.status(a.exchange(exampleClientID, pending, proof), 400)
	a.invalidRefresh(exampleClientID, current["refresh_token"].(string))
	issue(r)
}
