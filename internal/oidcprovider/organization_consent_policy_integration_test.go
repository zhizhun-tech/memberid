//go:build integration

package oidcprovider

import (
	"fmt"
	"net/url"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/identity"
)

func (a *accessFixture) setConsentPolicy(org, policy string) {
	a.t.Helper()
	path := appRoot + org + "/api-consent-policy"
	before := a.manage("GET", path, "", 200)
	body := fmt.Sprintf(`{"expectedRevision":%.0f,"policy":%q}`, before["revision"], policy)
	saved := a.manage("PUT", path, body, 200)
	if saved["policy"] != policy || saved["revision"] != before["revision"].(float64)+1 {
		a.t.Fatal("incorrect policy revision", saved)
	}
	a.manage("PUT", path, body, 409)
}

func TestOrganizationAPIConsentPolicy(t *testing.T) {
	a := accessPolicyFixture(t, false)
	org, other := a.member.OrganizationID, a.otherMember.OrganizationID
	for _, id := range []string{org, other} {
		path := appRoot + id + "/api-consent-policy"
		if v := a.manage("GET", path, "", 200); v["policy"] != "administrators" || v["revision"] != float64(1) {
			t.Fatal("unexpected policy for a new organization", v)
		}
		a.manage("PUT", path, `{"expectedRevision":1,"policy":"existingSelections"}`, 400)
	}
	r := a.register(org, "https://policy.example.test")
	r = a.editAPI(r, r.DisplayName, r.Scopes[0], r.Scopes[1], identity.APIScope{Name: "delete", Description: "Delete reports", ConsentBy: "administrator"})
	read, write, remove := r.ScopeToken("read"), r.ScopeToken("write"), r.ScopeToken("delete")
	a.decide(org, r.ID, `[{"authority":"client","scopes":["read","write","delete"]}]`, 200)
	deny := func(organization, scopes, prompt, kind string) {
		t.Helper()
		result, _ := a.scopeLogin(organization, scopes, prompt, r.ResourceURI)
		requireAuthorizationError(t, result, kind)
	}
	deny(org, read, "consent", "consent_required")
	a.setConsentPolicy(org, "members")
	history, err := a.store.ManagementEvents(t.Context(), org, "", 0)
	if err != nil || len(history) == 0 || history[0].Actor == "" || history[0].Action != "oauth.consent.policy.update" {
		t.Fatal("missing policy audit", err)
	}
	for _, id := range []string{org, other} {
		deny(id, remove, "consent", "consent_required")
		deny(id, read+" "+remove, "none", "consent_required")
	}
	deny(other, write, "consent", "consent_required")
	deny(org, read, "none", "consent_required")
	token, renew := a.selectToken(apiCodeForm(a.apiCode(a.member, read, r.ResourceURI)), r.ResourceURI, "", read)
	check := a.verifierFor(r, org)
	silentRead := func() {
		t.Helper()
		result, proof := a.scopeLogin(org, read, "none", r.ResourceURI)
		a.selectToken(apiCodeForm(consentedCode(t, result), proof), r.ResourceURI, "", read)
		if a.introspect(check, token, 200, false)["active"] != true {
			t.Fatal("lost continuous approval")
		}
	}
	page, _ := a.scopeLogin(org, read+" "+write, "consent", r.ResourceURI)
	a.status(page, 200)
	refused := a.submit(page.body, "continue", url.Values{"member": {a.member.ID}})
	a.status(refused, 200)
	deny(org, write, "none", "consent_required")
	silentRead()
	a.decide(org, r.ID, `[{"authority":"client","scopes":["write","delete"]}]`, 200)
	silentRead()
	a.decide(org, r.ID, `[{"authority":"client","scopes":["read","write","delete"]}]`, 200)
	pending, _ := a.scopeLogin(org, write, "consent", r.ResourceURI)
	a.status(pending, 200)
	a.setConsentPolicy(org, "administrators")
	stale := a.submit(pending.body, "continue", url.Values{"member": {a.member.ID}, "consent": {"yes"}})
	requireAuthorizationError(t, stale, "consent_required")
	deny(org, write, "consent", "consent_required")
	silentRead()
	_, renew = a.selectToken(renew, r.ResourceURI, "", read)
	// An independent administrator approval for delete cannot cover write.
	a.decide(org, r.ID, `[{"authority":"consumer","scopes":["delete"],"preauthorized":true}]`, 200)
	silentRead()
	response, _ := a.scopeLogin(org, remove, "none", r.ResourceURI)
	consentedCode(t, response)
	deny(org, "offline_access "+remove, "none", "consent_required")
	deny(org, write, "consent", "consent_required")
	a.withdrawPersonal(read)
	deny(org, read, "consent", "consent_required")
	a.setConsentPolicy(org, "members")
	deny(org, read, "none", "consent_required")
	if a.introspect(check, token, 200, false)["active"] != false {
		t.Fatal("policy change reinstated withdrawn consent")
	}
	a.status(a.scopeRequest(renew, r.ResourceURI, ""), 400)
	response, _ = a.scopeLogin(org, remove, "none", r.ResourceURI)
	consentedCode(t, response)
	a.selectScope(org, r, "delete", nil, nil)
	deny(org, remove, "none", "access_denied")
	a.decide(org, r.ID, `[{"authority":"consumer","scopes":[]}]`, 200)
	view := a.manage("GET", appRoot+org+"/api-access/"+exampleClientID+"/"+r.ID, "", 200)
	if view["consentPolicy"] != "members" || view["withdrawnScopes"].([]any)[0] != "delete" {
		t.Fatal("missing policy or explicit withdrawal")
	}
	deny(org, remove, "none", "invalid_scope")
}

func TestExistingAPIConsentAfterTightening(t *testing.T) {
	a := newAccessFixture(t)
	org := a.member.OrganizationID
	api := a.register(org, "https://old.example.test")
	a.decide(org, api.ID, bothAPIScopes, 200)
	read := api.ScopeToken("read")
	before, rotate := a.selectToken(apiCodeForm(a.apiCode(a.member, read, api.ResourceURI)), api.ResourceURI, "", read)
	check := a.verifierFor(api, org)
	a.setConsentPolicy(org, "administrators")
	a.selectToken(rotate, api.ResourceURI, "", read)
	if a.introspect(check, before, 200, false)["active"] != true {
		t.Fatal("lost approval after tightening")
	}
	a.setConsentPolicy(org, "members")
	a.decide(org, api.ID, `[{"authority":"consumer","scopes":["write"]}]`, 200)
	result, _ := a.scopeLogin(org, read, "consent", api.ResourceURI)
	requireAuthorizationError(t, result, "invalid_scope")
}
