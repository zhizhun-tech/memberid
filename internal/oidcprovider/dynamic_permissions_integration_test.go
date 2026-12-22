//go:build integration

package oidcprovider

import (
	"net/url"
	"strings"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/identity"
)

func TestDynamicDelegatedPermissions(t *testing.T) {
	a := accessPolicyFixture(t, false)
	org, other := a.member.OrganizationID, a.otherMember.OrganizationID
	a.setConsentPolicy(org, "members")
	api := a.register(org, "https://dynamic.example.test/invoices")
	alias := "https://dynamic.example.test/v2"
	api = a.setURIs(api, []string{api.ResourceURI, alias}, 200)
	api = a.editAPI(api, api.DisplayName, api.Scopes[0], api.Scopes[1],
		identity.APIScope{Name: "delete", Description: "Delete invoices", ConsentBy: "administrator"},
		identity.APIScope{Name: "sync", Description: "Sync invoices", Mode: "application"})
	separate := a.register(org, "https://dynamic.example.test/orders")
	read, write, remove := api.ResourceURI+"/read", alias+"/write", api.DefaultURI+"/delete"
	denied := func(id, scope, prompt, kind string) {
		t.Helper()
		result, _ := a.scopeLogin(id, scope, prompt)
		requireAuthorizationError(t, result, kind)
	}
	denied(org, read, "none", "consent_required")
	denied(other, read, "consent", "consent_required")
	denied(org, api.DefaultURI+"/unknown", "none", "invalid_scope")
	denied(org, api.DefaultURI+"/sync", "none", "invalid_scope")
	denied(org, read+" "+remove, "consent", "consent_required")

	// No declarations or administrator decisions. The request names only
	// the new delegated permission and produces no configuration change.
	review := a.review(org, api.ID, 200)
	initial := a.approveAPI(read)
	a.assertAPIResponse(initial, api, read, "read")
	rt := initial["refresh_token"].(string)
	if review != a.review(org, api.ID, 200) || len(a.manage("GET", appRoot+org+"/api-access/"+exampleClientID, "", 200)["items"].([]any)) != 0 {
		t.Fatal("runtime request changed static configuration")
	}
	a.apiRefresh(rt, write, "", 400)
	denied(org, separate.DefaultURI+"/read", "none", "consent_required")
	denied(other, read, "none", "consent_required")
	// The other administrator can approve an undeclared permission. Later
	// adding the first declaration must preserve this approval and the code.
	a.decide(other, api.ID, `[{"authority":"consumer","scopes":["read"],"preauthorized":true}]`, 200)
	pending, key := a.scopeLogin(other, read, "none")
	code := consentedCode(t, pending)
	a.decide(org, api.ID, `[{"authority":"client","scopes":["read"]}]`, 200)
	result := a.exchange(exampleClientID, code, key)
	a.status(result, 200)
	tokens := jsonObject(t, result)
	claims := a.signedClaims(tokens["access_token"].(string))
	if tokens["scope"] != read || claims["scope"] != "read" || claims["org_id"] != other || claims["sub"] != a.otherMember.ID || claims["aud"].([]any)[0] != api.ID {
		t.Fatal("wrong organization or permission after adding a declaration")
	}
	a.assertAPIResponse(a.apiRefresh(rt, read, "", 200), api, read, "read")
	denied(other, write, "consent", "consent_required")

	// Refuse the new permission, then approve it. The original source of
	// read consent remains unchanged and both names select the same API.
	personal := appRoot + org + "/api-consents/" + exampleClientID + "?source=personal"
	original := a.manage("GET", personal, "", 200)["items"].([]any)[0].(map[string]any)["consentId"]
	page, proof := a.scopeLogin(org, "offline_access "+read+" "+write, "", api.DefaultURI)
	a.status(page, 200)
	if !strings.Contains(page.body, "Update reports") || !strings.Contains(page.body, write) {
		t.Fatal("missing incremental scope")
	}
	refused := a.submit(page.body, "continue", url.Values{"member": {a.member.ID}})
	a.status(refused, 200)
	a.apiRefresh(rt, write, "", 400)
	a.assertAPIResponse(a.apiRefresh(rt, read, "", 200), api, read, "read")
	response := a.exchange(exampleClientID, a.complete(refused, a.member.ID), proof)
	a.status(response, 200)
	a.assertAPIResponse(jsonObject(t, response), api, read+" "+write, "read write")
	items := a.manage("GET", personal, "", 200)["items"].([]any)
	if len(items) != 2 || items[0].(map[string]any)["consentId"] != original && items[1].(map[string]any)["consentId"] != original {
		t.Fatal("replaced existing consent")
	}
	a.assertAPIResponse(a.apiRefresh(rt, write, "", 200), api, write, "write")
	silent, proof := a.scopeLogin(org, api.DefaultURI+"/write", "none")
	a.status(a.exchange(exampleClientID, consentedCode(t, silent), proof), 200)
	a.withdrawPersonal(api.ScopeToken("write"))
	a.apiRefresh(rt, write, "", 400)
	denied(org, write, "none", "consent_required")
	a.decide(org, api.ID, `[{"authority":"resource","scopes":["read"]}]`, 200)
	denied(org, write, "consent", "invalid_scope")
	a.assertAPIResponse(a.apiRefresh(rt, read, "", 200), api, read, "read")
}
