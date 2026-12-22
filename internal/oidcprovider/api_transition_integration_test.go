//go:build integration

package oidcprovider

import (
	"encoding/json"
	"fmt"
	"slices"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/identity"
)

func TestAPIResourceTransition(t *testing.T) {
	a := newAccessFixture(t)
	org, other := a.member.OrganizationID, a.otherMember.OrganizationID
	const uri = "https://orders.example.test/v1"
	const qualified = uri + "/read"
	const decisions = `[{"authority":"client","scopes":["read"]},{"authority":"consumer","scopes":["read"]}]`
	domain := a.publisherDomain(org, "orders.example.test")
	register := func(owner, extra string) identity.APIResource {
		t.Helper()
		result := a.manage("POST", appRoot+owner+"/api-resources",
			`{"displayName":"Orders",`+extra+`"scopes":[{"name":"read","description":"Read totals"}]}`, 200)
		data, err := json.Marshal(result)
		var api identity.APIResource
		if err != nil || json.Unmarshal(data, &api) != nil || api.OwnerOrganizationID != owner || len(api.Scopes) != 1 {
			t.Fatal("wrong API registration", err)
		}
		return api
	}
	old := register(org, fmt.Sprintf(`"resourceUri":%q,`, uri))
	next := register(other, "")
	if old.ID == next.ID || old.Scopes[0].ID == next.Scopes[0].ID {
		t.Fatal("independent owners shared a registration")
	}
	path := appRoot + org + "/api-resources/" + old.ID
	// Management requests here authenticate as a platform administrator.
	a.manage("PATCH", path, fmt.Sprintf(`{"ownerOrganizationId":%q,"enabled":false,"expectedRevision":1}`, other), 400)
	a.manage("PATCH", appRoot+other+"/api-resources/"+old.ID, `{"enabled":false,"expectedRevision":1}`, 404)
	a.decide(org, old.ID, decisions, 200)
	issued := a.approveAPI(qualified)
	raw := a.assertAPIResponse(issued, old, qualified, "read")
	rt := issued["refresh_token"].(string)
	pending := apiCodeForm(a.apiCode(a.member, qualified))
	originalVerifier := a.verifierFor(old, org)
	publisher := appRoot + org + "/oidc-applications/" + exampleClientID + "/publisher-domain"
	a.manage("PUT", publisher, setPublisher("", domain), 200)
	remove := func() map[string]any {
		t.Helper()
		return a.manage("POST", appRoot+org+"/domains/"+domain, `{"operation":"remove"}`, 200)
	}
	blocked := remove()
	refs := blocked["references"].([]any)
	if blocked["outcome"] != "inUse" || len(refs) != 2 || !slices.Contains(refs, any(uri)) || !slices.Contains(refs, any("OIDC "+exampleClientID)) {
		t.Fatal("incomplete domain dependencies", blocked)
	}
	const replacement = "https://orders.example.test/replacement"
	old = a.setURIs(old, []string{replacement}, 200)
	a.apiRefresh(rt, qualified, "", 400)
	a.apiRefresh(rt, "", uri, 400)
	a.assertAPIResponse(a.apiRefresh(rt, "", replacement, 200), old, replacement+"/read", "read")
	old = a.setURIs(old, []string{}, 200)
	if still := remove(); still["outcome"] != "inUse" || !slices.Equal(still["references"].([]any), []any{"OIDC " + exampleClientID}) {
		t.Fatal("unbinding the API also removed the publisher", still)
	}
	a.manage("PUT", publisher, fmt.Sprintf(`{"operation":"clear","expectedDomainId":%q}`, domain), 200)
	if cleared := remove(); cleared["outcome"] != "removed" {
		t.Fatal(cleared)
	}
	a.setURIs(next, []string{uri}, 409)
	newDomain := a.publisherDomain(other, "orders.example.test")
	a.manage("PUT", publisher, setPublisher("", newDomain), 404)
	if current := a.manage("GET", publisher, "", 200); current["name"] != "" || current["domainId"] != "" {
		t.Fatal("publisher followed a transferred name", current)
	}
	next = a.setURIs(next, []string{uri}, 200)
	newVerifier := a.verifierFor(next, org)
	client := basicCredential(exampleClientID, a.secret)
	for key, scope := range map[string]string{client: qualified, originalVerifier: "read"} {
		info := a.introspect(key, raw, 200, false)
		if info["active"] != true || info["scope"] != scope || info["aud"].([]any)[0] != old.ID {
			t.Fatal("changed the issuance record during handoff")
		}
	}
	deny := func(f *accessFixture, api identity.APIResource, token string) {
		t.Helper()
		if _, err := verifyAPIJWT(token, f.server.URL, f.service.configuration.JWKS(), api, f.service.now()); err == nil {
			t.Fatal("accepted a token from another API or installation")
		}
	}
	deny(a, next, raw)
	if result := a.introspect(newVerifier, raw, 200, false); result["active"] != false || len(result) != 1 {
		t.Fatal("authority transferred with the URI")
	}
	a.decide(org, next.ID, decisions, 200)
	start, _ := a.scopeLogin(org, qualified, "none")
	requireAuthorizationError(t, start, "consent_required")
	a.apiRefresh(rt, qualified, "", 400)
	a.apiRefresh(rt, "", uri, 400)
	current := a.approveAPI(qualified)
	moved := a.assertAPIResponse(current, next, qualified, "read")
	deny(a, old, moved)
	if info := a.introspect(newVerifier, moved, 200, false); info["active"] != true || info["scope"] != "read" || info["aud"].([]any)[0] != next.ID {
		t.Fatal("independent access unavailable")
	}
	// The old code remains specific to the original API. After a new
	// offline decision the application can explicitly select either API.
	a.expectSelectionError(pending, uri, qualified, "invalid_target")
	first := old.DefaultURI + "/read"
	redeemed := a.scopeRequest(pending, old.DefaultURI, first)
	a.status(redeemed, 200)
	a.assertAPIResponse(jsonObject(t, redeemed), old, first, "read")
	a.assertAPIResponse(a.apiRefresh(rt, "", "", 200), old, first, "read")
	a.assertAPIResponse(a.apiRefresh(rt, qualified, uri, 200), next, qualified, "read")
	combined := apiCodeForm(a.apiCode(a.member, first+" "+qualified))
	one := a.scopeRequest(combined, old.DefaultURI, "")
	a.status(one, 200)
	tokens := jsonObject(t, one)
	a.assertAPIResponse(tokens, old, first, "read")
	a.assertAPIResponse(a.apiRefresh(tokens["refresh_token"].(string), "", uri, 200), next, qualified, "read")

	environment := newAccessFixture(t)
	separate := environment.register(environment.member.OrganizationID, uri)
	deny(environment, separate, moved)
	for _, action := range []string{"delete", "purge"} {
		a.manage("POST", path+"/lifecycle", fmt.Sprintf(`{"operation":%q,"expectedRevision":%d}`, action, old.Revision), 200)
		old.Revision++
	}
	a.introspect(originalVerifier, raw, 401, false)
	a.invalidRefresh(exampleClientID, rt)
	a.assertAPIResponse(a.apiRefresh(current["refresh_token"].(string), "", "", 200), next, qualified, "read")
}
