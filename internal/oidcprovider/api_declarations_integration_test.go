//go:build integration

package oidcprovider

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/identity"
)

func TestApplicationPermissions(t *testing.T) {
	a := newAccessFixture(t)
	owner, org := a.member.OrganizationID, a.otherMember.OrganizationID
	r := a.register(owner, "https://declared.example.test")
	other := a.register(owner, "https://different.example.test")
	uri := r.ResourceURI
	read, write := r.ScopeToken("read"), r.ScopeToken("write")
	list := func(o, declared, approved string) {
		t.Helper()
		path := appRoot + o + "/api-access/" + exampleClientID
		v := a.manage("GET", path, "", 200)
		data, err := json.Marshal(v)
		var page identity.Page[identity.ApplicationPermissionSet]
		if err != nil || json.Unmarshal(data, &page) != nil || len(page.Items) != 1 {
			t.Fatal("expected one permission set", v)
		}
		item := page.Items[0]
		if item.ResourceID != r.ID || item.ResourceURI != uri || !item.Enabled || !slices.Equal(item.Declared, strings.Fields(declared)) ||
			!slices.Equal(item.Approved, strings.Fields(approved)) || item.Preauthorized != (o == org && approved != "") || item.OfflineConsent {
			t.Fatal("wrong declaration or organization approval", item)
		}
		for _, s := range item.Scopes {
			if s.ID == "" || s.Description == "" || s.ConsentBy != "member" || !slices.ContainsFunc(r.Scopes, func(w identity.APIScope) bool { return w.ID == s.ID && w.Name == s.Name }) {
				t.Fatal("missing or foreign definition", s)
			}
		}
		if len(a.manage("GET", path+"?after="+r.ID, "", 200)["items"].([]any)) != 0 {
			t.Fatal("repeated page")
		}
	}
	const declare = `[{"authority":"client","scopes":["read","write"]}]`
	const clear = `[{"authority":"client","scopes":[]}]`
	a.decide(owner, r.ID, `[{"authority":"client","scopes":["read"]}]`, 200)
	a.manage("GET", appRoot+owner+"/api-access/"+exampleClientID+"?all=true", "", 400)
	list(org, "read", "")
	deny := func(scope, target, kind string) {
		t.Helper()
		req, _ := a.scopeLogin(org, scope, "none", target)
		requireAuthorizationError(t, req, kind)
	}
	deny(read, uri, "consent_required")
	deny(other.ScopeToken("read"), other.ResourceURI, "invalid_target")
	a.decide(org, r.ID, declare, 403)
	a.decide(org, r.ID, `[{"authority":"consumer","scopes":["read"],"preauthorized":true}]`, 200)
	token, refresh := a.selectToken(apiCodeForm(a.apiCode(a.otherMember, read, uri)), uri, "", read)
	verifier := a.verifierFor(r, org)
	pending := apiCodeForm(a.apiCode(a.otherMember, read, uri))
	a.decide(owner, r.ID, declare, 200)
	a.decide(owner, r.ID, `[{"authority":"consumer","scopes":["write"]}]`, 200)
	list(owner, "read write", "write")
	list(org, "read write", "read")
	deny(write, uri, "consent_required")
	a.decide(owner, r.ID, clear, 200)
	list(owner, "", "write")
	list(org, "", "read")
	a.selectToken(pending, uri, "", read)
	_, refresh = a.selectToken(refresh, uri, "", read)
	silent, proof := a.scopeLogin(org, read, "none", uri)
	a.selectToken(apiCodeForm(consentedCode(t, silent), proof), uri, "", read)
	a.decide(owner, r.ID, declare, 200)
	if a.introspect(verifier, token, 200, false)["active"] != true {
		t.Fatal("declaration edit recalled authorized access")
	}
	a.selectToken(refresh, uri, "", read)
	a.decide(owner, r.ID, clear, 200)
	// Withdrawing the last local approval also removes the API from this
	// organization's view until the application declares it again.
	path := appRoot + org + "/api-access/" + exampleClientID + "/" + r.ID
	a.manage("PUT", path, `{"expectedReview":"`+a.review(org, r.ID, 200)+`","decisions":[{"authority":"consumer","scopes":[]}]}`, 200)
	a.review(org, r.ID, 404)
	a.decide(owner, r.ID, declare, 200)
	list(org, "read write", "")
	deny(read, uri, "invalid_scope")
	if a.introspect(verifier, token, 200, false)["active"] != false {
		t.Fatal("redeclaration reinstated withdrawn access")
	}
}
