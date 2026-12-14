//go:build integration

package oidcprovider

import (
	"encoding/base64"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/zhizhun-tech/memberid/internal/identity"
)

func basicCredential(id, secret string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(id+":"+secret))
}

func TestAPIVerifierIntrospection(t *testing.T) {
	a := newAccessFixture(t)
	org, other := a.member.OrganizationID, a.otherMember.OrganizationID
	r := a.register(org, "https://reports.example.test")
	b := a.register(org, "https://totals.example.test")
	for _, resource := range []identity.APIResource{r, b} {
		a.decide(org, resource.ID, `[{"authority":"resource","scopes":["read"]},{"authority":"client","scopes":["read"]},{"authority":"consumer","scopes":["read"]}]`, 200)
		a.decide(other, resource.ID, `[{"authority":"consumer","scopes":["read"]}]`, 200)
	}
	change := func(resource identity.APIResource, consumer, operation string, revision, status int) string {
		t.Helper()
		path := "/api/organizations/" + org + "/api-resources/" + resource.ID + "/verifiers"
		out := a.manage("POST", path, fmt.Sprintf(`{"operation":%q,"organizationId":%q,"expectedResourceRevision":1,"expectedRevision":%d}`, operation, consumer, revision), status)
		if status != 200 || operation == "revoke" {
			if out["secret"] != nil || out["verifierId"] != nil || out["current"] == true {
				t.Fatal("unexpected credential")
			}
			return ""
		}
		secret := out["secret"].(string)
		if out["revision"] != float64(revision+1) || out["organizationId"] != consumer || out["current"] != true || secret == "" {
			t.Fatal("incorrect verifier")
		}
		identifier := out["verifierId"].(string)
		list := fmt.Sprint(a.manage("GET", path, "", 200))
		if len(identifier) != 36 || identifier[14] != '4' || !strings.Contains(list, identifier) || strings.Contains(list, secret) {
			t.Fatal("verifier list lost its public ID or disclosed a secret")
		}
		return basicCredential(identifier, secret)
	}
	first := change(r, org, "issue", 0, 200)
	change(r, org, "issue", 0, 409)
	second := change(b, org, "issue", 0, 200)
	foreign := change(r, other, "issue", 0, 200)
	tokens := func(member identity.Member, resource identity.APIResource) map[string]any {
		t.Helper()
		code, verifier := a.apiCode(member, resource.ScopeToken("read"), resource.ResourceURI)
		result := a.exchange(exampleClientID, code, verifier)
		if result.status != 200 {
			t.Fatal("exchange failed")
		}
		return jsonObject(t, result)
	}
	inspect := func(key, raw string, status int, active bool) map[string]any {
		t.Helper()
		res := a.call(browserClient(), "POST", "/oauth/introspect", url.Values{"token": {raw}}, map[string]string{"Authorization": key})
		if res.status != status || res.header.Get("Cache-Control") != "no-store" {
			t.Fatalf("introspection status %d, expected %d and no-store", res.status, status)
		}
		if status != 200 {
			return nil
		}
		info := jsonObject(t, res)
		if info["active"] != active || !active && len(info) != 1 {
			t.Fatal("wrong activity or excess disclosure")
		}
		return info
	}
	grant := tokens(a.member, r)
	raw := grant["access_token"].(string)
	client := basicCredential(exampleClientID, a.secret)
	inspect(client, raw, 200, true)
	mixed := a.call(browserClient(), "POST", "/oauth/introspect", url.Values{"token": {raw}, "client_id": {secondClientID}}, map[string]string{"Authorization": client})
	a.status(mixed, 401)
	info := inspect(first, raw, 200, true)
	if len(info) != 8 || info["sub"] != a.member.ID || info["client_id"] != exampleClientID || info["org_id"] != org || info["scope"] != r.ScopeToken("read") || !slices.Equal(info["aud"].([]any), []any{r.ResourceURI}) || info["exp"] == nil || info["iss"] != a.server.URL {
		t.Fatal("wrong verifier metadata")
	}
	inspect(second, raw, 200, false)
	inspect(foreign, raw, 200, false)
	inspect(first, grant["refresh_token"].(string), 200, false)
	inspect(first, grant["id_token"].(string), 200, false)
	inspect(first, "unrecognized", 200, false)
	inspect(first, "", 400, false)
	inspect(basicCredential("_verify.unknown", a.secret), raw, 401, false)
	for _, path := range []string{"/oauth/token", "/oauth/revoke"} {
		res := a.call(browserClient(), "POST", path, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {grant["refresh_token"].(string)}, "token": {raw}}, map[string]string{"Authorization": first})
		if res.status != 401 {
			t.Fatalf("verifier at %s returned %d", path, res.status)
		}
	}
	rotated := change(r, org, "issue", 1, 200)
	inspect(first, raw, 401, false)
	inspect(rotated, raw, 200, true)
	now := a.service.now
	a.service.now = func() time.Time { return now().Add(accessLifetime) }
	inspect(rotated, raw, 200, false)
	a.service.now = now
	session, id := a.grantTarget(grant["refresh_token"].(string))
	a.status(a.revokeFromPage(a.signIns(), session, id), 200)
	inspect(rotated, raw, 200, false)
	otherAPI := tokens(a.member, b)["access_token"].(string)
	inspect(second, otherAPI, 200, true)
	inspect(rotated, otherAPI, 200, false)
	otherOrg := tokens(a.otherMember, r)["access_token"].(string)
	inspect(foreign, otherOrg, 200, true)
	inspect(rotated, otherOrg, 200, false)
	a.decide(other, r.ID, `[{"authority":"consumer","scopes":[]}]`, 200)
	inspect(foreign, otherOrg, 200, false)
	change(r, org, "revoke", 2, 200)
	inspect(rotated, raw, 401, false)
	inspect(second, otherAPI, 200, true)
	if _, err := a.store.Database().Exec(t.Context(), "UPDATE authentication_sessions SET revoked_at=now()"); err != nil {
		t.Fatal(err)
	}
	inspect(second, otherAPI, 200, false)
}
