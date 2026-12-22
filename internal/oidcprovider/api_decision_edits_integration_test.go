//go:build integration

package oidcprovider

import (
	"net/url"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/identity"
)

func TestAPIPermissionContinuity(t *testing.T) {
	for _, role := range []string{"resource", "client", "consumer"} {
		t.Run(role, func(t *testing.T) {
			a := newAccessFixture(t)
			ctx := a.authenticatedRenewalContext()
			org, other := a.member.OrganizationID, a.otherMember.OrganizationID
			r := a.register(org, "https://totals.example.test")
			read, write := r.ScopeToken("read"), r.ScopeToken("write")
			both := `[{"authority":"resource","scopes":["read","write"]},{"authority":"client","scopes":["read","write"]},{"authority":"consumer","scopes":["read","write"]}]`
			a.decide(org, r.ID, both, 200)
			a.decide(other, r.ID, `[{"authority":"consumer","scopes":["read"]}]`, 200)
			issue := func(m identity.Member, scopes string) map[string]any {
				t.Helper()
				code, proof := a.apiCode(m, scopes, r.ResourceURI)
				result := a.exchange(exampleClientID, code, proof)
				a.status(result, 200)
				return jsonObject(t, result)
			}
			kept, combined, independent := issue(a.member, read), issue(a.member, read+" "+write), issue(a.otherMember, read)
			key := a.verifierFor(r, org)
			good, bad := kept["refresh_token"].(string), combined["refresh_token"].(string)
			allowed, err := a.service.storage.TokenRequestByRefreshToken(ctx, good)
			if err != nil {
				t.Fatal(err)
			}
			revoked, err := a.service.storage.TokenRequestByRefreshToken(ctx, bad)
			if err != nil {
				t.Fatal(err)
			}
			lost, v := a.apiCode(a.member, read+" "+write, r.ResourceURI)
			pending, proof := a.apiCode(a.member, read, r.ResourceURI)
			a.decide(org, r.ID, `[{"authority":"`+role+`","scopes":["read"]}]`, 200)
			if role == "client" {
				// Changing the static declaration leaves prior consent and
				// the consumer's independently reviewed permissions in place.
				if a.introspect(key, combined["access_token"].(string), 200, false)["active"] != true {
					t.Fatal("removing a declaration recalled a token")
				}
				if _, _, _, err := a.service.storage.CreateAccessAndRefreshTokens(ctx, revoked, bad); err != nil {
					t.Fatal("declaration edit interrupted renewal", err)
				}
				a.status(a.exchange(exampleClientID, lost, v), 200)
				a.status(a.exchange(exampleClientID, pending, proof), 200)
				a.status(a.refresh(exampleClientID, independent["refresh_token"].(string), ""), 200)
				return
			}
			a.requireAPIGrantRevoked(combined["access_token"].(string))
			if a.introspect(key, combined["access_token"].(string), 200, false)["active"] != false {
				t.Fatal("combined grant survived")
			}
			if a.introspect(key, kept["access_token"].(string), 200, false)["active"] != true {
				t.Fatal("read grant lost")
			}
			if _, _, _, err := a.service.storage.CreateAccessAndRefreshTokens(ctx, revoked, bad); err == nil {
				t.Fatal("withdrawn refresh completed")
			}
			if _, _, _, err := a.service.storage.CreateAccessAndRefreshTokens(ctx, allowed, good); err != nil {
				t.Fatal("unaffected refresh failed", err)
			}
			if role != "consumer" {
				a.decide(org, r.ID, `[{"authority":"`+role+`","scopes":["read","write"]}]`, 200)
			}
			start, _ := a.authorization(exampleClientID, "openid "+write, url.Values{"resource": {r.ResourceURI}, "memberid_organization": {org}})
			requireAuthorizationError(t, start, "invalid_scope")
			a.decide(org, r.ID, both, 200)
			a.status(a.exchange(exampleClientID, lost, v), 400)
			a.status(a.exchange(exampleClientID, pending, proof), 200)
			a.invalidRefresh(exampleClientID, bad)
			a.status(a.refresh(exampleClientID, independent["refresh_token"].(string), ""), 200)
			issue(a.member, read+" "+write)
		})
	}
}
