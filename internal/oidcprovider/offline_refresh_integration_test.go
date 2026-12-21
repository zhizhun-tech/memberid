//go:build integration

package oidcprovider

import (
	"fmt"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/identity"
)

func TestExplicitOfflineRenewal(t *testing.T) {
	f := newFixture(t)
	page, verifier := f.loginPage(exampleClientID, "openid")
	page = f.verifyPhone(page)
	if !strings.Contains(page.body, "no access renewal") {
		t.Fatal("disabled renewal not disclosed")
	}
	disabled := f.exchange(exampleClientID, f.complete(page, f.member.ID), verifier)
	f.status(disabled, 200)
	if jsonObject(t, disabled)["refresh_token"] != nil {
		t.Fatal("renewal enabled by default")
	}
	denied, _ := f.authorization(exampleClientID, "openid offline_access", nil)
	requireAuthorizationError(t, denied, "invalid_scope")
	f.updateClient(exampleClientID, func(c *config.Client) { c.Refresh = true })
	discovery := f.call(browserClient(), "GET", "/.well-known/openid-configuration", nil, nil)
	f.status(discovery, 200)
	metadata := jsonObject(t, discovery)
	if !slices.Contains(metadata["grant_types_supported"].([]any), "refresh_token") ||
		!slices.Contains(metadata["scopes_supported"].([]any), "offline_access") {
		t.Fatal("offline discovery advertised the wrong policy")
	}
	page, verifier = f.loginPage(exampleClientID, "openid profile")
	initial := f.exchange(exampleClientID, f.complete(page, f.member.ID), verifier)
	f.status(initial, 200)
	tokens := jsonObject(t, initial)
	if tokens["refresh_token"] != nil {
		t.Fatal("registration alone enabled renewal")
	}
	if err := f.service.Cleanup(t.Context()); err != nil {
		t.Fatal(err)
	}
	f.status(f.userinfo(tokens["access_token"].(string)), 200)
}

func TestOfflineRefreshEndsWithAuthority(t *testing.T) {
	for _, reason := range []string{"logout", "blocked", "withdrawn", "policy"} {
		t.Run(reason, func(t *testing.T) {
			f := newConfiguredFixture(t, true)
			tokens := f.refreshTokens()
			secret := tokens["refresh_token"].(string)
			switch reason {
			case "logout":
				f.status(f.call(f.browser, "GET", "/oauth/logout?"+url.Values{"id_token_hint": {tokens["id_token"].(string)}}.Encode(), nil, nil), 302)
			case "blocked":
				if _, err := f.store.SetManualBlock(t.Context(), identity.OperatorPrincipal(), f.member.OrganizationID, f.member.ID, true); err != nil {
					t.Fatal(err)
				}
			case "withdrawn":
				session, grant := f.grantTarget(secret)
				f.status(f.revokeFromPage(f.signIns(), session, grant), 200)
			case "policy":

				management := identity.NewManagementService(f.store, nil, nil, 0)
				_, err := management.UpdateOIDCApplication(t.Context(), identity.OperatorPrincipal(), "", exampleClientID,
					identity.OIDCApplicationChange{ExpectedRevision: 1, DisplayName: "Web", RedirectURIs: []string{callback}, Refresh: false},
					f.service.configuration.OIDCURLPolicy())
				if err != nil {
					t.Fatal(err)
				}
			}
			if reason == "policy" {
				r := f.refresh(exampleClientID, secret, "")
				f.status(r, 400)
				if jsonObject(t, r)["error"] != "unauthorized_client" {
					t.Fatal("disabled registration may not refresh")
				}
			} else {
				f.invalidRefresh(exampleClientID, secret)
			}
			f.status(f.userinfo(tokens["access_token"].(string)), 401)
		})
	}
}

func TestOfflineRefreshAcrossReplicas(t *testing.T) {
	f := newConfiguredFixture(t, true)
	secret := f.refreshTokens()["refresh_token"].(string)
	store, err := identity.Open(t.Context(), f.store.Database().Config().ConnString())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	service, err := New(f.service.configuration, store, f.service.phone, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	replica := *f
	replica.server = httptest.NewServer(service)
	defer replica.server.Close()
	results := make(chan reply, 2)
	start := make(chan struct{})
	for _, instance := range []*fixture{f, &replica} {
		go func() {
			<-start
			results <- instance.refresh(exampleClientID, secret, "")
		}()
	}
	close(start)
	first, second := <-results, <-results
	if first.status != 200 {
		first, second = second, first
	}
	f.status(first, 200)
	f.status(second, 400)
	successor := jsonObject(t, first)
	replica.invalidRefresh(exampleClientID, successor["refresh_token"].(string))
	f.status(f.userinfo(successor["access_token"].(string)), 401)
}

func TestOfflineRefreshAPIApprovals(t *testing.T) {
	f := newAccessFixture(t)
	var elapsed atomic.Int64
	f.service.now = func() time.Time { return time.Now().Add(time.Duration(elapsed.Load())) }
	org := f.member.OrganizationID
	reg, err := f.store.OIDCClient(t.Context(), exampleClientID)
	if err != nil {
		t.Fatal(err)
	}
	f.manage("PATCH", "/api/v1/oidc-applications/"+exampleClientID, fmt.Sprintf(
		`{"expectedRevision":%d,"displayName":"Web","redirectUris":[%q],"refresh":true}`, reg.Revision, callback), 200)
	api := f.register(org, "https://reports.example.test")
	read := api.ScopeToken("read")
	request := func() (reply, string) {
		return f.authorization(exampleClientID, "openid offline_access "+read, url.Values{"resource": {api.ResourceURI}, "memberid_organization": {org}})
	}
	denied, _ := request()
	requireAuthorizationError(t, denied, "invalid_target")
	f.decide(org, api.ID, `[{"authority":"resource","scopes":["read"]},{"authority":"client","scopes":["read"]},{"authority":"consumer","scopes":["read"]}]`, 200)
	key := f.verifierFor(api, org)
	r, verifier := request()
	f.status(r, 302)
	page := f.call(f.browser, "GET", r.header.Get("Location"), nil, nil)
	if page.status == 303 {
		page = f.call(f.browser, "GET", page.header.Get("Location"), nil, nil)
	}
	f.status(page, 200)
	if !strings.Contains(page.body, "Read totals") || !strings.Contains(page.body, "offline access") ||
		strings.Contains(page.body, "offlineConsent") {
		t.Fatal("missing API permission or wrong consent policy")
	}
	missing := f.submit(page.body, "continue", url.Values{"member": {f.member.ID}})
	f.status(missing, 200)
	issued := f.exchange(exampleClientID, f.complete(missing, f.member.ID), verifier)
	f.status(issued, 200)
	original := jsonObject(t, issued)
	secret := original["refresh_token"].(string)
	f.invalidRefresh(secondClientID, secret)
	f.status(f.refresh(exampleClientID, secret, api.ScopeToken("write")), 400)
	elapsed.Store(int64(61 * time.Minute))
	issuer, keys := f.server.URL, f.service.configuration.JWKS()
	if _, err := verifyAPIJWT(original["access_token"].(string), issuer, keys, api, f.service.now()); err == nil {
		t.Fatal("original API token still valid")
	}
	result := f.refresh(exampleClientID, secret, "")
	f.status(result, 200)
	next := jsonObject(t, result)
	claims, err := verifyAPIJWT(next["access_token"].(string), issuer, keys, api, f.service.now())
	if err != nil || claims.Scope != read || claims.OrganizationID != org || claims.Subject != f.member.ID ||
		claims.ClientID != exampleClientID || next["expires_in"].(float64) > 3600 {
		t.Fatal("invalid renewed API access", err)
	}
	oldID, newID := f.signedClaims(original["id_token"].(string)), f.signedClaims(next["id_token"].(string))
	if newID["auth_time"] != oldID["auth_time"] || newID["sid"] != oldID["sid"] || newID["nonce"] != nil {
		t.Fatal("rotation changed the source sign-in")
	}
	access := next["access_token"].(string)
	evidence := f.introspect(key, access, 200, true)
	if evidence["auth_time"] != oldID["auth_time"] || evidence["auth_time"] == nil ||
		claims.IssuedAt.AsTime().Unix()-int64(evidence["auth_time"].(float64)) < 600 {
		t.Fatal("new access token hid stale authentication")
	}
	f.decide(org, api.ID, `[{"authority":"consumer","scopes":[]}]`, 200)
	if info := f.introspect(key, access, 200, true); info["active"] != false || len(info) != 1 {
		t.Fatal("withdrawal left authentication evidence available")
	}
	f.requireAPIGrantRevoked(next["access_token"].(string))
	f.invalidRefresh(exampleClientID, next["refresh_token"].(string))
}
