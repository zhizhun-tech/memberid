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

func newSessionRefreshFixture(t *testing.T) *fixture {
	t.Helper()
	f := newFixture(t)
	f.updateClient(exampleClientID, func(c *config.Client) { c.SessionRefresh = true })
	return f
}

func TestSessionRefreshPolicy(t *testing.T) {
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
	f.updateClient(exampleClientID, func(c *config.Client) { c.SessionRefresh = true })
	discovery := f.call(browserClient(), "GET", "/.well-known/openid-configuration", nil, nil)
	f.status(discovery, 200)
	metadata := jsonObject(t, discovery)
	if !slices.Contains(metadata["grant_types_supported"].([]any), "refresh_token") ||
		slices.Contains(metadata["scopes_supported"].([]any), "offline_access") {
		t.Fatal("session-only discovery advertised the wrong policy")
	}
	denied, _ := f.authorization(exampleClientID, "openid offline_access", nil)
	requireAuthorizationError(t, denied, "invalid_scope")
	page, verifier = f.loginPage(exampleClientID, "openid profile")
	if !strings.Contains(page.body, "renew access only during this MemberID sign-in") || strings.Contains(page.body, "offline") {
		t.Fatal("expected session-only consent")
	}
	initial := f.exchange(exampleClientID, f.complete(page, f.member.ID), verifier)
	f.status(initial, 200)
	tokens := jsonObject(t, initial)
	secret := tokens["refresh_token"].(string)
	if tokens["scope"] != "openid profile" || len(secret) != 43 || f.signedClaims(tokens["id_token"].(string))["nonce"] != "example-nonce" {
		t.Fatal("unexpected session grant")
	}
	denied = f.refresh(exampleClientID, secret, "openid offline_access")
	f.status(denied, 400)
	if jsonObject(t, denied)["error"] != "invalid_scope" {
		t.Fatal("session renewal accepted offline scope")
	}
	next := f.refresh(exampleClientID, secret, "openid")
	f.status(next, 200)
	rotated := jsonObject(t, next)
	if rotated["refresh_token"] == secret || rotated["scope"] != "openid" {
		t.Fatal("rotation did not narrow the session grant")
	}
	f.status(f.userinfo(rotated["access_token"].(string)), 200)
	f.invalidRefresh(exampleClientID, secret)
	f.invalidRefresh(exampleClientID, rotated["refresh_token"].(string))
	f.status(f.userinfo(rotated["access_token"].(string)), 401)
}

func TestSessionRefreshDeadlines(t *testing.T) {
	for _, limit := range []string{"sign-in", "idle", "absolute"} {
		t.Run(limit, func(t *testing.T) {
			f := newSessionRefreshFixture(t)
			start := time.Now().UTC().Truncate(time.Microsecond)
			var elapsed atomic.Int64
			f.service.now = func() time.Time { return start.Add(time.Duration(elapsed.Load())) }
			switch limit {
			case "sign-in":
				f.service.browserSSOLifetime = 17 * time.Minute
			case "idle":
				f.updateClient(exampleClientID, func(c *config.Client) { c.GrantIdleMinutes = 17 })
			case "absolute":
				f.updateClient(exampleClientID, func(c *config.Client) { c.GrantMaxAgeMinutes = 17 })
			}
			tokens := f.tokens()
			secret := tokens["refresh_token"].(string)
			_, id := f.grantTarget(secret)
			initial, err := InspectGrant(t.Context(), f.store, id)
			if err != nil {
				t.Fatal(err)
			}
			deadline := start.Add(17 * time.Minute)
			if limit == "absolute" {
				deadline = initial.AuthenticatedAt.Add(17 * time.Minute).Truncate(time.Microsecond)
			}
			if !initial.ExpiresAt.Equal(deadline) {
				t.Fatal("initial session grant exceeded its limit")
			}
			if limit != "idle" {
				elapsed.Store(int64(11 * time.Minute))
				f.status(f.userinfo(tokens["access_token"].(string)), 401)
				r := f.refresh(exampleClientID, secret, "")
				f.status(r, 200)
				next := jsonObject(t, r)
				secret = next["refresh_token"].(string)
				if f.signedClaims(next["access_token"].(string))["exp"] != float64(deadline.Unix()) {
					t.Fatal("replacement outlived its source")
				}
				elapsed.Store(int64(deadline.Sub(start) - idTokenLifetime))
				f.invalidRefresh(exampleClientID, secret)
				silent, _ := f.authorization(exampleClientID, "openid", url.Values{"prompt": {"none"}})
				requireAuthorizationError(t, f.call(f.browser, "GET", silent.header.Get("Location"), nil, nil), "login_required")
			}
			elapsed.Store(int64(deadline.Sub(start)))
			f.invalidRefresh(exampleClientID, secret)
		})
	}
}

func TestSessionRefreshEndsWithAuthority(t *testing.T) {
	for _, reason := range []string{"logout", "blocked", "withdrawn", "policy"} {
		t.Run(reason, func(t *testing.T) {
			f := newSessionRefreshFixture(t)
			tokens := f.tokens()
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
				session := false
				management := identity.NewManagementService(f.store, nil, nil, 0)
				_, err := management.UpdateOIDCApplication(t.Context(), identity.OperatorPrincipal(), "", exampleClientID,
					identity.OIDCApplicationChange{ExpectedRevision: 1, DisplayName: "Web", RedirectURIs: []string{callback}, Refresh: true, SessionRefresh: &session},
					f.service.configuration.OIDCURLPolicy())
				if err != nil {
					t.Fatal(err)
				}
			}
			f.invalidRefresh(exampleClientID, secret)
			f.status(f.userinfo(tokens["access_token"].(string)), 401)
		})
	}
}

func TestSessionRefreshAcrossReplicas(t *testing.T) {
	f := newSessionRefreshFixture(t)
	secret := f.tokens()["refresh_token"].(string)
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

func TestSessionRefreshAPIApprovals(t *testing.T) {
	f := newAccessFixture(t)
	var elapsed atomic.Int64
	f.service.now = func() time.Time { return time.Now().Add(time.Duration(elapsed.Load())) }
	org := f.member.OrganizationID
	reg, err := f.store.OIDCClient(t.Context(), exampleClientID)
	if err != nil {
		t.Fatal(err)
	}
	f.manage("PATCH", "/api/v1/oidc-applications/"+exampleClientID, fmt.Sprintf(
		`{"expectedRevision":%d,"displayName":"Web","redirectUris":[%q],"sessionRefresh":true}`, reg.Revision, callback), 200)
	api := f.register(org, "https://reports.example.test")
	read := api.ScopeToken("read")
	request := func() (reply, string) {
		return f.authorization(exampleClientID, "openid "+read, url.Values{"resource": {api.ResourceURI}, "memberid_organization": {org}})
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
	if !strings.Contains(page.body, "Read totals") || !strings.Contains(page.body, "renew access only during this MemberID sign-in") ||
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
	elapsed.Store(int64(11 * time.Minute))
	issuer, keys := f.server.URL, f.service.configuration.JWKS()
	if _, err := verifyAPIJWT(original["access_token"].(string), issuer, keys, api, f.service.now()); err == nil {
		t.Fatal("original API token still valid")
	}
	result := f.refresh(exampleClientID, secret, "")
	f.status(result, 200)
	next := jsonObject(t, result)
	claims, err := verifyAPIJWT(next["access_token"].(string), issuer, keys, api, f.service.now())
	if err != nil || claims.Scope != read || claims.OrganizationID != org || claims.Subject != f.member.ID ||
		claims.ClientID != exampleClientID || next["expires_in"].(float64) > 600 {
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
