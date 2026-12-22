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

	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/identity"
)

func basicCredential(id, secret string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(id+":"+secret))
}

func (a *accessFixture) approvedReadAPI() identity.APIResource {
	a.t.Helper()
	org := a.member.OrganizationID
	api := a.register(org, "https://reports.example.test")
	a.decide(org, api.ID, `[{"authority":"resource","scopes":["read"]},{"authority":"client","scopes":["read"]},{"authority":"consumer","scopes":["read"]}]`, 200)
	return api
}

func (a *accessFixture) verifierFor(api identity.APIResource, consumer string) string {
	a.t.Helper()
	result := a.manage("POST", "/api/v1/organizations/"+api.OwnerOrganizationID+"/api-resources/"+api.ID+"/verifiers",
		fmt.Sprintf(`{"operation":"issue","displayName":"Reader","organizationIds":[%q],"expectedResourceRevision":%d,"expectedRevision":0}`, consumer, api.Revision), 200)
	return basicCredential(result["credentialId"].(string), result["secret"].(string))
}

func (a *accessFixture) introspect(key, token string, status int, withTime bool) map[string]any {
	a.t.Helper()
	form := url.Values{"token": {token}}
	if withTime {
		form.Set("memberid_auth_time", "true")
	}
	r := a.call(browserClient(), "POST", "/oauth/introspect", form, map[string]string{"Authorization": key})
	if r.status != status || r.header.Get("Cache-Control") != "no-store" {
		a.t.Fatalf("introspection status %d, expected %d and no-store", r.status, status)
	}
	return jsonObject(a.t, r)
}

func TestIntrospectionUnavailable(t *testing.T) {
	a := newAccessFixture(t)
	api := a.approvedReadAPI()
	key := a.verifierFor(api, a.member.OrganizationID)
	code, verifier := a.apiCode(a.member, api.ScopeToken("read"), api.ResourceURI)
	access := jsonObject(t, a.exchange(exampleClientID, code, verifier))["access_token"].(string)
	client := basicCredential(exampleClientID, a.secret)
	eventSQL(t, a.fixture, "ALTER TABLE oauth_api_verifiers RENAME TO unavailable")
	if info := a.introspect(key, access, 500, true); info["error"] != "server_error" {
		t.Fatal("verifier storage failure reported as a credential decision")
	}
	eventSQL(t, a.fixture, "ALTER TABLE unavailable RENAME TO oauth_api_verifiers")
	for _, table := range []string{"oidc_access_tokens", "authentication_factors"} {
		eventSQL(t, a.fixture, "ALTER TABLE "+table+" RENAME TO unavailable")
		for _, credential := range []string{key, client} {
			info := a.introspect(credential, access, 500, credential == key)
			if info["error"] != "server_error" || info["active"] != nil || info["auth_time"] != nil {
				t.Fatal("storage failure returned a token decision")
			}
		}
		eventSQL(t, a.fixture, "ALTER TABLE unavailable RENAME TO "+table)
		for _, credential := range []string{key, client} {
			if a.introspect(credential, access, 200, credential == key)["active"] != true {
				t.Fatal("verification did not recover")
			}
		}
	}
}

func TestAPIIntrospectionTransitions(t *testing.T) {
	for _, change := range []string{"block", "binding", "organization", "client", "sign-in", "logout"} {
		t.Run(change, func(t *testing.T) {
			a := newAccessFixture(t)
			ctx, operator := t.Context(), identity.OperatorPrincipal()
			a.updateClient(exampleClientID, func(c *config.Client) { c.BackchannelLogoutURI = "https://example.com/logout" })
			api := a.approvedReadAPI()
			member := a.member
			if change == "block" || change == "binding" || change == "organization" {
				member = a.otherMember
				a.decide(member.OrganizationID, api.ID, `[{"authority":"consumer","scopes":["read"]}]`, 200)
			}
			org := member.OrganizationID
			key := a.verifierFor(api, org)
			if change == "sign-in" {
				// The setup browser shares SSO with the administrator.
				// End only a separate sign-in owned by this Member.
				a.browser = browserClient()
				eventSQL(t, a.fixture, "UPDATE phone_challenges SET created_at=created_at-interval '2 minutes' WHERE consumed_at IS NOT NULL")
			}
			code, proof := a.apiCode(member, api.ScopeToken("read"), api.ResourceURI)
			issued := a.exchange(exampleClientID, code, proof)
			a.status(issued, 200)
			tokens := jsonObject(t, issued)
			access := tokens["access_token"].(string)
			if a.introspect(key, access, 200, true)["active"] != true {
				t.Fatal("expected current access")
			}
			var err error
			switch change {
			case "block":
				_, err = a.store.SetManualBlock(ctx, operator, org, member.ID, true)
			case "binding":
				factor, e := a.store.PhoneFactor(ctx, "+8619900000001")
				if e != nil {
					t.Fatal(e)
				}
				err = a.store.RevokeBinding(ctx, operator, org, member.ID, factor.ID)
			case "organization":
				disabled := "disabled"
				_, err = a.store.UpdateOrganization(ctx, operator, org, identity.OrganizationChange{Status: &disabled})
			case "client":
				reg, e := a.store.OIDCClient(ctx, exampleClientID)
				if e != nil {
					t.Fatal(e)
				}
				a.manage("PATCH", "/api/v1/oidc-applications/"+exampleClientID, fmt.Sprintf(`{"expectedRevision":%d,"enabled":false}`, reg.Revision), 200)
			case "sign-in":
				session, _ := a.grantTarget(tokens["refresh_token"].(string))
				a.status(a.revokeFromPage(a.signIns(), session, ""), 200)
			case "logout":
				page := a.call(a.browser, "GET", "/oauth/logout", nil, nil)
				a.status(a.logoutConfirmation(page, "cancel"), 200)
				if a.introspect(key, access, 200, true)["active"] != true {
					t.Fatal("cancellation invalidated access")
				}
				a.status(a.logoutConfirmation(page, "confirm"), 302)
			}
			if err != nil {
				t.Fatal(err)
			}
			// Check before any logout delivery. Disabling the organization
			// also retires its verifier, so only the client can query the grant.
			if change == "logout" {
				if a.introspect(key, access, 200, true)["active"] != true {
					t.Fatal("ordinary logout revoked independent offline access")
				}
			} else if change == "organization" {
				a.introspect(key, access, 401, true)
				if a.introspect(basicCredential(exampleClientID, a.secret), access, 200, false)["active"] != false {
					t.Fatal("disabled organization retained access")
				}
			} else if info := a.introspect(key, access, 200, true); info["active"] != false || len(info) != 1 {
				t.Fatal("old authorization or authentication evidence survived")
			}
			batch, err := a.service.claimLogouts(ctx, 10)
			if err != nil {
				t.Fatal(err)
			}
			if change == "sign-in" || change == "logout" {
				if len(batch) != 1 || batch[0].sid != a.signedClaims(tokens["id_token"].(string))["sid"] || batch[0].subject != member.ID {
					t.Fatal("missing or misdirected logout")
				}
			} else if len(batch) != 0 {
				t.Fatal("eligibility change sent a logout notification")
			}
		})
	}
}

func TestMemberBlockEndsPriorAccess(t *testing.T) {
	a := newAccessFixture(t)
	a.updateClient(exampleClientID, func(c *config.Client) {
		c.Refresh = true
	})
	target := a.otherMember
	api := a.approvedReadAPI()
	a.decide(target.OrganizationID, api.ID, `[{"authority":"consumer","scopes":["read"]}]`, 200)
	key := a.verifierFor(api, target.OrganizationID)
	start := func(m identity.Member) (reply, string) {
		t.Helper()
		r, verifier := a.authorization(exampleClientID, "openid offline_access "+api.ScopeToken("read"), url.Values{"prompt": {"consent"},
			"resource": {api.ResourceURI}, "memberid_organization": {m.OrganizationID},
		})
		a.status(r, 302)
		page := a.call(a.browser, "GET", r.header.Get("Location"), nil, nil)
		if page.status == 303 {
			page = a.call(a.browser, "GET", page.header.Get("Location"), nil, nil)
		}
		a.status(page, 200)
		return page, verifier
	}
	issue := func(m identity.Member) map[string]any {
		t.Helper()
		page, verifier := start(m)
		result := a.exchange(exampleClientID, a.complete(page, m.ID), verifier)
		a.status(result, 200)
		return jsonObject(t, result)
	}
	control := issue(a.member)
	original := issue(target)
	access, refresh := original["access_token"].(string), original["refresh_token"].(string)
	session, _ := a.grantTarget(refresh)
	if other, _ := a.grantTarget(control["refresh_token"].(string)); other != session {
		t.Fatal("expected two Members sharing one sign-in")
	}
	page, verifier := start(target)
	pending := a.complete(page, target.ID)
	block := func(value bool) {
		t.Helper()
		if _, err := a.store.SetManualBlock(t.Context(), identity.OperatorPrincipal(), target.OrganizationID, target.ID, value); err != nil {
			t.Fatal(err)
		}
	}
	check := func(active bool) {
		t.Helper()
		if a.introspect(key, access, 200, true)["active"] != active {
			t.Errorf("expected active=%t for the original access token", active)
		}
	}
	check(true)
	block(true)
	check(false)
	block(false)
	check(false)
	a.status(a.refresh(exampleClientID, refresh, ""), 400)
	a.status(a.exchange(exampleClientID, pending, verifier), 400)
	a.status(a.refresh(exampleClientID, control["refresh_token"].(string), ""), 200)
	silent, _ := a.authorization(exampleClientID, "openid", url.Values{
		"memberid_organization": {target.OrganizationID}, "prompt": {"none"},
	})
	a.status(silent, 302)
	silent = a.call(a.browser, "GET", silent.header.Get("Location"), nil, nil)
	if silent.status == 303 {
		silent = a.call(a.browser, "GET", silent.header.Get("Location"), nil, nil)
	}
	requireAuthorizationError(t, silent, "login_required")
	page, verifier = start(target)
	if !strings.Contains(page.body, `id="phone"`) || strings.Contains(page.body, `name="member"`) {
		t.Fatal("old sign-in still offered the restored Member")
	}
	eventSQL(t, a.fixture, "UPDATE phone_challenges SET created_at=created_at-interval '2 minutes' WHERE consumed_at IS NOT NULL")
	page = a.verifyPhone(page)
	result := a.exchange(exampleClientID, a.complete(page, target.ID), verifier)
	a.status(result, 200)
	fresh := jsonObject(t, result)
	block(false)
	if a.introspect(key, fresh["access_token"].(string), 200, true)["active"] != true {
		t.Fatal("fresh authorization did not survive a no-op update")
	}
	check(false)
}

func TestAPIRecentAuthentication(t *testing.T) {
	a := newAccessFixture(t)
	org := a.member.OrganizationID
	api := a.approvedReadAPI()
	key := a.verifierFor(api, org)
	ageManagementLogin(t, a.fixture)
	code, proof := a.apiCode(a.member, api.ScopeToken("read"), api.ResourceURI)
	original := jsonObject(t, a.exchange(exampleClientID, code, proof))
	access := original["access_token"].(string)
	old := a.introspect(key, access, 200, true)["auth_time"].(float64)
	if a.service.now().Unix()-int64(old) < 300 {
		t.Fatal("SSO reuse reset authentication age")
	}
	start := func(age string) (reply, string) {
		t.Helper()
		r, verifier := a.authorization(exampleClientID, "openid "+api.ScopeToken("read"), url.Values{
			"memberid_organization": {org}, "resource": {api.ResourceURI}, "max_age": {age},
		})
		a.status(r, 302)
		page := a.call(a.browser, "GET", r.header.Get("Location"), nil, nil)
		if page.status == 303 {
			page = a.call(a.browser, "GET", page.header.Get("Location"), nil, nil)
		}
		a.status(page, 200)
		if !strings.Contains(page.body, `id="phone"`) {
			t.Fatal("expected fresh authentication")
		}
		return page, verifier
	}
	page, verifier := start("60")
	eventSQL(t, a.fixture, "UPDATE phone_challenges SET created_at=created_at-interval '2 minutes' WHERE consumed_at IS NOT NULL")
	fresh := a.exchange(exampleClientID, a.complete(a.verifyPhone(page), a.member.ID), verifier)
	a.status(fresh, 200)
	tokens := jsonObject(t, fresh)
	id := a.signedClaims(tokens["id_token"].(string))
	info := a.introspect(key, tokens["access_token"].(string), 200, true)
	if info["auth_time"] != id["auth_time"] || info["auth_time"].(float64) <= old ||
		info["sub"] != a.member.ID || info["org_id"] != org || info["client_id"] != exampleClientID {
		t.Fatal("fresh proof did not match the new authorization")
	}
	if a.introspect(key, access, 200, true)["auth_time"] != old {
		t.Fatal("fresh sign-in changed an independent grant")
	}
	// Even when the issuer clock exactly equals the authentication time,
	// max_age=0 requires interaction just like prompt=login.
	now := time.Unix(int64(info["auth_time"].(float64)), 0)
	a.service.now = func() time.Time { return now }
	start("0")
}

func TestAPIVerifierRollingUpdate(t *testing.T) {
	a := newAccessFixture(t)
	api := a.approvedReadAPI()
	org := a.member.OrganizationID
	path := "/api/v1/organizations/" + org + "/api-resources/" + api.ID + "/verifiers"
	original := a.manage("POST", path, fmt.Sprintf(`{"operation":"issue","displayName":"Production","organizationIds":[%q],"expectedResourceRevision":1}`, org), 200)
	update := func(rev int, op, fields string, status int) map[string]any {
		t.Helper()
		return a.manage("POST", path, fmt.Sprintf(`{"operation":%q,"id":%q,"expectedRevision":%d,"expectedResourceRevision":1%s}`, op, original["id"], rev, fields), status)
	}
	key := func(v map[string]any) string {
		return basicCredential(v["credentialId"].(string), v["secret"].(string))
	}
	list := func() map[string]any {
		t.Helper()
		v := a.manage("GET", path, "", 200)["items"].([]any)[0].(map[string]any)
		if v["secret"] != nil || v["secretSha256"] != nil || v["id"] != original["id"] {
			t.Fatal("unsafe or inconsistent list")
		}
		return v
	}
	code, proof := a.apiCode(a.member, api.ScopeToken("read"), api.ResourceURI)
	token := jsonObject(t, a.exchange(exampleClientID, code, proof))["access_token"].(string)
	live := func(replicas ...string) {
		t.Helper()
		for _, credential := range replicas {
			if a.introspect(credential, token, 200, false)["active"] != true {
				t.Fatal("replica lost access")
			}
		}
	}
	const duration = `,"overlapMinutes":60`
	for _, invalid := range []string{"", `,"overlapMinutes":-1`, `,"overlapMinutes":1441`} {
		update(1, "stage", invalid, 400)
	}
	update(1, "issue", duration, 400)
	update(1, "cancel", "", 409)
	old := key(original)
	live(old)
	next := update(1, "stage", duration, 200)
	newKey := key(next)
	if next["previousCredentialId"] != original["credentialId"] || next["credentialId"] == original["credentialId"] || next["overlapping"] != true || next["retireAt"] == nil || next["previousLastUsedAt"] == nil {
		t.Fatal("missing rollover metadata")
	}
	update(1, "finish", "", 409)
	update(2, "stage", duration, 409)
	update(2, "issue", "", 409)
	a.introspect(basicCredential(next["credentialId"].(string), original["secret"].(string)), token, 401, false)
	if list()["lastUsedAt"] != nil {
		t.Fatal("failed authentication counted as successful")
	}
	live(old, newKey)
	if v := list(); v["lastUsedAt"] == nil || v["previousLastUsedAt"] == nil || v["revision"] != float64(2) {
		t.Fatal("missing usage or spurious revision")
	}
	// Roll back a partial deployment, including a lost issuance response.
	cancelled := update(2, "cancel", "", 200)
	if cancelled["credentialId"] != original["credentialId"] || cancelled["retireAt"] != nil || cancelled["secret"] != nil {
		t.Fatal("invalid rollback")
	}
	live(old)
	a.introspect(newKey, token, 401, false)
	replacement := key(update(3, "stage", duration, 200))
	live(old, replacement)
	update(4, "finish", "", 200)
	a.introspect(old, token, 401, false)
	live(replacement)
	pending := update(5, "stage", duration, 200)
	revoke := func(rev int, id any, status int) map[string]any {
		return update(rev, "revokeCredential", fmt.Sprintf(`,"credentialId":%q`, id), status)
	}
	revoke(6, original["credentialId"], 409)
	remaining := revoke(6, pending["credentialId"], 200)
	if remaining["credentialId"] != nil || remaining["retireAt"] != pending["retireAt"] {
		t.Fatal("revocation extended the other credential")
	}
	a.introspect(key(pending), token, 401, false)
	live(replacement)
	update(7, "cancel", "", 409)
	fresh := update(7, "issue", "", 200)
	live(replacement, key(fresh))
	revoke(8, pending["previousCredentialId"], 200)
	a.introspect(replacement, token, 401, false)
	live(key(fresh))
	revoke(9, fresh["credentialId"], 200)
	a.introspect(key(fresh), token, 401, false)
	live(key(update(10, "issue", "", 200)))
}

func TestAPIVerifierScopes(t *testing.T) {
	a := newAccessFixture(t)
	api := a.approvedReadAPI()
	org, other := a.member.OrganizationID, a.otherMember.OrganizationID
	path := "/api/v1/organizations/" + org + "/api-resources/" + api.ID + "/verifiers"
	issue := func(scope string, status int) map[string]any {
		return a.manage("POST", path, `{"operation":"issue","displayName":"Reports","expectedResourceRevision":1,`+scope+"}", status)
	}
	for _, scope := range []string{`"organizationIds":[]`, `"organizationIds":["bad"]`, fmt.Sprintf(`"organizationIds":[%q,%q]`, org, org), fmt.Sprintf(`"allOrganizations":true,"organizationIds":[%q]`, org)} {
		issue(scope, 400)
	}
	key := func(v map[string]any) string {
		return basicCredential(v["credentialId"].(string), v["secret"].(string))
	}
	broad := issue(`"allOrganizations":true`, 200)
	regional := issue(fmt.Sprintf(`"organizationIds":[%q,%q]`, org, other), 200)
	dedicated := a.verifierFor(api, org)
	independent := a.verifierFor(api, org)
	a.decide(other, api.ID, `[{"authority":"consumer","scopes":["read"]}]`, 200)
	token := func(m identity.Member) string {
		code, proof := a.apiCode(m, api.ScopeToken("read"), api.ResourceURI)
		res := a.exchange(exampleClientID, code, proof)
		a.status(res, 200)
		return jsonObject(t, res)["access_token"].(string)
	}
	first, second := token(a.member), token(a.otherMember)
	check := func(k, raw, expected string) {
		t.Helper()
		got := a.introspect(k, raw, 200, true)
		if expected == "" {
			if got["active"] != false || len(got) != 1 {
				t.Fatal("unexpected disclosure")
			}
		} else if got["active"] != true || got["org_id"] != expected || got["auth_time"] == nil {
			t.Fatal("missing authorization")
		}
	}
	for _, k := range []string{key(broad), key(regional), dedicated, independent} {
		check(k, first, org)
	}
	for _, k := range []string{key(broad), key(regional)} {
		check(k, second, other)
	}
	check(dedicated, second, "")
	check(independent, second, "")
	staged := a.manage("POST", path, fmt.Sprintf(`{"operation":"stage","id":%q,"overlapMinutes":1,"expectedRevision":1,"expectedResourceRevision":1}`, regional["id"]), 200)
	narrow := fmt.Sprintf(`{"operation":"update","displayName":"North","id":%q,"organizationIds":[%q],"expectedRevision":2,"expectedResourceRevision":1}`, regional["id"], other)
	out := a.manage("POST", path, narrow, 200)
	if out["id"] != regional["id"] || out["credentialId"] != staged["credentialId"] || out["displayName"] != "North" || out["secret"] != nil {
		t.Fatal("scope edit changed credential or lost name")
	}
	a.manage("POST", path, narrow, 409)
	for _, k := range []string{key(regional), key(staged)} {
		check(k, first, "")
		check(k, second, other)
	}
	check(key(broad), second, other)
	a.decide(other, api.ID, `[{"authority":"consumer","scopes":[]}]`, 200)
	check(key(broad), second, "")
	check(key(regional), second, "")
	check(key(staged), second, "")
	a.manage("POST", path, fmt.Sprintf(`{"operation":"revoke","id":%q,"expectedRevision":3,"expectedResourceRevision":1}`, regional["id"]), 200)
	a.introspect(key(regional), second, 401, false)
	a.introspect(key(staged), second, 401, false)
	check(key(broad), first, org)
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
	ids := map[string]string{}
	change := func(resource identity.APIResource, consumer, operation string, revision, status int) string {
		t.Helper()
		path := "/api/v1/organizations/" + org + "/api-resources/" + resource.ID + "/verifiers"
		key := resource.ID + consumer
		selector := fmt.Sprintf(`"displayName":"Deployment","organizationIds":[%q]`, consumer)
		if ids[key] != "" {
			selector = fmt.Sprintf(`"id":%q`, ids[key])
		}
		out := a.manage("POST", path, fmt.Sprintf(`{"operation":%q,%s,"expectedResourceRevision":1,"expectedRevision":%d}`, operation, selector, revision), status)
		if status != 200 || operation == "revoke" {
			if out["secret"] != nil || out["credentialId"] != nil || out["current"] == true {
				t.Fatal("unexpected credential")
			}
			return ""
		}
		secret := out["secret"].(string)
		ids[key] = out["id"].(string)
		if out["revision"] != float64(revision+1) || out["organizationIds"].([]any)[0] != consumer || out["current"] != true || secret == "" {
			t.Fatal("incorrect verifier")
		}
		identifier := out["credentialId"].(string)
		list := fmt.Sprint(a.manage("GET", path, "", 200))
		if len(identifier) != 36 || identifier[14] != '4' || !strings.Contains(list, identifier) || strings.Contains(list, secret) {
			t.Fatal("verifier list lost its public ID or disclosed a secret")
		}
		return basicCredential(identifier, secret)
	}
	first := change(r, org, "issue", 0, 200)
	change(r, org, "issue", 2, 409)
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
		info := a.introspect(key, raw, status, false)
		if status != 200 {
			return nil
		}
		if info["active"] != active || !active && len(info) != 1 {
			t.Fatal("wrong activity or excess disclosure")
		}
		return info
	}
	grant := tokens(a.member, r)
	raw := grant["access_token"].(string)
	client := basicCredential(exampleClientID, a.secret)
	if got := inspect(client, raw, 200, true); got["scope"] != grant["scope"] || !slices.Equal(got["aud"].([]any), []any{r.ID}) {
		t.Fatal("wrong client metadata")
	}
	inspect(basicCredential(secondClientID, a.secret), raw, 200, false)
	mixed := a.call(browserClient(), "POST", "/oauth/introspect", url.Values{"token": {raw}, "client_id": {secondClientID}}, map[string]string{"Authorization": client})
	a.status(mixed, 401)
	info := inspect(first, raw, 200, true)
	if len(info) != 8 || info["sub"] != a.member.ID || info["client_id"] != exampleClientID || info["org_id"] != org || info["scope"] != "read" || !slices.Equal(info["aud"].([]any), []any{r.ID}) || info["exp"] == nil || info["iss"] != a.server.URL {
		t.Fatal("wrong verifier metadata")
	}
	evidence := a.introspect(first, raw, 200, true)
	if len(evidence) != 9 || evidence["auth_time"] == nil || evidence["auth_time"] != a.signedClaims(grant["id_token"].(string))["auth_time"] {
		t.Fatal("missing or excessive authentication evidence")
	}
	for _, key := range []string{second, foreign} {
		if got := a.introspect(key, raw, 200, true); got["active"] != false || len(got) != 1 {
			t.Fatal("authentication time escaped the intended API or organization")
		}
	}
	for field, wrong := range map[string]string{"sub": a.otherMember.ID, "client_id": secondClientID, "org_id": other, "aud": b.ResourceURI} {
		claims := a.signedClaims(raw)
		claims[field] = wrong
		if got := a.introspect(first, a.signClaimsWithType(claims, "at+jwt"), 200, true); got["active"] != false || len(got) != 1 {
			t.Fatalf("released authentication evidence for mismatched %s", field)
		}
	}
	a.introspect(client, raw, 400, true)
	for _, value := range []string{"", "1", "false"} {
		result := a.call(browserClient(), "POST", "/oauth/introspect", url.Values{"token": {raw}, "memberid_auth_time": {value}}, map[string]string{"Authorization": first})
		a.status(result, 400)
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
	for _, enabled := range []bool{false, true} {
		// Isolate resource availability from permanent credential retirement.
		if _, err := a.store.Database().Exec(t.Context(), "UPDATE oauth_api_resources SET enabled=$2 WHERE id=$1", identity.ParseKey[identity.APIResource](r.ID), enabled); err != nil {
			t.Fatal(err)
		}
		inspect(first, raw, 401, false)
		inspect(rotated, raw, 200, enabled)
		inspect(client, raw, 200, enabled)
	}
	now := a.service.now
	a.service.now = func() time.Time { return now().Add(memberAccessLifetime) }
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
