//go:build integration

package oidcprovider

import (
	"fmt"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/zhizhun-tech/memberid/internal/authevent"
	"github.com/zhizhun-tech/memberid/internal/identity"
	"github.com/zitadel/oidc/v3/pkg/oidc"
)

func TestConstrainedDelegation(t *testing.T) {
	a := newAccessFixture(t)
	ctx := t.Context()
	newOrg := func(name string) string {
		o, err := a.store.CreateOrganization(ctx, identity.OperatorPrincipal(), name)
		if err != nil {
			t.Fatal(err)
		}
		return o.ID
	}
	sourceOwner, targetOwner := newOrg("Source"), newOrg("Target")
	publisher, org := a.member.OrganizationID, a.otherMember.OrganizationID
	source := a.register(sourceOwner, "https://reports.example.test")
	target := a.register(targetOwner, "https://details.example.test")
	a.decide(sourceOwner, source.ID, `[{"authority":"resource","scopes":["read","write"]}]`, 200)
	a.decide(publisher, source.ID, `[{"authority":"client","scopes":["read","write"]},{"authority":"consumer","scopes":["read"]}]`, 200)
	a.decide(org, source.ID, `[{"authority":"consumer","scopes":["read","write"],"preauthorized":true}]`, 200)
	from, to := source.ScopeToken("read"), target.ScopeToken("read")
	path := func(owner string) string { return "/api/v1/organizations/" + owner + "/api-delegations" }
	proposal := fmt.Sprintf(`{"clientId":%q,"sourceId":%q,"targetId":%q,"sourceScope":"read","targetScopes":["read"]}`, exampleClientID, source.ID, target.ID)
	id := a.manage("POST", path(org), proposal, 200)["id"].(string)
	if !identity.ParseKey[identity.APIDelegation](id).Valid() {
		t.Fatal("new delegation must have a UUIDv7")
	}
	other := newOrg("Unrelated")
	action := func(owner, op string, revision, status int) map[string]any {
		t.Helper()
		return a.manage("PUT", path(owner)+"/"+id, fmt.Sprintf(`{"operation":%q,"expectedRevision":%d}`, op, revision), status)
	}
	a.manage("GET", path(other)+"/"+id, "", 404)
	action(other, "approve", 1, 404)
	if action(org, "approve", 1, 200)["secret"] != nil {
		t.Fatal("consumer received actor key")
	}
	action(org, "approve", 2, 409)
	actor := action(sourceOwner, "approve", 2, 200)
	if actor["actorClientId"] != id || actor["clientId"] != exampleClientID {
		t.Fatal("actor and original client do not match the approved registrations")
	}
	key := basicCredential(actor["actorClientId"].(string), actor["secret"].(string))
	exchangeGrant := string(oidc.GrantTypeTokenExchange)
	pending := a.call(browserClient(), "POST", "/oauth/token", url.Values{"grant_type": {exchangeGrant}}, map[string]string{"Authorization": key})
	a.status(pending, 401)
	action(targetOwner, "approve", 2, 409)
	action(targetOwner, "approve", 3, 200)
	rejectAuthorization := func(consumer string, scope, recipient string) {
		t.Helper()
		r, _ := a.authorization(exampleClientID, "openid "+scope, url.Values{"memberid_organization": {consumer}, "resource": {recipient}, "memberid_delegation": {id}})
		requireAuthorizationError(t, r, "invalid_target")
	}
	rejectAuthorization(org, from, source.ResourceURI)
	if action(publisher, "approve", 4, 200)["active"] != true {
		t.Fatal("missing four-party approval")
	}
	review := a.manage("GET", path(sourceOwner)+"/"+id, "", 200)
	if review["secret"] != nil || len(review["approvedBy"].([]any)) != 4 {
		t.Fatal("unsafe or incomplete policy")
	}
	metadata := jsonObject(t, a.call(browserClient(), "GET", "/.well-known/openid-configuration", nil, nil))
	if !slices.Contains(metadata["grant_types_supported"].([]any), any(string(oidc.GrantTypeTokenExchange))) {
		t.Fatal("exchange not advertised")
	}
	rejectAuthorization(publisher, from, source.ResourceURI)
	rejectAuthorization(org, to, target.ResourceURI)
	rejectAuthorization(org, source.ScopeToken("write"), source.ResourceURI)
	// Even a preauthorized source must obtain personal consent to delegate.
	silent, _ := a.authorization(exampleClientID, "openid "+from, url.Values{"memberid_organization": {org}, "resource": {source.ResourceURI}, "memberid_delegation": {id}, "prompt": {"none"}})
	for i := 0; i < 5 && !strings.HasPrefix(silent.header.Get("Location"), callback) && (silent.status == 302 || silent.status == 303); i++ {
		silent = a.call(a.browser, "GET", silent.header.Get("Location"), nil, nil)
	}
	if u, err := url.Parse(silent.header.Get("Location")); err != nil || u.Query().Get("code") != "" || u.Query().Get("error") == "" {
		t.Fatal("silent delegation allowed")
	}
	acquire := func(member identity.Member, policy string) map[string]any {
		t.Helper()
		var details []string
		scope := from
		if policy != "" {
			details = []string{"act on your behalf", "act on my behalf", target.ResourceURI, to}
			scope += " " + source.ScopeToken("write")
		}
		code, v := a.apiCodeWithPolicy(member, scope, []string{source.ResourceURI}, policy, details)
		result := a.exchange(exampleClientID, code, v)
		if result.status != 200 {
			t.Fatal("source exchange failed", result.status)
		}
		return jsonObject(t, result)
	}
	exchange := func(credential, subject string, extra url.Values, status int, problem string) map[string]any {
		t.Helper()
		params := url.Values{"grant_type": {string(oidc.GrantTypeTokenExchange)}, "subject_token": {subject}, "subject_token_type": {string(oidc.AccessTokenType)}, "resource": {target.ResourceURI}, "scope": {to}}
		for field, values := range extra {
			params[field] = values
		}
		r := a.call(browserClient(), "POST", "/oauth/token", params, map[string]string{"Authorization": credential})
		if r.status != status || r.header.Get("Cache-Control") != "no-store" {
			t.Fatalf("exchange status %d want %d", r.status, status)
		}
		out := jsonObject(t, r)
		if status != 200 && (out["error"] != problem || out["access_token"] != nil || strings.Contains(r.body, subject)) {
			t.Fatal("wrong error or token disclosure", out["error"])
		}
		return out
	}
	foreign := acquire(a.member, "")
	exchange(key, foreign["access_token"].(string), nil, 400, "invalid_request")
	ordinary := acquire(a.otherMember, "")
	exchange(key, ordinary["access_token"].(string), nil, 400, "invalid_request")
	approved := acquire(a.otherMember, id)
	raw := approved["access_token"].(string)
	// A logout-only edit must leave the approved source and its actor usable.
	reg, err := a.store.OIDCClient(ctx, exampleClientID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.store.SetBackchannelLogout(ctx, identity.OperatorPrincipal(), exampleClientID, reg.Revision,
		"https://client.example.test/logout", true, a.service.configuration.OIDCURLPolicy()); err != nil {
		t.Fatal(err)
	}
	exchange(basicCredential(exampleClientID, a.secret), raw, nil, 401, "invalid_client")
	exchange(basicCredential(actor["actorClientId"].(string), a.secret), raw, nil, 401, "invalid_client")
	exchange(key, raw, url.Values{"resource": {source.ResourceURI}}, 400, "invalid_target")
	exchange(key, raw, url.Values{"resource": {target.ResourceURI, target.ResourceURI}}, 400, "invalid_target")
	exchange(key, raw, url.Values{"scope": {target.ScopeToken("write")}}, 400, "invalid_scope")
	exchange(key, raw, url.Values{"scope": {to + " offline_access"}}, 400, "invalid_scope")
	exchange(key, raw, url.Values{"requested_token_type": {string(oidc.RefreshTokenType)}}, 400, "invalid_request")
	exchange(key, raw, url.Values{"actor_token": {"invalid"}}, 400, "invalid_request")
	exchange(key, approved["id_token"].(string), nil, 400, "invalid_request")
	exchange(key, approved["refresh_token"].(string), nil, 400, "invalid_request")
	verifier := a.manage("POST", "/api/v1/organizations/"+targetOwner+"/api-resources/"+target.ID+"/verifiers", fmt.Sprintf(`{"operation":"issue","displayName":"Target","organizationIds":[%q],"expectedRevision":0,"expectedResourceRevision":1}`, org), 200)
	verifyKey := basicCredential(verifier["credentialId"].(string), verifier["secret"].(string))
	exchange(verifyKey, raw, nil, 401, "invalid_client")
	exchange(basicCredential("_delegate."+id, actor["secret"].(string)), raw, nil, 401, "invalid_client")
	exchange(basicCredential("_verify."+id, actor["secret"].(string)), raw, nil, 401, "invalid_client")
	for _, path := range []string{"/oauth/token", "/oauth/introspect", "/oauth/revoke"} {
		body := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {approved["refresh_token"].(string)}, "token": {raw}}
		r := a.call(browserClient(), "POST", path, body, map[string]string{"Authorization": key})
		if r.status != 401 || r.header.Get("WWW-Authenticate") != `Basic realm="MemberID"` {
			t.Fatal("actor admitted outside token exchange", path, r.status)
		}
	}
	for _, targets := range [][]string{nil, {"api://" + target.ID}} {
		qualified := target.ResourceURI + "/read"
		result := exchange(key, raw, url.Values{"scope": {qualified}, "resource": targets}, 200, "")
		if result["scope"] != qualified {
			t.Fatal("incorrect exchange prefix")
		}
	}
	recorder := enableAuthenticationEvents(t, a.fixture)
	result := exchange(key, raw, url.Values{"requested_token_type": {string(oidc.AccessTokenType)}}, 200, "")
	if result["issued_token_type"] != string(oidc.AccessTokenType) || result["scope"] != target.ResourceURI+"/read" || result["refresh_token"] != nil || result["id_token"] != nil {
		t.Fatal("unexpected delegated response")
	}
	a.checkRemainingLifetime(result, 300)
	delegated := result["access_token"].(string)
	a.checkAPILifetime(delegated, target, 5*time.Minute)
	claims, err := verifyAPIJWT(delegated, a.server.URL, a.service.configuration.JWKS(), target, a.service.now())
	if err != nil || claims.Subject != a.otherMember.ID || claims.OrganizationID != org || claims.Actor == nil || claims.Actor.Subject != source.ID || claims.ClientID != actor["actorClientId"] || claims.OriginalClientID != exampleClientID || claims.Scope != "read" {
		t.Fatal("invalid actor or authority")
	}
	recorder.Close(3 * time.Second)
	events := authenticationEvents(t, a.fixture)
	if !slices.ContainsFunc(events, func(e authevent.Event) bool {
		return e.Type == "oidc.token.exchange" && e.EventID == claims.JWTID && e.Actor.ID == source.ID && e.DelegationID == id && e.TargetResourceID == target.ID && e.GrantID != ""
	}) {
		t.Fatal("exchange correlation missing")
	}
	exchange(key, delegated, nil, 400, "invalid_request")
	attempt := a.call(browserClient(), "POST", "/oauth/revoke", url.Values{"token": {delegated}}, map[string]string{"Authorization": basicCredential(exampleClientID, a.secret)})
	a.status(attempt, 200)
	inspect := func(access string, active bool) {
		t.Helper()
		r := a.call(browserClient(), "POST", "/oauth/introspect", url.Values{"token": {access}}, map[string]string{"Authorization": verifyKey})
		out := jsonObject(t, r)
		if r.status != 200 || out["active"] != active || active && (out["act"].(map[string]any)["sub"] != source.ID || out["original_client_id"] != exampleClientID) || !active && len(out) != 1 {
			t.Fatal("incorrect online delegation status")
		}
	}
	inspect(delegated, true)
	inspect(raw, false)
	evidence := a.introspect(verifyKey, delegated, 200, true)
	if evidence["auth_time"] == nil || evidence["auth_time"] != a.signedClaims(approved["id_token"].(string))["auth_time"] ||
		evidence["client_id"] != actor["actorClientId"] || evidence["original_client_id"] != exampleClientID {
		t.Fatal("delegation changed the initiating authentication or actor")
	}
	// A signed token must name this grant's client and actor. Even another
	// registered application or a valid verifier cannot substitute for them.
	for name, value := range map[string]any{
		"client_id": verifier["credentialId"], "original_client_id": secondClientID,
		"act": map[string]any{"iss": a.server.URL, "sub": target.ID},
	} {
		wrong := a.signedClaims(delegated)
		wrong[name] = value
		inspect(a.signClaimsWithType(wrong, "at+jwt"), false)
	}
	// The token snapshot cannot restore a missing grant association.
	if _, err := a.store.Database().Exec(ctx, "UPDATE oidc_grants SET delegation_id=NULL WHERE id=(SELECT grant_id FROM oidc_access_tokens WHERE id=$1)", claims.JWTID); err != nil {
		t.Fatal(err)
	}
	inspect(delegated, false)
	exchange(key, raw, nil, 400, "invalid_request")
	if _, err := a.store.Database().Exec(ctx, "UPDATE oidc_grants SET delegation_id=$1 WHERE id=(SELECT grant_id FROM oidc_access_tokens WHERE id=$2)", id, claims.JWTID); err != nil {
		t.Fatal(err)
	}
	inspect(delegated, true)
	clock := a.service.now
	end := time.Unix(int64(a.signedClaims(raw)["exp"].(float64)), 0)
	a.service.now = func() time.Time { return end.Add(-15 * time.Second) }
	inspect(delegated, false)
	short := exchange(key, raw, nil, 200, "")
	if short["expires_in"] != float64(15) {
		t.Fatal("delegation outlived input")
	}
	a.service.now = func() time.Time { return end }
	exchange(key, raw, nil, 400, "invalid_request")
	a.service.now = clock
	revoke := a.call(browserClient(), "POST", "/oauth/revoke", url.Values{"token": {approved["refresh_token"].(string)}}, map[string]string{"Authorization": basicCredential(exampleClientID, a.secret)})
	a.status(revoke, 200)
	exchange(key, raw, nil, 400, "invalid_request")
	inspect(delegated, false)
	// Withdrawing the source alone leaves write available to the original
	// client but invalidates the delegated token, even after re-selection.
	parent := acquire(a.otherMember, id)
	raw = parent["access_token"].(string)
	delegated = exchange(key, raw, nil, 200, "")["access_token"].(string)
	a.selectScope(org, source, "read", nil, nil)
	a.selectScope(org, source, "read", []string{a.otherMember.ID}, nil)
	inspect(delegated, false)
	exchange(key, raw, nil, 400, "invalid_request")
	a.selectToken(apiRefreshForm(parent["refresh_token"].(string)), source.ResourceURI, "", source.ScopeToken("write"))
	fresh := acquire(a.otherMember, id)
	raw = fresh["access_token"].(string)
	renew := func(targetURI, scope string) reply {
		return a.call(browserClient(), "POST", "/oauth/token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {fresh["refresh_token"].(string)}, "resource": {targetURI}, "scope": {scope}}, map[string]string{"Authorization": basicCredential(exampleClientID, a.secret)})
	}
	if got := jsonObject(t, renew(target.ResourceURI, to))["error"]; got != "invalid_scope" {
		t.Fatal("unexpected response to ungranted downstream scope", got)
	}
	if got := jsonObject(t, renew(target.ResourceURI, from))["error"]; got != "invalid_target" {
		t.Fatal("unexpected response to ungranted downstream target", got)
	}
	a.status(renew(target.ResourceURI, target.ResourceURI+"/read"), 400)
	qualified := source.ResourceURI + "/read"
	updated := renew("api://"+source.ID, qualified)
	a.status(updated, 200)
	if jsonObject(t, updated)["scope"] != qualified {
		t.Fatal("refresh changed the requested source prefix")
	}
	narrowed := jsonObject(t, renew(source.ResourceURI, source.ScopeToken("write")))
	exchange(key, narrowed["access_token"].(string), nil, 400, "invalid_request")
	fresh = narrowed
	delegated = exchange(key, raw, nil, 200, "")["access_token"].(string)
	inspect(delegated, true)
	action(targetOwner, "withdraw", 5, 200)
	a.requireAPIGrantRevoked(raw)
	inspect(delegated, false)
	exchange(key, raw, nil, 401, "invalid_client")
	a.invalidRefresh(exampleClientID, fresh["refresh_token"].(string))
	action(targetOwner, "approve", 6, 409)
}

func TestDelegationCombinedAuthority(t *testing.T) {
	t.Run("removed", func(t *testing.T) { testDelegationCombinedAuthority(t, false) })
	t.Run("application only", func(t *testing.T) { testDelegationCombinedAuthority(t, true) })
}

func testDelegationCombinedAuthority(t *testing.T, applicationOnly bool) {
	a := newAccessFixture(t)
	org := a.member.OrganizationID
	source := a.register(org, "https://totals.example.test")
	target := a.register(org, "https://rows.example.test")
	a.decide(org, source.ID, `[{"authority":"resource","scopes":["read"]},{"authority":"client","scopes":["read"]},{"authority":"consumer","scopes":["read"],"preauthorized":true}]`, 200)
	path := "/api/v1/organizations/" + org + "/api-delegations"
	proposal := fmt.Sprintf(`{"clientId":%q,"sourceId":%q,"targetId":%q,"sourceScope":"read","targetScopes":["read","write"]}`, exampleClientID, source.ID, target.ID)
	id := a.manage("POST", path, proposal, 200)["id"].(string)
	actor := a.manage("PUT", path+"/"+id, `{"operation":"approve","expectedRevision":1}`, 200)
	if actor["active"] != true || len(actor["approvedBy"].([]any)) != 1 {
		t.Fatal("combined approval missing")
	}
	scope := source.ScopeToken("read")
	code, v := a.apiCodeWithPolicy(a.member, scope, []string{source.ResourceURI}, id, []string{target.ScopeToken("read"), target.ScopeToken("write")})
	result := jsonObject(t, a.exchange(exampleClientID, code, v))
	page := a.signIns()
	if !strings.Contains(page.body, "acting on your behalf at "+target.ResourceURI) {
		t.Fatal("delegation missing from active grant")
	}
	actorKey := basicCredential(actor["actorClientId"].(string), actor["secret"].(string))
	exchange := func() reply {
		return a.call(browserClient(), "POST", "/oauth/token", url.Values{"grant_type": {string(oidc.GrantTypeTokenExchange)}, "subject_token": {result["access_token"].(string)}, "subject_token_type": {string(oidc.AccessTokenType)}, "resource": {target.ResourceURI}, "scope": {target.ScopeToken("read")}}, map[string]string{"Authorization": actorKey})
	}
	narrowed := jsonObject(t, exchange())
	if narrowed["scope"] != target.ResourceURI+"/read" {
		t.Fatal("added unrequested permission")
	}
	start, _ := a.authorization(exampleClientID, "openid "+scope, url.Values{"memberid_organization": {org}, "resource": {source.ResourceURI}, "memberid_delegation": {id}, "prompt": {"none"}})
	for i := 0; i < 5 && !strings.HasPrefix(start.header.Get("Location"), callback) && (start.status == 302 || start.status == 303); i++ {
		start = a.call(a.browser, "GET", start.header.Get("Location"), nil, nil)
	}
	// The same actor, mapping and target permissions have explicit personal approval.
	consentedCode(t, start)
	pending, proof := a.apiCodeWithPolicy(a.member, scope, []string{source.ResourceURI}, id, nil)
	// Narrowing the offer retires only mappings consuming the removed name.
	a.decide(org, source.ID, `[{"authority":"resource","scopes":["read","write"]},{"authority":"client","scopes":["read","write"]},{"authority":"consumer","scopes":["read","write"],"preauthorized":true}]`, 200)
	a.status(exchange(), 200)
	writeProposal := strings.Replace(proposal, `"sourceScope":"read"`, `"sourceScope":"write"`, 1)
	writeID := a.manage("POST", path, writeProposal, 200)["id"].(string)
	a.manage("PUT", path+"/"+writeID, `{"operation":"approve","expectedRevision":1}`, 200)
	a.decide(org, source.ID, `[{"authority":"resource","scopes":["read"]}]`, 200)
	a.status(exchange(), 200)
	a.decide(org, source.ID, `[{"authority":"resource","scopes":["read","write"]},{"authority":"client","scopes":["read","write"]},{"authority":"consumer","scopes":["read","write"],"preauthorized":true}]`, 200)
	if _, err := identity.ActiveDelegation(t.Context(), a.store.Database(), writeID); err == nil {
		t.Fatal("reapproval restored a withdrawn route")
	}
	target = a.editAPI(target, "Revised", target.Scopes...)
	source = a.editAPI(source, "Revised source", source.Scopes[0])
	a.status(exchange(), 200)
	a.status(a.exchange(exampleClientID, pending, proof), 200)
	pending, proof = a.apiCodeWithPolicy(a.member, scope, []string{source.ResourceURI}, id, nil)
	original := target.Scopes
	if applicationOnly {
		write := original[1]
		write.Mode, write.ConsentBy, write.ClientPolicy = "application", "", ""
		target = a.editAPI(target, "Revised", original[0], write)
		a.status(exchange(), 401)
	} else {
		target = a.editAPI(target, "Revised", original[0])
		original[1].ID = ""
	}
	a.editAPI(target, "Revised", original...)
	a.requireAPIGrantRevoked(result["access_token"].(string))
	if exchange().status != 401 {
		t.Fatal("stale policy was active")
	}
	a.invalidRefresh(exampleClientID, result["refresh_token"].(string))
	if a.exchange(exampleClientID, pending, proof).status == 200 {
		t.Fatal("pending code survived target change")
	}
}
