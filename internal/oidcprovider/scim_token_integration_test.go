//go:build integration

package oidcprovider

import (
	"encoding/base64"
	"errors"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/zhizhun-tech/memberid/internal/identity"
)

func TestSCIMApplicationTokens(t *testing.T) {
	a := newApplicationAPI(t)
	f, ctx := a.fixture, t.Context()
	org, other := a.owner.OrganizationID, a.consumer.OrganizationID
	issuer := f.server.URL
	resource := issuer + identity.SCIMResourcePath
	evidence := identity.OIDCClientRegistration{DisplayName: "Evidence recipient", OwnerOrganizationID: org,
		Client: identity.OIDCClient{SubjectKind: "member", RedirectURIs: []string{"https://app.example.test/callback"}, SecretSHA256: strings.Repeat("a", 64), EvidenceScope: "example.read", EvidenceAudience: resource}}
	if _, err := f.store.CreateOIDCClient(ctx, identity.OperatorPrincipal(), evidence, f.service.configuration.OIDCURLPolicy()); !errors.Is(err, identity.ErrInvalid) {
		t.Fatal("SCIM resource available as evidence audience", err)
	}
	evidence.Client.EvidenceAudience += "/"
	if _, err := f.store.CreateOIDCClient(ctx, identity.OperatorPrincipal(), evidence, f.service.configuration.OIDCURLPolicy()); err != nil {
		t.Fatal("distinct evidence audience rejected", err)
	}
	regs := appRoot + org + "/oidc-applications"
	created := a.request(a.owner, "POST", regs, `{"displayName":"Directory","clientCredentials":true,"audience":"enrollable","redirectUris":[]}`, 200)
	id := created["application"].(map[string]any)["clientId"].(string)
	path := regs + "/" + id
	basic := func(client, secret string) map[string]string {
		return map[string]string{"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte(client+":"+secret))}
	}
	auth := basic(id, created["clientSecret"].(string))
	foreign := basic(exampleClientID, f.secret)
	verifier := ManagementTokenVerifier(f.service.configuration, f.store)
	principal, err := verifier(ctx, a.tokens[a.platform.ID])
	if err != nil {
		t.Fatal(err)
	}
	service := identity.NewManagementService(f.store, nil, nil, 0)
	grant := func(_ identity.ApplicationIdentity, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	issue := func(target, scope string, want int, resources ...string) string {
		t.Helper()
		form := url.Values{"grant_type": {"client_credentials"}, "memberid_organization": {target}, "scope": {scope}, "resource": resources}
		r := f.call(browserClient(), "POST", "/oauth/token", form, auth)
		if r.status != want {
			t.Fatalf("request for %s got %d, want %d", scope, r.status, want)
		}
		if want != 200 {
			return ""
		}
		v := jsonObject(t, r)
		raw := v["access_token"].(string)
		c := f.signedClaims(raw)
		aud, ok := c["aud"].([]any)
		if !ok || len(aud) != 1 || aud[0] != resource || c["iss"] != issuer || c["org_id"] != target || c["client_id"] != id || c["scope"] != scope ||
			c["tokenUse"] != "access" || c["sub"] == a.owner.ID || v["scope"] != scope || v["refresh_token"] != nil || v["id_token"] != nil ||
			v["expires_in"].(float64) > 600 || v["expires_in"].(float64) <= 0 || c["exp"].(float64)-c["iat"].(float64) > 600 {
			t.Fatal("wrong resource, binding, scope or lifetime")
		}
		return raw
	}
	check := func(raw, target, scope string) {
		t.Helper()
		called := false
		err := f.service.withSCIMToken(ctx, raw, func(tx pgx.Tx, access identity.SCIMAccess) error {
			called = true
			if access.ClientID != id || access.OrganizationID != target || strings.Join(access.Scopes, " ") != scope ||
				access.Allows(identity.SCIMMemberLookup) != (strings.Contains(scope, identity.SCIMMemberRead) || strings.Contains(scope, identity.SCIMMemberLookup)) {
				t.Fatalf("unexpected SCIM access %v", access.Scopes)
			}
			var mode string
			if err := tx.QueryRow(ctx, "SHOW transaction_isolation").Scan(&mode); err != nil || mode != "repeatable read" {
				t.Fatal(mode, err)
			}
			return nil
		})
		if scope == "" {
			if called || !errors.Is(err, identity.ErrInvalidSCIMToken) {
				t.Fatal("expected invalid token", err)
			}
		} else if err != nil || !called {
			t.Fatal("missing SCIM access", err)
		}
	}
	introspect := func(raw, target, scope string, headers map[string]string) {
		t.Helper()
		r := f.call(browserClient(), "POST", "/oauth/introspect", url.Values{"token": {raw}}, headers)
		f.status(r, 200)
		v := jsonObject(t, r)
		if scope == "" {
			if len(v) != 1 || v["active"] != false {
				t.Fatal("inactive introspection exposed information")
			}
			return
		}
		if v["active"] != true || v["org_id"] != target || v["client_id"] != id || v["scope"] != scope || v["iss"] != issuer ||
			v["sub"] != f.signedClaims(raw)["sub"] || v["exp"] != f.signedClaims(raw)["exp"] || v["aud"].([]any)[0] != resource {
			t.Fatal("introspection did not return current access")
		}
	}
	const read = identity.SCIMMemberRead
	const lookup = identity.SCIMMemberLookup
	const groups = identity.SCIMGroupRead
	const enrollments = identity.SCIMEnrollmentRead
	const names = identity.SCIMNameLookup
	// The owner starts with no directory or management grant.
	base := issue(org, names, 200, resource)
	check(base, org, names)
	introspect(base, org, names, auth)
	issue(org, names+" "+lookup, 400, resource)
	issue(org, names, 400, issuer+identity.ManagementResourcePath)
	f.applicationToken(auth["Authorization"], org, 400)
	f.status(f.call(a.server.Client(), "GET", a.server.URL+"/api/v1/me", nil, map[string]string{"Authorization": "Bearer " + base}), 401)
	a.request(a.owner, "PUT", path+"/status", `{"expectedRevision":1,"enabled":false}`, 200)
	check(base, org, "")
	a.request(a.owner, "PUT", path+"/status", `{"expectedRevision":2,"enabled":true}`, 200)
	check(base, org, "")
	base = issue(org, names, 200, resource)
	rotated := a.request(a.owner, "POST", path+"/rotate-secret", `{"expectedRevision":3}`, 200)
	auth = basic(id, rotated["clientSecret"].(string))
	introspect(base, org, "", auth)
	issue(org, lookup, 400, resource)
	grant(service.SetMemberDirectoryRead(ctx, principal, org, id, true))
	for _, scope := range []string{"", "openid", "offline_access", identity.ManagementScope, read + " " + identity.ManagementScope, groups, read + " " + groups, read + " unknown"} {
		issue(org, scope, 400, resource)
	}
	for _, targets := range [][]string{nil, {resource + "/"}, {issuer + identity.UserInfoPath}, {issuer + identity.ManagementResourcePath}, {resource, resource}, {resource, issuer + identity.ManagementResourcePath}} {
		issue(org, read, 400, targets...)
	}
	issue("", read, 400, resource)
	issue(other, read, 400, resource)
	f.status(f.call(browserClient(), "POST", "/oauth/token", url.Values{"grant_type": {"client_credentials"}, "memberid_organization": {org, other}, "resource": {resource}, "scope": {read}}, auth), 400)
	discovery := jsonObject(t, f.call(browserClient(), "GET", "/.well-known/openid-configuration", nil, nil))
	for _, scope := range identity.SCIMScopes() {
		if !slices.Contains(discovery["scopes_supported"].([]any), any(scope)) {
			t.Fatal("missing scope", scope)
		}
	}

	narrow := issue(org, lookup, 200, resource)
	check(narrow, org, lookup)
	grant(service.SetGroupDirectoryRead(ctx, principal, org, id, true))
	grant(service.SetEnrollmentRead(ctx, principal, org, id, true))
	const all = read + " " + groups + " " + enrollments
	token := issue(org, all, 200, resource)
	check(token, org, all)
	introspect(token, org, all, auth)
	introspect(token, org, "", foreign)
	f.status(f.call(browserClient(), "POST", "/oauth/revoke", url.Values{"token": {token}}, foreign), 200)
	check(token, org, all)

	management := f.applicationToken(auth["Authorization"], org, 200)
	check(management, org, "")
	check(a.tokens[a.owner.ID], org, "")
	login, pkce := f.authorization(secondClientID, "openid", url.Values{"login_hint": {a.consumer.ID}, "prompt": {"none"}})
	f.status(login, 302)
	page := f.call(f.browser, "GET", login.header.Get("Location"), nil, nil)
	f.status(page, 303)
	redirect := f.call(f.browser, "GET", page.header.Get("Location"), nil, nil)
	f.status(redirect, 302)
	location, err := url.Parse(redirect.header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	tokens := f.exchange(secondClientID, location.Query().Get("code"), pkce)
	f.status(tokens, 200)
	user := jsonObject(t, tokens)
	f.status(f.userinfo(user["access_token"].(string)), 200)
	check(user["access_token"].(string), org, "")
	check(user["id_token"].(string), org, "")
	f.status(f.userinfo(token), 401)
	f.status(f.call(a.server.Client(), "GET", a.server.URL+"/api/v1/me", nil, map[string]string{"Authorization": "Bearer " + token}), 401)
	claims := f.signedClaims(token)
	if _, _, err := f.store.VerifyApplicationToken(ctx, claims["sub"].(string), claims["jti"].(string), id); !errors.Is(err, identity.ErrManagementSession) {
		t.Fatal("SCIM record accepted as a management token", err)
	}

	// Simulate the reviewed reduction before the management endpoint is available.
	if _, err := f.store.Database().Exec(ctx, "UPDATE management_application_identities SET member_enumeration_grant=NULL,directory_revision=directory_revision+1 WHERE id=$1", claims["sub"]); err != nil {
		t.Fatal(err)
	}
	issue(org, read, 400, resource)
	issue(org, lookup, 200, resource)
	const reduced = lookup + " " + groups + " " + enrollments
	introspect(token, org, reduced, auth)
	grant(service.SetMemberDirectoryRead(ctx, principal, org, id, true))
	check(token, org, reduced)
	check(narrow, org, lookup)
	check(issue(org, read, 200, resource), org, read)
	grant(service.SetMemberDirectoryRead(ctx, principal, org, id, false))
	check(narrow, org, "")
	check(token, org, groups+" "+enrollments)
	grant(service.SetGroupDirectoryRead(ctx, principal, org, id, false))
	grant(service.SetGroupDirectoryRead(ctx, principal, org, id, true))
	introspect(token, org, enrollments, auth)
	check(token, org, enrollments)
	if _, err := verifier(ctx, management); err != nil {
		t.Fatal("unaffected management grant", err)
	}
	f.status(f.call(browserClient(), "POST", "/oauth/revoke", url.Values{"token": {token}}, auth), 200)
	introspect(token, org, "", auth)
	check(token, org, "")

	consumed := appRoot + other + "/oidc-applications/" + id
	a.request(a.consumer, "PUT", consumed+"/enablement", `{"enabled":true}`, 200)
	grant(service.SetMemberDirectoryRead(ctx, principal, other, id, true))
	issue(other, enrollments, 400, resource)
	external := issue(other, read, 200, resource)
	mixed := issue(other, names+" "+lookup, 200, resource)
	a.request(a.consumer, "PUT", consumed+"/sign-in-policy", `{"policy":"block"}`, 200)
	check(external, other, read)
	check(mixed, other, names+" "+lookup)
	ownerToken := issue(org, groups, 200, resource)
	a.request(a.consumer, "PUT", consumed+"/enablement", `{"enabled":false}`, 200)
	check(external, other, "")
	check(mixed, other, "")
	a.request(a.consumer, "PUT", consumed+"/enablement", `{"enabled":true}`, 200)
	check(mixed, other, "")
	issue(other, read, 400, resource)
	check(ownerToken, org, groups)
	a.request(a.owner, "PUT", path+"/status", `{"expectedRevision":4,"enabled":false}`, 200)
	check(ownerToken, org, "")
	a.request(a.owner, "PUT", path+"/status", `{"expectedRevision":5,"enabled":true}`, 200)
	check(ownerToken, org, "")
	original := issue(org, groups, 200, resource)
	rotation := a.request(a.owner, "POST", path+"/rotate-secret", `{"expectedRevision":6}`, 200)
	check(original, org, "")
	auth = basic(id, rotation["clientSecret"].(string))
	replacement := issue(org, groups, 200, resource)
	check(replacement, org, groups)
	if _, err := f.store.Database().Exec(ctx, "UPDATE management_application_tokens SET expires_at=now() WHERE id=$1", f.signedClaims(replacement)["jti"]); err != nil {
		t.Fatal(err)
	}
	check(replacement, org, "")
	introspect(replacement, org, "", auth)
	beforeDisable := issue(org, groups, 200, resource)
	for _, status := range []string{"disabled", "enabled"} {
		op := identity.OperatorPrincipal()
		if status == "disabled" {
			_, err := f.store.UpdateOrganization(ctx, op, org, identity.OrganizationChange{Status: &status})
			var impact *identity.AdministratorImpact
			if !errors.As(err, &impact) {
				t.Fatal("missing impact review", err)
			}
			op = op.WithImpactConfirmation(impact.Confirmation)
		}
		if _, err := f.store.UpdateOrganization(ctx, op, org, identity.OrganizationChange{Status: &status}); err != nil {
			t.Fatal(err)
		}
		check(beforeDisable, org, "")
		if status == "disabled" {
			issue(org, groups, 400, resource)
		}
	}
	live := issue(org, groups, 200, resource)
	f.service.store.Close()
	err = f.service.withSCIMToken(ctx, live, func(pgx.Tx, identity.SCIMAccess) error {
		t.Fatal("authorized while storage was unavailable")
		return nil
	})
	if err == nil || errors.Is(err, identity.ErrInvalidSCIMToken) {
		t.Fatal("outage must be distinguishable from expired access", err)
	}
}
