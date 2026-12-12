//go:build integration

package oidcprovider

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zitadel/oidc/v3/pkg/op"
)

func TestResourceIndicatorsCodeAndRefresh(t *testing.T) {
	f := newConfiguredFixture(t, true)
	const clientID = exampleClientID
	const evidence = "member.evidence"
	const business = "https://api.example.test"
	org := f.server.URL + currentOrganizationPath
	f.updateClient(clientID, func(c *config.Client) {
		c.EvidenceScope, c.EvidenceAudience = evidence, business
	})
	basic := map[string]string{"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte(clientID+":"+f.secret))}
	post := func(form url.Values) reply {
		return f.call(browserClient(), "POST", "/oauth/token", form, basic)
	}
	wantError := func(r reply, code string) {
		t.Helper()
		f.status(r, 400)
		if got := jsonObject(t, r)["error"]; got != code {
			t.Fatalf("token error %v, want %s", got, code)
		}
	}
	authorize := func(scopes string, targets ...string) url.Values {
		t.Helper()
		r, verifier := f.authorization(clientID, scopes, url.Values{"resource": targets})
		f.status(r, 302)
		page := f.call(f.browser, "GET", r.header.Get("Location"), nil, nil)
		page = f.selectOrganization(page, f.member.OrganizationID)
		if !strings.Contains(page.body, `name="member"`) {
			page = f.verifyPhone(page)
		}
		for _, target := range targets {
			if !strings.Contains(page.body, target) {
				t.Fatal("consent did not identify resource", target)
			}
		}
		code := f.complete(page, f.member.ID)
		return url.Values{"grant_type": {"authorization_code"}, "redirect_uri": {callback}, "code_verifier": {verifier}, "code": {code}}
	}
	const scopes = "openid offline_access organization.read " + evidence
	for _, invalid := range []struct {
		scopes  string
		targets []string
		want    string
	}{
		{scopes, []string{org, "https://unknown.example.test"}, "invalid_target"},
		{scopes, []string{org, org}, "invalid_target"},
		{scopes, []string{""}, "invalid_target"},
		{"openid organization.read", []string{business}, "invalid_target"},
		{scopes, []string{org}, "invalid_scope"},
	} {
		r, _ := f.authorization(clientID, invalid.scopes, url.Values{"resource": invalid.targets})
		redirect, err := url.Parse(r.header.Get("Location"))
		if err != nil || redirect.Query().Get("error") != invalid.want || redirect.Query().Get("state") != "example-state" {
			t.Fatalf("authorization for %v: HTTP %d, redirect %v", invalid.targets, r.status, redirect)
		}
	}
	codeForm := authorize(scopes, org, business)
	for _, targets := range [][]string{nil, {org, business}, {org, org}, {"https://unknown.example.test"}} {
		codeForm["resource"] = targets
		wantError(post(codeForm), "invalid_target")
	}
	codeForm.Set("resource", org)
	read := func(form url.Values, target, scope string) (string, string) {
		t.Helper()
		r := post(form)
		f.status(r, 200)
		tokens := jsonObject(t, r)
		access := tokens["access_token"].(string)
		claims := f.signedClaims(access)
		aud, _ := claims["aud"].([]any)
		if tokens["scope"] != scope || claims["scope"] != scope || !slices.Equal(aud, []any{target}) ||
			claims["sub"] != f.member.ID || claims["org_id"] != f.member.OrganizationID || claims["tokenUse"] != "access" {
			t.Fatal("unexpected access-token scope, recipient or identity")
		}
		for _, key := range []string{"authentication", "bindingId", "memberId"} {
			if _, present := claims[key]; present != (target == business) {
				t.Fatal("unexpected evidence disclosure for", target, key)
			}
		}
		id := f.signedClaims(tokens["id_token"].(string))
		if id["sub"] != f.member.ID || id["org_id"] != f.member.OrganizationID || id["sid"] == nil {
			t.Fatal("lost ID token identity")
		}
		return access, tokens["refresh_token"].(string)
	}
	orgToken, refresh := read(codeForm, org, organizationReadScope)
	refreshForm := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}}
	wantError(post(refreshForm), "invalid_target")
	refreshForm.Set("resource", business)
	refreshForm.Set("scope", organizationReadScope)
	wantError(post(refreshForm), "invalid_scope")
	refreshForm.Set("scope", evidence)
	businessToken, next := read(refreshForm, business, evidence)
	if next == refresh {
		t.Fatal("refresh token did not rotate")
	}
	// A receiving API validates the signed token for its own audience and scope.
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := op.ContextWithIssuer(r.Context(), f.server.URL)
		raw := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		claims, err := op.VerifyAccessToken[*organizationAccessClaims](ctx, raw, f.service.protocol.AccessTokenVerifier(ctx))
		if err != nil || claims.TokenUse != "access" || !slices.Contains(claims.Audience, business) || !slices.Contains(claims.Scopes, evidence) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer api.Close()
	get := func(target, token string) reply {
		return f.call(browserClient(), "GET", target, nil, map[string]string{"Authorization": "Bearer " + token})
	}
	f.status(get(org, orgToken), 200)
	f.status(get(org, businessToken), 401)
	f.status(get(api.URL, businessToken), 204)
	f.status(get(api.URL, orgToken), 401)
	f.status(f.userinfo(orgToken), 401)
	f.status(f.userinfo(businessToken), 401)
	refreshForm.Set("refresh_token", next)
	refreshForm.Set("resource", org)
	refreshForm.Del("scope")
	orgToken, latest := read(refreshForm, org, organizationReadScope)
	refreshForm.Set("refresh_token", refresh)
	wantError(post(refreshForm), "invalid_grant")
	refreshForm.Set("refresh_token", latest)
	wantError(post(refreshForm), "invalid_grant")
	f.status(get(org, orgToken), 401)

	// A singleton resource is unambiguous. Other targets remain outside the grant.
	single := authorize("openid offline_access "+evidence, business)
	single.Set("resource", org)
	wantError(post(single), "invalid_target")
	single.Del("resource")
	_, refresh = read(single, business, evidence)
	wantError(post(single), "invalid_grant") // Reusing the code revokes this family.
	f.invalidRefresh(clientID, refresh)
}
