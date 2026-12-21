//go:build integration

package oidcprovider

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/zhizhun-tech/memberid/internal/config"
	api "github.com/zhizhun-tech/memberid/internal/contracts/generated/management"
	"github.com/zhizhun-tech/memberid/internal/identity"
	"github.com/zhizhun-tech/memberid/internal/managementapi"
	"github.com/zhizhun-tech/memberid/internal/managementsdk"
)

func TestManagementAdministratorContext(t *testing.T) {
	f, store := newServiceFixture(t, false, identity.Initialize, true)
	ctx, op := t.Context(), identity.OperatorPrincipal()
	register := func() string {
		t.Helper()
		client := config.Client{SecretSHA256: config.SecretHash(f.secret), RedirectURIs: []string{callback}, SubjectKind: "member", ManagementAccess: true, Preauthorized: true}
		app, err := f.store.CreateOIDCClient(ctx, op, identity.OIDCClientRegistration{Client: client, OwnerOrganizationID: f.store.SystemOrganizationID(), System: true}, f.service.configuration.OIDCURLPolicy())
		if err != nil {
			t.Fatal(err)
		}
		return app.ClientID
	}
	client, otherClient := register(), register()
	for _, m := range []identity.Member{f.member, f.otherMember} {
		if err := f.store.SetAdministrator(ctx, op, m.OrganizationID, m.ID, true); err != nil {
			t.Fatal(err)
		}
	}
	operations := identity.NewManagementService(store, nil, nil, 0)
	server := httptest.NewTLSServer(managementapi.BearerHandler(operations, f.service.configuration, ManagementTokenVerifier(f.service.configuration, store)))
	defer server.Close()
	const me = "/api/v1/me"
	const check = me + "/identity-switch-checks"
	call := func(method, path, token, body string, status int) map[string]any {
		t.Helper()
		r, err := http.NewRequestWithContext(ctx, method, server.URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("Content-Type", "application/json")
		res, err := server.Client().Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		data, err := io.ReadAll(res.Body)
		if err != nil || res.StatusCode != status {
			t.Fatalf("%s %s got %d, want %d: %s (%v)", method, path, res.StatusCode, status, data, err)
		}
		if status == http.StatusNoContent {
			if len(data) != 0 {
				t.Fatal("check returned protected data")
			}
			return nil
		}
		var value map[string]any
		if err = json.Unmarshal(data, &value); err != nil {
			t.Fatal(err)
		}
		if status >= 400 && (res.Header.Get("Content-Type") != "application/problem+json" || value["requestId"] != res.Header.Get("X-Request-ID") || value["status"] != float64(status)) {
			t.Fatal("missing problem details", value)
		}
		return value
	}
	assertNoRole := func(claims map[string]any) {
		t.Helper()
		for _, k := range []string{"platform", "administrator", "roles", "role", "management", "sourceGrantId", "recentlyAuthenticated"} {
			if _, found := claims[k]; found {
				t.Fatalf("management data %q in normal claims", k)
			}
		}
	}
	login := func() {
		t.Helper()
		f.browser = browserClient()
		ordinary := f.tokens()
		assertNoRole(f.signedClaims(ordinary["id_token"].(string)))
		access := ordinary["access_token"].(string)
		user := f.call(f.browser, "GET", "/oauth/userinfo", nil, map[string]string{"Authorization": "Bearer " + access})
		f.status(user, 200)
		assertNoRole(jsonObject(t, user))
		call("GET", me, access, "", 401)
	}
	sso := func(id, selected string) string {
		t.Helper()
		auth, verifier := f.authorization(id, "openid "+identity.ManagementScope, url.Values{
			"resource": {f.server.URL + identity.ManagementResourcePath}, "login_hint": {selected}, "prompt": {"none"},
		})
		f.status(auth, 302)
		r := f.call(f.browser, "GET", auth.header.Get("Location"), nil, nil)
		f.status(r, 303)
		r = f.call(f.browser, "GET", r.header.Get("Location"), nil, nil)
		f.status(r, 302)
		redirect, err := url.Parse(r.header.Get("Location"))
		if err != nil {
			t.Fatal(err)
		}
		res := f.exchange(id, redirect.Query().Get("code"), verifier)
		f.status(res, 200)
		tokens := jsonObject(t, res)
		call("GET", me, tokens["id_token"].(string), "", 401)
		return tokens["access_token"].(string)
	}
	login()
	a := sso(client, f.member.ID)
	actor := call("GET", me, a, "", 200)
	if actor["memberId"] != f.member.ID || actor["organizationId"] != f.member.OrganizationID || actor["platform"] != false || actor["recentlyAuthenticated"] != true {
		t.Fatal(actor)
	}
	for key, wrong := range map[string]any{
		"iss": "https://elsewhere.example.test", "org_id": f.otherMember.OrganizationID,
		"aud": []string{f.server.URL + identity.ManagementResourcePath, "additional"}, "scope": "openid",
		"exp": time.Now().Add(-time.Hour).Unix(), "nbf": time.Now().Add(time.Hour).Unix(),
		"client_id": otherClient, "sub": f.otherMember.ID, "tokenUse": "not-access",
	} {
		claims := f.signedClaims(a)
		claims[key] = wrong
		t.Run(key, func(t *testing.T) {
			token := f.signClaims(claims)
			r := f.call(server.Client(), "GET", server.URL+me, nil, map[string]string{"Authorization": "Bearer " + token})
			if r.status != 401 || r.header.Get("WWW-Authenticate") != `Bearer error="invalid_token"` {
				t.Errorf("accepted mismatched %s or missing challenge: HTTP %d", key, r.status)
			}
		})
	}
	first := call("GET", me+"/identities?limit=1", a, "", 200)
	last := call("GET", me+"/identities?after="+first["nextAfter"].(string), a, "", 200)
	if len(first["items"].([]any)) != 1 || len(last["items"].([]any)) != 1 || last["nextAfter"] != nil {
		t.Fatal(first, last)
	}
	source := actor["sourceGrantId"].(string)
	call("GET", me, source, "", 401)
	b := sso(client, f.otherMember.ID)
	// Use a real protected client and live grant checks through the SDK.
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	token := a
	sdk, err := managementsdk.New(managementsdk.Config{
		Origin: server.URL, RootCAs: roots,
		AccessToken: func(context.Context) (string, error) { return token, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	current, err := sdk.GetCurrentAdministratorWithResponse(ctx, nil)
	if err != nil || current.JSON200 == nil || current.JSON200.SourceGrantID != source || current.JSON200.MemberID != f.member.ID {
		t.Fatal("management SDK read a different actor", err)
	}
	if !current.JSON200.GrantExpiresAt.After(time.Now()) || current.JSON200.GrantAbsoluteExpiresAt != nil {
		t.Fatal("invalid administrator grant deadlines")
	}
	limit := time.Now().UTC().Truncate(time.Second).Add(5 * time.Minute)
	if _, err := f.store.Database().Exec(ctx, "UPDATE oidc_grants SET absolute_expires_at=$2 WHERE id=$1", identity.ParseRuntimeUUID(source), limit); err != nil {
		t.Fatal(err)
	}
	capped, err := sdk.GetCurrentAdministratorWithResponse(ctx, nil)
	if err != nil || capped.JSON200 == nil || capped.JSON200.GrantAbsoluteExpiresAt == nil || !capped.JSON200.GrantAbsoluteExpiresAt.Equal(limit) || !capped.JSON200.GrantExpiresAt.Equal(limit) {
		t.Fatal("hard limit omitted or misreported", err)
	}
	seen := map[string]bool{}
	for item, err := range sdk.EligibleIdentities(ctx, 1) {
		if err != nil || seen[item.MemberID] {
			t.Fatal("invalid identity page", err)
		}
		seen[item.MemberID] = true
	}
	if len(seen) != 2 || !seen[f.member.ID] || !seen[f.otherMember.ID] {
		t.Fatal("management SDK missed an eligible administrator")
	}
	token = b
	switched, err := sdk.CheckIdentitySwitchWithResponse(ctx, nil, api.SwitchCheck{SourceGrantID: source, TargetMemberID: f.otherMember.ID})
	if err != nil || switched.StatusCode() != http.StatusNoContent {
		t.Fatal("management SDK could not check the new grant", err)
	}
	body := func(ref, target string) string {
		return `{"sourceGrantId":"` + ref + `","targetMemberId":"` + target + `"}`
	}
	valid := body(source, f.otherMember.ID)
	call("POST", check, b, valid, 204)
	call("POST", check, b, body(source, f.member.ID), 403)
	call("POST", check, a, body(source, f.member.ID), 403)
	call("POST", check, b, body(newID(), f.otherMember.ID), 403)
	call("POST", check, sso(otherClient, f.otherMember.ID), valid, 403)
	call("GET", me, a, "", 200)
	additional := sso(client, f.member.ID)
	ref := call("GET", me, additional, "", 200)["sourceGrantId"].(string)
	if _, err := f.store.Database().Exec(ctx, "UPDATE oidc_grants SET revoked_at=clock_timestamp() WHERE id=$1", identity.ParseRuntimeUUID(ref)); err != nil {
		t.Fatal(err)
	}
	call("GET", me, additional, "", 401)
	call("POST", check, b, body(ref, f.otherMember.ID), 403)
	call("POST", check, b, valid, 204)

	// A fresh write uses the Member's own role. Record the authenticated
	// client separately.
	backup, err := f.store.CreateMember(ctx, op, f.member.OrganizationID, "Backup")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.SetMemberPassword(ctx, op, backup.OrganizationID, backup.ID, "backup-management"); err != nil {
		t.Fatal(err)
	}
	path := "/api/v1/organizations/" + backup.OrganizationID + "/members/" + backup.ID + "/administrator"
	call("PUT", path, a, `{"enabled":true}`, 200)
	events, err := f.store.ManagementEvents(ctx, backup.OrganizationID, backup.ID, 0)
	if err != nil || len(events) == 0 || events[0].Actor != f.member.ID || events[0].Snapshot.CallingClientID != client {
		t.Fatal("missing Member or client attribution", err)
	}
	eventSQL(t, f, "UPDATE phone_challenges SET created_at=created_at-interval '2 minutes' WHERE consumed_at IS NOT NULL")
	login()
	call("POST", check, sso(client, f.otherMember.ID), valid, 403)
	call("POST", check, b, valid, 204)
	if err := f.store.SetAdministrator(ctx, op, f.member.OrganizationID, f.member.ID, false); err != nil {
		t.Fatal(err)
	}
	call("GET", me, a, "", 403)
	token = a
	_, err = sdk.GetCurrentAdministratorWithResponse(ctx, nil)
	if denied, ok := errors.AsType[*managementsdk.HTTPError](err); !ok || denied.StatusCode != http.StatusForbidden {
		t.Fatal("expected loss of authority through SDK", err)
	}
	call("POST", check, b, valid, 403)
	call("GET", me, b, "", 200)
}
