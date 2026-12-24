//go:build integration

package oidcprovider

import (
	"encoding/base64"
	"net/url"
	"slices"
	"testing"
	"time"

	"github.com/zhizhun-tech/memberid/internal/identity"
)

func TestMultiResourceAuthorization(t *testing.T) {
	f := newAccessFixture(t)
	f.service.now = func() time.Time { return time.Now().Truncate(time.Microsecond).Add(987 * time.Nanosecond) }
	org := f.member.OrganizationID
	if _, err := f.store.PutMemberEmail(t.Context(), identity.OperatorPrincipal(), org, f.member.ID, identity.MemberEmailInput{Address: "member@example.test"}); err != nil {
		t.Fatal(err)
	}
	first := f.register(org, "https://reports.example.test/v1")
	second := f.register(org, "https://archive.example.test/v1")
	userinfo := f.server.URL + identity.UserInfoPath
	a, b := first.ResourceURI, second.ResourceURI
	read, write, archive := first.ScopeToken("read"), first.ScopeToken("write"), second.ScopeToken("read")
	const approval = `[{"authority":"resource","scopes":["read","write"]},{"authority":"client","scopes":["read","write"]},{"authority":"consumer","scopes":["read","write"]}]`
	f.decide(org, first.ID, approval, 200)
	f.decide(org, second.ID, approval, 200)
	scopes := "profile phone email groups " + read + " " + write + " " + archive
	for _, tc := range []struct {
		scope   string
		targets []string
		want    string
	}{
		{scopes, []string{a, b}, "invalid_scope"},
		{scopes, []string{a, userinfo}, "invalid_target"},
		{scopes, []string{a, b, b, userinfo}, "invalid_target"},
		{scopes, []string{a, userinfo, "https://unregistered.example.test"}, "invalid_target"},
		{read, []string{a, b}, "invalid_target"},
		{scopes + " " + first.ScopeToken("unknown"), []string{a, b, userinfo}, "invalid_scope"},
	} {
		start, _ := f.authorization(exampleClientID, "openid "+tc.scope, url.Values{"resource": tc.targets})
		requireAuthorizationError(t, start, tc.want)
	}
	post := func(form url.Values) reply {
		return f.call(browserClient(), "POST", "/oauth/token", form, map[string]string{"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte(exampleClientID+":"+f.secret))})
	}
	checkError := func(r reply, want string) {
		t.Helper()
		f.status(r, 400)
		if got := jsonObject(t, r)["error"]; got != want {
			t.Fatalf("expected %s, got %v", want, got)
		}
	}
	authorize := func() url.Values {
		t.Helper()
		code, verifier := f.apiCodeWithPolicy(f.member, scopes, []string{b, userinfo, a}, "", identityDisclosures)
		return url.Values{"grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {verifier}, "redirect_uri": {callback}}
	}
	refresh := func(secret, target string) url.Values {
		return url.Values{"grant_type": {"refresh_token"}, "refresh_token": {secret}, "resource": {target}}
	}
	for _, order := range [][]string{{userinfo, a, b}, {b, a, userinfo}, {a, userinfo, b}} {
		form := authorize()
		var originalExpiry time.Time
		var session, grantID, secret, infoToken string
		for _, target := range append(order, a, userinfo) {
			form.Del("resource")
			checkError(post(form), "invalid_target")
			form["resource"] = []string{a, b}
			checkError(post(form), "invalid_target")
			form.Set("resource", "https://unregistered.example.test")
			checkError(post(form), "invalid_target")
			form.Set("resource", target)
			// Even a granted scope belonging to another audience is excessive.
			if target == a {
				form.Set("scope", archive)
			} else {
				form.Set("scope", read)
			}
			checkError(post(form), "invalid_scope")
			form.Del("scope")
			expected := map[string]string{a: read + " " + write, b: archive, userinfo: "openid profile phone email groups"}[target]
			if target == a && session == "" {
				expected = read
				form.Set("scope", expected)
			}
			if target == userinfo && infoToken != "" {
				expected = "openid"
				form.Set("scope", expected)
			}
			result := post(form)
			f.status(result, 200)
			tokens := jsonObject(t, result)
			raw := tokens["access_token"].(string)
			claims := f.signedClaims(raw)
			aud, local, clientScope := expectedAPIClaims(target, expected)
			if !slices.Equal(claims["aud"].([]any), []any{aud}) || claims["org_id"] != org || claims["sub"] != f.member.ID || claims["scope"] != local || tokens["scope"] != clientScope {
				t.Fatalf("unexpected subject, recipient or scope for %s (%v, %v)", target, claims["scope"], tokens["scope"])
			}
			for _, key := range []string{"groups", "name", "preferred_username", "phone_number", "phone_number_verified", "email", "email_verified", "authentication", "bindingId", "memberId", "amr", "auth_time"} {
				if _, ok := claims[key]; ok {
					t.Fatalf("unexpected access claim %s", key)
				}
			}
			id := f.signedClaims(tokens["id_token"].(string))
			if id["groups"] != nil || id["org_id"] != org || id["sub"] != f.member.ID || id["sid"] == nil || id["azp"] != exampleClientID {
				t.Fatal("lost ID token identity")
			}
			info := f.userinfo(raw)
			if target != userinfo {
				f.status(info, 401)
			} else {
				infoToken = raw
				f.status(info, 200)
				profile := jsonObject(t, info)
				if expected == "openid" {
					if profile["email"] != nil || profile["email_verified"] != nil {
						t.Fatal("email survived downscoping")
					}
				} else if profile["email"] != "member@example.test" || profile["email_verified"] != false {
					t.Fatal("missing email on UserInfo token")
				}
				if (profile["groups"] != nil) != (expected != "openid") || profile["sub"] != f.member.ID || (profile["name"] != nil) != (expected != "openid") || (profile["phone_number"] != nil) != (expected != "openid") {
					t.Fatal("incorrect UserInfo disclosure")
				}
			}
			next := tokens["refresh_token"].(string)
			if next == secret {
				t.Fatal("no rotation")
			}
			req, err := f.service.storage.TokenRequestByRefreshToken(t.Context(), next)
			if err != nil {
				t.Fatal(err)
			}
			full := req.(*refreshRequest)
			if session == "" {
				session, grantID, originalExpiry = full.SessionID, full.ID, full.AbsoluteExpiry
			}
			if full.SessionID != session || full.ID != grantID || !full.AbsoluteExpiry.Equal(originalExpiry) || len(full.APIAccess) != 2 || !slices.Contains(full.Scopes, write) {
				t.Fatal("rotation changed the grant or lifetime")
			}
			secret = next
			form = refresh(secret, target)
		}
		var linked int
		if err := f.store.Database().QueryRow(t.Context(), `SELECT count(*) FROM oidc_grant_api_resources
            WHERE grant_id=$1 AND resource_id IN ($2,$3)`, identity.ParseRuntimeUUID(grantID),
			identity.ParseKey[identity.APIResource](first.ID), identity.ParseKey[identity.APIResource](second.ID)).Scan(&linked); err != nil || linked != 2 {
			t.Fatal("the full authorization did not survive token selection and renewal", linked, err)
		}
		// Two simultaneous selections use the same rotating credential.
		results := make(chan reply, 2)
		for _, target := range []string{a, b} {
			go func() { results <- post(refresh(secret, target)) }()
		}
		for range 2 {
			r := <-results
			f.status(r, 200)
			f.status(post(refresh(jsonObject(t, r)["refresh_token"].(string), userinfo)), 200)
		}
		f.status(f.userinfo(infoToken), 200)
		if _, err := f.store.Database().Exec(t.Context(), "DELETE FROM oidc_grants WHERE id=$1", identity.ParseRuntimeUUID(grantID)); err != nil {
			t.Fatal(err)
		}
		if err := f.store.Database().QueryRow(t.Context(), "SELECT count(*) FROM oidc_grant_api_resources WHERE grant_id=$1", identity.ParseRuntimeUUID(grantID)).Scan(&linked); err != nil || linked != 0 {
			t.Fatal("API references survived grant cleanup", linked, err)
		}
	}
	code := authorize()
	code.Set("resource", userinfo)
	result := post(code)
	f.status(result, 200)
	tokens := jsonObject(t, result)
	f.decide(org, second.ID, `[{"authority":"consumer","scopes":[]}]`, 200)
	f.requireAPIGrantRevoked(tokens["access_token"].(string))
	f.status(f.userinfo(tokens["access_token"].(string)), 401)
	checkError(post(refresh(tokens["refresh_token"].(string), a)), "invalid_grant")
	start, _ := f.authorization(exampleClientID, "openid "+scopes, url.Values{"resource": {a, b, userinfo}, "memberid_organization": {org}})
	requireAuthorizationError(t, start, "invalid_target")
	// A fresh identity-only authorization still works with or without a resource.
	for _, params := range []url.Values{nil, {"resource": {userinfo}}} {
		start, verifier := f.authorization(exampleClientID, "openid profile", params)
		page := f.call(f.browser, "GET", start.header.Get("Location"), nil, nil)
		page = f.selectOrganization(page, org)
		code := f.complete(page, f.member.ID)
		result = f.exchange(exampleClientID, code, verifier)
		f.status(result, 200)
		f.status(f.userinfo(jsonObject(t, result)["access_token"].(string)), 200)
	}
}
