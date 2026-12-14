//go:build integration

package oidcprovider

import (
	"encoding/base64"
	"net/url"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/identity"
)

func TestDisabledClientRegistration(t *testing.T) {
	f := newConfiguredFixture(t, true)
	tokens := f.refreshTokens()
	client := identity.ParseKey[identity.OIDCApplication](exampleClientID)
	if _, err := f.store.Database().Exec(t.Context(), "UPDATE oidc_clients SET enabled=false WHERE client_id=$1", client); err != nil {
		t.Fatal(err)
	}
	headers := map[string]string{"Authorization": basicCredential(exampleClientID, f.secret)}
	for _, path := range []string{"/oauth/token", "/oauth/introspect", "/oauth/revoke"} {
		form := url.Values{"token": {tokens["access_token"].(string)}}
		if path == "/oauth/token" {
			form = url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tokens["refresh_token"].(string)}}
		}
		r := f.call(browserClient(), "POST", path, form, headers)
		if r.status != 401 || r.header.Get("WWW-Authenticate") != `Basic realm="MemberID"` {
			t.Fatal("disabled client was not rejected", path, r.status)
		}
	}
}

func TestClientAuthenticationChallenge(t *testing.T) {
	f := newConfiguredFixture(t, true)
	page, verifier := f.loginPage(exampleClientID, "openid offline_access")
	code := f.complete(f.verifyPhone(page), f.member.ID)
	form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {callback}, "code_verifier": {verifier}}
	check := func(path string, body url.Values) {
		t.Helper()
		for _, credentials := range []string{exampleClientID + ":incorrect-synthetic-secret", "unknown:" + f.secret, ""} {
			headers := map[string]string{}
			if credentials != "" {
				headers["Authorization"] = "Basic " + base64.StdEncoding.EncodeToString([]byte(credentials))
			}
			r := f.call(browserClient(), "POST", path, body, headers)
			f.status(r, 401)
			if r.header.Get("WWW-Authenticate") != `Basic realm="MemberID"` {
				t.Fatalf("missing Basic authentication challenge at %s", path)
			}
			if path != "/oauth/introspect" && jsonObject(t, r)["error"] != "invalid_client" {
				t.Fatalf("unexpected client authentication error at %s", path)
			}
		}
	}
	check("/oauth/token", form)
	r := f.exchange(exampleClientID, code, verifier)
	f.status(r, 200)
	if r.header.Get("WWW-Authenticate") != "" {
		t.Fatal("successful exchange includes a challenge")
	}
	tokens := jsonObject(t, r)
	check("/oauth/token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tokens["refresh_token"].(string)}})
	for _, path := range []string{"/oauth/introspect", "/oauth/revoke"} {
		body := url.Values{"token": {tokens["access_token"].(string)}}
		check(path, body)
		r = f.call(browserClient(), "POST", path, body, map[string]string{"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte(exampleClientID+":"+f.secret))})
		f.status(r, 200)
		if r.header.Get("WWW-Authenticate") != "" {
			t.Fatal("successful request includes a challenge")
		}
	}
	r = f.exchange(exampleClientID, "invalid-code", verifier)
	f.status(r, 400)
	if r.header.Get("WWW-Authenticate") != "" {
		t.Fatal("non-authentication error includes a challenge")
	}
}
