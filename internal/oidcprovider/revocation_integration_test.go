//go:build integration

package oidcprovider

import (
	"encoding/base64"
	"net/url"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/identity"
)

func TestRevocationRejectsUnverifiedInputAndIgnoresTypeHints(t *testing.T) {
	f := newConfiguredFixture(t, true)
	tokens := f.refreshTokens()
	access := tokens["access_token"].(string)
	refresh := tokens["refresh_token"].(string)
	id := f.signedClaims(access)["jti"].(string)
	grant, err := f.service.storage.accessGrant(t.Context(), id, f.member.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.service.storage.RevokeToken(t.Context(), id, grant.FactorID, exampleClientID); err != nil {
		t.Fatal(err)
	}
	f.status(f.userinfo(access), 200)
	revoke := func(client, token, hint string) {
		t.Helper()
		basic := map[string]string{"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte(client+":"+f.secret))}
		f.status(f.call(browserClient(), "POST", "/oauth/revoke", url.Values{"token": {token}, "token_type_hint": {hint}}, basic), 200)
	}
	for _, form := range []url.Values{{}, {"token": {""}}} {
		basic := map[string]string{"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte(exampleClientID+":"+f.secret))}
		f.status(f.call(browserClient(), "POST", "/oauth/revoke", form, basic), 400)
	}
	// Random opaque credentials must not enter the library's unauthenticated legacy decoder.
	unknown := config.RandomSecret()
	if _, err := f.service.protocol.Crypto().Decrypt(unknown); err == nil {
		t.Fatal("accepted unauthenticated opaque ciphertext")
	}
	revoke(exampleClientID, unknown, "refresh_token")
	revoke(exampleClientID, id, "access_token")
	for _, plaintext := range []string{"\xff:" + f.member.ID, id + ":\xff", id + ":\x00", id + ":" + f.otherMember.ID} {
		malformed, err := f.service.protocol.Crypto().Encrypt(plaintext)
		if err != nil {
			t.Fatal(err)
		}
		revoke(exampleClientID, malformed, "")
	}
	for _, hint := range []string{"", "refresh_token", "access_token", "unknown"} {
		revoke(secondClientID, refresh, hint)
	}
	f.status(f.userinfo(access), 200)
	response := f.refresh(exampleClientID, refresh, "")
	f.status(response, 200)
	next := jsonObject(t, response)
	revoke(exampleClientID, next["refresh_token"].(string), "access_token")
	f.invalidRefresh(exampleClientID, refresh)
	f.invalidRefresh(exampleClientID, next["refresh_token"].(string))
	f.status(f.userinfo(next["access_token"].(string)), 401)
}

func TestFactorGrantRevocationRequiresFactorSubject(t *testing.T) {
	f := newFixture(t)
	page, verifier := f.loginPage(registrationClientID, "openid phone registration_identity")
	code := f.complete(f.verifyPhone(page), "")
	response := f.exchange(registrationClientID, code, verifier)
	f.status(response, 200)
	token := jsonObject(t, response)["access_token"].(string)
	claims := f.signedClaims(token)
	id, subject := claims["jti"].(string), claims["sub"].(string)
	if !identity.ValidID(subject, identity.FactorKind) {
		t.Fatal("expected factor subject")
	}
	for _, other := range []string{"af_" + subject, f.member.ID, "invalid"} {
		if err := f.service.storage.RevokeToken(t.Context(), id, other, registrationClientID); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.service.storage.accessGrant(t.Context(), id, subject); err != nil {
		t.Fatal("another subject revoked the grant", err)
	}
	basic := map[string]string{"Authorization": basicCredential(registrationClientID, f.secret)}
	f.status(f.call(browserClient(), "POST", "/oauth/revoke", url.Values{"token": {token}}, basic), 200)
	if _, err := f.service.storage.accessGrant(t.Context(), id, subject); err == nil {
		t.Fatal("factor grant remained active after revocation")
	}
}
