//go:build integration

package oidcprovider

import (
	"maps"
	"net/url"
	"slices"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/zhizhun-tech/memberid/internal/identity"
	"github.com/zitadel/oidc/v3/pkg/oidc"
)

func TestRegisteredAPIJWT(t *testing.T) {
	f := newAccessFixture(t)
	reg, err := f.store.OIDCClient(t.Context(), exampleClientID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.SetOIDCGrantLimits(t.Context(), identity.OperatorPrincipal(), exampleClientID, reg.Revision,
		identity.OIDCGrantLimits{GrantIdleMinutes: 6}); err != nil {
		t.Fatal(err)
	}
	owner, other := f.member.OrganizationID, f.otherMember.OrganizationID
	r := f.register(owner, "https://reports.example.test/v1")
	f.decide(owner, r.ID, `[{"authority":"resource","scopes":["read"]},{"authority":"client","scopes":["read"]},{"authority":"consumer","scopes":["read"]}]`, 200)
	f.clientID = secondClientID
	f.decide(owner, r.ID, `[{"authority":"resource","scopes":["write"]}]`, 200)
	f.decide(other, r.ID, `[{"authority":"client","scopes":["write"]},{"authority":"consumer","scopes":["write"]}]`, 200)
	issuer := f.server.URL
	keys := f.service.configuration.JWKS()
	verify := func(tokens map[string]any, clientID string, m identity.Member, scope string) string {
		t.Helper()
		raw := tokens["access_token"].(string)
		c, err := verifyAPIJWT(raw, issuer, keys, r, f.service.now())
		if err != nil {
			t.Fatal(err)
		}
		if c.Subject != m.ID || c.OrganizationID != m.OrganizationID || c.ClientID != clientID || c.Scope != scope || !slices.Equal(c.Audience, []string{r.ResourceURI}) {
			t.Fatal("incorrect API authority")
		}
		claims := f.signedClaims(raw)
		if clientID == secondClientID && claims["exp"].(float64)-claims["iat"].(float64) != 3600 {
			t.Fatal("ordinary API token did not receive one hour")
		}
		if clientID == exampleClientID && (claims["exp"].(float64)-claims["iat"].(float64) > 360 || tokens["expires_in"].(float64) > 360) {
			t.Fatal("API credential outlived the six-minute idle window")
		}
		for key := range claims {
			if !slices.Contains([]string{"iss", "sub", "client_id", "org_id", "aud", "iat", "jti", "nbf", "exp", "scope", "tokenUse"}, key) {
				t.Fatal("unexpected claim", key)
			}
		}
		idToken := tokens["id_token"].(string)
		id := f.signedClaims(idToken)
		hash, err := oidc.ClaimHash(raw, jose.RS256)
		if err != nil || id["at_hash"] != hash {
			t.Fatal("ID Token does not bind final access token")
		}
		if _, err := verifyAPIJWT(idToken, issuer, keys, r, f.service.now()); err == nil {
			t.Fatal("accepted ID Token")
		}
		f.status(f.userinfo(raw), 401)
		return raw
	}
	read, write := r.ScopeToken("read"), r.ScopeToken("write")
	code, verifier := f.apiCode(f.member, read, r.ResourceURI)
	response := f.exchange(exampleClientID, code, verifier)
	f.status(response, 200)
	original := jsonObject(t, response)
	old := verify(original, exampleClientID, f.member, read)
	now := f.service.now()
	reject := func(raw string, at time.Time) {
		t.Helper()
		if _, err := verifyAPIJWT(raw, issuer, keys, r, at); err == nil {
			t.Fatal("accepted invalid token")
		}
	}
	claims := f.signedClaims(old)
	reject(old, time.Unix(int64(claims["exp"].(float64)), 0))
	reject(old, now.Add(-time.Minute))
	otherResource := r
	otherResource.ResourceURI += "/other"
	if _, err := verifyAPIJWT(old, issuer, keys, otherResource, now); err == nil {
		t.Fatal("accepted other audience")
	}
	if _, err := verifyAPIJWT(old, issuer+"/other", keys, r, now); err == nil {
		t.Fatal("accepted other issuer")
	}
	sign := func(payload map[string]any, typ jose.ContentType, alg jose.SignatureAlgorithm) string {
		t.Helper()
		signer, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: f.service.configuration.SigningKey}, new(jose.SignerOptions).WithType(typ).WithHeader("kid", f.service.configuration.KeyID))
		if err != nil {
			t.Fatal(err)
		}
		raw, err := jwt.Signed(signer).Claims(payload).Serialize()
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	if _, err := verifyAPIJWT(sign(claims, "application/at+jwt", jose.RS256), issuer, keys, r, now); err != nil {
		t.Fatal(err)
	}
	reject(sign(claims, "JWT", jose.RS256), now)
	reject(sign(claims, "at+jwt", jose.RS512), now)
	for _, key := range []string{"iss", "aud", "iat", "exp", "sub", "jti", "scope", "client_id", "org_id", "tokenUse"} {
		missing := maps.Clone(claims)
		delete(missing, key)
		reject(sign(missing, "at+jwt", jose.RS256), now)
	}
	for key, value := range map[string]any{"aud": []string{r.ResourceURI, issuer}, "scope": identity.ManagementScope, "exp": int64(claims["iat"].(float64)) + 3601, "nbf": now.Add(time.Minute).Unix(), "tokenUse": "id"} {
		wrong := maps.Clone(claims)
		wrong[key] = value
		reject(sign(wrong, "at+jwt", jose.RS256), now)
	}
	previous := keys
	keys = f.restartWithSigningKeyRollover()
	if _, err := verifyAPIJWT(old, issuer, keys, r, f.service.now()); err != nil {
		t.Fatal("retained key rejected", err)
	}
	rotated := f.refresh(exampleClientID, original["refresh_token"].(string), "")
	f.status(rotated, 200)
	newToken := verify(jsonObject(t, rotated), exampleClientID, f.member, read)
	if _, err := verifyAPIJWT(newToken, issuer, previous, r, f.service.now()); err == nil {
		t.Fatal("unknown key accepted")
	}
	start, verifier := f.authorization(secondClientID, "openid "+write, url.Values{"resource": {r.ResourceURI}})
	page := f.call(f.browser, "GET", start.header.Get("Location"), nil, nil)
	f.status(page, 200)
	second := f.exchange(secondClientID, f.complete(page, f.otherMember.ID), verifier)
	f.status(second, 200)
	tokens := jsonObject(t, second)
	verify(tokens, secondClientID, f.otherMember, write)
	if tokens["refresh_token"] != nil {
		t.Fatal("unexpected offline access")
	}
}
