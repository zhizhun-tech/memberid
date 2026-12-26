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

func (f *fixture) checkRemainingLifetime(result map[string]any, maximum int64) {
	f.t.Helper()
	claims := f.signedClaims(result["access_token"].(string))
	issued, expiry := int64(claims["iat"].(float64)), int64(claims["exp"].(float64))
	remaining := result["expires_in"].(float64)
	if expiry-issued > maximum || remaining <= 0 || remaining > float64(expiry-issued) || remaining < float64(expiry-f.service.now().Unix()) {
		f.t.Fatalf("received %v seconds remaining for a %d second token", remaining, expiry-issued)
	}
}

func (f *fixture) checkAPILifetime(raw string, api identity.APIResource, maximum time.Duration) {
	f.t.Helper()
	keys := f.service.configuration.JWKS()
	verify := func(token string, at time.Time) (*apiAccessClaims, error) {
		return verifyAPIProfile(token, f.server.URL, keys, api, at, true)
	}
	c, err := verify(raw, f.service.now())
	if err != nil {
		f.t.Fatal(err)
	}
	issued, expiry := c.IssuedAt.AsTime(), c.Expiration.AsTime()
	if expiry.Sub(issued) != maximum {
		f.t.Fatalf("issued for %v, want %v", expiry.Sub(issued), maximum)
	}
	if _, err := verify(raw, expiry.Add(-time.Second)); err != nil {
		f.t.Fatal("rejected before expiry", err)
	}
	if _, err := verify(raw, expiry); err == nil {
		f.t.Fatal("accepted at expiry")
	}
	c.Expiration = oidc.FromTime(expiry.Add(time.Second))
	if _, err := f.service.signAPIClaims(*c); err == nil {
		f.t.Fatal("signed above the issuance limit")
	}
	claims := f.signedClaims(raw)
	claims["exp"] = expiry.Unix() + 1
	if _, err := verify(f.signClaimsWithType(claims, "at+jwt"), issued); err == nil {
		f.t.Fatal("accepted a signed token above the issuance limit")
	}
}

func TestRegisteredAPIJWT(t *testing.T) {
	f := newAccessFixture(t)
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
		if c.Subject != m.ID || c.OrganizationID != m.OrganizationID || c.ClientID != clientID || c.Scope != scope || !slices.Equal(c.Audience, []string{r.ID}) {
			t.Fatal("incorrect API authority")
		}
		claims := f.signedClaims(raw)
		if claims["exp"].(float64)-claims["iat"].(float64) != 3600 {
			t.Fatal("ordinary API token did not receive one hour")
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
	old := verify(original, exampleClientID, f.member, "read")
	f.checkAPILifetime(old, r, time.Hour)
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
	otherResource.ID = newID()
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
	// Reproduce the pre-cutover wire profile under the same signing key.
	// A gateway still checking the HTTPS audience can see valid claims
	// until expiry, even if the new validator already rejects that token.
	legacy := maps.Clone(claims)
	legacy["aud"] = []string{r.ResourceURI}
	legacy["scope"] = read
	previousToken := sign(legacy, "at+jwt", jose.RS256)
	reject(previousToken, now)
	parsed, err := jwt.ParseSigned(previousToken, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil {
		t.Fatal(err)
	}
	var prior jwt.Claims
	if err := parsed.Claims(keys, &prior); err != nil {
		t.Fatal(err)
	}
	expected := jwt.Expected{Issuer: issuer, AnyAudience: jwt.Audience{r.ResourceURI}, Time: now}
	if err := prior.ValidateWithLeeway(expected, 0); err != nil {
		t.Fatal("invalid transition fixture", err)
	}
	expected.Time = prior.Expiry.Time().Add(time.Second)
	if prior.ValidateWithLeeway(expected, 0) == nil {
		t.Fatal("legacy audience check accepted an expired token")
	}
	reject(sign(claims, "JWT", jose.RS256), now)
	reject(sign(claims, "at+jwt", jose.RS512), now)
	for _, audience := range []string{r.ResourceURI, "api://" + r.ID, exampleClientID, owner, r.Scopes[0].ID, newID()} {
		wrong := maps.Clone(claims)
		wrong["aud"] = []string{audience}
		reject(sign(wrong, "at+jwt", jose.RS256), now)
	}
	for _, scope := range []string{read, r.ResourceURI + "/read", r.Scopes[0].ID, "read read"} {
		wrong := maps.Clone(claims)
		wrong["scope"] = scope
		reject(sign(wrong, "at+jwt", jose.RS256), now)
	}
	for _, key := range []string{"iss", "aud", "iat", "exp", "sub", "jti", "scope", "client_id", "org_id", "tokenUse"} {
		missing := maps.Clone(claims)
		delete(missing, key)
		reject(sign(missing, "at+jwt", jose.RS256), now)
	}
	for key, value := range map[string]any{"aud": []string{r.ID, issuer}, "scope": identity.ManagementScope, "exp": int64(claims["iat"].(float64)) + 3601, "nbf": now.Add(time.Minute).Unix(), "tokenUse": "id"} {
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
	newToken := verify(jsonObject(t, rotated), exampleClientID, f.member, "read")
	if _, err := verifyAPIJWT(newToken, issuer, previous, r, f.service.now()); err == nil {
		t.Fatal("unknown key accepted")
	}
	start, verifier := f.authorization(secondClientID, "openid "+write, url.Values{"resource": {r.ResourceURI}})
	page := f.call(f.browser, "GET", start.header.Get("Location"), nil, nil)
	f.status(page, 200)
	second := f.exchange(secondClientID, f.complete(page, f.otherMember.ID), verifier)
	f.status(second, 200)
	tokens := jsonObject(t, second)
	verify(tokens, secondClientID, f.otherMember, "write")
	if tokens["refresh_token"] != nil {
		t.Fatal("unexpected offline access")
	}
}
