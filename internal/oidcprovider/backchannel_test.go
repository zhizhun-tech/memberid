package oidcprovider

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/zhizhun-tech/memberid/internal/config"
)

func TestBackchannelLogoutSocketPolicy(t *testing.T) {
	for _, address := range []string{"127.0.0.1:443", "[::1]:443", "[::ffff:10.1.1.1]:443", "169.254.1.1:80", "100.64.1.1:443",
		"192.168.1.1:443", "172.16.0.1:443", "[fc00::1]:443", "[64:ff9b::7f00:1]:443", "0.0.0.0:443", "invalid"} {
		if checkLogoutAddress(t.Context(), nil, "rp.example.test", address) == nil {
			t.Errorf("allowed %q", address)
		}
	}
	for _, address := range []string{"8.8.8.8:443", "[2606:4700::1]:443"} {
		if err := checkLogoutAddress(t.Context(), nil, "rp.example.test", address); err != nil {
			t.Error(err)
		}
	}
}

func TestLogoutNonOverridableDestinations(t *testing.T) {
	ctx := t.Context()
	unavailable := func(context.Context, string, netip.AddrPort) (bool, error) { return true, errors.New("offline") }
	for _, addr := range []string{"127.0.0.1:443", "[::1]:443", "169.254.169.254:443", "100.100.100.200:443", "168.63.129.16:443", "[fd00:ec2::254]:443", "[fe80::1]:443", "[::ffff:127.0.0.1]:443", "[fd00::1%test]:443"} {
		if err := checkLogoutAddress(ctx, unavailable, "app.example.com", addr); err != errLogoutDenied {
			t.Errorf("special address %s: %v", addr, err)
		}
	}
	if err := checkLogoutAddress(ctx, unavailable, "app.example.com", "10.1.1.1:443"); err != errLogoutPolicy {
		t.Fatal("missing policy allowed", err)
	}
	if err := checkLogoutAddress(ctx, unavailable, "app.example.com", "8.8.8.8:443"); err != nil {
		t.Fatal("public delivery consulted policy", err)
	}
}

// An independent RP using the issuer's published keys. Require the precise
// session profile before consulting local state, even for a repeated jti.
type receivedLogout struct {
	jwt.Claims
	SID    string                    `json:"sid"`
	Events map[string]map[string]any `json:"events"`
	Nonce  json.RawMessage           `json:"nonce"`
}

func verifyLogout(raw, issuer, clientID string, keys jose.JSONWebKeySet, now time.Time) (receivedLogout, bool) {
	var event receivedLogout
	token, err := jwt.ParseSigned(raw, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil || len(token.Headers) != 1 || token.Headers[0].ExtraHeaders[jose.HeaderType] != "logout+jwt" || token.Headers[0].KeyID == "" {
		return event, false
	}
	key := keys.Key(token.Headers[0].KeyID)
	if len(key) != 1 || token.Claims(key[0].Key, &event) != nil {
		return receivedLogout{}, false
	}
	expected := jwt.Expected{Issuer: issuer, AnyAudience: jwt.Audience{clientID}, Time: now}
	if event.ValidateWithLeeway(expected, 0) != nil || len(event.Audience) != 1 || event.IssuedAt == nil || event.Expiry == nil ||
		!event.Expiry.Time().After(now) || event.Expiry.Time().Sub(event.IssuedAt.Time()) > 2*time.Minute ||
		event.ID == "" || event.Subject == "" || event.SID == "" || event.Nonce != nil ||
		event.Events["http://schemas.openid.net/event/backchannel-logout"] == nil {
		return receivedLogout{}, false
	}
	return event, true
}

func TestBackchannelLogoutValidation(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Loaded{SigningKey: key, KeyID: config.KeyID(&key.PublicKey)}
	cfg.Issuer = "https://issuer.example.test"
	keys := jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: cfg.KeyID}}}
	now := time.Now().Truncate(time.Second)
	d := logoutDelivery{id: newID(), sid: newID(), subject: "member", clientID: "client", loggedOut: now}
	raw, err := d.token(cfg)
	if err != nil {
		t.Fatal(err)
	}
	check := func(token, issuer, audience string, at time.Time, want bool) {
		t.Helper()
		if _, ok := verifyLogout(token, issuer, audience, keys, at); ok != want {
			t.Fatalf("validation result %v, want %v", ok, want)
		}
	}
	check(raw, cfg.Issuer, "client", now, true)
	check(raw, cfg.Issuer, "other", now, false)
	check(raw, "https://other.example.test", "client", now, false)
	check(raw, cfg.Issuer, "client", now.Add(-time.Minute), false)
	check(raw, cfg.Issuer, "client", now.Add(2*time.Minute), false)
	check(raw[:len(raw)-6]+"aaaaaa", cfg.Issuer, "client", now, false)
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, new(jose.SignerOptions).WithType("logout+jwt").WithHeader("kid", cfg.KeyID))
	if err != nil {
		t.Fatal(err)
	}
	for field, value := range map[string]any{"nonce": nil, "events": map[string]any{"http://schemas.openid.net/event/backchannel-logout": nil}, "iat": nil, "exp": nil, "jti": "", "sid": "", "sub": ""} {
		token, err := jwt.ParseSigned(raw, []jose.SignatureAlgorithm{jose.RS256})
		var claims map[string]any
		if err != nil || token.Claims(&key.PublicKey, &claims) != nil {
			t.Fatal("invalid fixture")
		}
		claims[field] = value
		invalid, err := jwt.Signed(signer).Claims(claims).Serialize()
		if err != nil {
			t.Fatal(err)
		}
		check(invalid, cfg.Issuer, "client", now, false)
	}
}
