//go:build integration

package oidcprovider

import (
	"sync/atomic"
	"testing"
	"time"
)

func TestTokenDeadlineOnRenewal(t *testing.T) {
	f := newConfiguredFixture(t, true)
	// Keep the issuer behind wall time so a separate SMS clock cannot pass by chance.
	start := time.Now().UTC().Add(-time.Minute).Truncate(time.Second)
	var elapsed atomic.Int64
	f.service.now = func() time.Time { return start.Add(time.Duration(elapsed.Load())) }
	original := f.refreshTokens()
	check := func(tokens map[string]any, expiry time.Time) {
		t.Helper()
		now := f.service.now()
		if tokens["expires_in"] != float64(expiry.Unix()-now.Unix()) {
			t.Fatalf("incorrect remaining lifetime %v", tokens["expires_in"])
		}
		for _, name := range []string{"access_token", "id_token"} {
			claims := f.signedClaims(tokens[name].(string))
			if claims["exp"] != float64(expiry.Unix()) || claims["iat"] != float64(now.Unix()) || claims["auth_time"] != float64(start.Unix()) {
				t.Fatalf("inconsistent expiry or original authentication in %s", name)
			}
			if name == "access_token" {
				var stored time.Time
				if err := f.store.Database().QueryRow(t.Context(), "SELECT expires_at FROM oidc_access_tokens WHERE id=$1", claims["jti"]).Scan(&stored); err != nil || !stored.Equal(expiry) {
					t.Fatal("stored expiry differs from JWT", err)
				}
			}
		}
	}
	check(original, start.Add(time.Hour))
	secret := original["refresh_token"].(string)
	_, id := f.grantTarget(secret)
	// An existing grant can have an earlier hard limit than the current policy.
	cutoff := start.Add(2 * time.Hour)
	if _, err := f.store.Database().Exec(t.Context(), "UPDATE oidc_grants SET absolute_expires_at=$2 WHERE id=$1", id, cutoff.Add(500*time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	for _, remaining := range []time.Duration{time.Hour, 30 * time.Minute, 5 * time.Minute, time.Minute, time.Second} {
		elapsed.Store(int64(cutoff.Sub(start) - remaining))
		r := f.refresh(exampleClientID, secret, "")
		f.status(r, 200)
		next := jsonObject(t, r)
		check(next, cutoff)
		secret = next["refresh_token"].(string)
	}
	// A subsecond remainder cannot yield another whole-second JWT.
	elapsed.Store(int64(cutoff.Sub(start)))
	f.invalidRefresh(exampleClientID, secret)
	elapsed.Add(int64(500 * time.Millisecond))
	f.invalidRefresh(exampleClientID, secret)
}
