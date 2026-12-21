//go:build integration

package oidcprovider

import (
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/identity"
)

func TestGrantRenewalPastAnniversary(t *testing.T) {
	f := newConfiguredFixture(t, true)
	ctx := t.Context()
	const day = 24 * time.Hour
	start := time.Now().UTC().Truncate(time.Microsecond)
	var elapsed atomic.Int64
	now := func() time.Time { return start.Add(time.Duration(elapsed.Load())) }
	f.service.now = now
	f.service.browserSSOLifetime = day
	tokens := f.refreshTokens()
	secret := tokens["refresh_token"].(string)
	_, id := f.grantTarget(secret)
	original, err := InspectGrant(ctx, f.store, id)
	if err != nil || !original.AbsoluteExpiresAt.IsZero() {
		t.Fatal("unexpected maximum", err)
	}
	for _, days := range []int{30, 60, 120, 180, 240, 300, 360, 420} {
		elapsed.Store(int64(time.Duration(days) * day))
		if days == 360 {
			db, err := identity.Open(ctx, f.store.Database().Config().ConnString())
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			replica, err := New(f.service.configuration, db, f.service.phone, nil, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			replica.now = now
			server := httptest.NewServer(replica)
			defer server.Close()
			f.service, f.server = replica, server
		}
		if err := f.service.Cleanup(ctx); err != nil {
			t.Fatal(err)
		}
		r := f.refresh(exampleClientID, secret, "")
		f.status(r, 200)
		secret = jsonObject(t, r)["refresh_token"].(string)
		grant, err := InspectGrant(ctx, f.store, id)
		if err != nil || !grant.AbsoluteExpiresAt.IsZero() || !grant.AuthenticatedAt.Equal(original.AuthenticatedAt) || !grant.ExpiresAt.Equal(now().Add(refreshLifetime)) {
			t.Fatal("changed authentication or horizon", days, err)
		}
		var ok bool
		if err := f.store.Database().QueryRow(ctx, `SELECT bool_and(expires_at=created_at+interval '2160 hours')
   AND max(expires_at)=$1 AND min(expires_at)>$2 FROM oidc_refresh_tokens`, grant.ExpiresAt, now()).Scan(&ok); err != nil || !ok {
			t.Fatal("independent RT expiry or cleanup", days, err)
		}
	}
	elapsed.Store(int64(510 * day))
	f.invalidRefresh(exampleClientID, secret)
	if err := f.service.Cleanup(ctx); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := f.store.Database().QueryRow(ctx, "SELECT count(*) FROM oidc_refresh_tokens").Scan(&count); err != nil || count != 0 {
		t.Fatal("expired credentials retained", err)
	}
}

func TestGrantIndependentRefreshDeadlines(t *testing.T) {
	for _, exchange := range []bool{false, true} {
		f := newConfiguredFixture(t, true)
		const day = 24 * time.Hour
		start := time.Now().UTC().Truncate(time.Microsecond)
		var elapsed atomic.Int64
		f.service.now = func() time.Time { return start.Add(time.Duration(elapsed.Load())) }
		first := f.refreshTokens()["refresh_token"].(string)
		renew := func(rt string) string {
			t.Helper()
			r := f.refresh(exampleClientID, rt, "")
			f.status(r, 200)
			return jsonObject(t, r)["refresh_token"].(string)
		}
		elapsed.Store(int64(30 * day))
		second := renew(first)
		elapsed.Store(int64(60 * day))
		third := renew(second)
		for index, secret := range []string{first, second, third} {
			var expiry time.Time
			if err := f.store.Database().QueryRow(t.Context(), "SELECT expires_at FROM oidc_refresh_tokens WHERE secret_hash=$1", config.SecretHash(secret)).Scan(&expiry); err != nil || !expiry.Equal(start.Add(time.Duration(90+index*30)*day)) {
				t.Fatal("wrong credential deadline", index, err)
			}
		}
		elapsed.Store(int64(90 * day))
		f.invalidRefresh(exampleClientID, first)
		if err := f.service.Cleanup(t.Context()); err != nil {
			t.Fatal(err)
		}
		var rows int
		if err := f.store.Database().QueryRow(t.Context(), "SELECT count(*) FROM oidc_refresh_tokens").Scan(&rows); err != nil || rows != 2 {
			t.Fatal("cleanup removed a live credential or kept an expired one", err)
		}
		if exchange {
			renew(second)
			renew(third)
			f.invalidRefresh(exampleClientID, first)
			continue
		}
		elapsed.Store(int64(120 * day))
		f.invalidRefresh(exampleClientID, second)
		elapsed.Store(int64(150 * day))
		f.invalidRefresh(exampleClientID, third)
	}
}

func TestPresentedRefreshDeadline(t *testing.T) {
	for _, atExpiry := range []bool{false, true} {
		f := newConfiguredFixture(t, true)
		start := time.Now().UTC().Truncate(time.Second)
		var elapsed atomic.Int64
		f.service.now = func() time.Time { return start.Add(time.Duration(elapsed.Load())) }
		secret := f.refreshTokens()["refresh_token"].(string)
		// A later grant horizon cannot make a shorter credential live again.
		if _, err := f.store.Database().Exec(t.Context(), "UPDATE oidc_refresh_tokens SET expires_at=$1 WHERE secret_hash=$2", start.Add(time.Hour), config.SecretHash(secret)); err != nil {
			t.Fatal(err)
		}
		if atExpiry {
			elapsed.Store(int64(time.Hour))
			f.invalidRefresh(exampleClientID, secret)
			continue
		}
		elapsed.Store(int64(time.Hour - time.Microsecond))
		r := f.refresh(exampleClientID, secret, "")
		f.status(r, 200)
		next := jsonObject(t, r)
		if next["expires_in"] != float64(3600) {
			t.Fatal("inherited input credential expiry")
		}
		var expiry time.Time
		if err := f.store.Database().QueryRow(t.Context(), "SELECT expires_at FROM oidc_refresh_tokens WHERE secret_hash=$1", config.SecretHash(next["refresh_token"].(string))).Scan(&expiry); err != nil || !expiry.Equal(f.service.now().Add(refreshLifetime)) {
			t.Fatal("replacement expiry", err)
		}
	}
}
