//go:build integration

package oidcprovider

import (
	"errors"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zhizhun-tech/memberid/internal/identity"
)

func TestManagementClientGrantLimits(t *testing.T) {
	f := newFixture(t)
	ctx, operator := t.Context(), identity.OperatorPrincipal()
	if err := f.store.SetAdministrator(ctx, operator, f.member.OrganizationID, f.member.ID, true); err != nil {
		t.Fatal(err)
	}
	server := adminFixture(t, f)
	limits := identity.OIDCGrantLimits{GrantIdleMinutes: 240, GrantMaxAgeMinutes: 1440}
	if _, err := f.store.SetOIDCGrantLimits(ctx, operator, server.clientID, 1, limits); err != nil {
		t.Fatal(err)
	}
	server.signIn(f, f.member.ID)
	server.request("GET", "/api/v1/me", "", 200)
	var bounded bool
	if err := f.store.Database().QueryRow(ctx, `SELECT
		g.expires_at BETWEEN now()+interval '3 hours 59 minutes' AND now()+interval '4 hours'
		AND g.absolute_expires_at = (g.data->>'authTime')::timestamptz + interval '24 hours'
		AND s.expires_at > g.absolute_expires_at
		FROM oidc_grants g
		JOIN authentication_sessions s ON s.id=g.session_id`).Scan(&bounded); err != nil || !bounded {
		t.Fatal("management grant deadlines or browser SSO lifetime incorrect", err)
	}
	if _, err := f.store.SetOIDCGrantLimits(ctx, operator, server.clientID, 2, identity.OIDCGrantLimits{}); err != nil {
		t.Fatal(err)
	}
	server.request("GET", "/api/v1/me", "", 401)
}

func TestClientGrantIdleAndIsolation(t *testing.T) {
	f := newConfiguredFixture(t, true)
	start := time.Now().UTC().Truncate(time.Microsecond)
	var elapsed atomic.Int64
	f.service.now = func() time.Time { return start.Add(time.Duration(elapsed.Load())) }
	ctx := t.Context()
	if _, err := f.store.SetOIDCGrantLimits(ctx, identity.OperatorPrincipal(), exampleClientID, 1,
		identity.OIDCGrantLimits{GrantIdleMinutes: 6, GrantMaxAgeMinutes: 1440}); err != nil {
		t.Fatal(err)
	}
	first := f.refreshTokens()
	secret, access := first["refresh_token"].(string), first["access_token"].(string)
	session, id := f.grantTarget(secret)
	initial, err := InspectGrant(ctx, f.store, id)
	if err != nil || !initial.ExpiresAt.Equal(start.Add(6*time.Minute)) ||
		!initial.AbsoluteExpiresAt.Equal(initial.AuthenticatedAt.Add(24*time.Hour).Truncate(time.Microsecond)) {
		t.Fatal("incorrect client grant limits", err)
	}
	if f.signedClaims(access)["exp"] != float64(initial.ExpiresAt.Unix()) {
		t.Fatal("issued access token exceeds grant inactivity deadline")
	}
	page, verifier := f.loginPage(secondClientID, "openid offline_access")
	r := f.exchange(secondClientID, f.complete(page, f.otherMember.ID), verifier)
	f.status(r, 200)
	otherSecret := jsonObject(t, r)["refresh_token"].(string)
	otherSession, otherID := f.grantTarget(otherSecret)
	other, err := InspectGrant(ctx, f.store, otherID)
	if err != nil || session != otherSession || !other.ExpiresAt.Equal(start.Add(7*24*time.Hour)) ||
		!other.AuthenticatedAt.Equal(initial.AuthenticatedAt) || !other.AbsoluteExpiresAt.Equal(start.Add(365*24*time.Hour)) {
		t.Fatal("different client's default grant changed", err)
	}
	active := func(want bool) {
		t.Helper()
		basic := map[string]string{"Authorization": basicCredential(exampleClientID, f.secret)}
		r := f.call(browserClient(), "POST", "/oauth/introspect", url.Values{"token": {access}}, basic)
		f.status(r, 200)
		if jsonObject(t, r)["active"] != want {
			t.Fatalf("introspection should report active=%v", want)
		}
	}
	elapsed.Store(int64(5 * time.Minute))
	active(true)
	// Recreate the issuer over the same store. Neither restart nor observing
	// the access token renews the grant.
	restarted, err := New(f.service.configuration, f.store, f.service.phone, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	restarted.now = f.service.now
	original := f.server
	f.server = httptest.NewServer(restarted)
	defer f.server.Close()
	elapsed.Store(int64(6 * time.Minute))
	active(false)
	f.status(f.userinfo(access), 401)
	f.invalidRefresh(exampleClientID, secret)
	f.status(f.refresh(secondClientID, otherSecret, ""), 200)
	f.server = original
	// A new authorization can still reuse the browser sign-in.
	page, verifier = f.loginPage(exampleClientID, "openid offline_access")
	r = f.exchange(exampleClientID, f.complete(page, f.member.ID), verifier)
	f.status(r, 200)
	if reused, _ := f.grantTarget(jsonObject(t, r)["refresh_token"].(string)); reused != session {
		t.Fatal("grant expiry ended the shared browser sign-in")
	}
}

func TestClientGrantRotationAndSSOAge(t *testing.T) {
	f := newConfiguredFixture(t, true)
	ctx := t.Context()
	if _, err := f.store.SetOIDCGrantLimits(ctx, identity.OperatorPrincipal(), exampleClientID, 1,
		identity.OIDCGrantLimits{GrantIdleMinutes: 6, GrantMaxAgeMinutes: 15}); err != nil {
		t.Fatal(err)
	}
	var clock atomic.Int64
	clock.Store(time.Now().UnixMicro())
	f.service.now = func() time.Time { return time.UnixMicro(clock.Load()).UTC() }
	tokens := f.refreshTokens()
	secret := tokens["refresh_token"].(string)
	_, id := f.grantTarget(secret)
	initial, err := InspectGrant(ctx, f.store, id)
	if err != nil {
		t.Fatal(err)
	}
	absolute := initial.AuthenticatedAt.Add(15 * time.Minute).Truncate(time.Microsecond)
	for _, remaining := range []time.Duration{11 * time.Minute, 5*time.Minute + 30*time.Second} {
		now := absolute.Add(-remaining)
		clock.Store(now.UnixMicro())
		r := f.refresh(exampleClientID, secret, "")
		f.status(r, 200)
		tokens = jsonObject(t, r)
		secret = tokens["refresh_token"].(string)
		grant, err := InspectGrant(ctx, f.store, id)
		want := now.Add(min(6*time.Minute, remaining))
		if err != nil || !grant.AuthenticatedAt.Equal(initial.AuthenticatedAt) || !grant.AbsoluteExpiresAt.Equal(absolute) ||
			!grant.ExpiresAt.Equal(want) || f.signedClaims(tokens["access_token"].(string))["exp"] != float64(want.Unix()) {
			t.Fatal("rotation changed original authentication or exceeded grant limits", err)
		}
	}
	// SSO reuse is not a new authentication, even on a new code exchange.
	page, verifier := f.loginPage(exampleClientID, "openid")
	code := f.complete(page, f.member.ID)
	clock.Store(absolute.Add(-5 * time.Minute).UnixMicro())
	last := f.refresh(exampleClientID, secret, "")
	f.status(last, 200)
	tokens = jsonObject(t, last)
	secret = tokens["refresh_token"].(string)
	clock.Add(time.Second.Microseconds())
	exchanged := f.exchange(exampleClientID, code, verifier)
	f.status(exchanged, 200)
	for _, name := range []string{"access_token", "id_token"} {
		if f.signedClaims(jsonObject(t, exchanged)[name].(string))["exp"] != float64(absolute.Unix()) {
			t.Fatal("SSO extended the deadline")
		}
	}
	clock.Store(absolute.UnixMicro())
	f.status(f.userinfo(tokens["access_token"].(string)), 401)
	f.invalidRefresh(exampleClientID, secret)
	silent, _ := f.authorization(exampleClientID, "openid", url.Values{"prompt": {"none"}})
	f.status(silent, 302)
	requireAuthorizationError(t, f.call(f.browser, "GET", silent.header.Get("Location"), nil, nil), "login_required")
}

func TestClientGrantPolicyEdits(t *testing.T) {
	f := newConfiguredFixture(t, true)
	ctx, operator := t.Context(), identity.OperatorPrincipal()
	tokens := f.refreshTokens()
	secret := tokens["refresh_token"].(string)
	start := make(chan struct{})
	results := make(chan error, 2)
	rotated := make(chan reply, 1)
	for _, minutes := range []int{120, 240} {
		go func() {
			<-start
			_, err := f.store.SetOIDCGrantLimits(ctx, operator, exampleClientID, 1,
				identity.OIDCGrantLimits{GrantIdleMinutes: minutes, GrantMaxAgeMinutes: 1440})
			results <- err
		}()
	}
	go func() { <-start; rotated <- f.refresh(exampleClientID, secret, "") }()
	close(start)
	a, b := <-results, <-results
	if !(a == nil && errors.Is(b, identity.ErrConflict) || b == nil && errors.Is(a, identity.ErrConflict)) {
		t.Fatal("expected one edit and one conflict", a, b)
	}
	if r := <-rotated; r.status == 200 {
		f.invalidRefresh(exampleClientID, jsonObject(t, r)["refresh_token"].(string))
	} else {
		f.status(r, 400)
	}
	f.status(f.userinfo(tokens["access_token"].(string)), 401)
	f.invalidRefresh(exampleClientID, secret)
	page, verifier := f.loginPage(exampleClientID, "openid offline_access")
	r := f.exchange(exampleClientID, f.complete(page, f.member.ID), verifier)
	f.status(r, 200)
	next := jsonObject(t, r)
	f.status(f.userinfo(next["access_token"].(string)), 200)
	if _, err := f.store.SetOIDCGrantLimits(ctx, operator, exampleClientID, 2, identity.OIDCGrantLimits{}); err != nil {
		t.Fatal(err)
	}
	f.invalidRefresh(exampleClientID, next["refresh_token"].(string))
	f.invalidRefresh(exampleClientID, secret)
}
