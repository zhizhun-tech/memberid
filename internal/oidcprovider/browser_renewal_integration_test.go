//go:build integration

package oidcprovider

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func (f *fixture) silentSignIn(scopes string, extra url.Values) reply {
	f.t.Helper()
	if extra == nil {
		extra = url.Values{}
	}
	extra.Set("prompt", "none")
	r, _ := f.authorization(exampleClientID, scopes, extra)
	for range 4 {
		if strings.HasPrefix(r.header.Get("Location"), callback) || (r.status != 302 && r.status != 303) {
			break
		}
		r = f.call(f.browser, "GET", r.header.Get("Location"), nil, nil)
	}
	return r
}

func TestRollingBrowserSignIn(t *testing.T) {
	f := newConfiguredFixture(t, true)
	start := time.Now().UTC().Truncate(time.Microsecond)
	const day = 24 * time.Hour
	var elapsed atomic.Int64
	f.service.now = func() time.Time { return start.Add(time.Duration(elapsed.Load())) }
	tokens := f.refreshTokens()
	session, id := f.grantTarget(tokens["refresh_token"].(string))
	var authenticated time.Time
	original := func(want time.Time) {
		t.Helper()
		var expiry, auth time.Time
		var unlimited bool
		err := f.store.Database().QueryRow(t.Context(), `SELECT expires_at,(verification->>'authenticatedAt')::timestamptz,absolute_expires_at='infinity'
   FROM authentication_sessions WHERE id=$1 AND revoked_at IS NULL`, session).Scan(&expiry, &auth, &unlimited)
		if authenticated.IsZero() {
			authenticated = auth
		}
		if err != nil || !unlimited || !expiry.Equal(want) || !authenticated.Equal(auth) {
			t.Fatal("unexpected browser deadlines", expiry, want, auth, err)
		}
	}
	original(start.Add(90 * day))
	elapsed.Store(int64(day))
	f.status(f.refresh(exampleClientID, tokens["refresh_token"].(string), ""), 200)
	original(start.Add(90 * day))
	var before time.Time
	if err := f.store.Database().QueryRow(t.Context(), "SELECT expires_at FROM oidc_grants WHERE id=$1", id).Scan(&before); err != nil {
		t.Fatal(err)
	}
	elapsed.Store(int64(80 * day))
	f.loginPage(exampleClientID, "openid")
	f.call(f.browser, "GET", "/login", nil, nil)
	requireAuthorizationError(t, f.silentSignIn("openid", url.Values{"max_age": {"14400"}}), "login_required")
	requireAuthorizationError(t, f.silentSignIn("openid groups", nil), "consent_required")
	original(start.Add(90 * day))
	for _, days := range []int{80, 160, 240, 320, 400} {
		elapsed.Store(int64(time.Duration(days) * day))
		result := f.silentSignIn("openid", nil)
		consentedCode(t, result)
		got := map[string]bool{}
		for _, c := range (&http.Response{Header: result.header}).Cookies() {
			if c.Name != f.service.cookieName("session") && !strings.HasPrefix(c.Name, f.service.cookieName("signin_")) {
				continue
			}
			if c.MaxAge != 90*86400 || !c.HttpOnly || c.SameSite != http.SameSiteLaxMode {
				t.Fatal("incorrect renewal cookie")
			}
			got[c.Name] = true
		}
		if len(got) != 2 {
			t.Fatal("expected the selected slot and current cookie to renew", days)
		}
		original(start.Add(time.Duration(days+90) * day))
	}
	var after time.Time
	if err := f.store.Database().QueryRow(t.Context(), "SELECT expires_at FROM oidc_grants WHERE id=$1", id).Scan(&after); err != nil || !after.Equal(before) {
		t.Fatal("unrelated grant changed", err)
	}
	requireAuthorizationError(t, f.silentSignIn("openid", url.Values{"max_age": {"3600"}}), "login_required")
	replica, err := New(f.service.configuration, f.store, f.service.phone, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	replica.now = f.service.now
	request := httptest.NewRequest("GET", f.server.URL+"/login", nil)
	for _, c := range f.browser.Jar.Cookies(request.URL) {
		request.AddCookie(c)
	}
	elapsed.Store(int64(490*day - time.Microsecond))
	if sessions, err := replica.browserSignIns(request); err != nil || len(sessions) != 1 || sessions[0].id != session {
		t.Fatal("lost rolling login after restart", err)
	}
	elapsed.Store(int64(490 * day))
	requireAuthorizationError(t, f.silentSignIn("openid", nil), "login_required")
	if err := f.service.Cleanup(t.Context()); err != nil {
		t.Fatal(err)
	}
	if sessions, err := replica.browserSignIns(request); err != nil || len(sessions) != 0 {
		t.Fatal("expired login revived", err)
	}
}

func TestBrowserSignInKeepsEarlierDeadlines(t *testing.T) {
	f := newConfiguredFixture(t, true)
	start := time.Now().UTC().Truncate(time.Microsecond)
	var clock atomic.Int64
	f.service.now = func() time.Time { return start.Add(time.Duration(clock.Load())) }
	f.tokens()
	expiry := start.Add(7 * 24 * time.Hour)
	if _, err := f.store.Database().Exec(t.Context(), "UPDATE authentication_sessions SET expires_at=$1,absolute_expires_at=$2", expiry, start.Add(365*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	clock.Store(int64(6 * 24 * time.Hour))
	signed := f.silentSignIn("openid", nil)
	consentedCode(t, signed)
	if len(signed.header.Values("Set-Cookie")) != 0 {
		t.Fatal("old session cookie extended")
	}
	clock.Store(int64(7 * 24 * time.Hour))
	requireAuthorizationError(t, f.silentSignIn("openid", nil), "login_required")
}

func TestRollingBrowserIsolatedSelection(t *testing.T) {
	s := newSAMLIdentityFixture(t)
	s.authenticate("phone")
	page, _ := s.loginPage(exampleClientID, "openid")
	s.addDingTalk(s.submit(page.body, "cancel", nil))
	// Explicitly select the second method to exercise non-current renewal.
	list := s.openDirectLogin("/login")
	s.status(s.submit(list.body, "choose-sign-in", s.accountChoice(list, "Example Team", "DingTalk verified")), 303)
	expiry := func(kind string) time.Time {
		t.Helper()
		var expires time.Time
		if err := s.store.Database().QueryRow(t.Context(), "SELECT expires_at FROM authentication_sessions WHERE verification->'factor'->>'type'=$1", kind).Scan(&expires); err != nil {
			t.Fatal(err)
		}
		return expires
	}
	initialPhone, ding := expiry("phone"), expiry("dingtalk")
	now := time.Now().UTC().Truncate(time.Microsecond).Add(15 * time.Second)
	s.service.now = func() time.Time { return now }
	requireAuthorizationError(t, s.silentSignIn("openid", nil), "interaction_required")
	page, proof := s.loginPage(exampleClientID, "openid")
	phone := s.chooseSignIn(page, "Phone verified by SMS")
	if !expiry("phone").Equal(initialPhone) {
		t.Fatal("chooser extended the sign-in")
	}
	redirect := s.submit(phone.body, "continue", url.Values{"member": {s.member.ID}, "consent": {"yes"}})
	s.status(redirect, 303)
	if !expiry("phone").Equal(initialPhone) {
		t.Fatal("unfinished confirmation extended the sign-in")
	}
	response := s.call(s.browser, "GET", redirect.header.Get("Location"), nil, nil)
	cookies := (&http.Response{Header: response.header}).Cookies()
	if len(cookies) != 1 || !strings.HasPrefix(cookies[0].Name, s.service.cookieName("signin_")) || cookies[0].MaxAge != 90*86400 {
		t.Fatal("default sign-in changed")
	}
	s.status(s.exchange(exampleClientID, consentedCode(t, response), proof), 200)
	if !expiry("phone").Equal(now.Add(90*24*time.Hour)) || !expiry("dingtalk").Equal(ding) {
		t.Fatal("renewal affected a different account")
	}
}

func TestBrowserRenewalNeedsSelectedCookie(t *testing.T) {
	f := newFixture(t)
	f.tokens()
	var before, after time.Time
	read := func(dest *time.Time) {
		t.Helper()
		if err := f.store.Database().QueryRow(t.Context(), "SELECT expires_at FROM authentication_sessions").Scan(dest); err != nil {
			t.Fatal(err)
		}
	}
	read(&before)
	page, _ := f.loginPage(exampleClientID, "openid")
	redirect := f.submit(page.body, "continue", url.Values{"member": {f.member.ID}, "consent": {"yes"}})
	f.status(redirect, 303)
	client := browserClient()
	u, _ := url.Parse(f.server.URL)
	for _, c := range f.browser.Jar.Cookies(u) {
		if c.Name == f.service.cookieName("browser") {
			client.Jar.SetCookies(u, []*http.Cookie{c})
		}
	}
	response := f.call(client, "GET", redirect.header.Get("Location"), nil, nil)
	read(&after)
	if !after.Equal(before) || len(response.header.Values("Set-Cookie")) != 0 {
		t.Fatal("unrelated cookies renewed the selected session")
	}
}
