package portalbff

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/zhizhun-tech/memberid/internal/portalstore"
)

func TestPortalRefreshWindow(t *testing.T) {
	now := time.Unix(1_750_000_000, 0)
	s := portalstore.Session{ServerTime: now, CanRefresh: true, AbsoluteExpiresAt: now.Add(time.Hour)}
	for _, d := range []time.Duration{5*time.Minute + time.Nanosecond, 5 * time.Minute, 5*time.Minute - time.Nanosecond, 0, -time.Second} {
		s.AccessExpiresAt = now.Add(d)
		if needsRefresh(s, false) || needsRefresh(s, true) != (d <= 5*time.Minute) {
			t.Errorf("remaining %v", d)
		}
	}
	s.CanRefresh = false
	if needsRefresh(s, true) {
		t.Fatal("attempt with no RT")
	}
	s.CanRefresh = true
	s.AccessExpiresAt = now.Add(time.Minute)
	s.RefreshAtExpiry = true
	if needsRefresh(s, true) {
		t.Fatal("repeated early refresh on short response")
	}
	s.RefreshAtExpiry = false
	s.AbsoluteExpiresAt = s.AccessExpiresAt.Add(500 * time.Millisecond)
	if needsRefresh(s, true) {
		t.Fatal("no room before hard deadline")
	}
}

func TestPortalFreshAuthentication(t *testing.T) {
	now := time.Unix(1_750_000_000, 0)
	for _, d := range []time.Duration{-time.Second, 0, 5*time.Minute - time.Second, 5 * time.Minute, 5*time.Minute + time.Second} {
		start := now.Add(-10 * time.Minute)
		if got := fresh(start.Unix(), now.Add(-d), now); got != (d >= 0 && d < 5*time.Minute) {
			t.Errorf("authentication age %s accepted=%v", d, got)
		}
	}
	if fresh(now.Unix(), now.Add(-time.Second), now) {
		t.Fatal("authentication before the challenge")
	}
}

func TestPortalReturnPath(t *testing.T) {
	for _, path := range []string{"/", "/people?filter=members", "/org/one/two?query=%23test"} {
		if !validReturn(path) {
			t.Errorf("rejected local destination %q", path)
		}
	}
	for _, path := range []string{"", "external", "https://elsewhere.test/", "//elsewhere.test", "/%2felsewhere.test", "/\\elsewhere.test", "/%5celsewhere.test", "/auth/login", "/bff/v1/session", "/path%0d%0aevil", "/path#fragment"} {
		if validReturn(path) {
			t.Errorf("accepted destination %q", path)
		}
	}
}

func TestPortalLogoutReceiver(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "client-secret"), []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		option string
		want   int
	}{{"", 400}, {`,"backchannelLogout":false`, 404}, {`,"backchannelLogout":true`, 400}} {
		raw := `{"origin":"https://admin.example.test"` + test.option + "}"
		if err := os.WriteFile(filepath.Join(dir, "portal.json"), []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		cfg, _, _, err := readSettings(dir)
		if err != nil {
			t.Fatal(err)
		}
		h, err := (&Service{settings: cfg}).handler()
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(http.MethodPost, "/auth/backchannel-logout", nil)
		r.Host = "admin.example.test"
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != test.want || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("receiver probe got %d, want %d", w.Code, test.want)
		}
	}
}

func TestBrowserRequestBoundaries(t *testing.T) {
	s := Service{settings: settings{Origin: "https://admin.example.test"}}
	h, err := s.handler()
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		method, path string
		status       int
	}{
		{"GET", "/auth/login?url=other", 400},
		{"GET", "/auth/login?returnTo=" + url.QueryEscape("//example.test/path"), 400},
		{"GET", "/auth/login?returnTo=/one&returnTo=/two", 400},
		{"GET", "/auth/callback?state=a&state=b&code=secret", 303},
		{"GET", "/bff/v1/session", 401},
		{"GET", "/bff/v1/session?url=https://example.test", 400},
		{"HEAD", "/bff/v1/session", 405},
		{"DELETE", "/bff/v1/session", 405},
		{"GET", "/api/v1/me", 404},
		{"POST", "/bff/v1/logout", 401},
		{"POST", "/auth/backchannel-logout", 404},
		{"GET", "/bff/v1/unknown", 404},
	} {
		r := httptest.NewRequest(test.method, test.path, nil)
		r.Host = "admin.example.test"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != test.status || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Referrer-Policy") != "no-referrer" {
			t.Fatalf("%s %s returned %d", test.method, test.path, w.Code)
		}
		if test.status == 303 && w.Header().Get("Location") != "/?loginError=invalid_login" {
			t.Fatal("authorization data in redirect")
		}
	}
	r := httptest.NewRequest(http.MethodGet, "/bff/v1/session", nil)
	r.Host = "other.example.test"
	r.Header.Set("X-Forwarded-Host", "admin.example.test")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusMisdirectedRequest {
		t.Fatal("accepted an unexpected host")
	}
}

func TestPortalSettings(t *testing.T) {
	for _, origin := range []string{"http://admin.example.test", "https://admin.example.test/", "https://user@admin.example.test", "https://management.example.test", "https://issuer.example.test", "https://admin.example.test?", "https://admin.example.test#"} {
		cfg := settings{Origin: origin, Issuer: "https://issuer.example.test", Management: "https://management.example.test", ClientID: "test"}
		if err := cfg.validateOrigins(); err == nil {
			t.Fatalf("accepted %q", origin)
		}
	}
}

func TestPortalLoginTimeout(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "client-secret"), []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		raw     string
		seconds int
	}{
		{"{}", 1800}, {`{"loginTimeoutMinutes":18}`, 1080},
		{`{"loginTimeoutMinutes":0}`, 1800}, {`{"loginTimeoutMinutes":60}`, 3600},
		{`{"loginTimeoutMinutes":-1}`, 0}, {`{"loginTimeoutMinutes":61}`, 0},
	} {
		if err := os.WriteFile(filepath.Join(dir, "portal.json"), []byte(test.raw), 0600); err != nil {
			t.Fatal(err)
		}
		cfg, _, _, err := readSettings(dir)
		if (err != nil) != (test.seconds == 0) {
			t.Fatalf("settings %s: %v", test.raw, err)
		}
		if err != nil {
			continue
		}
		s := Service{settings: cfg}
		for _, name := range []string{loginCookie, actionCookie + "example"} {
			w := httptest.NewRecorder()
			s.cookie(w, name, "example")
			c := w.Result().Cookies()[0]
			if c.MaxAge != test.seconds || !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteLaxMode {
				t.Fatal("incorrect callback cookie", c)
			}
		}
	}
}
