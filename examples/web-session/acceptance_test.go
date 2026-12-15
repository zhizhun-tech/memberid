package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"
)

func (b *browser) stayActiveUntil(deadline time.Time) {
	f := b.f
	for f.clock.Before(deadline.Add(-time.Minute)) {
		b.post("/activity", 200)
		f.clock = f.clock.Add(min(3*time.Hour, deadline.Add(-time.Minute).Sub(f.clock)))
	}
	if b.post("/activity", 200)["expiresIn"] != float64(time.Minute.Milliseconds()) {
		f.t.Fatal("activity moved the original cap")
	}
	f.clock = deadline
}

func TestSessionDeadlines(t *testing.T) {
	for _, active := range []bool{false, true} {
		f := setup(t)
		f.auth = f.clock.Add(-3 * time.Hour)
		absolute := f.auth.Add(24 * time.Hour)
		b := f.browser()
		f.clock = f.clock.Add(idle - time.Minute)
		w := b.call("GET", "/session", 409)
		var wait struct {
			Remaining int64 `json:"expiresIn"`
		}
		if json.Unmarshal(w.Body.Bytes(), &wait) != nil || wait.Remaining != time.Minute.Milliseconds() || f.rotations != 0 {
			t.Fatal("polling renewed access or lost the idle deadline")
		}
		if active {
			b.post("/activity", 200)
			f.clock = f.clock.Add(2 * time.Minute)
			if b.observe()["expiresIn"] != float64((idle - 2*time.Minute).Milliseconds()) {
				t.Fatal("second tab did not share the activity deadline")
			}
			b.stayActiveUntil(absolute)
		} else {
			f.clock = f.clock.Add(time.Minute)
		}
		b.post("/activity", 401)
	}
}

func TestTwoTabs(t *testing.T) {
	f := setup(t)
	b := f.browser()
	independent := f.browser()
	f.clock = f.clock.Add(10 * time.Minute)
	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() { b.post("/activity", 200) })
	}
	wg.Wait()
	if f.rotations != 1 || f.checks != 6 {
		t.Fatal("expected one rotation and independent verification of both requests")
	}
	if b.post("/prepare", 200)["login"] == nil {
		t.Fatal("rotation changed authentication time")
	}
	b.post("/logout", 200)
	b.call("GET", "/session", 401)
	independent.post("/activity", 200)
	if f.revocations != 1 {
		t.Fatal("missing local revocation")
	}
}

func TestVerificationAndRevocation(t *testing.T) {
	f := setup(t)
	b := f.browser()
	b.confirm = b.post("/prepare", 200)["confirmation"].(string)
	for _, fault := range []string{"outage", "malformed", "audience", "auth-time"} {
		f.broken = fault
		b.post("/publish", 503)
	}
	f.broken = ""
	if b.observe()["published"] != false {
		t.Fatal("replayed a write on recovery")
	}
	f.cfg.Publisher = "another"
	b.post("/publish", 403)
	f.broken = "revoked"
	b.post("/publish", 401)
	f.broken = ""
	b.call("GET", "/session", 401)
	if f.published {
		t.Fatal("published despite denial")
	}
}

func TestReauthentication(t *testing.T) {
	f := setup(t)
	f.auth = f.clock.Add(-3 * time.Hour)
	absolute := f.auth.Add(24 * time.Hour)
	b := f.browser()
	old := b.csrf
	f.clock = f.clock.Add(10*time.Minute - time.Second)
	login := b.post("/prepare", 200)["login"].(string)
	// The access token expires while the user is entering credentials.
	f.clock = f.clock.Add(time.Minute)
	f.auth = f.clock
	if b.finish(login, true) != "/report" || b.observe()["published"] != false || b.csrf == old || b.confirm == "" {
		t.Fatal("expected explicit confirmation in a new session")
	}
	stale := *b
	stale.csrf = old
	stale.post("/publish", 403)
	b.post("/cancel", 200)
	b.post("/publish", 403)
	b.confirm = b.post("/prepare", 200)["confirmation"].(string)
	if b.post("/publish", 200)["published"] != true {
		t.Fatal("no publication")
	}
	b.post("/publish", 403)
	b.stayActiveUntil(absolute)
	b.call("GET", "/session", 401)
}

func TestAnotherMemberCannotConfirm(t *testing.T) {
	f := setup(t)
	b := f.browser()
	f.clock = f.clock.Add(recent)
	login := b.post("/prepare", 200)["login"].(string)
	f.account, f.auth = "other", f.clock
	if b.finish(login, true) != "/report?failed" {
		t.Fatal("identity changed during reauthentication")
	}
	f.account = "editor"
	if b.observe()["published"] != false || b.confirm != "" {
		t.Fatal("retained an unauthorized action")
	}
	b.post("/publish", 403)
}

func TestBrowserBindings(t *testing.T) {
	f := setup(t)
	b := f.browser()
	b.call("GET", "/login?returnTo=//invalid.example", 400)
	b.call("GET", "/login?returnTo=/&returnTo=/report", 400)
	r := httptest.NewRequest("POST", site+"/logout", nil)
	r.AddCookie(b.cookies[sessionCookie])
	r.Header.Set("X-CSRF-Token", b.csrf)
	r.Header.Set("Origin", issuer)
	w := httptest.NewRecorder()
	f.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatal("accepted foreign origin")
	}
	b.csrf = "other"
	b.post("/logout", 403)
	b.observe()
	f.broken = "expired"
	b.post("/activity", 401)
}

func TestUnknownRefresh(t *testing.T) {
	f := setup(t)
	b := f.browser()
	f.clock = f.clock.Add(10 * time.Minute)
	f.broken = "ambiguous"
	b.post("/activity", 401)
	b.post("/activity", 401)
	if f.rotations != 1 {
		t.Fatal("replayed a refresh token")
	}
}

func TestCallbackFailure(t *testing.T) {
	for _, fault := range []string{"nonce", "stale", "missing-cookie", "expired"} {
		t.Run(fault, func(t *testing.T) {
			f := setup(t)
			b := &browser{f: f, cookies: map[string]*http.Cookie{}}
			start := b.call("GET", "/login?returnTo=%2Freport", 303)
			address := start.Header().Get("Location")
			switch fault {
			case "nonce":
				f.broken = "nonce"
			case "stale":
				f.auth = f.clock.Add(-idle - time.Second)
			case "expired", "missing-cookie":
				if fault == "expired" {
					f.clock = f.clock.Add(window)
				} else {
					delete(b.cookies, loginCookie)
				}
				u, _ := url.Parse(address)
				b.call("GET", "/callback?code=once&state="+u.Query().Get("state"), 400)
				b.call("GET", "/session", 401)
				return
			}
			if b.finish(address, false) != "/report?failed" {
				t.Fatal("unexpected callback success")
			}
			b.call("GET", "/session", 401)
		})
	}
}
