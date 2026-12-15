package main

import (
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"encoding/json"
	"net/http"
	"net/url"
	"sync"
	"time"
)

//go:embed index.html
var page []byte

//go:embed app.js
var script []byte

const (
	idle          = 4 * time.Hour
	recent        = 5 * time.Minute
	window        = 12 * time.Minute
	sessionCookie = "__Host-reports"
	loginCookie   = "__Host-reports-login"
)

type login struct {
	browser, nonce, verifier, returnTo string
	source                             string // Only a pending publish can start reauthentication.
	start                              time.Time
}

type session struct {
	subject, csrf                              string
	access, refresh                            string
	authenticated, idle, absolute, tokenExpiry time.Time
	confirmation                               string
}

func (s *session) deadline() time.Time {
	if s.idle.Before(s.absolute) {
		return s.idle
	}
	return s.absolute
}

type app struct {
	provider
	cfg settings
	now func() time.Time
	// A single, low-volume instance. Hold this lock through verification,
	// rotation and the local write so two tabs cannot race any of them.
	mu        sync.Mutex
	sessions  map[string]*session
	logins    map[string]login
	published bool
}

func random() string { return rand.Text() + rand.Text() }

func cookie(r *http.Request, name string) string {
	c := r.CookiesNamed(name)
	if len(c) != 1 {
		return ""
	}
	return c[0].Value
}

func setCookie(w http.ResponseWriter, name, value string, age int) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: age})
}

func (a *app) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "same-origin")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
	if "https://"+r.Host != a.cfg.Origin {
		w.WriteHeader(421)
		return
	}
	route := r.Method + " " + r.URL.Path
	switch route {
	case "GET /", "GET /report":
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write(page)
		return
	case "GET /app.js":
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		w.Write(script)
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	for id, l := range a.logins {
		if !now.Before(l.start.Add(window)) {
			delete(a.logins, id)
		}
	}
	for id, s := range a.sessions {
		if !now.Before(s.deadline()) {
			delete(a.sessions, id)
		}
	}
	id := cookie(r, sessionCookie)
	s := a.sessions[id]
	switch route {
	case "GET /login":
		q, err := url.ParseQuery(r.URL.RawQuery)
		dest := q.Get("returnTo")
		if err != nil || len(q["returnTo"]) != 1 || (dest != "/" && dest != "/report") {
			w.WriteHeader(400)
			return
		}
		if s != nil {
			http.Redirect(w, r, dest, 303)
			return
		}
		http.Redirect(w, r, a.begin(w, dest, ""), 303)
	case "GET /callback":
		a.callback(w, r, id)
	case "GET /session", "POST /activity", "POST /prepare", "POST /publish", "POST /cancel", "POST /logout":
		if s == nil {
			w.WriteHeader(401)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if r.Method == "POST" && (len(r.Header.Values("Origin")) != 1 || r.Header.Get("Origin") != a.cfg.Origin ||
			subtle.ConstantTimeCompare([]byte(r.Header.Get("X-CSRF-Token")), []byte(s.csrf)) != 1) {
			w.WriteHeader(403)
			return
		}
		if r.URL.Path == "/logout" {
			delete(a.sessions, id)
			setCookie(w, sessionCookie, "", -1)
			json.NewEncoder(w).Encode(map[string]bool{"revoked": a.revoke(s.refresh) == nil})
			return
		}
		a.report(w, r, id, s)
	default:
		w.WriteHeader(404)
	}
}

func (a *app) begin(w http.ResponseWriter, dest, source string) string {
	state := random()
	l := login{browser: random(), nonce: random(), verifier: random(), returnTo: dest, start: a.now(), source: source}
	a.logins[state] = l
	setCookie(w, loginCookie, l.browser, int(window.Seconds()))
	return a.authorize(state, l)
}

func (a *app) callback(w http.ResponseWriter, r *http.Request, id string) {
	q, err := url.ParseQuery(r.URL.RawQuery)
	state := q.Get("state")
	l, ok := a.logins[state]
	if err != nil || !ok || len(q["state"]) != 1 || cookie(r, loginCookie) != l.browser {
		w.WriteHeader(400)
		return
	}
	delete(a.logins, state)
	setCookie(w, loginCookie, "", -1)
	fail := func() { http.Redirect(w, r, l.returnTo+"?failed", 303) }
	old := a.sessions[id]
	if q.Has("error") || len(q["code"]) != 1 || q.Get("code") == "" ||
		q.Has("iss") && (len(q["iss"]) != 1 || q.Get("iss") != a.cfg.Issuer) ||
		l.source == "" && old != nil || l.source != "" && (old == nil || l.source != id) {
		fail()
		return
	}
	ctx := r.Context()
	s, err := a.exchange(ctx, l, q.Get("code"))
	if err != nil {
		fail()
		return
	}
	if old != nil {
		// Keep the initiating session's cap even though this is a fresh grant.
		if s.subject != old.subject || a.checkGrant(r, id, old, true, false) != nil {
			a.revoke(s.refresh)
			fail()
			return
		}
		s.absolute = old.absolute
		s.confirmation = random()
	}
	if a.verify(ctx, s, old != nil) != nil || !a.now().Before(l.start.Add(window)) ||
		old != nil && (!a.now().Before(old.deadline()) || a.now().Sub(s.authenticated) >= recent) {
		a.revoke(s.refresh)
		fail()
		return
	}
	if old != nil {
		delete(a.sessions, id)
		defer a.revoke(old.refresh)
	}
	key := random()
	a.sessions[key] = s
	setCookie(w, sessionCookie, key, int(s.absolute.Sub(a.now()).Seconds()))
	http.Redirect(w, r, l.returnTo, 303)
}

func (a *app) checkGrant(r *http.Request, id string, s *session, foreground, sensitive bool) error {
	ctx := r.Context()
	if !a.now().Before(s.deadline()) {
		delete(a.sessions, id)
		return errDenied
	}
	if !s.tokenExpiry.IsZero() && !a.now().Before(s.tokenExpiry) {
		if !foreground {
			return errNeedsActivity
		}
		if a.rotate(ctx, s) != nil {
			delete(a.sessions, id)
			return errDenied
		}
	}
	err := a.verify(ctx, s, sensitive)
	if err == errDenied || !a.now().Before(s.deadline()) {
		delete(a.sessions, id)
		return errDenied
	}
	return err
}

func (a *app) report(w http.ResponseWriter, r *http.Request, id string, s *session) {
	out := json.NewEncoder(w)
	action := r.URL.Path
	write := r.Method == "POST"
	sensitive := action == "/prepare" || action == "/publish"
	switch a.checkGrant(r, id, s, write, sensitive) {
	case errNeedsActivity:
		// Observing a page can neither renew the grant nor extend local activity.
		w.WriteHeader(409)
		out.Encode(map[string]any{"csrf": s.csrf, "expiresIn": s.deadline().Sub(a.now()).Milliseconds()})
		return
	case errDenied:
		w.WriteHeader(401)
		return
	case nil:
		// Online and local policy checks must both succeed.
	default:
		w.WriteHeader(503)
		out.Encode(map[string]string{"csrf": s.csrf})
		return
	}
	now := a.now()
	// Local policy: only this organization's designated Member can publish.
	if sensitive && (s.subject != a.cfg.Publisher || a.published) {
		w.WriteHeader(403)
		return
	}
	fresh := now.Sub(s.authenticated) < recent
	switch action {
	case "/prepare":
		s.confirmation = ""
		if !fresh {
			out.Encode(map[string]string{"login": a.begin(w, "/report", id)})
			return
		}
		s.confirmation = random()
	case "/cancel":
		s.confirmation = ""
	case "/publish":
		if !fresh || s.confirmation == "" || r.Header.Get("X-Confirmation") != s.confirmation {
			w.WriteHeader(403)
			return
		}
		s.confirmation = ""
		a.published = true
	}
	if !fresh {
		s.confirmation = ""
	}
	if write {
		s.idle = now.Add(idle)
	}
	out.Encode(map[string]any{
		"csrf": s.csrf, "confirmation": s.confirmation, "published": a.published, "canPublish": s.subject == a.cfg.Publisher,
		"counts":    "North marsh · 42 sightings · 12 species",
		"expiresIn": s.deadline().Sub(now).Milliseconds(), "accessIn": s.tokenExpiry.Sub(now).Milliseconds(),
	})
}
