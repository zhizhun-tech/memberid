package main

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"golang.org/x/oauth2"
)

const site = "https://reports.localhost:9443"
const issuer = "https://issuer.localhost:8443"

type transport func(*http.Request) (*http.Response, error)

func (f transport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type grant struct {
	subject      string
	auth, expiry time.Time
}

// The issuer fixture only speaks HTTP. Keep the token clock separate from
// the simulated session clock so the library performs real signature checks.
type fixture struct {
	*app
	t                              *testing.T
	clock, auth                    time.Time
	account, nonce, challenge      string
	broken                         string
	rotations, checks, revocations int
	key                            *rsa.PrivateKey
	access, refresh                map[string]grant
}

func setup(t *testing.T) *fixture {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now().Truncate(time.Second)
	f := &fixture{t: t, clock: start, auth: start, key: key, account: "editor"}
	f.access, f.refresh = make(map[string]grant), make(map[string]grant)
	h := &http.Client{Transport: transport(f.reply)}
	f.app, err = newApp(settings{
		Origin: site, Issuer: issuer, OrganizationID: "workspace", Publisher: "editor",
		ClientID: "app", ClientSecret: random(), VerifierID: "api", VerifierSecret: random(), ResourceID: "resource",
	}, h)
	if err != nil {
		t.Fatal(err)
	}
	f.now = func() time.Time { return f.clock }
	return f
}

func (f *fixture) reply(r *http.Request) (*http.Response, error) {
	w := httptest.NewRecorder()
	w.Header().Set("Content-Type", "application/json")
	out := json.NewEncoder(w)
	if r.URL.Path == "/.well-known/openid-configuration" {
		out.Encode(oidc.DiscoveryConfiguration{
			Issuer: issuer, AuthorizationEndpoint: issuer + "/authorize", JwksURI: issuer + "/keys",
			TokenEndpoint: issuer + "/token", IntrospectionEndpoint: issuer + "/check", RevocationEndpoint: issuer + "/revoke",
		})
		return w.Result(), nil
	}
	if r.URL.Path == "/keys" {
		out.Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &f.key.PublicKey, KeyID: "example", Use: "sig", Algorithm: "RS256"}}})
		return w.Result(), nil
	}
	id, secret, ok := r.BasicAuth()
	if !ok || r.Method != "POST" || r.ParseForm() != nil {
		f.t.Error("expected authenticated form")
	}
	if r.URL.Path == "/check" {
		if id != f.cfg.VerifierID || secret != f.cfg.VerifierSecret {
			f.t.Error("wrong verifier")
		}
	} else if id != f.cfg.ClientID || secret != f.cfg.ClientSecret {
		f.t.Error("wrong client")
	}
	form := r.PostForm
	switch r.URL.Path {
	case "/token":
		if form.Get("resource") != f.resource() {
			f.t.Error("wrong resource")
		}
		access, refresh := random(), random()
		if form.Get("grant_type") == "refresh_token" {
			f.rotations++
			old := form.Get("refresh_token")
			g, ok := f.refresh[old]
			if !ok {
				f.t.Error("missing or reused refresh token")
			}
			delete(f.refresh, old)
			g.expiry = f.clock.Add(10 * time.Minute)
			f.access[access], f.refresh[refresh] = g, g
			if f.broken == "ambiguous" {
				w.WriteHeader(503)
				break
			}
			out.Encode(map[string]string{"access_token": access, "refresh_token": refresh, "token_type": "Bearer"})
			break
		}
		if oauth2.S256ChallengeFromVerifier(form.Get("code_verifier")) != f.challenge || form.Get("code") != "once" || form.Get("redirect_uri") != site+"/callback" {
			f.t.Error("unbound exchange")
		}
		signed, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: f.key}, new(jose.SignerOptions).WithHeader("kid", "example"))
		if err != nil {
			f.t.Fatal(err)
		}
		g := grant{f.account, f.auth, f.clock.Add(10 * time.Minute)}
		f.access[access], f.refresh[refresh] = g, g
		hash, _ := oidc.ClaimHash(access, jose.RS256)
		now := time.Now().Unix()
		claims := map[string]any{
			"iss": issuer, "sub": f.account, "org_id": "workspace", "aud": []string{"app", f.resource()},
			"azp": "app", "nonce": f.nonce, "auth_time": f.auth.Unix(), "at_hash": hash, "iat": now, "exp": now + 300,
		}
		if f.broken == "nonce" {
			claims["nonce"] = "wrong"
		}
		token, err := jwt.Signed(signed).Claims(claims).Serialize()
		if err != nil {
			f.t.Fatal(err)
		}
		out.Encode(map[string]string{"id_token": token, "access_token": access, "refresh_token": refresh, "token_type": "Bearer"})
	case "/check":
		f.checks++
		if f.broken == "outage" {
			w.WriteHeader(503)
			break
		}
		if f.broken == "malformed" {
			out.Encode(map[string]bool{})
			break
		}
		g := f.access[form.Get("token")]
		if f.broken == "revoked" || !f.clock.Before(g.expiry) {
			out.Encode(map[string]bool{"active": false})
			break
		}
		data := map[string]any{
			"active": true, "iss": issuer, "client_id": "app", "sub": g.subject, "org_id": "workspace",
			"aud": []string{f.resource()}, "scope": "resource/publish", "exp": g.expiry.Unix(),
		}
		if form.Get("memberid_auth_time") == "true" {
			data["auth_time"] = g.auth.Unix()
			if f.broken == "auth-time" {
				data["auth_time"] = g.auth.Unix() + 1
			}
		}
		if f.broken == "audience" {
			data["aud"] = []string{f.resource(), site}
		}
		if f.broken == "expired" {
			f.clock = f.clock.Add(idle)
		}
		out.Encode(data)
	case "/revoke":
		if _, ok := f.refresh[form.Get("token")]; !ok {
			f.t.Error("expected a token")
		}
		f.revocations++
	default:
		f.t.Error("unexpected endpoint")
	}
	return w.Result(), nil
}

type browser struct {
	f             *fixture
	cookies       map[string]*http.Cookie
	csrf, confirm string
}

func (b *browser) call(method, path string, status int) *httptest.ResponseRecorder {
	b.f.t.Helper()
	r := httptest.NewRequest(method, site+path, nil)
	for _, c := range b.cookies {
		r.AddCookie(c)
	}
	if method == "POST" {
		r.Header.Set("Origin", site)
		r.Header.Set("X-CSRF-Token", b.csrf)
		r.Header.Set("X-Confirmation", b.confirm)
	}
	w := httptest.NewRecorder()
	b.f.ServeHTTP(w, r)
	if w.Code != status {
		b.f.t.Errorf("%s: got %d want %d", strings.Split(path, "?")[0], w.Code, status)
	}
	for _, c := range w.Result().Cookies() {
		if !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteLaxMode || c.Path != "/" || c.Domain != "" {
			b.f.t.Error("unsafe cookie")
		}
		b.cookies[c.Name] = c
	}
	if w.Code != 200 && strings.Contains(w.Body.String(), "sightings") {
		b.f.t.Error("disclosed report on failure")
	}
	return w
}

func (b *browser) post(path string, status int) map[string]any {
	result := map[string]any{}
	w := b.call("POST", path, status)
	if status == 200 && json.Unmarshal(w.Body.Bytes(), &result) != nil {
		b.f.t.Error("missing response")
	}
	return result
}

func (b *browser) finish(address string, fresh bool) string {
	u, err := url.Parse(address)
	if err != nil {
		b.f.t.Fatal("bad redirect")
	}
	q := u.Query()
	age := "14400"
	if fresh {
		age = "0"
	}
	if q.Get("max_age") != age || q.Get("resource") != b.f.resource() || q.Get("scope") != "openid offline_access resource/publish" || q.Get("code_challenge_method") != "S256" || q.Get("nonce") == "" {
		b.f.t.Fatal("bad authorization request")
	}
	b.f.nonce, b.f.challenge = q.Get("nonce"), q.Get("code_challenge")
	callback := "/callback?code=once&state=" + q.Get("state")
	w := b.call("GET", callback, 303)
	b.call("GET", callback, 400)
	return w.Header().Get("Location")
}

func (f *fixture) browser() *browser {
	b := &browser{f: f, cookies: map[string]*http.Cookie{}}
	start := b.call("GET", "/login?returnTo=%2Freport", 303)
	if b.finish(start.Header().Get("Location"), false) != "/report" {
		f.t.Fatal("sign-in failed")
	}
	b.observe()
	return b
}

func (b *browser) observe() map[string]any {
	w := b.call("GET", "/session", 200)
	var data map[string]any
	if json.Unmarshal(w.Body.Bytes(), &data) != nil {
		b.f.t.Fatal("missing report")
	}
	b.csrf, b.confirm = data["csrf"].(string), data["confirmation"].(string)
	return data
}
