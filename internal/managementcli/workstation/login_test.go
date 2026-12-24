package workstation

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestCallbackBindsLoopbackStateAndIssuerOnce(t *testing.T) {
	const host = "127.0.0.1:12345"
	const issuer = "https://issuer.example.test"
	result := make(chan string, 2)
	h := callback(host, issuer, "expected", result)
	exercise := func(address, target string, want int) {
		t.Helper()
		r := httptest.NewRequest("GET", target, nil)
		r.Host = address
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Referrer-Policy") != "no-referrer" {
			t.Fatal("unexpected callback", target, w.Code)
		}
	}
	const valid = "?code=example&state=expected"
	exercise("localhost:12345", callbackPath+valid, 400)
	exercise("127.0.0.1:54321", callbackPath+valid, 400)
	exercise(host, callbackPath+"/other"+valid, 400)
	exercise(host, callbackPath+"?code=example&state=other", 400)
	exercise(host, callbackPath+valid+"&iss=other", 400)
	exercise(host, callbackPath+valid+"&error=denied", 400)
	exercise(host, callbackPath+valid+"&state=expected", 400)
	exercise(host, callbackPath+valid+"&code=other", 400)
	exercise(host, callbackPath+valid+"&iss="+issuer, 200)
	exercise(host, callbackPath+valid, 409)
	if len(result) != 1 || <-result != "example" {
		t.Fatal("callback reused")
	}
}

func TestCancelledLoginReturnsToTerminalWithoutSaving(t *testing.T) {
	c := workstation(t)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/openid-configuration" {
			t.Error("cancellation attempted exchange")
			http.Error(w, "unexpected request", 400)
			return
		}
		issuer := "https://" + r.Host
		fmt.Fprintf(w, `{"issuer":%q,"authorization_endpoint":%q,"token_endpoint":%q,"jwks_uri":%q,"token_endpoint_auth_methods_supported":["none"]}`,
			issuer, issuer+"/oauth/authorize", issuer+"/oauth/token", issuer+"/.well-known/jwks.json")
	}))
	defer server.Close()
	c.RootCAs.AddCert(server.Certificate())
	c.OpenBrowser = func(address string) error {
		u, err := url.Parse(address)
		if err != nil {
			t.Fatal(err)
		}
		q := u.Query()
		response, err := http.Get(q.Get("redirect_uri") + "?" + url.Values{"error": {"access_denied"}, "state": {q.Get("state")}}.Encode())
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		return nil
	}
	message := invoke(t, c, 1, "", "login", "--alias", "selected", "--client-id", client, "--api", server.URL, "--issuer", server.URL)
	book, err := c.accounts()
	if err != nil || !strings.Contains(message, "sign-in denied") {
		t.Fatal("cancellation did not reach the terminal", err, message)
	}
	if len(book.Accounts) != 0 {
		t.Fatal("cancellation saved local credentials")
	}
	expired := localSession()
	expired.Issuer, expired.API = server.URL, server.URL
	expired.ExpiresAt = time.Now().UTC().Add(-time.Minute)
	if _, err = c.remember(book, "selected", expired); err != nil {
		t.Fatal(err)
	}
	before, err := c.accounts()
	if err != nil {
		t.Fatal(err)
	}
	if text := invoke(t, c, 1, "", "login", "--fresh"); !strings.Contains(text, "sign-in denied") {
		t.Fatal(text)
	}
	c.OpenBrowser = func(string) error { t.Fatal("opened browser with changed settings"); return nil }
	for _, option := range []string{"--issuer", "--api", "--client-id"} {
		if text := invoke(t, c, 1, "", "login", "--alias", "selected", option, "https://other.example.test"); !strings.Contains(text, "installation") {
			t.Fatal(text)
		}
	}
	after, err := c.accounts()
	if err != nil || after.Accounts["selected"] != before.Accounts["selected"] || after.active != "selected" {
		t.Fatal("unsuccessful login changed selection or authorization")
	}
}

func TestCallbackReportsOnlyTheBrowserOutcome(t *testing.T) {
	const host = "127.0.0.1:23456"
	for _, test := range []struct{ query, message, code string }{
		{"code=synthetic-code", "Check the original terminal", "synthetic-code"},
		{"error=access_denied&error_description=private", "Sign-in was not approved", ""},
	} {
		result := make(chan string, 1)
		h := callback(host, "https://issuer.example.test", "synthetic-state", result)
		r := httptest.NewRequest("GET", callbackPath+"?state=synthetic-state&"+test.query, nil)
		r.Host = host
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		body := w.Body.String()
		if w.Code != 200 || !strings.Contains(body, test.message) || len(result) != 1 || <-result != test.code {
			t.Fatal("incorrect browser or terminal outcome")
		}
		for _, value := range []string{"private", "synthetic", host, callbackPath, "access_denied", "completed"} {
			if strings.Contains(body, value) {
				t.Fatal("browser echoed callback information or promised local completion")
			}
		}
	}
}

func TestForeignDiscoveryCannotRedirectSignIn(t *testing.T) {
	var escaped atomic.Bool
	foreign := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { escaped.Store(true) }))
	defer foreign.Close()
	c := workstation(t)
	c.OpenBrowser = func(string) error { escaped.Store(true); return nil }
	c.RootCAs.AddCert(foreign.Certificate())
	for _, redirect := range []bool{false, true} {
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if redirect {
				http.Redirect(w, r, foreign.URL, 302)
				return
			}
			address := "https://" + r.Host
			fmt.Fprintf(w, `{"issuer":%q,"authorization_endpoint":%q,"token_endpoint":%q,"jwks_uri":%q,"token_endpoint_auth_methods_supported":["none"]}`,
				address, address+"/oauth/authorize", foreign.URL+"/oauth/token", address+"/.well-known/jwks.json")
		}))
		c.RootCAs.AddCert(server.Certificate())
		invoke(t, c, 1, "", "login", "--alias", "selected", "--client-id", client, "--api", foreign.URL, "--issuer", server.URL)
		server.Close()
		if escaped.Load() {
			t.Fatal("contacted another origin or started browser before validation")
		}
	}
}

func TestLoginTimeoutFromDiscovery(t *testing.T) {
	for _, test := range []struct {
		field string
		want  int
	}{
		{"", 30}, {`,"memberid_cli_login_timeout_minutes":17`, 17},
		{`,"memberid_cli_login_timeout_minutes":60`, 60},
		{`,"memberid_cli_login_timeout_minutes":0`, 0}, {`,"memberid_cli_login_timeout_minutes":61`, 0},
	} {
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			address := "https://" + r.Host
			fmt.Fprintf(w, `{"issuer":%q,"authorization_endpoint":%q,"token_endpoint":%q,"jwks_uri":%q,"token_endpoint_auth_methods_supported":["none"]%s}`,
				address, address+"/oauth/authorize", address+"/oauth/token", address+"/.well-known/jwks.json", test.field)
		}))
		d, err := discover(t.Context(), server.Client(), server.URL)
		server.Close()
		if (err != nil) != (test.want == 0) || err == nil && d.CLILoginMinutes != test.want {
			t.Errorf("discovery %q: got %d, %v", test.field, d.CLILoginMinutes, err)
		}
	}
}
