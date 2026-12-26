//go:build integration

package oidcprovider

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// The synthetic API receives only a bearer. The same write capability
// covers the receipt for a submission, never a general read.
func (f *assistantFixture) continuingAPI(origins []string) *httptest.Server {
	served := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin != "" {
			if origin != origins[0] && origin != origins[1] {
				w.WriteHeader(403)
				return
			}
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Headers", "Authorization")
			w.Header().Set("Access-Control-Allow-Methods", "POST, GET")
			if r.Method == "OPTIONS" {
				w.WriteHeader(204)
				return
			}
		}
		token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		c, err := verifyAPIProfile(token, f.server.URL, f.service.configuration.JWKS(), f.target, time.Now(), true)
		if !ok || err != nil || c.TokenUse != continuingUse || c.Subject != f.member.ID || c.OrganizationID != f.member.OrganizationID ||
			c.Service.Subject != f.account || c.ClientID != f.host.ClientID || c.Service.BindingID != f.host.BindingID || c.Scope != "write" || r.Header.Get("Cookie") != "" {
			w.WriteHeader(401)
			return
		}
		allowed := c.Presentation == "browser" && (r.Method == "POST" && r.URL.Path == "/submit" || r.Method == "GET" && r.URL.Path == "/receipts/own") ||
			c.Presentation == "backend" && r.Method == "POST" && r.URL.Path == "/job"
		if !allowed {
			w.WriteHeader(403)
			return
		}
		w.WriteHeader(204)
	}))
	f.t.Cleanup(served.Close)
	return served
}

func TestContinuingPresentations(t *testing.T) {
	f, policy := newContinuingFixture(t)
	advance := f.permissions()
	if strings.Contains(f.signIns().body, policy) {
		t.Fatal("continuing decision on sign-in activity page")
	}
	if !strings.Contains(advance.body, policy) || !strings.Contains(advance.body, f.host.BindingID) {
		t.Fatal("missing policy or host in account")
	}
	f.consentContinuing(policy, "write", "browser", "approve")
	f.consentContinuing(policy, "write", "backend", "approve")
	origins := []string{"https://one.example.test", "https://two.example.test"}
	api := f.continuingAPI(origins)
	issue := func(use string) string {
		token := f.redeemContinuing(f.host.continuingRequest(policy, f.member.ID, f.target.ResourceURI, "write", use, nil), "")
		f.checkAPILifetime(token, f.target, 5*time.Minute)
		return token
	}
	for _, origin := range origins {
		headers := map[string]string{"Authorization": "Bearer " + issue("browser"), "Origin": origin}
		f.status(f.call(browserClient(), "POST", api.URL+"/submit", nil, headers), 204)
		f.status(f.call(browserClient(), "GET", api.URL+"/receipts/own", nil, headers), 204)
		f.status(f.call(browserClient(), "GET", api.URL+"/records", nil, headers), 403)
		f.status(f.call(browserClient(), "POST", api.URL+"/job", nil, headers), 403)
	}
	headers := map[string]string{"Authorization": "Bearer " + issue("backend")}
	f.status(f.call(browserClient(), "POST", api.URL+"/job", nil, headers), 204)
	f.status(f.call(browserClient(), "POST", api.URL+"/submit", nil, headers), 403)
}

func TestContinuingIndependentTargets(t *testing.T) {
	f, first := newContinuingFixture(t)
	other := f.register(f.host.OrganizationID, "https://calendar.example.test")
	second := f.continuingPolicy(f.host, other)
	f.consentContinuing(first, "read", "browser", "approve")
	form := f.continuingForm(second, "write", "browser", "approve")
	deadline := time.Now().UTC().Truncate(24 * time.Hour).Add(48 * time.Hour)
	form.Set("deadline", deadline.Format(time.DateOnly))
	submit := func() reply {
		return f.call(f.browser, "POST", signInsPath, form, map[string]string{"Origin": f.server.URL})
	}
	f.status(submit(), 303)
	f.status(submit(), 403)
	request := func() url.Values {
		return f.host.continuingRequest(second, f.member.ID, other.ResourceURI, "write", "browser", nil)
	}
	live := f.redeemContinuing(request(), "")
	original := f.redeemContinuing(f.host.continuingRequest(first, f.member.ID, f.target.ResourceURI, "read", "browser", nil), "")
	path := appRoot + f.host.OrganizationID + "/continuing-delegations/" + first
	f.manage("PUT", path, `{"operation":"withdraw","expectedRevision":2}`, 200)
	f.host.inspect(original, false)
	f.host.inspect(live, true)
	if _, err := verifyAPIProfile(original, f.server.URL, f.service.configuration.JWKS(), f.target, time.Now(), true); err != nil {
		t.Fatal("local verification cannot observe withdrawal", err)
	}
	if _, err := verifyAPIProfile(live, f.server.URL, f.service.configuration.JWKS(), f.target, time.Now(), true); err == nil {
		t.Fatal("other audience accepted")
	}
	if _, err := verifyAPIProfile(original, f.server.URL, f.service.configuration.JWKS(), f.target, time.Now().Add(5*time.Minute), true); err == nil {
		t.Fatal("expired bearer passed local verification")
	}
	f.service.now = func() time.Time { return deadline.Add(-30 * time.Second) }
	short := f.redeemContinuing(request(), "")
	if int64(f.signedClaims(short)["exp"].(float64)) != deadline.Unix() {
		t.Fatal("extended personal deadline")
	}
	f.service.now = func() time.Time { return deadline }
	f.redeemContinuing(request(), "invalid_grant")
}
