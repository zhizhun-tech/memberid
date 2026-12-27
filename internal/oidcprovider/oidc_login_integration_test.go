//go:build integration

package oidcprovider

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func (f *fixture) checkOIDCRequests(want int) {
	f.t.Helper()
	var count int
	if err := f.store.Database().QueryRow(f.t.Context(), "SELECT count(*) FROM authentication_requests WHERE protocol='oidc' AND client_id IS NOT NULL").Scan(&count); err != nil || count != want {
		f.t.Fatalf("OIDC requests = %d, want %d, err %v", count, want, err)
	}
}

func TestOIDCOrganizationChoiceBeforeAuthentication(t *testing.T) {
	f := newFixture(t)
	f.shareExampleApplication(true)
	start, _ := f.authorization(exampleClientID, "openid", nil)
	f.status(start, http.StatusFound)
	f.checkOIDCRequests(0)
	entry := start.header.Get("Location")
	f.status(f.call(browserClient(), "GET", entry, nil, nil), http.StatusBadRequest)
	tampered, err := url.Parse(entry)
	if err != nil {
		t.Fatal(err)
	}
	query := tampered.Query()
	query.Set("request", query.Get("request")+"x")
	tampered.RawQuery = query.Encode()
	f.status(f.call(f.browser, "GET", tampered.String(), nil, nil), http.StatusBadRequest)
	page := f.call(f.browser, "GET", entry, nil, nil)
	f.status(page, http.StatusOK)
	first := f.selectOrganization(page, f.member.OrganizationID)
	second := f.selectOrganization(page, f.otherMember.OrganizationID)
	f.checkOIDCRequests(0)
	for _, selected := range []reply{first, second} {
		token := hidden(t, selected.body, "request")
		f.status(f.call(browserClient(), "GET", "/login?request="+url.QueryEscape(token), nil, nil), http.StatusBadRequest)
	}
	pending := f.submit(second.body, "send", url.Values{"phone": {"19900000001"}})
	f.status(pending, http.StatusOK)
	f.checkOIDCRequests(1)
	f.status(f.submit(first.body, "send", url.Values{"phone": {"19900000002"}}), http.StatusBadRequest)
	f.checkOIDCRequests(1)
}

func TestOIDCConfirmationRechecksTheDisplayedSSOSession(t *testing.T) {
	f := newFixture(t)
	f.tokens()
	page, _ := f.loginPage(exampleClientID, "openid")
	f.checkOIDCRequests(1)
	if _, err := f.store.Database().Exec(t.Context(), "UPDATE authentication_sessions SET revoked_at=now()"); err != nil {
		t.Fatal(err)
	}
	confirmation := f.submit(page.body, "continue", url.Values{"member": {f.member.ID}, "consent": {"yes"}})
	f.status(confirmation, http.StatusBadRequest)
	f.checkOIDCRequests(1)
}

func TestOIDCConcurrentSSOConfirmationAndExpiry(t *testing.T) {
	f := newFixture(t)
	var elapsed atomic.Int64
	started := time.Now()
	f.service.now = func() time.Time { return started.Add(time.Duration(elapsed.Load())) }
	f.tokens()
	page, verifier := f.loginPage(exampleClientID, "openid")
	f.checkOIDCRequests(1)
	form := url.Values{"member": {f.member.ID}, "consent": {"yes"}}
	confirm := func() reply { return f.submit(page.body, "continue", form) }
	race := func(call func() reply, winner func(reply) string) string {
		t.Helper()
		const tabs = 4
		start := make(chan struct{})
		results := make(chan reply, tabs)
		for range tabs {
			go func() {
				<-start
				results <- call()
			}()
		}
		close(start)
		var successes []string
		for range tabs {
			if result := winner(<-results); result != "" {
				successes = append(successes, result)
			}
		}
		if len(successes) != 1 {
			t.Fatalf("successful concurrent submissions = %d, want 1", len(successes))
		}
		return successes[0]
	}
	callbackURL := race(confirm, func(r reply) string {
		if r.status == http.StatusSeeOther {
			return r.header.Get("Location")
		}
		return ""
	})
	code := race(func() reply { return f.call(f.browser, "GET", callbackURL, nil, nil) }, func(r reply) string {
		u, err := url.Parse(r.header.Get("Location"))
		if err != nil {
			t.Fatal(err)
		}
		return u.Query().Get("code")
	})
	f.status(f.exchange(exampleClientID, code, verifier), http.StatusOK)
	f.checkOIDCRequests(2)
	elapsed.Store(int64(11 * time.Minute))
	if err := f.service.Cleanup(t.Context()); err != nil {
		t.Fatal(err)
	}
	f.status(confirm(), http.StatusBadRequest)
	f.checkOIDCRequests(2)
	elapsed.Store(int64(71 * time.Minute))
	if err := f.service.Cleanup(t.Context()); err != nil {
		t.Fatal(err)
	}
	f.checkOIDCRequests(0)
	f.status(confirm(), http.StatusBadRequest)
}

func TestAuthorizationCodeRejectsConcurrentRequestChange(t *testing.T) {
	f := newFixture(t)
	f.tokens()
	page, _ := f.loginPage(exampleClientID, "openid")
	confirmed := f.submit(page.body, "continue", url.Values{"member": {f.member.ID}, "consent": {"yes"}})
	f.status(confirmed, http.StatusSeeOther)
	callbackURL := confirmed.header.Get("Location")
	u, err := url.Parse(callbackURL)
	if err != nil {
		t.Fatal(err)
	}
	id := u.Query().Get("id")
	// Change the request after the issuer read it but before it can save the code.
	result := duringIssuance(t, f, "oidc", func() reply {
		return f.call(f.browser, "GET", callbackURL, nil, nil)
	}, func() {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		tag, err := f.store.Database().Exec(ctx, "UPDATE authentication_requests SET revision=revision+1 WHERE id=$1", id)
		if err != nil || tag.RowsAffected() != 1 {
			t.Fatal("request could not advance during issuance", err)
		}
	})
	location, err := url.Parse(result.header.Get("Location"))
	if err != nil || location.Query().Get("code") != "" {
		t.Fatal("returned a code for a stale request", err)
	}
	var issued bool
	if err := f.store.Database().QueryRow(t.Context(), "SELECT code_hash IS NOT NULL FROM authentication_requests WHERE id=$1", id).Scan(&issued); err != nil || issued {
		t.Fatal("persisted a code for a stale request", err)
	}
}

func TestOIDCLargeAuthorizationStateRoundTrip(t *testing.T) {
	f := newFixture(t)
	state := strings.Repeat("x", 30<<10)
	start, verifier := f.authorization(exampleClientID, "openid", url.Values{"state": {state}})
	f.status(start, http.StatusFound)
	page := f.call(f.browser, "GET", start.header.Get("Location"), nil, nil)
	f.status(page, http.StatusOK)
	f.checkOIDCRequests(0)
	verified := f.verifyPhone(page)
	confirmed := f.submit(verified.body, "continue", url.Values{"member": {f.member.ID}, "consent": {"yes"}})
	f.status(confirmed, http.StatusSeeOther)
	response := f.call(f.browser, "GET", confirmed.header.Get("Location"), nil, nil)
	f.status(response, http.StatusFound)
	u, err := url.Parse(response.header.Get("Location"))
	if err != nil || u.Query().Get("state") != state {
		t.Fatal("authorization response lost the original state", err)
	}
	f.status(f.exchange(exampleClientID, u.Query().Get("code"), verifier), http.StatusOK)
}

func TestLoginDeadlines(t *testing.T) {
	for _, test := range []struct {
		name                              string
		browser, sms, code, delay, redeem int
		want                              int
	}{
		{name: "default delayed sign-in", sms: 10, delay: 29, want: 200},
		{name: "default interaction deadline", sms: 10, delay: 29, redeem: 1, want: 400},
		{name: "default delayed exchange", sms: 10, redeem: 9, want: 200},
		{name: "default code deadline", sms: 10, redeem: 10, want: 400},
		{"longer interaction", 60, 10, 5, 59, 0, 200},
		{"shorter interaction wins", 15, 3, 5, 14, 1, 400},
		{"shorter code wins", 30, 4, 2, 0, 2, 400},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newFixture(t)
			if test.browser != 0 {
				f.service.loginMinutes.Browser = test.browser
				f.service.loginMinutes.SMS = test.sms
				f.service.loginMinutes.AuthorizationCode = test.code
				f.service.loginMinutes.CLI = 23
			}
			meta := jsonObject(t, f.call(f.browser, "GET", "/.well-known/openid-configuration", nil, nil))
			if meta["memberid_cli_login_timeout_minutes"] != float64(f.service.loginMinutes.CLI) {
				t.Fatal("CLI timeout missing from discovery")
			}
			now := time.Now().UTC().Truncate(time.Second)
			var minutes atomic.Int64
			f.service.now = func() time.Time { return now.Add(time.Duration(minutes.Load()) * time.Minute) }
			minutes.Store(-int64(test.delay))
			page, verifier := f.loginPage(exampleClientID, "openid")
			minutes.Store(0)
			sent := f.submit(page.body, "send", url.Values{"phone": {"19900000001"}})
			f.status(sent, 200)
			if !strings.Contains(sent.body, "Enter the latest code") || strings.Contains(sent.body, "Valid for") {
				t.Fatal("SMS guidance promised time beyond the interaction deadline")
			}
			var seconds int
			if err := f.store.Database().QueryRow(t.Context(), "SELECT extract(epoch from expires_at-created_at)::int FROM phone_challenges").Scan(&seconds); err != nil || seconds != 60*test.sms {
				t.Fatal("wrong stored SMS lifetime", seconds, err)
			}
			verified := f.submit(sent.body, "verify", url.Values{"code": {f.sender.latest()}})
			f.status(verified, 200)
			code := f.complete(verified, f.member.ID)
			minutes.Store(int64(test.redeem))
			f.status(f.exchange(exampleClientID, code, verifier), test.want)
			f.status(f.exchange(exampleClientID, code, verifier), 400)
		})
	}
}

func TestLoginExpiredPageStartsCleanSignIn(t *testing.T) {
	f := newFixture(t)
	f.service.loginMinutes.Browser = 15
	var elapsed atomic.Int64
	now := time.Now()
	f.service.now = func() time.Time { return now.Add(time.Duration(elapsed.Load())) }
	page, _ := f.loginPage(exampleClientID, "openid")
	old := hidden(t, page.body, "request")
	f.service.loginMinutes.Browser = 60
	elapsed.Store(int64(15 * time.Minute))
	expired := f.submit(page.body, "send", url.Values{"phone": {"19900000001"}})
	f.status(expired, 400)
	if !strings.Contains(expired.body, "expired") || !strings.Contains(expired.body, `href="/login"`) ||
		!strings.Contains(expired.body, "memberid login") || strings.Contains(expired.body, old) ||
		f.sender.latest() != "" || expired.header.Get("Cache-Control") != "no-store" {
		t.Fatal("unsafe or missing restart")
	}
	next := f.call(f.browser, "GET", "/login", nil, nil)
	f.status(next, 200)
	if hidden(t, next.body, "request") == old {
		t.Fatal("restart reused an expired request")
	}
	f.status(f.call(f.browser, "GET", "/login?request="+url.QueryEscape(old), nil, nil), 400)
}
