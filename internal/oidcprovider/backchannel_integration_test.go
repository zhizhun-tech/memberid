//go:build integration

package oidcprovider

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/identity"
)

// Route the test DNS name exclusively to this run's TLS listener. Keep
// hostname, certificate verification, redirect and form handling intact.
func localLogoutRecipient(t *testing.T, handler http.HandlerFunc) *http.Client {
	t.Helper()
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	client := logoutClient(nil)
	transport := client.Transport.(*http.Transport)
	transport.TLSClientConfig = server.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		if address != "example.com:443" {
			return nil, errors.New("unexpected test destination")
		}
		return new(net.Dialer).DialContext(ctx, network, server.Listener.Addr().String())
	}
	return client
}

func (f *fixture) registerLogout(client string, required bool) {
	f.t.Helper()
	uri := "https://example.com/" + client + "?tenant=test"
	_, err := f.store.SetBackchannelLogout(f.t.Context(), identity.OperatorPrincipal(), client, 1, uri, required, f.service.configuration.OIDCURLPolicy())
	if err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) logoutPasswordLogin(client string, m identity.Member) map[string]any {
	t := f.t
	t.Helper()
	f.browser = browserClient()
	password, err := f.store.SetMemberPassword(t.Context(), identity.OperatorPrincipal(), m.OrganizationID, m.ID, "example-user")
	if err != nil {
		t.Fatal(err)
	}
	login, verifier := f.loginPage(client, "openid")
	login = f.submit(login.body, "password", url.Values{"username": {"example-user"}, "password": {password}})
	response := f.exchange(client, f.rememberedCode(login), verifier)
	f.status(response, 200)
	return jsonObject(t, response)
}

func TestPrivateLogoutDelivery(t *testing.T) {
	a := newAccessFixture(t)
	ctx := t.Context()
	const rules = "/api/v1/oidc-private-logout-destinations"
	const rule = `{"hostname":"Example.COM","networks":["10.4.0.0/24","fd12::5"],"enabled":true,"note":"Gateway"}`
	if len(a.manage("GET", rules, "", 200)["items"].([]any)) != 0 {
		t.Fatal("nonempty initial policy")
	}
	reg, err := a.store.OIDCClient(ctx, exampleClientID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.store.SetBackchannelLogout(ctx, identity.OperatorPrincipal(), exampleClientID, reg.Revision, "https://example.com/logout", true, a.service.configuration.OIDCURLPolicy()); err != nil {
		t.Fatal(err)
	}
	// The administrator uses a different browser from the signing-out Member.
	tokens := a.logoutPasswordLogin(exampleClientID, a.member)
	sid := a.signedClaims(tokens["id_token"].(string))["sid"]
	hint := url.Values{"id_token_hint": {tokens["id_token"].(string)}}
	a.status(a.call(a.browser, "GET", "/oauth/logout?"+hint.Encode(), nil, nil), 302)
	a.status(a.userinfo(tokens["access_token"].(string)), 401)

	// Model the internal DNS view at the socket boundary. Forward only
	// approved connections to the isolated TLS server for the original host.
	now := time.Now()
	a.service.now = func() time.Time { return now }
	received := make(chan string, 4)
	c := localLogoutRecipient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "example.com" || r.Method != "POST" || r.URL.Path != "/logout" {
			t.Error("wrong recipient")
		}
		received <- r.PostFormValue("logout_token")
		w.WriteHeader(503)
	})
	openReplica := func() *identity.Store {
		s, err := identity.Open(ctx, a.store.Database().Config().ConnString())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(s.Close)
		return s
	}
	replica := openReplica()
	transport := c.Transport.(*http.Transport)
	dial := transport.DialContext
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		if err := checkLogoutAddress(ctx, replica.AllowsPrivateLogout, host, "10.4.0.7:443"); err != nil {
			return nil, err
		}
		return dial(ctx, network, address)
	}
	attempt := func(want bool) {
		t.Helper()
		batch, err := a.service.claimLogouts(ctx, 1)
		if err != nil || len(batch) != 1 {
			t.Fatal("missing scheduled delivery", err)
		}
		a.service.deliverLogout(ctx, c, batch[0])
		select {
		case raw := <-received:
			event, ok := verifyLogout(raw, a.server.URL, exampleClientID, a.service.configuration.JWKS(), time.Now())
			if !want || !ok || event.SID != sid || event.Subject != a.member.ID {
				t.Fatal("unexpected logout notification")
			}
		default:
			if want {
				t.Fatal("notification blocked")
			}
		}
		now = now.Add(20 * time.Second)
	}
	attempt(false)
	entry := a.manage("POST", rules, rule, 200)
	if entry["port"] != float64(443) || entry["hostname"] != "example.com" {
		t.Fatal("unexpected canonical rule")
	}
	path := rules + "/" + entry["id"].(string)
	a.manage("POST", rules, rule, 409)
	attempt(true)
	other := newFixture(t)
	if checkLogoutAddress(ctx, other.store.AllowsPrivateLogout, "example.com", "10.4.0.7:443") != errLogoutDenied {
		t.Fatal("rule crossed installations")
	}
	restarted := openReplica()
	check := func(host, addr string, want bool) {
		t.Helper()
		if err := checkLogoutAddress(ctx, restarted.AllowsPrivateLogout, host, addr); (err == nil) != want {
			t.Fatal(host, addr, err)
		}
	}
	check("example.com", "[fd12::5]:443", true)
	check("other.example.com", "10.4.0.7:443", false)
	check("example.com", "10.4.0.7:8443", false)
	check("example.com", "10.4.1.7:443", false)
	check("example.com", "8.8.8.8:443", true)
	disable := strings.Replace(rule, `"enabled":true`, `"enabled":false,"expectedRevision":1`, 1)
	a.manage("PUT", path, disable, 200)
	a.manage("PUT", path, disable, 409)
	attempt(false)
	a.manage("DELETE", path, `{"expectedRevision":1}`, 409)
	a.manage("DELETE", path, `{"expectedRevision":2}`, 200)
	check("example.com", "[fd12::5]:443", false)
	if len(a.manage("GET", rules, "", 200)["items"].([]any)) != 0 {
		t.Fatal("rule retained")
	}
	var events int
	if err := a.store.Database().QueryRow(ctx, `SELECT count(*) FROM management_events WHERE organization_id=$1 AND actor<>'' AND action LIKE 'oidc.logoutDestination.%' AND changes->>'id'=$2`, a.store.SystemOrganizationID(), entry["id"]).Scan(&events); err != nil || events != 3 {
		t.Fatal("audit trail", events, err)
	}
	for _, bad := range []string{"127.0.0.1", "169.254.169.254", "::1", "10.0.0.0/7", "fc00::/6", "192.168.3.1/24", "8.8.8.8", "::ffff:10.1.1.1"} {
		a.manage("POST", rules, fmt.Sprintf(`{"hostname":"example.com","networks":[%q],"enabled":true}`, bad), 400)
	}
}

func (f *fixture) additionalLogin(client, member string) map[string]any {
	f.t.Helper()
	page, verifier := f.loginPage(client, "openid profile")
	r := f.exchange(client, f.complete(page, member), verifier)
	f.status(r, 200)
	return jsonObject(f.t, r)
}

func TestBackchannelLogoutDelivery(t *testing.T) {
	f := newConfiguredFixture(t, true)
	f.updateClient(secondClientID, func(c *config.Client) { c.Preauthorized = false })
	f.registerLogout(exampleClientID, true)
	f.registerLogout(secondClientID, false)
	metadata := jsonObject(t, f.call(f.browser, "GET", "/.well-known/openid-configuration", nil, nil))
	if metadata["backchannel_logout_supported"] != true || metadata["backchannel_logout_session_supported"] != true {
		t.Fatal("incomplete logout discovery")
	}
	first := f.refreshTokens()
	firstID := f.signedClaims(first["id_token"].(string))
	second := f.additionalLogin(secondClientID, f.otherMember.ID)
	secondID := f.signedClaims(second["id_token"].(string))
	repeated := f.additionalLogin(exampleClientID, f.member.ID)
	renewed := f.refresh(exampleClientID, first["refresh_token"].(string), "openid")
	f.status(renewed, 200)
	if firstID["sid"] == secondID["sid"] || firstID["sid"] != f.signedClaims(repeated["id_token"].(string))["sid"] ||
		firstID["sid"] != f.signedClaims(jsonObject(t, renewed)["id_token"].(string))["sid"] {
		t.Fatal("RP sessions were conflated or changed on reauthorization or refresh")
	}
	original := f.browser
	otherDevice := f.logoutPasswordLogin(exampleClientID, f.member)
	otherMember := f.logoutPasswordLogin(secondClientID, f.otherMember)
	if firstID["sub"] != f.member.ID || firstID["sub"] != f.signedClaims(otherDevice["id_token"].(string))["sub"] ||
		secondID["sub"] != f.otherMember.ID || secondID["sub"] != f.signedClaims(otherMember["id_token"].(string))["sub"] {
		t.Fatal("switching from phone to password changed a Member subject")
	}
	if firstID["sid"] == f.signedClaims(otherDevice["id_token"].(string))["sid"] || secondID["sid"] == f.signedClaims(otherMember["id_token"].(string))["sid"] {
		t.Fatal("different devices shared a session identifier")
	}
	f.browser = original
	page := f.call(f.browser, "GET", "/oauth/logout", nil, nil)
	f.status(page, 200)
	f.status(f.logoutConfirmation(page, "cancel"), 200)
	if pending, err := f.service.claimLogouts(t.Context(), 10); err != nil || len(pending) != 0 {
		t.Fatal("cancelled logout queued deliveries", err)
	}
	f.status(f.logoutConfirmation(page, "confirm"), 302)
	f.status(f.userinfo(first["access_token"].(string)), 200)
	f.status(f.userinfo(repeated["access_token"].(string)), 401)
	f.status(f.userinfo(second["access_token"].(string)), 401)
	f.status(f.userinfo(otherDevice["access_token"].(string)), 200)
	f.status(f.userinfo(otherMember["access_token"].(string)), 200)

	live := map[string]bool{}
	for _, tokens := range []map[string]any{first, second, otherDevice, otherMember} {
		live[f.signedClaims(tokens["id_token"].(string))["sid"].(string)] = true
	}
	// A persisted delivery survives restart. Only the new active key signs it.
	oldKey := f.service.configuration.KeyID
	keys := f.restartWithSigningKeyRollover()
	if err := f.service.Cleanup(t.Context()); err != nil {
		t.Fatal(err)
	}
	f.status(f.refresh(exampleClientID, jsonObject(t, renewed)["refresh_token"].(string), ""), 200)
	issuer := f.server.URL
	type receipt struct{ client, id, raw string }
	received := make(chan receipt, 8)
	healthy := make(chan struct{})
	var mu sync.Mutex
	seen := map[string]bool{}
	sessions := map[string]map[string]any{exampleClientID: firstID, secondClientID: secondID}
	client := localLogoutRecipient(t, func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimPrefix(r.URL.Path, "/")
		if r.Method != "POST" || r.URL.RawQuery != "tenant=test" || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" ||
			r.ParseForm() != nil || len(r.PostForm) != 1 || len(r.PostForm["logout_token"]) != 1 {
			t.Error("invalid logout transport")
			w.WriteHeader(400)
			return
		}
		raw := r.PostForm.Get("logout_token")
		event, ok := verifyLogout(raw, issuer, name, keys, time.Now())
		if !ok || event.Subject != sessions[name]["sub"] || event.SID != sessions[name]["sid"] {
			t.Error("unexpected or invalid RP session")
			w.WriteHeader(400)
			return
		}
		// Commit deduplication and exact local session invalidation together.
		mu.Lock()
		duplicate := seen[event.ID]
		if !duplicate {
			seen[event.ID] = true
			delete(live, event.SID)
		}
		mu.Unlock()
		received <- receipt{name, event.ID, raw}
		if name == secondClientID {
			if duplicate {
				t.Error("healthy recipient got a retry")
			} else {
				close(healthy)
			}
			w.WriteHeader(204)
			return
		}
		if !duplicate {
			select {
			case <-healthy:
			case <-time.After(3 * time.Second):
				t.Error("one recipient blocked another")
			}
			// The RP applied the change but its acknowledgement was lost.
			w.WriteHeader(503)
			return
		}
		w.WriteHeader(200)
	})
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); f.service.runBackchannelLogout(ctx, client) }()
	defer func() { cancel(); <-done }()
	var failed, success receipt
	timeout := time.After(15 * time.Second)
	for i := 0; i < 3; i++ {
		select {
		case got := <-received:
			if got.client == secondClientID {
				success = got
			} else if failed.id == "" {
				failed = got
			} else if got.id != failed.id {
				t.Fatal("retry changed jti")
			}
		case <-timeout:
			t.Fatal("missing initial delivery or retry")
		}
	}
	if success.id == "" || failed.id == "" || failed.id == success.id || oldKey == f.service.configuration.KeyID {
		t.Fatal("missing distinct deliveries after signing key rotation")
	}
	f.signedClaims(failed.raw)
	for {
		var count int
		if err := f.store.Database().QueryRow(t.Context(), "SELECT count(*) FROM oidc_logout_sessions WHERE logged_out_at IS NOT NULL").Scan(&count); err != nil {
			t.Fatal(err)
		}
		if count == 0 {
			break
		}
		select {
		case <-time.After(20 * time.Millisecond):
		case <-timeout:
			t.Fatal("acknowledged deliveries still queued")
		}
	}
	hint := url.Values{"id_token_hint": {failed.raw}}
	mu.Lock()
	if len(live) != 2 || len(seen) != 2 {
		t.Error("duplicate or misdirected session invalidation")
	}
	mu.Unlock()
	r := f.call(f.browser, "GET", "/oauth/logout?"+hint.Encode(), nil, nil)
	if r.status < 400 {
		t.Fatal("logout token accepted as ID token hint")
	}
	f.status(f.userinfo(failed.raw), 401)
}

func TestBackchannelLogoutEligibility(t *testing.T) {
	f := newConfiguredFixture(t, true)
	if _, err := f.store.SetBackchannelLogout(t.Context(), identity.ManagementPrincipal(f.member.ID, "grant"), exampleClientID, 1,
		"https://rp.example.test/logout", true, f.service.configuration.OIDCURLPolicy()); !errors.Is(err, identity.ErrForbidden) {
		t.Fatal("management caller could authorize outbound requests", err)
	}
	f.registerLogout(exampleClientID, true)
	tokens := f.refreshTokens()
	session, grant := f.grantTarget(tokens["refresh_token"].(string))
	f.status(f.revokeFromPage(f.signIns(), session, grant), 200)
	if pending, err := f.service.claimLogouts(t.Context(), 1); err != nil || len(pending) != 0 {
		t.Fatal("grant revocation caused session logout", err)
	}
	// The local session can live beyond its grant. Replacing the destination
	// must never redirect an established association to a different RP.
	f.updateClient(exampleClientID, func(c *config.Client) { c.BackchannelLogoutURI = "https://replacement.example.test/logout" })
	query := url.Values{"id_token_hint": {tokens["id_token"].(string)}}
	f.status(f.call(f.browser, "GET", "/oauth/logout?"+query.Encode(), nil, nil), 302)
	batch, err := f.service.claimLogouts(t.Context(), 4)
	if err != nil || len(batch) != 1 {
		t.Fatal("lost association after grant revocation", err)
	}
	if pending, err := f.service.claimLogouts(t.Context(), 4); err != nil || len(pending) != 0 {
		t.Fatal("leased delivery claimed twice", err)
	}
	if reason, retry, _ := batch[0].send(t.Context(), nil, f.service.configuration, time.Now()); reason != "registrationChanged" || retry {
		t.Fatal("retargeted notification")
	}
}

func TestBackchannelLogoutRecoveryAfterOutage(t *testing.T) {
	f := newFixture(t)
	f.registerLogout(exampleClientID, true)
	tokens := f.tokens()
	original := f.signedClaims(tokens["id_token"].(string))["sid"]
	hint := url.Values{"id_token_hint": {tokens["id_token"].(string)}}
	f.status(f.call(f.browser, "GET", "/oauth/logout?"+hint.Encode(), nil, nil), 302)
	now := time.Now()
	f.service.now = func() time.Time { return now }
	deliver := func(c *http.Client) {
		t.Helper()
		batch, err := f.service.claimLogouts(t.Context(), 1)
		if err != nil || len(batch) != 1 {
			t.Fatal("expected one queued delivery", err)
		}
		f.service.deliverLogout(t.Context(), c, batch[0])
	}
	deliver(localLogoutRecipient(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	now = now.Add(30 * time.Second)
	recovered := make(chan string, 1)
	deliver(localLogoutRecipient(t, func(w http.ResponseWriter, r *http.Request) {
		recovered <- r.PostFormValue("logout_token")
		w.WriteHeader(http.StatusOK)
	}))
	select {
	case raw := <-recovered:
		if f.signedClaims(raw)["sid"] != original {
			t.Fatal("delayed delivery changed session")
		}
	default:
		t.Fatal("recipient did not receive the delayed notice")
	}
	now = now.Add(time.Minute)
	if pending, err := f.service.claimLogouts(t.Context(), 1); err != nil || len(pending) != 0 {
		t.Fatal("successful delivery retried", err)
	}
}

func TestBackchannelLogoutFailureLimits(t *testing.T) {
	f := newConfiguredFixture(t, true)
	f.registerLogout(exampleClientID, false)
	tokens := f.refreshTokens()
	session, _ := f.grantTarget(tokens["refresh_token"].(string))
	f.status(f.revokeFromPage(f.signIns(), session, ""), 200)
	now := time.Now()
	f.service.now = func() time.Time { return now }
	claim := func(want int) logoutDelivery {
		t.Helper()
		batch, err := f.service.claimLogouts(t.Context(), 1)
		if err != nil || len(batch) != want {
			t.Fatalf("got %d pending deliveries, want %d: %v", len(batch), want, err)
		}
		if want == 0 {
			return logoutDelivery{}
		}
		return batch[0]
	}
	d := claim(1)
	if reason, retry, _ := d.send(t.Context(), nil, f.service.configuration, now.Add(3*time.Minute)); reason != "expired" || retry {
		t.Fatal("stale notification sent")
	}
	redirect := localLogoutRecipient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/"+exampleClientID {
			t.Error("redirect followed")
		}
		http.Redirect(w, r, "/other", 307)
	})
	if _, retry, status := d.send(t.Context(), redirect, f.service.configuration, now); retry || status != 307 {
		t.Fatal("redirect accepted or retried")
	}
	slow := localLogoutRecipient(t, func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(time.Second):
		}
	})
	slow.Timeout = 100 * time.Millisecond
	if reason, retry, _ := d.send(t.Context(), slow, f.service.configuration, now); reason != "transport" || !retry {
		t.Fatal("timeout not retryable")
	}
	unavailable := localLogoutRecipient(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(503) })
	for i, delay := range []time.Duration{5, 15, 45, 60} {
		if i > 0 {
			d = claim(1)
		}
		f.service.deliverLogout(t.Context(), unavailable, d)
		claim(0)
		now = now.Add(delay * time.Second)
	}
	claim(0)
}
