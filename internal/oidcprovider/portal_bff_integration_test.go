//go:build integration

package oidcprovider

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/identity"
	"github.com/zhizhun-tech/memberid/internal/managementapi"
	"github.com/zhizhun-tech/memberid/internal/portalbff"
	"github.com/zhizhun-tech/memberid/internal/portalstore"
	"github.com/zhizhun-tech/memberid/internal/testdb"
)

// Two independent logins on the disposable cluster. Neither can connect to
// the core database. Use the same CLI-generated storage format as production.
func portalDatabase(t *testing.T, f *fixture) (string, string, *pgx.Conn) {
	t.Helper()
	ctx := t.Context()
	core := f.store.Database()
	name := core.Config().ConnConfig.Database
	if _, err := core.Exec(ctx, "REVOKE ALL ON DATABASE "+pgx.Identifier{name}.Sanitize()+" FROM PUBLIC"); err != nil {
		t.Fatal(err)
	}
	role := func() *url.Userinfo {
		user := "portal_" + strings.ReplaceAll(uuid.NewString(), "-", "")
		password := rand.Text()
		if _, err := core.Exec(ctx, "CREATE ROLE "+user+" LOGIN PASSWORD $1", pgx.QueryExecModeSimpleProtocol, password); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if _, err := core.Exec(context.Background(), "DROP ROLE "+user); err != nil {
				t.Error(err)
			}
		})
		return url.UserPassword(user, password)
	}
	owner, runtime := role(), role()
	db, err := url.Parse(testdb.Create(t))
	if err != nil {
		t.Fatal(err)
	}
	dbaURL := db.String()
	admin, err := pgx.Connect(ctx, dbaURL)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close(context.Background())
	dbName := pgx.Identifier{strings.TrimPrefix(db.Path, "/")}.Sanitize()
	if _, err := admin.Exec(ctx, "ALTER DATABASE "+dbName+" OWNER TO "+owner.Username()+
		"; REVOKE ALL ON DATABASE "+dbName+" FROM PUBLIC; GRANT CONNECT ON DATABASE "+dbName+" TO "+runtime.Username()); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "portal")
	admin.Close(ctx)
	db.User = owner
	if err := portalstore.Initialize(ctx, db.String(), dir, runtime.Username(), name); err != nil {
		t.Fatal(err)
	}
	db.User = runtime
	admin, err = pgx.Connect(ctx, dbaURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { admin.Close(context.Background()) })
	return dir, db.String(), admin
}

func testPortalDelivery(t *testing.T, provider *Service, ops *identity.ManagementService, portal *httptest.Server, event logoutDelivery, stillActive func()) *http.Client {
	t.Helper()
	ctx := t.Context()
	// Resolve only the test portal, checking the production policy for each
	// modeled address. The listener presents a trusted example.com certificate.
	client := func(socket string) *http.Client {
		c := logoutClient(nil)
		tr := c.Transport.(*http.Transport)
		tr.TLSClientConfig = portal.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
		tr.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
			if address != "example.com:443" {
				return nil, errors.New("unexpected destination")
			}
			if err := checkLogoutAddress(ctx, provider.store.AllowsPrivateLogout, "example.com", socket); err != nil {
				return nil, err
			}
			return new(net.Dialer).DialContext(ctx, network, portal.Listener.Addr().String())
		}
		return c
	}
	private := client("10.4.0.7:443")
	now := time.Now()
	worker := &Service{store: provider.store, configuration: provider.configuration, now: func() time.Time { return now }}
	worker.deliverLogout(ctx, private, event)
	stillActive()
	now = now.Add(4 * time.Second)
	if early, err := worker.claimLogouts(ctx, 1); err != nil || len(early) != 0 {
		t.Fatal("retried before the scheduled delay", err)
	}
	enabled := true
	_, err := ops.SaveLogoutDestination(ctx, identity.OperatorPrincipal(), "", identity.LogoutDestinationChange{
		Hostname: "example.com", Networks: []string{"10.4.0.7"}, Enabled: &enabled,
	})
	if err != nil {
		t.Fatal(err)
	}
	if reason, retry, _ := event.send(ctx, client("10.4.0.8:443"), provider.configuration, time.Now()); reason != "policyDenied" || !retry {
		t.Fatal("address change escaped private gateway rule", reason)
	}
	wrongHost := client("10.4.0.7:443")
	wrongHost.Transport.(*http.Transport).TLSClientConfig.ServerName = "other.example.test"
	if reason, retry, _ := event.send(ctx, wrongHost, provider.configuration, time.Now()); reason != "transport" || !retry {
		t.Fatal("accepted mismatched gateway certificate", reason)
	}
	stillActive()
	now = now.Add(time.Second)
	batch, err := worker.claimLogouts(ctx, 1)
	if err != nil || len(batch) != 1 || batch[0].id != event.id || batch[0].attempt != 2 {
		t.Fatal("missing portal retry", err)
	}
	worker.deliverLogout(ctx, private, batch[0])
	var scheduled bool
	if err := provider.store.Database().QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM oidc_logout_sessions WHERE sid=$1)", identity.ParseRuntimeUUID(event.sid)).Scan(&scheduled); err != nil || scheduled {
		t.Fatal("delivery not acknowledged", err)
	}
	return client("93.184.216.34:443")
}

func TestPortalBFF(t *testing.T) {
	runPortalBFF(t, nil)
}

func runPortalBFF(t *testing.T, actions func(*fixture, *httptest.Server, string)) {
	t.Helper()
	runPortalWithProviders(t, new(testDingTalk), new(testFeishu), actions)
}

func runPortalWithProviders(t *testing.T, ding identity.DingTalkAuthorizationChecker, fei identity.FeishuProvider, actions func(*fixture, *httptest.Server, string)) {
	t.Helper()
	runPortalAs(t, false, ding, fei, actions)
}

func runPortalAs(t *testing.T, platform bool, ding identity.DingTalkAuthorizationChecker, fei identity.FeishuProvider, actions func(*fixture, *httptest.Server, string)) {
	t.Helper()
	ctx := t.Context()
	op := identity.OperatorPrincipal()
	f, store := newServiceFixture(t, false, identity.Initialize, true)
	if platform {
		member, err := f.store.CreateMember(ctx, op, f.store.SystemOrganizationID(), "Platform administrator")
		if err != nil {
			t.Fatal(err)
		}
		factor, err := f.store.EnsureFactor(ctx, "phone", "", "+8619900000001")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.store.BindFactor(ctx, op, member.OrganizationID, member.ID, factor.ID); err != nil {
			t.Fatal(err)
		}
		f.member = member
	}
	// Preserve both runtime logins when portalDatabase revokes PUBLIC
	// access. Either pool can open another connection during logout.
	for _, db := range []*identity.Store{f.service.store, store} {
		role := db.Database().Config().ConnConfig
		if _, err := f.store.Database().Exec(ctx, "GRANT CONNECT ON DATABASE "+pgx.Identifier{role.Database}.Sanitize()+" TO "+pgx.Identifier{role.User}.Sanitize()); err != nil {
			t.Fatal(err)
		}
	}
	dir, dsn, admin := portalDatabase(t, f)
	t.Setenv("MEMBERID_BFF_DATABASE_URL", dsn)
	t.Setenv("MEMBERID_DATABASE_URL", "")
	f.server.Close()
	issuer := httptest.NewUnstartedServer(nil)
	cfg := *f.service.configuration
	cfg.Issuer = "https://" + issuer.Listener.Addr().String()
	provider, err := New(&cfg, f.service.store, f.service.phone, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	f.service, f.server = provider, issuer
	var requests atomic.Int32
	var loseResponse, down, revocationDown, keysDown atomic.Bool
	type pair struct {
		Access  string `json:"access_token"`
		Refresh string `json:"refresh_token"`
	}
	issued := make(chan pair, 20)
	takeIssued := func() pair {
		t.Helper()
		select {
		case p := <-issued:
			return p
		default:
			t.Fatal("request did not issue credentials")
			return pair{}
		}
	}
	cancelDuringExchange := make(chan context.CancelFunc, 1)
	issuer.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if keysDown.Load() && r.Method == http.MethodGet {
			w.WriteHeader(503)
			return
		}
		if r.URL.Path == "/oauth/revoke" && revocationDown.Load() {
			w.WriteHeader(503)
			return
		}
		if r.URL.Path != "/oauth/token" {
			provider.ServeHTTP(w, r)
			return
		}
		requests.Add(1)
		recorded := httptest.NewRecorder()
		provider.ServeHTTP(recorded, r)
		// Only the lifecycle test consumes subsequent rotations. A workflow
		// may also sign in a public workstation without refresh permission.
		if recorded.Code == 200 && (actions == nil || requests.Load() == 1) {
			var response pair
			if json.Unmarshal(recorded.Body.Bytes(), &response) != nil || response.Refresh == "" {
				t.Error("expected rotating credentials")
			}
			issued <- response
		}
		select {
		case cancel := <-cancelDuringExchange:
			cancel()
		default:
		}
		if loseResponse.Load() {
			w.WriteHeader(503)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(recorded.Code)
		_, _ = w.Write(recorded.Body.Bytes())
	})
	issuer.StartTLS()
	t.Cleanup(issuer.Close)
	f.browser.Transport = issuer.Client().Transport
	key, err := base64.StdEncoding.DecodeString(cfg.Secrets.ProviderKey)
	if err != nil {
		t.Fatal(err)
	}
	dingTalk, err := identity.NewDingTalkApplications(store, key, ding)
	if err != nil {
		t.Fatal(err)
	}
	feishu, err := identity.NewFeishuApplications(store, key, fei)
	if err != nil {
		t.Fatal(err)
	}
	ops := identity.NewManagementService(store, dingTalk, feishu, cfg.AuthenticationEventRetention()).WithGrantScopeEvaluator(GrantScopeEvaluator(&cfg))
	routes := managementapi.BearerHandler(ops, &cfg, ManagementTokenVerifier(&cfg, store))
	management := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if down.Load() {
			w.WriteHeader(503)
			return
		}
		if actions == nil && r.URL.Path != "/api/v1/me" || r.Header.Get("Cookie") != "" || r.Header.Get("Origin") != "" || r.Header.Get("X-Request-ID") == "" {
			t.Error("unexpected management request")
		}
		routes.ServeHTTP(w, r)
	}))
	t.Cleanup(management.Close)
	f.managementAPI = management
	portal := httptest.NewUnstartedServer(nil)
	origin := "https://" + portal.Listener.Addr().String()
	if actions == nil {
		// The lifecycle fixture uses the same DNS origin for browser login
		// and issuer delivery. Route both only to this test's TLS listeners.
		origin = "https://example.com"
	}
	c := config.Client{SecretSHA256: config.SecretHash(f.secret), RedirectURIs: []string{origin + "/auth/callback"}, SubjectKind: "member", ManagementAccess: true, Preauthorized: true, Refresh: true}
	c.BackchannelLogoutURI, c.BackchannelLogoutSessionRequired = "https://example.com/auth/backchannel-logout", true
	reg, err := f.store.CreateOIDCClient(ctx, op, identity.OIDCClientRegistration{Client: c, OwnerOrganizationID: f.store.SystemOrganizationID(), System: true}, cfg.OIDCURLPolicy())
	if err != nil {
		t.Fatal(err)
	}
	f.portalClientID = reg.ClientID
	settings, _ := json.Marshal(map[string]any{"issuer": issuer.URL, "origin": origin, "managementOrigin": management.URL, "clientId": reg.ClientID})
	for name, data := range map[string][]byte{"portal.json": settings, "client-secret": []byte(f.secret + "\n"), "ca.pem": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issuer.Certificate().Raw})} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	start := func() http.Handler {
		h, close, err := portalbff.Open(ctx, dir)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(close)
		return h
	}
	first, second := start(), start()
	var replica atomic.Int32
	portal.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if replica.Add(1)%2 == 0 {
			second.ServeHTTP(w, r)
		} else {
			first.ServeHTTP(w, r)
		}
	})
	portal.StartTLS()
	t.Cleanup(portal.Close)
	if actions == nil {
		transport := portal.Client().Transport.(*http.Transport)
		transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
			switch address {
			case "example.com:443":
				address = portal.Listener.Addr().String()
			case issuer.Listener.Addr().String():
			default:
				return nil, errors.New("unexpected browser destination")
			}
			return new(net.Dialer).DialContext(ctx, network, address)
		}
		f.browser.Transport = transport
	}
	sessionDB, err := portalstore.Open(ctx, dsn, dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(sessionDB.Close)
	get := func(path string) reply { return f.call(f.browser, "GET", origin+path, nil, nil) }
	login := func(member string) reply {
		t.Helper()
		start := get("/auth/login?returnTo=%2Fpeople")
		f.status(start, 303)
		correlation := (&http.Response{Header: start.header}).Cookies()[0]
		if !correlation.HttpOnly || !correlation.Secure || correlation.SameSite != http.SameSiteLaxMode || correlation.MaxAge != 1800 || correlation.Domain != "" || correlation.Path != "/" {
			t.Fatal("login cookie")
		}
		location, _ := url.Parse(start.header.Get("Location"))
		q := location.Query()
		if q.Get("code_challenge_method") != "S256" || q.Get("max_age") != "14400" || q.Get("resource") != issuer.URL+"/management" || q.Get("scope") != "openid memberid.management offline_access" || q.Get("nonce") == "" || q.Get("state") == "" {
			t.Fatal("unexpected authorization request")
		}
		response := f.call(f.browser, "GET", location.String(), nil, nil)
		f.status(response, 302)
		page := f.call(f.browser, "GET", response.header.Get("Location"), nil, nil)
		f.status(page, 200)
		page = f.selectOrganization(page, f.member.OrganizationID)
		if strings.Contains(page.body, `id="phone"`) && requests.Load() > 0 {
			// A second interactive login falls inside the SMS cooldown.
			password, err := f.store.SetMemberPassword(ctx, op, f.member.OrganizationID, member, "portal-member")
			if err != nil {
				t.Fatal(err)
			}
			response = f.submit(page.body, "password", url.Values{"username": {"portal-member"}, "password": {password}})
		} else {
			if strings.Contains(page.body, `id="phone"`) {
				page = f.verifyPhone(page)
			}
			response = f.submit(page.body, "continue", url.Values{"member": {member}, "consent": {"yes"}})
		}
		if response.status == 200 && strings.Contains(response.body, "offline_access") {
			response = f.submit(response.body, "continue", url.Values{"member": {member}, "consent": {"yes"}})
		}
		f.status(response, 303)
		response = f.call(f.browser, "GET", response.header.Get("Location"), nil, nil)
		f.status(response, 302)
		callback := response.header.Get("Location")
		other := browserClient()
		other.Transport = portal.Client().Transport
		bad := f.call(other, "GET", callback, nil, map[string]string{"Cookie": "__Host-memberid-login=wrong"})
		if bad.header.Get("Location") != "/?loginError=invalid_login" {
			t.Fatal("callback accepted a different browser")
		}
		result := f.call(f.browser, "GET", callback, nil, nil)
		f.status(result, 303)
		replay := f.call(other, "GET", callback, nil, map[string]string{"Cookie": correlation.Name + "=" + correlation.Value})
		if replay.header.Get("Location") != "/?loginError=invalid_login" {
			t.Fatal("callback replay")
		}
		return result
	}
	if err := f.store.SetAdministrator(ctx, op, f.member.OrganizationID, f.member.ID, true); err != nil {
		t.Fatal(err)
	}
	response := login(f.member.ID)
	if response.header.Get("Location") != "/people" {
		t.Fatalf("login failed: %s (%d token calls)", response.header.Get("Location"), requests.Load())
	}
	tokens := takeIssued()
	var cookie *http.Cookie
	for _, c := range (&http.Response{Header: response.header}).Cookies() {
		if c.Name == "__Host-memberid-admin" {
			cookie = c
		}
	}
	if cookie == nil || !cookie.Secure || !cookie.HttpOnly || cookie.SameSite != http.SameSiteStrictMode || cookie.Domain != "" || cookie.Path != "/" {
		t.Fatal("session cookie")
	}
	secret := cookie.Value
	firstSession, err := sessionDB.Session(ctx, secret)
	if err != nil || !firstSession.AbsoluteExpiresAt.Equal(firstSession.AuthenticatedAt.Add(24*time.Hour)) ||
		firstSession.ExpiresAt.Sub(firstSession.ServerTime) > 4*time.Hour || firstSession.ExpiresAt.Sub(firstSession.ServerTime) < 4*time.Hour-time.Minute {
		t.Fatal("local session limits", err)
	}
	const path = "/bff/v1/session"
	view := get(path)
	f.status(view, 200)
	actor := jsonObject(t, view)
	csrf := actor["csrf"].(string)
	if actions != nil {
		actions(f, portal, csrf)
		return
	}
	if actor["actor"].(map[string]any)["memberId"] != f.member.ID || view.header.Get("Cache-Control") != "no-store" || strings.Contains(view.body, tokens.Access) || strings.Contains(view.body, tokens.Refresh) || strings.Contains(view.body, "sourceGrant") {
		t.Fatal("incorrect session projection")
	}
	post := func(path, from, key string) reply {
		return f.call(f.browser, "POST", origin+path, nil, map[string]string{"Origin": from, "X-CSRF-Token": key})
	}
	const activity = path + "/activity"
	f.status(post(activity, origin, "wrong"), 403)
	f.status(post(activity, issuer.URL, csrf), 403)
	f.status(f.call(f.browser, "POST", origin+activity, nil, map[string]string{"Origin": origin}), 403)
	f.status(f.call(f.browser, "POST", origin+activity, nil, map[string]string{"X-CSRF-Token": csrf}), 403)
	f.status(f.call(f.browser, "GET", origin+path, nil, map[string]string{"X-CSRF-Token": "wrong"}), 403)
	f.status(get("/bff/v1/docs/openapi.json"), 404)
	f.status(get("/api/v1/me"), 404)
	f.status(f.call(f.browser, "GET", origin+path, nil, map[string]string{"Authorization": "Bearer ignored"}), 400)
	down.Store(true)
	f.status(get(path), 503)
	down.Store(false)
	if jsonObject(t, get(path))["expiresAt"] != actor["expiresAt"] {
		t.Fatal("poll extended the deadline")
	}
	// A shorter live grant caps the view without changing the independent
	// local deadlines. A successful rotation can renew this grant limit.
	limit := time.Now().UTC().Truncate(time.Second).Add(time.Hour)
	if _, err := f.store.Database().Exec(ctx, "UPDATE oidc_grants SET expires_at=$2 WHERE id=$1", identity.ParseRuntimeUUID(firstSession.GrantID), limit); err != nil {
		t.Fatal(err)
	}
	if jsonObject(t, get(path))["expiresAt"] != limit.Format(time.RFC3339) {
		t.Fatal("ignored the shorter grant deadline")
	}

	// Substitute a local access deadline for the actual ten-minute
	// wait. Keep the genuine refresh credential and all its issuer bindings.
	setLifetime := func(issued pair, remaining time.Duration) {
		t.Helper()
		old, err := sessionDB.Session(ctx, secret)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := admin.Exec(ctx, "DELETE FROM admin_portal.sessions"); err != nil {
			t.Fatal(err)
		}
		adjusted := portalstore.Tokens{Access: issued.Access, Refresh: issued.Refresh, AccessExpiresAt: time.Now().Add(remaining)}
		if err := sessionDB.CreateSession(ctx, portalstore.Login{}, secret, old.Identity, adjusted, old.AuthenticatedAt, old.AbsoluteExpiresAt); err != nil {
			t.Fatal(err)
		}
	}
	expire := func(p pair) { setLifetime(p, -time.Minute) }
	expire(tokens)
	check := func() reply {
		return f.call(f.browser, "GET", origin+path, nil, map[string]string{"X-CSRF-Token": csrf})
	}
	f.status(get(path), 401)
	f.status(f.call(f.browser, "GET", origin+path, nil, map[string]string{"X-CSRF-Token": "wrong"}), 403)
	if requests.Load() != 1 {
		t.Fatal("unbound read rotated the token")
	}
	// A tab with an existing binding can keep checking authority without
	// reporting user activity. Make any idle extension easy to detect.
	var idle time.Time
	if err := admin.QueryRow(ctx, "UPDATE admin_portal.sessions SET expires_at=clock_timestamp()+interval '30 minutes' RETURNING expires_at").Scan(&idle); err != nil {
		t.Fatal(err)
	}
	concurrent := func(request func() reply) {
		t.Helper()
		before := requests.Load()
		done := make(chan reply, 2)
		for range 2 {
			go func() { done <- request() }()
		}
		for range 2 {
			select {
			case result := <-done:
				f.status(result, 200)
				session := jsonObject(t, result)
				if session["csrf"] != csrf || session["actor"].(map[string]any)["memberId"] != f.member.ID ||
					session["absoluteExpiresAt"] != actor["absoluteExpiresAt"] {
					t.Fatal("refresh changed the view or its absolute deadline")
				}
			case <-time.After(12 * time.Second):
				t.Fatal("concurrent requests did not complete")
			}
		}
		if requests.Load() != before+1 {
			t.Fatal("concurrent requests must share one rotation")
		}
	}
	concurrent(check)
	current, err := sessionDB.Session(ctx, secret)
	if err != nil || !current.ExpiresAt.Equal(idle) {
		t.Fatal("silent refresh moved the idle deadline", err)
	}
	f.status(post(activity, origin, csrf), 200)
	current, err = sessionDB.Session(ctx, secret)
	if err != nil || !current.ExpiresAt.After(idle) || !current.AbsoluteExpiresAt.Equal(firstSession.AbsoluteExpiresAt) {
		t.Fatal("activity did not renew only the idle deadline", err)
	}
	tokens = takeIssued()
	setLifetime(tokens, 6*time.Minute)
	f.status(check(), 200)
	setLifetime(tokens, 5*time.Minute)
	f.status(get(path), 200)
	f.status(f.call(f.browser, "GET", origin+path, nil, map[string]string{"X-CSRF-Token": "wrong"}), 403)
	if requests.Load() != 2 {
		t.Fatal("early or unbound exchange")
	}
	concurrent(func() reply { return post(activity, origin, csrf) })

	// Hiding the tab cancels its GET as the issuer returns the new tokens.
	// The next visible check must use the saved reply without a second exchange.
	expire(takeIssued())
	before := requests.Load()
	read, cancel := context.WithCancel(ctx)
	defer cancel()
	request := httptest.NewRequestWithContext(read, "GET", path, nil)
	request.Host = strings.TrimPrefix(origin, "https://")
	request.AddCookie(cookie)
	request.Header.Set("X-CSRF-Token", csrf)
	cancelDuringExchange <- cancel
	first.ServeHTTP(httptest.NewRecorder(), request)
	if read.Err() == nil {
		t.Fatal("expected an interrupted read")
	}
	f.status(check(), 200)
	if requests.Load() != before+1 {
		t.Fatal("repeated the interrupted tab's exchange")
	}

	// Lost early responses leave a usable AT and suppress repeat attempts.
	tokens = takeIssued()
	setLifetime(tokens, 4*time.Minute)
	before = requests.Load()
	loseResponse.Store(true)
	f.status(check(), 200)
	f.status(check(), 200)
	if requests.Load() != before+1 {
		t.Fatal("early attempt repeated after response loss")
	}
	takeIssued()
	// An expired AT cannot be used. No retry in this request, but the
	// next bound read recovers with the last saved RT.
	expire(tokens)
	before = requests.Load()
	f.status(check(), 503)
	if requests.Load() != before+1 {
		t.Fatal("retried uncertain request")
	}
	takeIssued()
	loseResponse.Store(false)
	concurrent(check)

	// A temporary issuer lookup failure must leave the session retryable.
	expire(takeIssued())
	eventSQL(t, f, "ALTER TABLE oidc_refresh_tokens RENAME TO unavailable_refresh_tokens")
	failed := check()
	eventSQL(t, f, "ALTER TABLE unavailable_refresh_tokens RENAME TO oidc_refresh_tokens")
	f.status(failed, 503)
	var queued bool
	if err := admin.QueryRow(ctx, "SELECT EXISTS (SELECT FROM admin_portal.revocations)").Scan(&queued); err != nil || queued {
		t.Fatal("unexpected revocation after issuer lookup failure", err)
	}
	concurrent(check)

	// A store failure can prevent both saving and releasing. The next
	// request can reclaim the abandoned exchange after its time limit.
	expire(takeIssued())
	if _, err := admin.Exec(ctx, "ALTER TABLE admin_portal.sessions ADD CONSTRAINT block_save CHECK (generation=1) NOT VALID"); err != nil {
		t.Fatal(err)
	}
	before = requests.Load()
	f.status(check(), 503)
	takeIssued()
	if _, err := admin.Exec(ctx, "ALTER TABLE admin_portal.sessions DROP CONSTRAINT block_save; UPDATE admin_portal.sessions SET rotating_since=clock_timestamp()-interval '20 seconds' WHERE rotation_id IS NOT NULL"); err != nil {
		t.Fatal(err)
	}
	if requests.Load() != before+1 {
		t.Fatal("retried failed save")
	}
	concurrent(check)

	// Cap the actual issuer response. Its short AT should not create a
	// new exchange for every read while the local session is still valid.
	setLifetime(takeIssued(), 4*time.Minute)
	if _, err := f.store.Database().Exec(ctx, "UPDATE oidc_grants SET absolute_expires_at=clock_timestamp()+interval '2 minutes' WHERE id=$1", identity.ParseRuntimeUUID(firstSession.GrantID)); err != nil {
		t.Fatal(err)
	}
	before = requests.Load()
	f.status(check(), 200)
	short := takeIssued()
	f.status(check(), 200)
	if requests.Load() != before+1 {
		t.Fatal("repeated a capped exchange")
	}
	current, err = sessionDB.Session(ctx, secret)
	if err != nil || !current.RefreshAtExpiry || current.AccessExpiresAt.Sub(current.ServerTime) > 2*time.Minute {
		t.Fatal("expected capped credential", err)
	}
	// Confirmed revocation is terminal even during the early window.
	setLifetime(short, time.Minute)
	if _, err := f.store.Database().Exec(ctx, "UPDATE oidc_grants SET revoked_at=clock_timestamp() WHERE id=$1", identity.ParseRuntimeUUID(firstSession.GrantID)); err != nil {
		t.Fatal(err)
	}
	f.status(check(), 401)
	if _, err := sessionDB.Session(ctx, secret); !errors.Is(err, portalstore.ErrSession) {
		t.Fatal("rejected grant remained usable", err)
	}
	response = login(f.member.ID)
	if response.header.Get("Location") != "/people" {
		t.Fatal("failed to authorize again")
	}
	takeIssued()
	newCSRF := jsonObject(t, get(path))["csrf"].(string)
	if csrf == newCSRF {
		t.Fatal("CSRF value was reused")
	}
	f.status(post(activity, origin, csrf), 403)
	f.status(f.call(f.browser, "GET", origin+path, nil, map[string]string{"X-CSRF-Token": csrf}), 403)
	backup, err := f.store.CreateMember(ctx, op, f.member.OrganizationID, "Backup")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.SetMemberPassword(ctx, op, backup.OrganizationID, backup.ID, "isolated-backup-password"); err != nil {
		t.Fatal(err)
	}
	if err := f.store.SetAdministrator(ctx, op, backup.OrganizationID, backup.ID, true); err != nil {
		t.Fatal(err)
	}
	if err := f.store.SetAdministrator(ctx, op, f.member.OrganizationID, f.member.ID, false); err != nil {
		t.Fatal(err)
	}
	f.status(get(path), 403)
	f.status(post(activity, origin, newCSRF), 403)
	revocationDown.Store(true)
	down.Store(true)
	logout := post("/bff/v1/logout", origin, newCSRF)
	f.status(logout, 204)
	if cookies := (&http.Response{Header: logout.header}).Cookies(); len(cookies) != 1 || cookies[0].MaxAge != -1 {
		t.Fatal("logout did not expire the session cookie")
	}
	f.status(get(path), 401)
	if pending, err := sessionDB.Revocations(ctx); err != nil || len(pending) == 0 {
		t.Fatal("lost revocation during outage", err)
	}
	down.Store(false)
	response = login(f.member.ID)
	if response.header.Get("Location") != "/?loginError=forbidden" {
		t.Fatalf("unauthorized Member: %s", response.header.Get("Location"))
	}
	f.status(get(path), 401)
	// End local access first. A new replica must drain encrypted work,
	// including credentials rejected during login, even after an outage.
	drain := func(want int) {
		t.Helper()
		revocationDown.Store(false)
		start()
		for until := time.Now().Add(5 * time.Second); ; time.Sleep(50 * time.Millisecond) {
			pending, err := sessionDB.Revocations(ctx)
			if err != nil || time.Now().After(until) {
				t.Fatal("revocation not acknowledged", err)
			}
			if len(pending) == 0 {
				break
			}
		}
		var live int
		if err := f.store.Database().QueryRow(ctx, "SELECT count(*) FROM oidc_grants WHERE client_id=$1 AND revoked_at IS NULL", identity.ParseRuntimeUUID(reg.ClientID)).Scan(&live); err != nil || live != want {
			t.Fatalf("remaining portal grants %d, want %d: %v", live, want, err)
		}
	}
	drain(0)
	assertQueued := func() {
		t.Helper()
		var durable bool
		if err := admin.QueryRow(ctx, "SELECT count(*)=1 AND min(expires_at)>clock_timestamp()+interval '89 days' FROM admin_portal.revocations").Scan(&durable); err != nil || !durable {
			t.Fatal("expected one durable revocation independent of local expiry", err)
		}
	}
	// End an issuer sign-in. Use the actual queued event and issuer key
	// over isolated HTTPS without connecting to any registered DNS name.
	if err := f.store.SetAdministrator(ctx, op, f.member.OrganizationID, f.member.ID, true); err != nil {
		t.Fatal(err)
	}
	if login(f.member.ID).header.Get("Location") != "/people" {
		t.Fatal("could not authorize after restoring the role")
	}
	f.status(get(path), 200)
	page := f.call(f.browser, "GET", "/oauth/logout", nil, nil)
	f.status(page, 200)
	revocationDown.Store(true)
	f.status(f.logoutConfirmation(page, "confirm"), 302)
	// Notification is still pending. The issuer retained the offline
	// grant and the BFF has not received a verified message yet.
	f.status(get(path), 200)
	batch, err := provider.claimLogouts(ctx, 10)
	if err != nil || len(batch) != 1 || batch[0].uri != c.BackchannelLogoutURI || batch[0].sid != firstSession.SID {
		t.Fatal("missing portal logout event", err)
	}
	event := batch[0]
	sign := func(d logoutDelivery) string {
		raw, err := d.token(&cfg)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	notify := func(tokens ...string) reply {
		return f.call(portal.Client(), "POST", origin+"/auth/backchannel-logout", url.Values{"logout_token": tokens}, nil)
	}
	raw := sign(event)
	f.status(notify(raw, raw), 400)
	f.status(notify(raw[:len(raw)-6]+"aaaaaa"), 400)
	unknown := cfg
	unknown.KeyID = uuid.NewString()
	miss, err := event.token(&unknown)
	if err != nil {
		t.Fatal(err)
	}
	keysDown.Store(true)
	f.status(notify(miss), 503)
	keysDown.Store(false)
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: cfg.SigningKey}, new(jose.SignerOptions).WithType("logout+jwt").WithHeader("kid", cfg.KeyID))
	if err != nil {
		t.Fatal(err)
	}
	for field, value := range map[string]any{"nonce": nil, "events": map[string]any{}, "sid": "", "iss": "https://other.example.test", "aud": []string{reg.ClientID, newID()}} {
		claims := f.signedClaims(raw)
		claims[field] = value
		malformed, err := jwt.Signed(signer).Claims(claims).Serialize()
		if err != nil {
			t.Fatal(err)
		}
		f.status(notify(malformed), 400)
	}
	invalid := event
	invalid.clientID = newID()
	f.status(notify(sign(invalid)), 400)
	invalid = event
	invalid.loggedOut = time.Now().Add(-3 * time.Minute)
	f.status(notify(sign(invalid)), 400)
	checkRows := func(sessions, receipts int) {
		t.Helper()
		var count, processed int
		err := admin.QueryRow(ctx, "SELECT (SELECT count(*) FROM admin_portal.sessions), (SELECT count(*) FROM admin_portal.logout_receipts)").Scan(&count, &processed)
		if err != nil || count != sessions || processed != receipts {
			t.Fatalf("sessions=%d receipts=%d: %v", count, processed, err)
		}
	}
	// A fresh sign-in on another device must survive the pending delivery.
	previous := f.browser
	otherDevice := browserClient()
	otherDevice.Transport = portal.Client().Transport
	f.browser = otherDevice
	if login(f.member.ID).header.Get("Location") != "/people" {
		t.Fatal("could not authorize a second device")
	}
	otherCSRF := jsonObject(t, get(path))["csrf"].(string)
	f.browser = previous
	checkRows(2, 0)
	// Exercise the real sender and both BFF replicas through verified TLS.
	// Only the resolved socket and the wait for the next attempt are simulated.
	public := testPortalDelivery(t, provider, ops, portal, event, func() {
		checkRows(2, 0)
		f.status(get(path), 200)
	})
	checkRows(1, 1)
	f.status(get(path), 401)
	assertQueued()
	// A public retry after private delivery must be idempotent.
	if reason, retry, status := event.send(ctx, public, provider.configuration, time.Now()); reason != "" || retry || status != 200 {
		t.Fatal("public delivery", reason, status)
	}
	delivered := make(chan *http.Response, 2)
	for range 2 {
		go func() {
			r, err := portal.Client().PostForm(origin+"/auth/backchannel-logout", url.Values{"logout_token": {raw}})
			if err != nil {
				t.Error(err)
			}
			delivered <- r
		}()
	}
	for range 2 {
		r := <-delivered
		if r == nil {
			continue
		}
		r.Body.Close()
		if r.StatusCode != 200 || r.Header.Get("Cache-Control") != "no-store" || r.Header.Get("Set-Cookie") != "" {
			t.Error("unexpected logout response", r.StatusCode)
		}
	}
	checkRows(1, 1)
	f.status(get(path), 401)
	assertQueued()
	drain(1)
	f.status(f.call(otherDevice, "GET", origin+path, nil, map[string]string{"X-CSRF-Token": otherCSRF}), 200)
	f.status(f.call(otherDevice, "POST", origin+"/bff/v1/logout", nil, map[string]string{"Origin": origin, "X-CSRF-Token": otherCSRF}), 204)
	drain(0)
	if err := sessionDB.CreateSession(ctx, portalstore.Login{}, rand.Text(), firstSession.Identity, portalstore.Tokens{Access: rand.Text(), AccessExpiresAt: time.Now().Add(time.Minute)}, firstSession.AuthenticatedAt, firstSession.AbsoluteExpiresAt); !errors.Is(err, portalstore.ErrSession) {
		t.Fatal("delayed callback restored a terminated session", err)
	}
	if login(f.member.ID).header.Get("Location") != "/people" {
		t.Fatal("new sign-in blocked by earlier logout")
	}
	f.status(notify(raw), 200)
	event.id = newID()
	f.status(notify(sign(event)), 200)
	checkRows(1, 2)
	revocationDown.Store(true)
	if login(f.member.ID).header.Get("Location") != "/people" {
		t.Fatal("login replacement failed")
	}
	checkRows(1, 2)
	assertQueued()
	drain(1)
	revocationDown.Store(true)
	view = get(path)
	f.status(view, 200)
	csrf = jsonObject(t, view)["csrf"].(string)
	if _, err := admin.Exec(ctx, "UPDATE admin_portal.sessions SET expires_at=clock_timestamp()"); err != nil {
		t.Fatal(err)
	}
	before = requests.Load()
	if err := sessionDB.Cleanup(ctx); err != nil {
		t.Fatal(err)
	}
	checkRows(0, 2)
	assertQueued()
	f.status(check(), 401)
	f.status(post(activity, origin, csrf), 401)
	drain(0)
	if requests.Load() != before {
		t.Fatal("expired local session attempted renewal")
	}
	if login(f.member.ID).header.Get("Location") != "/people" {
		t.Fatal("new login before absolute expiry")
	}
	revocationDown.Store(true)
	if _, err := admin.Exec(ctx, "UPDATE admin_portal.sessions SET absolute_expires_at=statement_timestamp(),expires_at=statement_timestamp()"); err != nil {
		t.Fatal(err)
	}
	before = requests.Load()
	if err := sessionDB.Cleanup(ctx); err != nil {
		t.Fatal(err)
	}
	assertQueued()
	drain(0)
	f.status(get(path), 401)
	if requests.Load() != before {
		t.Fatal("background work renewed an expired session")
	}
}
