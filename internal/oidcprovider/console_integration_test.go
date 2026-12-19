//go:build integration

package oidcprovider

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/console"
	"github.com/zhizhun-tech/memberid/internal/identity"
)

func consoleFixture(t *testing.T, f *fixture) *httptest.Server {
	return consoleProviderFixture(t, f, new(testDingTalk), new(testFeishu))
}

func consoleProviderFixture(t *testing.T, f *fixture, dingTalk identity.DingTalkAuthorizationChecker, feishu identity.FeishuProvider) *httptest.Server {
	t.Helper()
	server := httptest.NewUnstartedServer(nil)
	origin := "http://" + server.Listener.Addr().String()
	registration := config.Client{SecretSHA256: config.SecretHash(f.secret), RedirectURIs: []string{origin + "/auth/callback"}, SubjectKind: "member", Preauthorized: true}
	app, err := f.store.CreateOIDCClient(t.Context(), identity.OperatorPrincipal(), identity.OIDCClientRegistration{Client: registration, OwnerOrganizationID: f.store.SystemOrganizationID(), DisplayName: "Console", System: true}, f.service.configuration.OIDCURLPolicy())
	if err != nil {
		t.Fatal(err)
	}
	f.consoleID = app.ClientID
	h, err := console.New(t.Context(), f.store, f.service.configuration, console.Settings{Origin: origin, ClientID: f.consoleID}, f.secret, dingTalk, feishu, GrantScopeEvaluator(f.service.configuration))
	if err != nil {
		t.Fatal(err)
	}
	server.Config.Handler = h
	server.Start()
	t.Cleanup(server.Close)
	return server
}

func consoleLogin(t *testing.T, f *fixture, server *httptest.Server, member string) reply {
	t.Helper()
	return consoleLoginTo(t, f, server, member, "/")
}

func consoleLoginTo(t *testing.T, f *fixture, server *httptest.Server, member, returnTo string) reply {
	t.Helper()
	r := f.call(f.browser, "GET", server.URL+"/auth/login?"+url.Values{"returnTo": {returnTo}}.Encode(), nil, nil)
	f.status(r, 303)
	r = f.call(f.browser, "GET", r.header.Get("Location"), nil, nil)
	f.status(r, 302)
	return finishConsoleLogin(t, f, r, member)
}

func finishConsoleLogin(t *testing.T, f *fixture, r reply, member string) reply {
	t.Helper()
	r = f.call(f.browser, "GET", r.header.Get("Location"), nil, nil)
	f.status(r, 200)
	var organizationID string
	if err := f.store.Database().QueryRow(t.Context(), "SELECT resource_id(organization_id,'org') FROM members WHERE id=resource_uuid($1,'mbr')", member).Scan(&organizationID); err != nil {
		t.Fatal(err)
	}
	r = f.selectOrganization(r, organizationID)
	// Reused SSO skips the phone form and enables identity selection immediately.
	if strings.Contains(r.body, `id="phone"`) {
		r = f.verifyPhone(r)
	}
	r = f.submit(r.body, "continue", url.Values{"member": {member}, "consent": {"yes"}})
	f.status(r, 303)
	r = f.call(f.browser, "GET", r.header.Get("Location"), nil, nil)
	f.status(r, 302)
	callback := r.header.Get("Location")
	wrong := f.call(browserClient(), "GET", callback, nil, nil)
	f.status(wrong, 400)
	r = f.call(f.browser, "GET", callback, nil, nil)
	f.status(r, 303)
	replay := f.call(f.browser, "GET", callback, nil, nil)
	f.status(replay, 400)
	return r
}

func TestConsoleLoginWindow(t *testing.T) {
	f := newFixture(t)
	if err := f.store.SetAdministrator(t.Context(), identity.OperatorPrincipal(), f.member.OrganizationID, f.member.ID, true); err != nil {
		t.Fatal(err)
	}
	server := consoleFixture(t, f)
	// PostgreSQL uses its own clock. Age the pending login by the same
	// interval as the provider without aging the code or session issued later.
	advance := func(elapsed time.Duration) {
		t.Helper()
		if tag, err := f.store.Database().Exec(t.Context(), "UPDATE console_logins SET expires_at=expires_at-$1::interval", elapsed); err != nil || tag.RowsAffected() != 1 {
			t.Fatal("expected one pending login", err)
		}
	}
	const delay = 6 * time.Minute
	var offset atomic.Int64
	offset.Store(-int64(delay))
	f.service.now = func() time.Time { return time.Now().Add(time.Duration(offset.Load())) }
	start := f.call(f.browser, "GET", server.URL+"/auth/login?returnTo=/members", nil, nil)
	f.status(start, 303)
	prompt := f.call(f.browser, "GET", start.header.Get("Location"), nil, nil)
	f.status(prompt, 302)
	offset.Store(0)
	advance(delay)
	result := finishConsoleLogin(t, f, prompt, f.member.ID)
	if result.header.Get("Location") != "/members" {
		t.Fatal("lost original destination after six minutes")
	}
	consoleJSON(t, f, server, "GET", "/api/session", "", "", 200)
	cookie, err := http.ParseSetCookie(start.header.Get("Set-Cookie"))
	if err != nil || cookie.MaxAge != 12*60 {
		t.Fatal("expected a twelve-minute login cookie", err)
	}

	for _, elapsed := range []time.Duration{10 * time.Minute, 12 * time.Minute} {
		f.browser = browserClient()
		start := f.call(f.browser, "GET", server.URL+"/auth/login", nil, nil)
		f.status(start, 303)
		auth, err := url.Parse(start.header.Get("Location"))
		if err != nil {
			t.Fatal(err)
		}
		advance(elapsed)
		// Send the cookie even at expiry to exercise the server-side deadline.
		callback := server.URL + "/auth/callback?error=access_denied&state=" + auth.Query().Get("state")
		r := f.call(f.browser, "GET", callback, nil, nil)
		if elapsed == 10*time.Minute {
			f.status(r, 303)
		} else {
			f.status(r, 400)
		}
		consoleJSON(t, f, server, "GET", "/api/session", "", "", 401)
	}
}

func TestConsoleCallbackRecovery(t *testing.T) {
	f := newFixture(t)
	if err := f.store.SetAdministrator(t.Context(), identity.OperatorPrincipal(), f.member.OrganizationID, f.member.ID, true); err != nil {
		t.Fatal(err)
	}
	server := consoleFixture(t, f)
	const target = "/members?q=Alice%26Bob&status=enabled"
	start := func() (string, string) {
		t.Helper()
		r := f.call(f.browser, "GET", server.URL+"/auth/login?returnTo="+url.QueryEscape(target), nil, nil)
		f.status(r, 303)
		auth, err := url.Parse(r.header.Get("Location"))
		if err != nil {
			t.Fatal(err)
		}
		state := auth.Query().Get("state")
		return state, server.URL + "/auth/callback?state=" + state + "&code=private-code&returnTo=/events"
	}
	state, callback := start()
	check := func(r reply, status int, message, destination string) string {
		t.Helper()
		f.status(r, status)
		retry := "/auth/login?returnTo=" + url.QueryEscape(destination)
		if !strings.HasPrefix(r.header.Get("Content-Type"), "text/html") || !strings.Contains(r.body, message) ||
			!strings.Contains(r.body, `href="`+retry+`"`) || !strings.Contains(r.body, "重新登录") ||
			strings.Contains(r.body, state) || strings.Contains(r.body, "private-code") ||
			r.header.Get("Cache-Control") != "no-store" || r.header.Get("Referrer-Policy") != "no-referrer" {
			t.Fatal("unsafe or missing recovery page", message)
		}
		consoleJSON(t, f, server, "GET", "/api/session", "", "", 401)
		return retry
	}
	check(f.call(browserClient(), "GET", callback, nil, nil), 400, "本次登录已失效", "/")
	check(f.call(f.browser, "GET", callback+"&state=duplicate", nil, nil), 400, "本次登录已失效", "/")
	check(f.call(f.browser, "GET", callback+"&extra=%ZZ", nil, nil), 400, "本次登录已失效", "/")
	if _, err := f.store.Database().Exec(t.Context(), "UPDATE console_logins SET expires_at=clock_timestamp()-interval '1 second'"); err != nil {
		t.Fatal(err)
	}
	retry := check(f.call(f.browser, "GET", callback, nil, nil), 400, "本次登录已超时", target)
	check(f.call(f.browser, "GET", callback, nil, nil), 400, "本次登录已失效", "/")
	r := f.call(f.browser, "GET", server.URL+retry, nil, nil)
	f.status(r, 303)
	if strings.Contains(r.header.Get("Location"), state) {
		t.Fatal("retry reused the old state")
	}
	prompt := f.call(f.browser, "GET", r.header.Get("Location"), nil, nil)
	f.status(prompt, 302)
	if result := finishConsoleLogin(t, f, prompt, f.member.ID); result.header.Get("Location") != target {
		t.Fatal("retry lost the original destination")
	}
	consoleJSON(t, f, server, "GET", "/api/session", "", "", 200)

	f.browser = browserClient()
	state, callback = start()
	if _, err := f.store.Database().Exec(t.Context(), "UPDATE console_logins SET expires_at=clock_timestamp(),return_to='//example.invalid'"); err != nil {
		t.Fatal(err)
	}
	check(f.call(f.browser, "GET", callback, nil, nil), 400, "本次登录已超时", "/")

	state, callback = start()
	if _, err := f.store.Database().Exec(t.Context(), "ALTER TABLE console_logins RENAME TO unavailable_console_logins"); err != nil {
		t.Fatal(err)
	}
	check(f.call(f.browser, "GET", callback, nil, nil), 503, "登录服务暂时不可用", "/")
}

func TestConsoleLoginReturnsToRequestedPage(t *testing.T) {
	f := newFixture(t)
	if err := f.store.SetAdministrator(t.Context(), identity.OperatorPrincipal(), f.member.OrganizationID, f.member.ID, true); err != nil {
		t.Fatal(err)
	}
	server := consoleFixture(t, f)
	base := "/organizations/" + f.member.OrganizationID
	for _, target := range []string{
		base + "/members?q=%E5%A7%93%E5%90%8D+%26+Alice&status=active&administrator=yes&after=" + f.member.ID,
		base + "/members/" + f.member.ID,
		"/organizations/" + f.otherMember.OrganizationID + "/members/" + f.otherMember.ID,
	} {
		r := consoleLoginTo(t, f, server, f.member.ID, target)
		if r.header.Get("Location") != target {
			t.Fatalf("returned to %q, want %q", r.header.Get("Location"), target)
		}
		consoleJSON(t, f, server, "GET", "/api/session", "", "", 200)
	}
	consoleJSON(t, f, server, "GET", "/api/organizations/"+f.otherMember.OrganizationID+"/members/"+f.otherMember.ID, "", "", 403)
}

func TestConsoleLoginReturnTargetValidationAndFailure(t *testing.T) {
	f := newFixture(t)
	server := consoleFixture(t, f)
	for _, target := range []string{"", "https://example.invalid", "//example.invalid", `/\example.invalid`, "/%2f%2fexample.invalid", "/auth/login", "/api/members", "/unknown"} {
		r := f.call(f.browser, "GET", server.URL+"/auth/login?"+url.Values{"returnTo": {target}}.Encode(), nil, nil)
		f.status(r, 400)
		if r.header.Get("Location") != "" || len(r.header.Values("Set-Cookie")) != 0 {
			t.Fatal("invalid return target started a login", target)
		}
	}
	for _, query := range []string{"returnTo=%2Fmembers&returnTo=%2Fevents", "returnTo=%ZZ"} {
		f.status(f.call(f.browser, "GET", server.URL+"/auth/login?"+query, nil, nil), 400)
	}
	var logins int
	if err := f.store.Database().QueryRow(t.Context(), "SELECT count(*) FROM console_logins").Scan(&logins); err != nil || logins != 0 {
		t.Fatal("invalid target persisted login state", logins, err)
	}
	target := "/members?q=Alice%26Bob&after=mbr_cursor"
	r := f.call(f.browser, "GET", server.URL+"/auth/login?"+url.Values{"returnTo": {target}}.Encode(), nil, nil)
	f.status(r, 303)
	authorization, err := url.Parse(r.header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if age := authorization.Query().Get("max_age"); age != "14400" {
		t.Fatalf("authorization max_age = %q, want 14400", age)
	}
	callback := server.URL + "/auth/callback?" + url.Values{
		"state": {authorization.Query().Get("state")}, "error": {"access_denied"}, "returnTo": {"//example.invalid"},
	}.Encode()
	f.status(f.call(browserClient(), "GET", callback, nil, nil), 400)
	r = f.call(f.browser, "GET", callback, nil, nil)
	f.status(r, 303)
	destination, err := url.Parse(r.header.Get("Location"))
	if err != nil || destination.Path != "/members" || destination.Query().Get("q") != "Alice&Bob" || destination.Query().Get("after") != "mbr_cursor" || destination.Query().Get("error") != "login_failed" {
		t.Fatal("callback did not use its stored return target", r.header)
	}
	f.status(f.call(f.browser, "GET", callback, nil, nil), 400)
}

func consoleJSON(t *testing.T, f *fixture, server *httptest.Server, method, path, csrf, body string, want int) map[string]any {
	t.Helper()
	return consoleAction(t, f, server, method, path, csrf, body, "", want)
}

func consoleAction(t *testing.T, f *fixture, server *httptest.Server, method, path, csrf, body, confirmation string, want int, impact ...string) map[string]any {
	t.Helper()
	r, e := http.NewRequest(method, server.URL+path, strings.NewReader(body))
	if e != nil {
		t.Fatal(e)
	}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", server.URL)
	r.Header.Set("X-CSRF-Token", csrf)
	if len(impact) > 0 {
		r.Header.Set("MemberID-Confirm-Impact", impact[0])
	}
	if confirmation != "" {
		r.Header.Set("X-Console-Confirmation", confirmation)
	}
	response, e := f.browser.Do(r)
	if e != nil {
		t.Fatal(e)
	}
	defer response.Body.Close()
	data, _ := io.ReadAll(response.Body)
	if response.StatusCode != want {
		t.Fatalf("%s %s: %d want %d", method, path, response.StatusCode, want)
	}
	var value map[string]any
	if e = json.Unmarshal(data, &value); e != nil {
		t.Fatal(e)
	}
	return value
}

func TestConsoleOIDCOrganizationScopeAndRevocation(t *testing.T) {
	f := newFixture(t)
	if e := f.store.SetAdministrator(t.Context(), identity.OperatorPrincipal(), f.member.OrganizationID, f.member.ID, true); e != nil {
		t.Fatal(e)
	}
	server := consoleFixture(t, f)
	r := consoleLogin(t, f, server, f.member.ID)
	if r.header.Get("Location") != "/" {
		t.Fatal("console login failed", r.header)
	}
	v := consoleJSON(t, f, server, "GET", "/api/session", "", "", 200)
	csrf := v["csrf"].(string)
	if v["actor"].(map[string]any)["platform"] != false {
		t.Fatal("tenant acquired platform authority")
	}
	page := consoleJSON(t, f, server, "GET", "/api/organizations", "", "", 200)
	if len(page["items"].([]any)) != 1 {
		t.Fatal("cross organization directory")
	}
	consoleJSON(t, f, server, "GET", "/api/oidc-applications", "", "", 403)
	consoleJSON(t, f, server, "POST", "/api/oidc-applications", csrf, `{"displayName":"Tenant client","redirectUris":["https://example.invalid/callback"]}`, 403)
	base := "/api/organizations/" + f.member.OrganizationID
	consoleJSON(t, f, server, "PUT", "/api/organizations/"+f.otherMember.OrganizationID+"/login-slug", csrf, `{"expectedSlug":"","slug":"foreign"}`, 403)
	consoleJSON(t, f, server, "PUT", base+"/login-slug", csrf, `{"expectedSlug":"","slug":"local"}`, 200)
	consoleJSON(t, f, server, "PUT", base+"/login-slug", csrf, `{"expectedSlug":"local","slug":"renamed"}`, 403)
	consoleJSON(t, f, server, "POST", base+"/members/"+f.member.ID+"/password", csrf, `{"username":"example"}`, 403)
	consoleJSON(t, f, server, "POST", base+"/members/"+f.member.ID+"/password/reset", csrf, `{}`, 403)
	loginName := base + "/members/" + f.member.ID + "/login-name"
	consoleJSON(t, f, server, "PUT", loginName, csrf, `{"expectedUsername":"","username":"Example"}`, 200)
	consoleJSON(t, f, server, "PUT", loginName, csrf, `{"expectedUsername":"example","username":"another"}`, 200)
	consoleJSON(t, f, server, "PUT", "/api/organizations/"+f.otherMember.OrganizationID+"/members/"+f.otherMember.ID+"/login-name", csrf, `{"expectedUsername":"","username":"another"}`, 403)
	detail := consoleJSON(t, f, server, "GET", base+"/members/"+f.member.ID, "", "", 200)
	if detail["loginUsername"] != "another" || detail["passwordUsername"] != nil {
		t.Fatal("username assignment issued a credential")
	}
	consoleJSON(t, f, server, "GET", "/api/organizations/"+f.otherMember.OrganizationID, "", "", 403)
	consoleJSON(t, f, server, "GET", "/api/organizations/"+f.store.SystemOrganizationID(), "", "", 403)
	consoleJSON(t, f, server, "GET", "/api/events?organizationId="+f.otherMember.OrganizationID, "", "", 403)
	consoleJSON(t, f, server, "GET", "/api/members", "", "", 403)
	consoleJSON(t, f, server, "POST", "/api/organizations", csrf, `{"displayName":"Forbidden"}`, 403)
	consoleJSON(t, f, server, "PATCH", base, "invalid", `{"displayName":"Rejected"}`, 403)
	consoleJSON(t, f, server, "PATCH", base, csrf, `{"status":"disabled"}`, 403)
	consoleJSON(t, f, server, "PATCH", base, csrf, `{"displayName":"Renamed"}`, 200)
	consoleJSON(t, f, server, "POST", base+"/members", csrf, `{"displayName":"New member","isAdmin":true}`, 400)
	created := consoleJSON(t, f, server, "POST", base+"/members", csrf, `{"displayName":"New member"}`, 200)
	consoleJSON(t, f, server, "PUT", base+"/members/"+created["id"].(string)+"/administrator", csrf, `{"enabled":true}`, 403)
	consoleJSON(t, f, server, "PUT", base+"/members/"+f.member.ID+"/administrator", csrf, `{"enabled":false}`, 403)
	// Organization administrators can delegate only to an eligible local Member.
	factor, err := f.store.EnsureFactor(t.Context(), "phone", "", "+8619900000002")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.store.BindFactor(t.Context(), identity.OperatorPrincipal(), f.member.OrganizationID, created["id"].(string), factor.ID); err != nil {
		t.Fatal(err)
	}
	consoleJSON(t, f, server, "PUT", base+"/members/"+created["id"].(string)+"/administrator", csrf, `{"enabled":true}`, 200)
	consoleJSON(t, f, server, "PUT", base+"/members/"+f.member.ID+"/administrator", csrf, `{"enabled":false}`, 403)
	consoleJSON(t, f, server, "PUT", base+"/members/"+created["id"].(string)+"/administrator", csrf, `{"enabled":false}`, 200)
	// External loss of eligibility invalidates an already authenticated console.
	if _, e := f.store.SetExternalDeparture(t.Context(), f.member.OrganizationID, f.member.ID, true); e != nil {
		t.Fatal(e)
	}
	consoleJSON(t, f, server, "GET", "/api/session", "", "", 401)
}

func TestConsoleMemberSearchAcrossPagesAndWithinOrganization(t *testing.T) {
	f := newFixture(t)
	if err := f.store.SetAdministrator(t.Context(), identity.OperatorPrincipal(), f.member.OrganizationID, f.member.ID, true); err != nil {
		t.Fatal(err)
	}
	server := consoleFixture(t, f)
	consoleLogin(t, f, server, f.member.ID)
	base := "/api/organizations/" + f.member.OrganizationID + "/members"

	// The administrator may sort on either page. Only edit non-administrators.
	for range 51 {
		if _, err := f.store.CreateMember(t.Context(), identity.OperatorPrincipal(), f.member.OrganizationID, "Other member"); err != nil {
			t.Fatal(err)
		}
	}
	directory := base + "?administrator=no"
	initial := consoleJSON(t, f, server, "GET", directory, "", "", 200)
	next, ok := initial["nextAfter"].(string)
	if !ok || next == "" || len(initial["items"].([]any)) != 50 {
		t.Fatalf("unexpected first page of non-administrators: %+v", initial)
	}
	firstID := initial["items"].([]any)[0].(map[string]any)["id"].(string)
	page := consoleJSON(t, f, server, "GET", directory+"&after="+url.QueryEscape(next), "", "", 200)
	members := page["items"].([]any)
	if len(members) != 1 {
		t.Fatalf("expected one member on the second page, got %d", len(members))
	}
	targetID := members[0].(map[string]any)["id"].(string)
	name := "Needle 100%"
	if _, err := f.store.UpdateMember(t.Context(), identity.OperatorPrincipal(), f.member.OrganizationID, targetID, identity.MemberChange{DisplayName: &name}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.SetExternalDeparture(t.Context(), f.member.OrganizationID, targetID, true); err != nil {
		t.Fatal(err)
	}
	assertMembers := func(query url.Values, want ...string) {
		t.Helper()
		response := consoleJSON(t, f, server, "GET", base+"?"+query.Encode(), "", "", 200)
		items := response["items"].([]any)
		if len(items) != len(want) {
			t.Fatalf("filter %v returned %d Members, want %d", query, len(items), len(want))
		}
		for i, id := range want {
			if item := items[i].(map[string]any); item["id"] != id {
				t.Fatalf("filter %v returned Member %v, want %s", query, item["id"], id)
			}
		}
	}
	assertMembers(url.Values{"q": {"  nEeDle 100% "}, "status": {"blocked"}, "administrator": {"no"}}, targetID)
	assertMembers(url.Values{"q": {targetID}}, targetID)
	assertMembers(url.Values{"q": {strings.ToUpper(targetID)}, "administrator": {"no"}}, targetID)
	assertMembers(url.Values{"q": {strings.ToUpper(targetID[2:])}, "status": {"blocked"}}, targetID)
	assertMembers(url.Values{"q": {targetID}, "after": {targetID}})
	assertMembers(url.Values{"q": {targetID}, "status": {"blocked"}}, targetID)
	assertMembers(url.Values{"q": {"%"}}, targetID)
	assertMembers(url.Values{"q": {"needle"}, "status": {"active"}})
	assertMembers(url.Values{"status": {"active"}, "administrator": {"yes"}}, f.member.ID)
	assertMembers(url.Values{"q": {f.otherMember.ID}})
	// Matching a full ID must not suppress a separate display-name match.
	alias := "Reference " + targetID
	if _, err := f.store.UpdateMember(t.Context(), identity.OperatorPrincipal(), f.member.OrganizationID, firstID, identity.MemberChange{DisplayName: &alias}); err != nil {
		t.Fatal(err)
	}
	assertMembers(url.Values{"q": {strings.ToUpper(targetID)}}, firstID, targetID)
	assertMembers(url.Values{"q": {targetID}, "after": {firstID}}, targetID)
	consoleJSON(t, f, server, "GET", base+"?after=org_"+f.member.OrganizationID, "", "", 400)
	consoleJSON(t, f, server, "GET", base+"?status=disabled", "", "", 400)
	consoleJSON(t, f, server, "GET", "/api/organizations/"+f.otherMember.OrganizationID+"/members?q=example", "", "", 403)
}

func TestConsoleAllOrganizationMembers(t *testing.T) {
	f := newFixture(t)
	operator, err := f.store.CreateMember(t.Context(), identity.OperatorPrincipal(), f.store.SystemOrganizationID(), "Platform operator")
	if err != nil {
		t.Fatal(err)
	}
	factor, err := f.store.EnsureFactor(t.Context(), "phone", "", "+8619900000001")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.BindFactor(t.Context(), identity.OperatorPrincipal(), operator.OrganizationID, operator.ID, factor.ID); err != nil {
		t.Fatal(err)
	}
	for _, member := range []identity.Member{operator, f.member} {
		if err := f.store.SetAdministrator(t.Context(), identity.OperatorPrincipal(), member.OrganizationID, member.ID, true); err != nil {
			t.Fatal(err)
		}
	}
	server := consoleFixture(t, f)
	consoleJSON(t, f, server, "GET", "/api/members", "", "", 401)
	consoleLogin(t, f, server, operator.ID)

	for range 50 {
		if _, err := f.store.CreateMember(t.Context(), identity.OperatorPrincipal(), f.otherMember.OrganizationID, "Directory fixture"); err != nil {
			t.Fatal(err)
		}
	}

	seen := make(map[string]bool)
	path := "/api/members"
	for _, count := range []int{50, 3} {
		page := consoleJSON(t, f, server, "GET", path, "", "", 200)
		items := page["items"].([]any)
		if len(items) != count {
			t.Fatalf("got %d members on page, want %d", len(items), count)
		}
		for _, value := range items {
			id := value.(map[string]any)["id"].(string)
			if seen[id] {
				t.Fatalf("duplicate member across pages: %s", id)
			}
			seen[id] = true
		}
		if count == 50 {
			cursor, ok := page["nextAfter"].(string)
			if !ok || cursor == "" {
				t.Fatal("missing first page cursor")
			}
			path = "/api/members?after=" + url.QueryEscape(cursor)
		} else if page["nextAfter"] != nil {
			t.Fatal("last page has a next cursor")
		}
	}
	for _, member := range []identity.Member{operator, f.member, f.otherMember} {
		if !seen[member.ID] {
			t.Fatalf("missing member %s", member.ID)
		}
	}

	matches := consoleJSON(t, f, server, "GET", "/api/members?q=example+member", "", "", 200)["items"].([]any)
	if len(matches) != 2 {
		t.Fatalf("expected two same-name members, got %d", len(matches))
	}
	for _, value := range matches {
		entry := value.(map[string]any)
		switch entry["id"] {
		case f.member.ID:
			if entry["organizationId"] != f.member.OrganizationID || entry["organizationName"] != "Example Team" || entry["administrator"] != true {
				t.Fatalf("unexpected first organization entry: %+v", entry)
			}
		case f.otherMember.ID:
			if entry["organizationId"] != f.otherMember.OrganizationID || entry["organizationName"] != "Second Team" || entry["administrator"] != false {
				t.Fatalf("unexpected second organization entry: %+v", entry)
			}
		default:
			t.Fatalf("unexpected member: %+v", entry)
		}
	}
	filtered := consoleJSON(t, f, server, "GET", "/api/members?q=example+member&administrator=yes", "", "", 200)["items"].([]any)
	if len(filtered) != 1 || filtered[0].(map[string]any)["id"] != f.member.ID {
		t.Fatalf("unexpected filtered members: %+v", filtered)
	}
}

func consolePlatformFixture(t *testing.T) (*fixture, identity.Member) {
	t.Helper()
	f := newFixture(t)
	m, e := f.store.CreateMember(t.Context(), identity.OperatorPrincipal(), f.store.SystemOrganizationID(), "Platform operator")
	if e != nil {
		t.Fatal(e)
	}
	factor, e := f.store.EnsureFactor(t.Context(), "phone", "", "+8619900000001")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = f.store.BindFactor(t.Context(), identity.OperatorPrincipal(), m.OrganizationID, m.ID, factor.ID); e != nil {
		t.Fatal(e)
	}
	if e = f.store.SetAdministrator(t.Context(), identity.OperatorPrincipal(), m.OrganizationID, m.ID, true); e != nil {
		t.Fatal(e)
	}
	return f, m
}

func TestConsolePlatformLoginAndPersonalAudit(t *testing.T) {
	f, m := consolePlatformFixture(t)
	server := consoleFixture(t, f)
	r := consoleLogin(t, f, server, m.ID)
	if r.header.Get("Location") != "/" {
		t.Fatal(r.header)
	}
	v := consoleJSON(t, f, server, "GET", "/api/session", "", "", 200)
	csrf := v["csrf"].(string)
	if v["actor"].(map[string]any)["platform"] != true {
		t.Fatal("platform scope missing")
	}
	consoleJSON(t, f, server, "PATCH", "/api/organizations/"+f.store.SystemOrganizationID(), csrf, `{"status":"disabled"}`, 403)
	created := consoleJSON(t, f, server, "POST", "/api/organizations", csrf, `{"displayName":"Created by operator"}`, 200)
	target := created["id"].(string)
	eventsPath := "/api/events?organizationId=" + target
	events := consoleJSON(t, f, server, "GET", eventsPath, "", "", 200)
	if events["items"].([]any)[0].(map[string]any)["actor"] != m.ID {
		t.Fatal("initiating identity was lost")
	}
	path := "/api/organizations/" + target + "/login-slug"
	consoleJSON(t, f, server, "PUT", path, csrf, `{"slug":"north"}`, 400)
	first := consoleJSON(t, f, server, "PUT", path, csrf, `{"expectedSlug":"","slug":"North"}`, 200)
	if first["slug"] != "north" {
		t.Fatal("first assignment was not canonicalized", first)
	}
	consoleJSON(t, f, server, "PUT", path, csrf, `{"expectedSlug":"","slug":"other"}`, 409)
	consoleJSON(t, f, server, "PUT", "/api/organizations/"+m.OrganizationID+"/login-slug", csrf, `{"expectedSlug":"system","slug":"other"}`, 403)
	alias := f.call(f.browser, "GET", "/login/NORTH", nil, nil)
	f.status(alias, http.StatusSeeOther)
	if alias.header.Get("Location") != "/login/"+target {
		t.Fatal("login alias did not preserve the organization ID")
	}
	events = consoleJSON(t, f, server, "GET", eventsPath, "", "", 200)
	event := events["items"].([]any)[0].(map[string]any)
	if event["action"] != "organization.slug.create" || event["actor"] != m.ID || event["organizationId"] != target ||
		event["changes"].(map[string]any)["slug"] != "north" {
		t.Fatal("incorrect first assignment audit", event)
	}
	consoleJSON(t, f, server, "POST", "/api/logout", csrf, `{}`, 200)
	consoleJSON(t, f, server, "GET", "/api/session", "", "", 401)
}

func TestConsoleRejectsOrdinaryMember(t *testing.T) {
	f := newFixture(t)
	server := consoleFixture(t, f)
	r := consoleLogin(t, f, server, f.member.ID)
	if r.header.Get("Location") != "/?error=not_administrator" {
		t.Fatal(r.header)
	}
	consoleJSON(t, f, server, "PUT", "/api/organizations/"+f.member.OrganizationID+"/login-slug", "", `{"expectedSlug":"","slug":"denied"}`, 401)
	consoleJSON(t, f, server, "POST", "/api/organizations/"+f.member.OrganizationID+"/groups", "", `{"displayName":"Denied"}`, 401)
	consoleJSON(t, f, server, "GET", "/api/session", "", "", 401)
}

func TestConsoleSessionDeadlines(t *testing.T) {
	f, server := consoleSwitchFixture(t)
	db := f.store.Database()
	ctx := t.Context()
	checkDeadlines := func(stage, memberID string) {
		t.Helper()
		var idle, absolute bool
		err := db.QueryRow(ctx, `SELECT
 c.expires_at BETWEEN now() + interval '3 hours 59 minutes' AND now() + interval '4 hours',
 c.absolute_expires_at = date_trunc('second', (g.data->>'authTime')::timestamptz) + interval '24 hours'
 FROM console_sessions c JOIN oidc_grants g ON g.id=c.grant_id WHERE c.member_id=resource_uuid($1,'mbr')`, memberID).Scan(&idle, &absolute)
		if err != nil || !idle || !absolute {
			t.Fatalf("%s: four-hour idle deadline = %t, original 24-hour deadline = %t, error = %v", stage, idle, absolute, err)
		}
	}
	checkDeadlines("sign-in", f.member.ID)
	var before time.Time
	if err := db.QueryRow(ctx, "UPDATE console_sessions SET expires_at=now()+interval '10 minutes' RETURNING expires_at").Scan(&before); err != nil {
		t.Fatal(err)
	}
	view := consoleJSON(t, f, server, "GET", "/api/session", "", "", 200)
	csrf := view["csrf"].(string)
	consoleJSON(t, f, server, "GET", "/api/organizations", "", "", 200)
	consoleJSON(t, f, server, "POST", "/api/session/activity", "wrong", "", 403)
	f.status(f.call(f.browser, "POST", server.URL+"/api/session/activity", nil, map[string]string{
		"Origin": "https://other.example", "X-CSRF-Token": csrf,
	}), 403)
	var after time.Time
	if err := db.QueryRow(ctx, "SELECT expires_at FROM console_sessions").Scan(&after); err != nil || !before.Equal(after) {
		t.Fatal("observation or denied activity moved the idle deadline", err)
	}
	deadline := func(view map[string]any, name string) time.Time {
		t.Helper()
		value, err := time.Parse(time.RFC3339Nano, view[name].(string))
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	if !deadline(view, "expiresAt").Equal(before) || !deadline(view, "serverTime").Before(before) {
		t.Fatal("session view did not report the stored deadline against server time")
	}
	renewed := consoleJSON(t, f, server, "POST", "/api/session/activity", csrf, "", 200)
	if renewed["csrf"] != csrf || renewed["absoluteExpiresAt"] != view["absoluteExpiresAt"] ||
		deadline(renewed, "expiresAt").Sub(deadline(renewed, "serverTime")) != 4*time.Hour {
		t.Fatal("activity did not renew just the idle deadline")
	}
	checkDeadlines("renewal", f.member.ID)

	callback := authorizeConsoleSwitch(t, f, startConsoleSwitch(t, f, server, f.otherMember.ID))
	f.status(f.call(f.browser, "GET", callback, nil, nil), 303)
	checkDeadlines("identity switch", f.otherMember.ID)

	if _, err := db.Exec(ctx, "UPDATE console_sessions SET absolute_expires_at=now()+interval '1 hour', expires_at=now()+interval '10 minutes'"); err != nil {
		t.Fatal(err)
	}
	consoleJSON(t, f, server, "POST", "/api/session/activity", csrf, "", 403)
	consoleJSON(t, f, server, "GET", "/api/organizations", csrf, "", 403)
	view = consoleJSON(t, f, server, "GET", "/api/session", "", "", 200)
	renewed = consoleJSON(t, f, server, "POST", "/api/session/activity", view["csrf"].(string), "", 200)
	if renewed["expiresAt"] != renewed["absoluteExpiresAt"] || renewed["absoluteExpiresAt"] != view["absoluteExpiresAt"] {
		t.Fatal("wrong deadline at the absolute cap")
	}
	var capped bool
	if err := db.QueryRow(ctx, "SELECT expires_at=absolute_expires_at FROM console_sessions").Scan(&capped); err != nil || !capped {
		t.Fatal("renewal did not stop at the stored absolute deadline", err)
	}
	callback = authorizeConsoleSwitch(t, f, startConsoleSwitch(t, f, server, f.member.ID))
	f.status(f.call(f.browser, "GET", callback, nil, nil), 303)
	switched := consoleJSON(t, f, server, "GET", "/api/session", "", "", 200)
	if switched["absoluteExpiresAt"] != renewed["absoluteExpiresAt"] || switched["csrf"] == renewed["csrf"] {
		t.Fatal("switch did not rotate the session while preserving its shorter stored cap")
	}
}

func TestConsoleInvalidatesExistingSession(t *testing.T) {
	for _, change := range []string{"administrator", "member", "organization", "binding", "factor", "grant", "grant expiry", "sso", "sso expiry", "sso factor", "console idle", "console absolute"} {
		t.Run(change, func(t *testing.T) {
			f := newFixture(t)
			if err := f.store.SetAdministrator(t.Context(), identity.OperatorPrincipal(), f.member.OrganizationID, f.member.ID, true); err != nil {
				t.Fatal(err)
			}
			server := consoleFixture(t, f)
			if r := consoleLogin(t, f, server, f.member.ID); r.header.Get("Location") != "/" {
				t.Fatal(r.header)
			}
			csrf := consoleJSON(t, f, server, "GET", "/api/session", "", "", 200)["csrf"].(string)
			// Simulate an authoritative concurrent change outside this browser.
			queries := map[string]string{
				"administrator":    "DELETE FROM administrators",
				"member":           "UPDATE members SET manual_block=true",
				"organization":     "UPDATE organizations SET status='disabled' WHERE id<>system_organization_id()",
				"binding":          "UPDATE member_auth_factor_bindings SET status='revoked',revoked_at=clock_timestamp()",
				"factor":           "UPDATE authentication_factors SET status='disabled'",
				"grant":            "UPDATE oidc_grants SET revoked_at=clock_timestamp()",
				"grant expiry":     "UPDATE oidc_grants SET expires_at=clock_timestamp()-interval '1 second'",
				"sso":              "UPDATE authentication_sessions SET revoked_at=clock_timestamp()",
				"sso factor":       "UPDATE authentication_sessions SET verification=verification-'factor'",
				"sso expiry":       "UPDATE authentication_sessions SET expires_at=clock_timestamp()-interval '1 second'",
				"console idle":     "UPDATE console_sessions SET expires_at=clock_timestamp()-interval '1 second'",
				"console absolute": "UPDATE console_sessions SET absolute_expires_at=clock_timestamp()-interval '1 second'",
			}
			if _, err := f.store.Database().Exec(t.Context(), queries[change]); err != nil {
				t.Fatal(err)
			}
			base := "/api/organizations/" + f.member.OrganizationID
			for _, path := range []string{"/api/session", "/api/organizations", base, base + "/members", base + "/members/" + f.member.ID, base + "/providers", "/api/members", "/api/events"} {
				value := consoleJSON(t, f, server, "GET", path, "", "", 401)
				if value["error"] != "sign_in_required" || len(value) != 1 {
					t.Fatal("invalid session returned data or lost the login response", value)
				}
			}
			consoleJSON(t, f, server, "POST", "/api/session/activity", csrf, "", 401)
			consoleJSON(t, f, server, "PATCH", base, csrf, `{"displayName":"Must not change"}`, 401)
			consoleJSON(t, f, server, "POST", base+"/members", csrf, `{"displayName":"Must not exist"}`, 401)
			consoleJSON(t, f, server, "PUT", base+"/members/"+f.member.ID+"/administrator", csrf, `{"enabled":false}`, 401)
			consoleJSON(t, f, server, "POST", base+"/providers/feishu", csrf, `{"displayName":"Must not exist","tenantId":"example-tenant","clientId":"cli_example","clientSecret":"synthetic-provider-secret","enabled":true}`, 401)
			if change == "console idle" || change == "console absolute" {
				consoleJSON(t, f, server, "POST", "/api/logout", csrf, `{}`, 401)
			} else {
				origin, err := url.Parse(server.URL)
				if err != nil {
					t.Fatal(err)
				}
				stale := browserClient()
				stale.Jar.SetCookies(origin, f.browser.Jar.Cookies(origin))
				headers := map[string]string{"Origin": "https://other.example", "X-CSRF-Token": csrf}
				f.status(f.call(f.browser, "POST", server.URL+"/api/logout", nil, headers), 403)
				consoleJSON(t, f, server, "POST", "/api/logout", "", `{}`, 403)
				if v := consoleJSON(t, f, server, "POST", "/api/logout", csrf, `{}`, 200); v["signedOut"] != true {
					t.Fatal("logout did not confirm session deletion", v)
				}
				var remaining int
				if err := f.store.Database().QueryRow(t.Context(), "SELECT count(*) FROM console_sessions").Scan(&remaining); err != nil || remaining != 0 {
					t.Fatal("console session remained after logout", remaining, err)
				}
				headers["Origin"] = server.URL
				f.status(f.call(stale, "POST", server.URL+"/api/logout", nil, headers), 401)
			}
			organization, err := f.store.Organization(t.Context(), identity.ParseKey[identity.Organization](f.member.OrganizationID))
			if err != nil || organization.DisplayName != "Example Team" {
				t.Fatal("invalid session changed the organization", organization, err)
			}
			events, err := f.store.ManagementEvents(t.Context(), f.member.OrganizationID, "", 0)
			if err != nil || len(events) != 1 || events[0].Action != "administrator.update" {
				t.Fatal("invalid session produced a successful mutation", events, err)
			}
		})
	}
}

func TestConsoleSessionActivityAfterLockWait(t *testing.T) {
	f, server := consoleSwitchFixture(t)
	ctx, db := t.Context(), f.store.Database()
	csrf := consoleJSON(t, f, server, "GET", "/api/session", "", "", 200)["csrf"].(string)
	tx, err := db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, "SELECT 1 FROM console_sessions FOR UPDATE"); err != nil {
		t.Fatal(err)
	}
	// Another replica observes the active session, then queues behind the
	// exclusive lock. Move the deadline to the boundary before it resumes.
	done := make(chan reply, 1)
	go func() {
		done <- f.call(f.browser, "POST", server.URL+"/api/session/activity", nil, map[string]string{
			"Origin": server.URL, "X-CSRF-Token": csrf,
		})
	}()
	start := time.Now()
	for {
		var waiting bool
		if err := db.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock')").Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		if time.Since(start) > 5*time.Second {
			t.Fatal("activity did not wait for session lock")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, err := tx.Exec(ctx, "UPDATE console_sessions SET expires_at=clock_timestamp()"); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	f.status(<-done, 401)
	consoleJSON(t, f, server, "GET", "/api/session", "", "", 401)
}

func TestConsoleSessionLookupRecovery(t *testing.T) {
	f, server := consoleSwitchFixture(t)
	ctx, db := t.Context(), f.store.Database()
	view := consoleJSON(t, f, server, "GET", "/api/session", "", "", 200)
	if _, err := db.Exec(ctx, "ALTER TABLE console_sessions RENAME TO unavailable_sessions"); err != nil {
		t.Fatal(err)
	}
	outage := consoleJSON(t, f, server, "GET", "/api/session", "", "", 503)
	if len(outage) != 1 || outage["error"] != "session_unavailable" {
		t.Fatal("unconfirmed session leaked data or required login")
	}
	if _, err := db.Exec(ctx, "ALTER TABLE unavailable_sessions RENAME TO console_sessions"); err != nil {
		t.Fatal(err)
	}
	retry := consoleJSON(t, f, server, "GET", "/api/session", "", "", 200)
	if retry["csrf"] != view["csrf"] || retry["expiresAt"] != view["expiresAt"] {
		t.Fatal("retry replaced or renewed the session")
	}
}

type consoleRequestReader func([]byte) (int, error)

func (read consoleRequestReader) Read(p []byte) (int, error) { return read(p) }

func TestConsoleChecksAuthorityAfterSessionResolution(t *testing.T) {
	for name, change := range map[string]string{
		"role loss": "DELETE FROM administrators WHERE member_id=resource_uuid($1,'mbr')",
		"expiry":    "UPDATE console_sessions SET expires_at=clock_timestamp() WHERE member_id=resource_uuid($1,'mbr')",
		"logout":    "DELETE FROM console_sessions WHERE member_id=resource_uuid($1,'mbr')",
	} {
		t.Run(name, func(t *testing.T) {
			testConsoleDelayedMutation(t, change)
		})
	}
}

func testConsoleDelayedMutation(t *testing.T, change string) {
	f := newFixture(t)
	if err := f.store.SetAdministrator(t.Context(), identity.OperatorPrincipal(), f.member.OrganizationID, f.member.ID, true); err != nil {
		t.Fatal(err)
	}
	server := consoleFixture(t, f)
	consoleLogin(t, f, server, f.member.ID)
	csrf := consoleJSON(t, f, server, "GET", "/api/session", "", "", 200)["csrf"].(string)
	payload := strings.NewReader(`{"displayName":"Must not change"}`)
	revoked := false
	request := httptest.NewRequest("PATCH", server.URL+"/api/organizations/"+f.member.OrganizationID, consoleRequestReader(func(p []byte) (int, error) {
		if !revoked {
			// Body decoding follows cookie resolution and precedes the service
			// transaction. Simulate a concurrent authoritative revocation here.
			if _, err := f.store.Database().Exec(t.Context(), change, f.member.ID); err != nil {
				t.Fatal(err)
			}
			revoked = true
		}
		return payload.Read(p)
	}))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", server.URL)
	request.Header.Set("X-CSRF-Token", csrf)
	for _, cookie := range f.browser.Jar.Cookies(request.URL) {
		request.AddCookie(cookie)
	}
	response := httptest.NewRecorder()
	server.Config.Handler.ServeHTTP(response, request)
	if !revoked || response.Code != 401 || !strings.Contains(response.Body.String(), "sign_in_required") {
		t.Fatal("operation reused earlier authority", revoked, response.Code, response.Body.String())
	}
	organization, err := f.store.Organization(t.Context(), identity.ParseKey[identity.Organization](f.member.OrganizationID))
	if err != nil || organization.DisplayName != "Example Team" {
		t.Fatal(organization, err)
	}
	events, err := f.store.ManagementEvents(t.Context(), f.member.OrganizationID, "", 0)
	if err != nil || len(events) != 1 {
		t.Fatal("denied mutation created an audit event", events, err)
	}
}
