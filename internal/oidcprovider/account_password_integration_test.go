//go:build integration

package oidcprovider

import (
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/zhizhun-tech/memberid/internal/identity"
)

func (f *fixture) postPassword(member, csrf, current, next, origin string) reply {
	return f.call(f.browser, "POST", "/account/password", url.Values{
		"memberId": {member}, "csrf": {csrf}, "currentPassword": {current}, "newPassword": {next},
	}, map[string]string{"Origin": origin})
}

func TestChangeAccountPasswordKeepsAccess(t *testing.T) {
	f, _ := newServiceFixture(t, true, identity.Initialize, true)
	ctx, m := t.Context(), f.member
	old, err := f.store.SetMemberPassword(ctx, identity.OperatorPrincipal(), m.OrganizationID, m.ID, "casey")
	if err != nil {
		t.Fatal(err)
	}
	login, verifier := f.loginPage(exampleClientID, "openid offline_access")
	verified := f.submit(login.body, "password", url.Values{"username": {"casey"}, "password": {old}})
	passwordTokens := jsonObject(t, f.exchange(exampleClientID, f.complete(verified, m.ID), verifier))
	otherDevice := f.browser
	f.browser = browserClient()
	phoneTokens := f.refreshTokens()
	path := "/account/password?memberId=" + m.ID
	get := func(path string) reply { return f.call(f.browser, "GET", path, nil, nil) }
	form := get(path)
	f.status(form, 200)
	for _, want := range []string{`autocomplete="current-password"`, `autocomplete="new-password"`, `autocomplete="username"`, "casey@" + m.OrganizationID} {
		if !strings.Contains(form.body, want) {
			t.Fatal("missing password manager field", want)
		}
	}
	if strings.Count(form.body, `type="password"`) != 2 {
		t.Fatal("expected only current and new passwords")
	}
	csrf := hidden(t, form.body, "csrf")
	next := " " + strings.Repeat("🦊", 13) + " "
	f.status(f.postPassword(m.ID, "wrong", old, next, f.server.URL), 403)
	f.status(f.postPassword(m.ID, csrf, old, next, "https://example.invalid"), 403)
	f.status(f.postPassword(f.otherMember.ID, csrf, old, next, f.server.URL), 403)
	f.status(get("/account/password?memberId="+f.otherMember.ID), 403)
	for _, invalid := range []string{old, strings.Repeat("🦊", 14), strings.Repeat("界", 129)} {
		res := f.postPassword(m.ID, csrf, old, invalid, f.server.URL)
		f.status(res, 400)
		if strings.Contains(res.body, old) || strings.Contains(res.body, invalid) {
			t.Fatal("reflected a password")
		}
	}
	future := time.Now().Add(accountLifetime + time.Second)
	f.service.now = func() time.Time { return future }
	home := get("/account?memberId=" + m.ID)
	if !strings.Contains(home.body, path) || strings.Contains(home.body, "casey") {
		t.Fatal("older session must offer password change without method details")
	}
	form = get(path)
	f.status(form, 200)
	if strings.Contains(form.body, "casey") {
		t.Fatal("disclosed username in an older session")
	}
	csrf = hidden(t, form.body, "csrf")
	wrong := f.postPassword(m.ID, csrf, "incorrect", next, f.server.URL)
	f.status(wrong, 400)
	if !strings.Contains(wrong.body, "current password is incorrect") || strings.Contains(wrong.body, next) {
		t.Fatal("wrong current password response")
	}
	res := f.postPassword(m.ID, csrf, old, next, f.server.URL)
	f.status(res, 200)
	if !strings.Contains(res.body, signInsPath+"?memberId="+m.ID) || strings.Contains(res.body, old) || strings.Contains(res.body, next) {
		t.Fatal("unsafe or incomplete receipt")
	}
	f.status(f.signIns(), 401)
	f.service.now = time.Now
	f.status(f.signIns(), 200)
	f.browser = otherDevice
	f.status(f.signIns(), 200)
	for _, tokens := range []map[string]any{phoneTokens, passwordTokens} {
		f.status(f.userinfo(tokens["access_token"].(string)), 200)
		f.status(f.refresh(exampleClientID, tokens["refresh_token"].(string), ""), 200)
	}
	var events int
	err = f.store.Database().QueryRow(ctx, `SELECT count(*) FROM management_events
 WHERE actor=$1 AND member_id=$1 AND organization_id=$2 AND action='password.change'
 AND changes='{}' AND previous='{}'`, m.ID, m.OrganizationID).Scan(&events)
	if err != nil || events != 1 {
		t.Fatal("expected one attributed change with empty audit data", events, err)
	}
	f.browser = browserClient()
	loginPath := "/login/" + m.OrganizationID
	rejected := f.submitDirect(f.openDirectLogin(loginPath), loginPath, "password", url.Values{"username": {"casey"}, "password": {old}})
	f.status(rejected, 200)
	if !strings.Contains(rejected.body, "password is incorrect") {
		t.Fatal("old password still valid")
	}
	f.status(f.submitDirect(rejected, loginPath, "password", url.Values{"username": {"casey"}, "password": {next}}), 303)
}

func TestAccountPasswordRequiresExistingCredentialAndSerializesChanges(t *testing.T) {
	f := newConfiguredFixture(t, true)
	m := f.member
	f.refreshTokens()
	path := "/account/password?memberId=" + m.ID
	get := func(path string) reply { return f.call(f.browser, "GET", path, nil, nil) }
	f.status(get(path), 403)
	if strings.Contains(get("/account?memberId="+m.ID).body, path) {
		t.Fatal("offered first password issuance")
	}
	old, err := f.store.SetMemberPassword(t.Context(), identity.OperatorPrincipal(), m.OrganizationID, m.ID, "casey")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(get("/account?memberId="+m.ID).body, path) {
		t.Fatal("missing change link")
	}
	csrf := hidden(t, get(path).body, "csrf")
	results := make(chan int, 2)
	for _, next := range []string{strings.Repeat("界", 128), strings.Repeat("a", 15)} {
		go func() { results <- f.postPassword(m.ID, csrf, old, next, f.server.URL).status }()
	}
	a, b := <-results, <-results
	if a != 200 {
		a, b = b, a
	}
	if a != 200 || b != 409 && b != 400 {
		t.Fatal("concurrent change outcomes", a, b)
	}
	f.status(f.postPassword(m.ID, csrf, old, "another new phrase", f.server.URL), 400)
	for range 7 {
		f.status(f.postPassword(m.ID, csrf, "wrong", "another new phrase", f.server.URL), 400)
	}
	f.status(f.postPassword(m.ID, csrf, "wrong", "another new phrase", f.server.URL), 429)
	f.browser = browserClient()
	loginPath := "/login/" + m.OrganizationID
	rejected := f.submitDirect(f.openDirectLogin(loginPath), loginPath, "password", url.Values{"username": {"casey"}, "password": {old}})
	if !strings.Contains(rejected.body, "Too many sign-in attempts") {
		t.Fatal("password change did not share the sign-in limit")
	}
}
