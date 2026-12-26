//go:build integration

package oidcprovider

import (
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/identity"
)

var identityDisclosures = []string{
	"openid (stable Member ID and organization ID)",
	"profile (display name and username)",
	"phone (verified number and verification status only when signing in by phone)",
	"email (managed address and verification status if available and allowed by your organization)",
}

func consentedCode(t *testing.T, r reply) string {
	t.Helper()
	u, err := url.Parse(r.header.Get("Location"))
	if err != nil || !strings.HasPrefix(r.header.Get("Location"), callback) || u.Query().Get("code") == "" {
		t.Fatalf("expected authorization code, status %d, error %s", r.status, u.Query().Get("error"))
	}
	return u.Query().Get("code")
}

func (f *fixture) rememberedCode(response reply) string {
	f.t.Helper()
	f.status(response, 303)
	callback := f.call(f.browser, "GET", response.header.Get("Location"), nil, nil)
	f.status(callback, 302)
	return consentedCode(f.t, callback)
}

func (f *fixture) withdrawPersonal(scope string) string {
	f.t.Helper()
	page := f.permissions()
	f.status(page, 200)
	match := regexp.MustCompile(`name="consentId" value="([^"]+)">Withdraw my approval for ` + regexp.QuoteMeta(scope) + `</button>`).FindStringSubmatch(page.body)
	if len(match) != 2 {
		f.t.Fatal("no personal approval for", scope)
	}
	form := url.Values{"memberId": {f.member.ID}, "csrf": {hidden(f.t, page.body, "csrf")}, "consentId": {match[1]}}
	post := func(origin string) reply {
		return f.call(f.browser, "POST", signInsPath, form, map[string]string{"Origin": origin})
	}
	f.status(post("https://unrelated.example.test"), 403)
	for range 2 {
		result := post(f.server.URL)
		f.status(result, 200)
		if !strings.Contains(result.body, "Personal approval withdrawn") {
			f.t.Fatal("missing confirmation")
		}
	}
	return match[1]
}

func (f *fixture) permissions() reply {
	f.t.Helper()
	return f.call(f.browser, "GET", permissionsPath+"?memberId="+f.member.ID, nil, nil)
}

func TestRememberedPersonalConsent(t *testing.T) {
	f := newConfiguredFixture(t, true)
	page, proof := f.loginPage(exampleClientID, "openid profile")
	page = f.verifyPhone(page)
	if !strings.Contains(page.body, "while you are away") || !strings.Contains(page.body, "profile (display name and username)") || strings.Contains(page.body, "phone (verified") {
		t.Fatal("incorrect initial disclosure")
	}
	first := f.exchange(exampleClientID, f.complete(page, f.member.ID), proof)
	f.status(first, 200)
	if jsonObject(t, first)["refresh_token"] != nil {
		t.Fatal("online request acquired a refresh token")
	}
	silent := func(scope string) (reply, string) {
		result, verifier := f.authorization(exampleClientID, scope, url.Values{"prompt": {"none"}})
		for i := 0; i < 5 && !strings.HasPrefix(result.header.Get("Location"), callback) && (result.status == 302 || result.status == 303); i++ {
			result = f.call(f.browser, "GET", result.header.Get("Location"), nil, nil)
		}
		return result, verifier
	}
	const expanded = "openid profile phone email"
	for _, scope := range []string{"phone", "email"} {
		denied, _ := silent("openid profile " + scope)
		requireAuthorizationError(t, denied, "consent_required")
	}
	page, proof = f.loginPage(exampleClientID, expanded)
	for _, detail := range identityDisclosures {
		if !strings.Contains(page.body, detail) {
			t.Fatal("missing disclosure", detail)
		}
	}
	refused := f.submit(page.body, "continue", url.Values{"member": {f.member.ID}})
	f.status(refused, 200)
	denied, _ := silent(expanded)
	requireAuthorizationError(t, denied, "consent_required")

	name := "Updated display name"
	if _, err := f.store.UpdateMember(t.Context(), identity.OperatorPrincipal(), f.member.OrganizationID, f.member.ID, identity.MemberChange{DisplayName: &name}); err != nil {
		t.Fatal(err)
	}
	check := func(tokens reply, phone bool) {
		t.Helper()
		f.status(tokens, 200)
		data := jsonObject(t, tokens)
		info := f.userinfo(data["access_token"].(string))
		f.status(info, 200)
		claims := jsonObject(t, info)
		id := f.signedClaims(data["id_token"].(string))
		if claims["name"] != name || claims["sub"] != f.member.ID || id["sub"] != f.member.ID || id["org_id"] != f.member.OrganizationID {
			t.Fatal("profile change affected the wrong claims")
		}
		for _, set := range []map[string]any{id, claims} {
			for _, key := range []string{"preferred_username", "email", "email_verified", "picture", "birthdate"} {
				if _, ok := set[key]; ok {
					t.Fatal("undisclosed claim", key)
				}
			}
		}
		if phone {
			if claims["phone_number"] != "+8619900000001" || claims["phone_number_verified"] != true {
				t.Fatal("missing verified phone")
			}
		} else if claims["phone_number"] != nil || claims["phone_number_verified"] != nil {
			t.Fatal("phone shared before consent")
		}
	}
	check(first, false)
	repeat, p := silent("openid profile")
	check(f.exchange(exampleClientID, consentedCode(t, repeat), p), false)
	check(f.exchange(exampleClientID, f.complete(refused, f.member.ID), proof), true)
	repeat, p = silent(expanded)
	check(f.exchange(exampleClientID, consentedCode(t, repeat), p), true)
	f.withdrawPersonal("phone")
	denied, _ = silent(expanded)
	requireAuthorizationError(t, denied, "consent_required")
	denied, _ = silent("openid profile email")
	consentedCode(t, denied)
	narrow, proof := silent("openid offline_access")
	issued := f.exchange(exampleClientID, consentedCode(t, narrow), proof)
	f.status(issued, 200)
	token := jsonObject(t, issued)["refresh_token"].(string)
	pending, proof := silent("openid offline_access profile")
	code := consentedCode(t, pending)
	f.withdrawPersonal("profile")
	f.status(f.exchange(exampleClientID, code, proof), 400)
	denied, _ = silent("openid profile")
	requireAuthorizationError(t, denied, "consent_required")
	rotated := f.refresh(exampleClientID, token, "")
	f.status(rotated, 200)
	f.withdrawPersonal("openid")
	f.invalidRefresh(exampleClientID, jsonObject(t, rotated)["refresh_token"].(string))
}

func TestUserInfoPreferredUsername(t *testing.T) {
	f := newAccessFixture(t)
	m := f.member
	check := func(tokens map[string]any, member identity.Member, username string) {
		t.Helper()
		for _, key := range []string{"id_token", "access_token"} {
			claims := f.signedClaims(tokens[key].(string))
			if _, ok := claims["preferred_username"]; ok || claims["iss"] != f.server.URL || claims["sub"] != member.ID {
				t.Fatalf("unexpected identity claims in %s", key)
			}
		}
		response := f.userinfo(tokens["access_token"].(string))
		f.status(response, 200)
		info := jsonObject(t, response)
		if info["sub"] != member.ID || info["name"] != member.DisplayName {
			t.Fatal("profile changed the Member identity or display name")
		}
		if value, present := info["preferred_username"]; present != (username != "") || present && value != username {
			t.Fatalf("unexpected preferred_username for %s: %v (present %t)", member.ID, value, present)
		}
	}
	// Reuse the phone sign-in and profile approval from before assignment.
	silent := func(scope string) map[string]any {
		t.Helper()
		result, verifier := f.scopeLogin(m.OrganizationID, scope, "none")
		issued := f.exchange(exampleClientID, consentedCode(t, result), verifier)
		f.status(issued, 200)
		return jsonObject(t, issued)
	}
	first := silent("profile offline_access")
	check(first, m, "")
	path := "/api/v1/organizations/" + m.OrganizationID + "/members/" + m.ID + "/login-name"
	f.manage("PUT", path, `{"expectedUsername":"","username":"Casey"}`, 200)
	check(first, m, "casey")
	f.manage("PUT", path, `{"expectedUsername":"casey","username":"Alex"}`, 200)
	check(first, m, "alex")
	check(silent("profile"), m, "alex")
	rotated := f.refresh(exampleClientID, first["refresh_token"].(string), "")
	f.status(rotated, 200)
	check(jsonObject(t, rotated), m, "alex")
	narrow := f.userinfo(silent("phone")["access_token"].(string))
	f.status(narrow, 200)
	withoutProfile := jsonObject(t, narrow)
	for _, key := range []string{"name", "preferred_username"} {
		if _, ok := withoutProfile[key]; ok {
			t.Fatalf("disclosed %s without profile", key)
		}
	}

	// The same client sees the released name in two organizations.
	login := func(member identity.Member) map[string]any {
		t.Helper()
		password, err := f.store.SetMemberPassword(t.Context(), identity.OperatorPrincipal(), member.OrganizationID, member.ID, "casey")
		if err != nil {
			t.Fatal(err)
		}
		f.browser = browserClient()
		page, verifier := f.scopeLogin(member.OrganizationID, "profile", "consent")
		page = f.submit(page.body, "password", url.Values{"username": {"casey"}, "password": {password}})
		issued := f.exchange(exampleClientID, f.complete(page, member.ID), verifier)
		f.status(issued, 200)
		return jsonObject(t, issued)
	}
	replacement, err := f.store.CreateMember(t.Context(), identity.OperatorPrincipal(), m.OrganizationID, "Another Member")
	if err != nil {
		t.Fatal(err)
	}
	reused := login(replacement)
	other := login(f.otherMember)
	check(first, m, "alex")
	check(reused, replacement, "casey")
	check(other, f.otherMember, "casey")
	if _, err := f.store.SetManualBlock(t.Context(), identity.OperatorPrincipal(), replacement.OrganizationID, replacement.ID, true); err != nil {
		t.Fatal(err)
	}
	f.status(f.userinfo(reused["access_token"].(string)), 401)
	check(first, m, "alex")
	check(other, f.otherMember, "casey")

	// Revoking the local binding leaves the independent phone grant usable.
	ctx, op := t.Context(), identity.OperatorPrincipal()
	if _, err := f.store.SetMemberPassword(ctx, op, m.OrganizationID, m.ID, "alex"); err != nil {
		t.Fatal(err)
	}
	bindings, err := f.store.Bindings(ctx, m.OrganizationID, m.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, binding := range bindings {
		if binding.FactorType == "password" {
			if err := f.store.RevokeBinding(ctx, op, m.OrganizationID, m.ID, binding.FactorID); err != nil {
				t.Fatal(err)
			}
		}
	}
	check(first, m, "")
}

func TestOrganizationConsentOverlap(t *testing.T) {
	a := newAccessFixture(t)
	org := a.member.OrganizationID
	r := a.register(org, "https://overlap.example.test")
	a.decide(org, r.ID, bothAPIScopes, 200)
	read, write := r.ScopeToken("read"), r.ScopeToken("write")
	code, proof := a.apiCode(a.member, read+" "+write, r.ResourceURI)
	issued := a.exchange(exampleClientID, code, proof)
	a.status(issued, 200)
	approve := `[{"authority":"consumer","scopes":["read","write"],"preauthorized":true,"offlineConsent":true}]`
	a.decide(org, r.ID, approve, 200)
	a.withdrawPersonal(read)
	if !strings.Contains(a.permissions().body, "organization independently approves access even while you are away") {
		t.Fatal("independent approval lost")
	}
	silent, proof := a.scopeLogin(org, "offline_access "+read, "none", r.ResourceURI)
	a.status(a.exchange(exampleClientID, consentedCode(t, silent), proof), 200)
	response := a.refresh(exampleClientID, jsonObject(t, issued)["refresh_token"].(string), "")
	a.status(response, 200)
	a.decide(org, r.ID, `[{"authority":"consumer","scopes":["read","write"]}]`, 200)
	denied, _ := a.scopeLogin(org, "offline_access "+read, "none", r.ResourceURI)
	requireAuthorizationError(t, denied, "consent_required")
	a.decide(org, r.ID, approve, 200)
	// A gap for read cannot be repaired retroactively for this grant.
	response = a.refresh(exampleClientID, jsonObject(t, response)["refresh_token"].(string), "")
	a.status(response, 200)
	a.assertAPIResponse(jsonObject(t, response), r, r.ResourceURI+"/write", "write")
}

func TestConsentDisclosureAndIncrement(t *testing.T) {
	f := newConfiguredFixture(t, true)
	f.updateClient(exampleClientID, func(c *config.Client) { c.Refresh = false })
	page, proof := f.loginPage(exampleClientID, "openid")
	page = f.verifyPhone(page)
	if strings.Contains(page.body, "while you are away") {
		t.Fatal("ineligible client received offline disclosure")
	}
	f.status(f.exchange(exampleClientID, f.complete(page, f.member.ID), proof), 200)
	f.updateClient(exampleClientID, func(c *config.Client) { c.Refresh = true })
	attempt := func(scopes, prompt string) reply {
		result, _ := f.authorization(exampleClientID, scopes, url.Values{"prompt": {prompt}})
		for i := 0; i < 5 && !strings.HasPrefix(result.header.Get("Location"), callback) && (result.status == 302 || result.status == 303); i++ {
			result = f.call(f.browser, "GET", result.header.Get("Location"), nil, nil)
		}
		return result
	}
	requireAuthorizationError(t, attempt("openid offline_access", "none"), "consent_required")
	expanded := attempt("openid profile offline_access", "consent")
	f.status(expanded, 200)
	refused := f.submit(expanded.body, "continue", url.Values{"member": {f.member.ID}})
	f.status(refused, 200)
	if !strings.Contains(refused.body, "Approve the requested identity") {
		t.Fatal("missing incremental consent")
	}
	consentedCode(t, attempt("openid", "none"))
	requireAuthorizationError(t, attempt("openid profile", "none"), "consent_required")
	f.complete(refused, f.member.ID)
	consentedCode(t, attempt("openid profile offline_access", "none"))
	forced := attempt("openid", "consent")
	f.status(forced, 200)
	if !strings.Contains(forced.body, `name="consent"`) {
		t.Fatal("forced review missing")
	}
}

func TestConsentConcurrentWithdrawal(t *testing.T) {
	f := newConfiguredFixture(t, true)
	office, independent, phone := f.officeAndPhoneGrants()
	session, _ := f.grantTarget(office)
	if _, err := f.store.Database().Exec(t.Context(), "UPDATE authentication_sessions SET expires_at=now()-interval '1 hour' WHERE id=$1", session); err != nil {
		t.Fatal(err)
	}
	// The same scope is present on both clients. Select the reviewed client.
	page := f.permissions()
	f.status(page, 200)
	parts := strings.Split(page.body, `<section class="panel">`)
	var id string
	for _, part := range parts[1:] {
		if strings.Contains(strings.Split(part, "</header>")[0], exampleClientID) {
			id = hidden(t, part, "consentId")
			break
		}
	}
	if id == "" {
		t.Fatal("no approval after browser expiry")
	}
	form := url.Values{"memberId": {f.member.ID}, "csrf": {hidden(t, page.body, "csrf")}, "consentId": {id}}
	done := make(chan reply, 1)
	go func() { done <- f.refresh(exampleClientID, office, "") }()
	f.status(f.call(f.browser, "POST", signInsPath, form, map[string]string{"Origin": f.server.URL}), 200)
	response := <-done
	if response.status == 200 {
		f.invalidRefresh(exampleClientID, jsonObject(t, response)["refresh_token"].(string))
	} else {
		f.status(response, 400)
	}
	f.invalidRefresh(exampleClientID, phone)
	f.status(f.refresh(attendanceClientID, independent, ""), 200)
	var recorded bool
	if err := f.store.Database().QueryRow(t.Context(), "SELECT EXISTS(SELECT FROM management_events WHERE action='member.consent.withdraw' AND member_id=$1)", f.member.ID).Scan(&recorded); err != nil || !recorded {
		t.Fatal("missing audit", err)
	}
}
