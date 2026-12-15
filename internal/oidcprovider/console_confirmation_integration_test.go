//go:build integration

package oidcprovider

import (
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/identity"
)

// Move both copies of the original login time without aging the access token.
func ageManagementLogin(t *testing.T, f *fixture) {
	t.Helper()
	_, err := f.store.Database().Exec(t.Context(), `WITH aged AS (
 UPDATE authentication_sessions SET verification=jsonb_set(verification,'{authenticatedAt}',to_jsonb(date_trunc('second',now())-interval '5 minutes'))
 RETURNING id,verification)
 UPDATE oidc_grants g SET data=jsonb_set(g.data,'{authTime}',a.verification->'authenticatedAt')
 FROM aged a WHERE g.session_id=a.id`)
	if err != nil {
		t.Fatal(err)
	}
}

func confirmationCallback(t *testing.T, f *fixture, challenge map[string]any, member identity.Member) string {
	t.Helper()
	u, err := url.Parse(challenge["authorizationUrl"].(string))
	if err != nil || u.Query().Get("prompt") != "login" || u.Query().Get("max_age") != "300" ||
		u.Query().Get("state") != challenge["state"] || u.Query().Get("login_hint") != f.member.ID {
		t.Fatal("expected a fresh login for the initiating administrator")
	}
	if member.ID != f.member.ID {
		q := u.Query()
		q.Del("login_hint")
		u.RawQuery = q.Encode()
	}
	if _, err := f.store.Database().Exec(t.Context(), "UPDATE phone_challenges SET created_at=created_at-interval '2 minutes' WHERE consumed_at IS NOT NULL"); err != nil {
		t.Fatal(err)
	}
	r := f.call(f.browser, "GET", u.String(), nil, nil)
	f.status(r, 302)
	page := f.selectOrganization(f.call(f.browser, "GET", r.header.Get("Location"), nil, nil), member.OrganizationID)
	if !strings.Contains(page.body, `id="phone"`) {
		t.Fatal("reauthentication reused SSO")
	}
	page = f.verifyPhone(page)
	r = f.submit(page.body, "continue", url.Values{"member": {member.ID}, "consent": {"yes"}})
	f.status(r, 303)
	r = f.call(f.browser, "GET", r.header.Get("Location"), nil, nil)
	f.status(r, 302)
	return r.header.Get("Location")
}

func confirmationFixture(t *testing.T) (*fixture, *httptest.Server, string, string) {
	t.Helper()
	f, console := consoleSwitchFixture(t)
	org := f.member.OrganizationID
	target, err := f.store.CreateMember(t.Context(), identity.OperatorPrincipal(), org, "Second administrator")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.store.SetMemberPassword(t.Context(), identity.OperatorPrincipal(), org, target.ID, "second"); err != nil {
		t.Fatal(err)
	}
	csrf := consoleJSON(t, f, console, "GET", "/api/session", "", "", 200)["csrf"].(string)
	path := "/api/organizations/" + org + "/members/" + target.ID + "/administrator"
	consoleJSON(t, f, console, "PUT", path, csrf, `{"enabled":true}`, 200)
	ageManagementLogin(t, f)
	return f, console, csrf, path
}

func TestConsoleSensitiveOperations(t *testing.T) {
	f, admin := consolePlatformFixture(t)
	server := consoleFixture(t, f)
	consoleLogin(t, f, server, admin.ID)
	csrf := consoleJSON(t, f, server, "GET", "/api/session", "", "", 200)["csrf"].(string)
	base := "/api/organizations/" + f.member.OrganizationID
	member := base + "/members/" + f.member.ID
	app := consoleJSON(t, f, server, "POST", base+"/oidc-applications", csrf, `{"displayName":"Worker","clientCredentials":true,"audience":"enrollable","redirectUris":[]}`, 200)
	client := app["application"].(map[string]any)["clientId"].(string)
	ageManagementLogin(t, f)
	consoleJSON(t, f, server, "PATCH", member, csrf, `{"displayName":"Ordinary edit"}`, 200)
	for _, action := range []struct{ method, path, body string }{
		{"POST", member + "/password", `{"username":"private-login"}`},
		{"POST", member + "/password/reset", `{}`},
		{"POST", base + "/oidc-applications/" + client + "/rotate-secret", `{"expectedRevision":1}`},
		{"PUT", base + "/application-identities/" + client + "/administrator", `{"enabled":true}`},
		{"POST", base + "/providers/feishu", `{"displayName":"New provider","tenantId":"example-tenant","clientId":"cli_example","clientSecret":"synthetic-provider-secret","enabled":true}`},
	} {
		result := consoleJSON(t, f, server, action.method, action.path, csrf, action.body, 403)
		address, _ := result["authorizationUrl"].(string)
		if result["error"] != "recent_authentication_required" || address == "" || strings.Contains(address, "synthetic-provider-secret") || strings.Contains(address, "private-login") || strings.Contains(address, f.member.ID) {
			t.Errorf("missing or unsafe challenge for %s", action.path)
		}
	}
}

func TestConsoleRecentAuthentication(t *testing.T) {
	f, console, csrf, path := confirmationFixture(t)
	org := f.member.OrganizationID
	const revoke = `{"enabled":false}`
	start := func() map[string]any {
		t.Helper()
		result := consoleJSON(t, f, console, "PUT", path, csrf, revoke, 403)
		if result["error"] != "recent_authentication_required" {
			t.Fatal("expected a challenge at the five-minute boundary")
		}
		return result
	}
	checkRoles := func(n int) {
		t.Helper()
		ids, err := f.store.AdministratorIDs(t.Context(), org)
		if err != nil || len(ids) != n {
			t.Fatalf("got %d administrators, want %d: %v", len(ids), n, err)
		}
	}
	first, second := start(), start()
	state := first["state"].(string)
	if state == second["state"] {
		t.Fatal("tabs shared an authorization transaction")
	}
	// The first tab can finish even after the second tab starts and cancels.
	cancel := `{"state":"` + second["state"].(string) + `"}`
	consoleJSON(t, f, console, "POST", "/api/cancel-confirmation", csrf, cancel, 200)
	callback := confirmationCallback(t, f, first, f.member)
	f.status(f.call(browserClient(), "GET", callback, nil, nil), 400)
	result := f.call(f.browser, "GET", callback, nil, nil)
	if result.status != 303 || result.header.Get("Location") != "/auth/confirmation#verified."+state {
		t.Fatal("confirmation did not return to the initiating tab", result.status)
	}
	f.status(f.call(f.browser, "GET", callback, nil, nil), 400)
	checkRoles(2)
	// Returning alone cannot authorize an unrelated request or a different body.
	start()
	consoleAction(t, f, console, "PUT", path, csrf, `{"enabled":true}`, state, 409)
	otherTarget := "/api/organizations/" + org + "/members/" + f.member.ID + "/administrator"
	consoleAction(t, f, console, "PUT", otherTarget, csrf, revoke, state, 409)
	consoleAction(t, f, console, "PUT", path, csrf, revoke, second["state"].(string), 409)
	checkRoles(2)
	consoleAction(t, f, console, "PUT", path, csrf, revoke, state, 200)
	consoleAction(t, f, console, "PUT", path, csrf, revoke, state, 409)
	checkRoles(1)
	var changes int
	err := f.store.Database().QueryRow(t.Context(), `SELECT count(*) FROM management_events WHERE actor=$1 AND action='administrator.update'`, f.member.ID).Scan(&changes)
	if err != nil || changes != 2 {
		t.Fatal("expected only the original grant and one confirmed removal in history", changes, err)
	}
	// A new deliberate operation can use the recent login. The original grant
	// still controls the entire local session.
	consoleJSON(t, f, console, "PUT", path, csrf, `{"enabled":true}`, 200)
	if _, err := f.store.Database().Exec(t.Context(), "UPDATE oidc_grants SET revoked_at=now() WHERE id IN (SELECT grant_id FROM console_sessions)"); err != nil {
		t.Fatal(err)
	}
	consoleJSON(t, f, console, "PUT", path, csrf, revoke, 401)
	checkRoles(2)
}

func TestConsoleRejectsInvalidConfirmation(t *testing.T) {
	for _, reason := range []string{"different Member", "different organization", "cancelled", "lost role", "expired", "replaced session", "revoked proof"} {
		t.Run(reason, func(t *testing.T) {
			f, console, csrf, path := confirmationFixture(t)
			const revoke = `{"enabled":false}`
			challenge := consoleJSON(t, f, console, "PUT", path, csrf, revoke, 403)
			state := challenge["state"].(string)
			member := f.member
			if reason == "different Member" {
				member = f.otherMember
			}
			callback := confirmationCallback(t, f, challenge, member)
			exec := func(statement string, args ...any) {
				t.Helper()
				if _, err := f.store.Database().Exec(t.Context(), statement, args...); err != nil {
					t.Fatal(err)
				}
			}
			if reason == "different organization" {
				exec("UPDATE console_action_confirmations SET organization_id=$1", f.otherMember.OrganizationID)
			}
			result := f.call(f.browser, "GET", callback, nil, nil)
			want := "verified"
			if reason == "different Member" || reason == "different organization" {
				want = "failed"
			}
			if result.status != 303 || result.header.Get("Location") != "/auth/confirmation#"+want+"."+state {
				t.Fatal("wrong callback outcome")
			}
			status, count := 409, 2
			switch reason {
			case "cancelled":
				consoleJSON(t, f, console, "POST", "/api/cancel-confirmation", csrf, `{"state":"`+state+`"}`, 200)
			case "lost role":
				if err := f.store.SetAdministrator(t.Context(), identity.OperatorPrincipal(), f.member.OrganizationID, f.member.ID, false); err != nil {
					t.Fatal(err)
				}
				status, count = 401, 1
			case "expired":
				ageManagementLogin(t, f)
			case "revoked proof":
				exec("UPDATE oidc_grants SET revoked_at=now() WHERE id IN (SELECT grant_id FROM console_action_confirmations)")
			case "replaced session":
				consoleJSON(t, f, console, "POST", "/api/logout", csrf, "", 200)
				exec("UPDATE phone_challenges SET created_at=created_at-interval '2 minutes' WHERE consumed_at IS NOT NULL")
				f.browser = browserClient()
				consoleLogin(t, f, console, f.member.ID)
				csrf = consoleJSON(t, f, console, "GET", "/api/session", "", "", 200)["csrf"].(string)
			}
			consoleAction(t, f, console, "PUT", path, csrf, revoke, state, status)
			ids, err := f.store.AdministratorIDs(t.Context(), f.member.OrganizationID)
			if err != nil || len(ids) != count {
				t.Fatal("denied operation changed roles", err)
			}
		})
	}
}
