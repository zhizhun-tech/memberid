//go:build integration

package oidcprovider

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/identity"
)

func portalAction(t *testing.T, f *fixture, server *httptest.Server, method, path, csrf, body string, want int, confirmation ...string) map[string]any {
	t.Helper()
	return reviewedAction(t, f, server, method, path, csrf, body, want, "", confirmation...)
}

func reviewedAction(t *testing.T, f *fixture, server *httptest.Server, method, path, csrf, body string, want int, impact string, confirmation ...string) map[string]any {
	t.Helper()
	r, err := http.NewRequest(method, server.URL+"/bff/v1/"+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", server.URL)
	r.Header.Set("X-CSRF-Token", csrf)
	if impact != "" {
		r.Header.Set("MemberID-Confirm-Impact", impact)
	}
	for _, ref := range confirmation {
		r.Header.Add("X-Portal-Confirmation", ref)
	}
	response, err := f.browser.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	var result map[string]any
	if response.StatusCode != 204 {
		if err = json.NewDecoder(response.Body).Decode(&result); err != nil {
			t.Fatal(err)
		}
	}
	if response.StatusCode != want || response.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("%s returned %d (%v), want %d", path, response.StatusCode, result["code"], want)
	}
	return result
}

func TestPortalSensitiveReview(t *testing.T) {
	runPortalBFF(t, func(f *fixture, portal *httptest.Server, csrf string) {
		org := f.member.OrganizationID
		op := identity.OperatorPrincipal()
		target, err := f.store.CreateMember(t.Context(), op, org, "Backup")
		if err != nil {
			t.Fatal(err)
		}
		if _, err = f.store.SetMemberPassword(t.Context(), op, org, target.ID, "backup"); err != nil {
			t.Fatal(err)
		}
		if err = f.store.SetAdministrator(t.Context(), op, f.otherMember.OrganizationID, f.otherMember.ID, true); err != nil {
			t.Fatal(err)
		}
		path := "organizations/" + org + "/members/" + target.ID + "/administrator"
		const enable = `{"enabled":true}`
		const revoke = `{"enabled":false}`
		check := func(enabled bool) {
			t.Helper()
			view := portalAction(t, f, portal, "GET", path, csrf, "", 200)
			if view["enabled"] != enabled || view["memberId"] != target.ID || view["displayName"] != "Backup" || len(view) != 4 {
				t.Fatal("incorrect administrator view")
			}
		}
		check(false)
		portalAction(t, f, portal, "PUT", path, "stale", enable, 403)
		portalAction(t, f, portal, "PUT", path, csrf, `{"enabled":null}`, 400)
		portalAction(t, f, portal, "PUT", path, csrf, enable, 200)
		check(true)
		ageManagementLogin(t, f)
		start := func() map[string]any {
			t.Helper()
			response := portalAction(t, f, portal, "PUT", path, csrf, revoke, 401)
			if response["code"] != "insufficient_user_authentication" {
				t.Fatal("missing challenge")
			}
			v := response["verification"].(map[string]any)
			if strings.Contains(v["authorizationUrl"].(string), target.ID) {
				t.Fatal("disclosed target")
			}
			return v
		}
		complete := func(v map[string]any, actor identity.Member, want int) string {
			t.Helper()
			ref := v["state"].(string)
			u, _ := url.Parse(v["authorizationUrl"].(string))
			// Each independent review uses a new synthetic phone login. Move
			// completed sends outside the hourly window without aging grants.
			if _, err := f.store.Database().Exec(t.Context(), "UPDATE phone_challenges SET created_at=now()-interval '61 minutes' WHERE consumed_at IS NOT NULL"); err != nil {
				t.Fatal(err)
			}
			callback := confirmationCallback(t, f, map[string]any{"authorizationUrl": u.String(), "state": u.Query().Get("state")}, actor)
			location := f.call(f.browser, "GET", callback, nil, nil).header.Get("Location")
			if location != "/#finish="+ref {
				t.Fatal("missing verification handoff")
			}
			body := `{"state":"` + ref + `"}`
			result := portalAction(t, f, portal, "POST", "complete", csrf, body, want)
			if want == 200 && (result["verified"] != true || len(result) != 1) {
				t.Fatal("incorrect confirmation result")
			}
			portalAction(t, f, portal, "POST", "complete", csrf, body, 409)
			check(true)
			return ref
		}
		cancel := func(ref string) {
			t.Helper()
			body := `{"state":"` + ref + `"}`
			portalAction(t, f, portal, "POST", "cancel-confirmation", "stale", body, 403)
			portalAction(t, f, portal, "POST", "cancel-confirmation", csrf, body, 204)
			portalAction(t, f, portal, "PUT", path, csrf, revoke, 409, ref)
		}
		first, second := start(), start()
		if first["state"] == second["state"] {
			t.Fatal("shared tab state")
		}
		cancel(second["state"].(string))
		cancel(complete(first, f.member, 200))
		bad := complete(start(), f.otherMember, 403)
		portalAction(t, f, portal, "PUT", path, csrf, revoke, 409, bad)
		for _, change := range []struct{ path, body string }{
			{strings.Replace(path, target.ID, f.member.ID, 1), revoke}, {path, enable}, {path, revoke + " "},
		} {
			ref := complete(start(), f.member, 200)
			portalAction(t, f, portal, "PUT", change.path, csrf, change.body, 409, ref)
			portalAction(t, f, portal, "PUT", path, csrf, revoke, 409, ref)
			check(true)
		}
		expired := complete(start(), f.member, 200)
		ageManagementLogin(t, f)
		portalAction(t, f, portal, "PUT", path, csrf, revoke, 409, expired)
		ref := complete(start(), f.member, 200)
		portalAction(t, f, portal, "PUT", path, csrf, revoke, 400, ref, ref)
		portalAction(t, f, portal, "PUT", path, "stale", revoke, 403, ref)
		portalAction(t, f, portal, "PUT", path, csrf, revoke, 200, ref)
		portalAction(t, f, portal, "PUT", path, csrf, revoke, 409, ref)
		check(false)
		var changes int
		err = f.store.Database().QueryRow(t.Context(), `SELECT count(*) FROM management_events WHERE actor=$1 AND action='administrator.update'`, f.member.ID).Scan(&changes)
		if err != nil || changes != 2 {
			t.Fatal("expected only the original grant and one confirmed removal in history", changes, err)
		}
	})
}

func switchCallback(t *testing.T, f *fixture, address string) string {
	t.Helper()
	r := f.call(f.browser, "GET", address, nil, nil)
	f.status(r, 302)
	r = f.call(f.browser, "GET", r.header.Get("Location"), nil, nil)
	if r.status == 303 && strings.HasPrefix(r.header.Get("Location"), "/login") {
		r = f.call(f.browser, "GET", r.header.Get("Location"), nil, nil)
	}
	if r.status == 200 {
		if !strings.Contains(r.body, "offline_access") {
			t.Fatal("missing offline disclosure for target Member")
		}
		r = f.submit(r.body, "continue", url.Values{"member": {f.otherMember.ID}, "consent": {"yes"}})
	}
	f.status(r, 303)
	r = f.call(f.browser, "GET", r.header.Get("Location"), nil, nil)
	f.status(r, 302)
	return r.header.Get("Location")
}

func TestPortalSavedAccounts(t *testing.T) {
	runPortalBFF(t, func(f *fixture, portal *httptest.Server, firstCSRF string) {
		op := identity.OperatorPrincipal()
		ctx := t.Context()
		b, err := f.store.CreateMember(ctx, op, f.member.OrganizationID, "Independent admin")
		if err != nil {
			t.Fatal(err)
		}
		password, err := f.store.SetMemberPassword(ctx, op, b.OrganizationID, b.ID, "independent")
		if err != nil {
			t.Fatal(err)
		}
		if err := f.store.SetAdministrator(ctx, op, b.OrganizationID, b.ID, true); err != nil {
			t.Fatal(err)
		}
		get := func(path string) reply { t.Helper(); return f.call(f.browser, "GET", path, nil, nil) }
		view := func(member string) string {
			t.Helper()
			r := get(portal.URL + "/bff/v1/session")
			f.status(r, 200)
			v := jsonObject(t, r)
			if v["actor"].(map[string]any)["memberId"] != member {
				t.Fatal("unexpected actor")
			}
			return v["csrf"].(string)
		}
		list := func(count int) string {
			t.Helper()
			r := get(portal.URL + "/bff/v1/accounts")
			f.status(r, 200)
			v := jsonObject(t, r)
			if len(v["items"].([]any)) != count || strings.Contains(r.body, "refresh") || strings.Contains(r.body, "grantId") {
				t.Fatal("incorrect account projection")
			}
			for _, item := range v["items"].([]any) {
				account := item.(map[string]any)
				if account["organizationName"] != "Example Team" || account["organizationId"] != f.member.OrganizationID {
					t.Fatal("missing or mismatched organization in the account chooser")
				}
			}
			return v["csrf"].(string)
		}
		activate := func(member, token string, status int) {
			t.Helper()
			portalAction(t, f, portal, "POST", "accounts/switch", token, `{"memberId":"`+member+`"}`, status)
		}
		start := func() string {
			t.Helper()
			request := get(portal.URL + "/auth/login?add=1")
			f.status(request, 303)
			authorize := get(request.header.Get("Location"))
			f.status(authorize, 302)
			page := get(authorize.header.Get("Location"))
			f.status(page, 200)
			if !strings.Contains(page.body, `value="password"`) {
				t.Fatal("account chooser did not offer independent sign-in")
			}
			result := f.submit(page.body, "password", url.Values{"username": {"independent@" + b.OrganizationID}, "password": {password}})
			if result.status == 200 {
				result = f.submit(result.body, "continue", url.Values{"member": {b.ID}, "consent": {"yes"}})
			}
			f.status(result, 303)
			returned := get(result.header.Get("Location"))
			f.status(returned, 302)
			return returned.header.Get("Location")
		}
		list(1)
		for range 2 {
			callback := get(start())
			f.status(callback, 303)
			if callback.header.Get("Location") != "/" {
				t.Fatal("failed to add independent account", callback.header.Get("Location"))
			}
			list(2)
			view(f.member.ID)
		}
		portalAction(t, f, portal, "GET", "session", firstCSRF, "", 403)
		before := view(f.member.ID)
		token := list(2)
		activate(b.ID, before, 403)
		activate(f.otherMember.ID, token, 403)
		pending := start()
		activate(b.ID, token, 204)
		bCSRF := view(b.ID)
		activate(f.member.ID, token, 403)
		if r := get(pending); !strings.HasPrefix(r.header.Get("Location"), "/?loginError=") {
			t.Fatal("stale callback replaced selection")
		}
		if view(b.ID) != bCSRF {
			t.Fatal("stale callback changed the active grant")
		}
		activate(f.member.ID, list(2), 204)
		if view(f.member.ID) == before {
			t.Fatal("old form revived after switching back")
		}
		portalAction(t, f, portal, "GET", "session", before, "", 403)
		token = list(2)
		if err := f.store.SetAdministrator(ctx, op, b.OrganizationID, b.ID, false); err != nil {
			t.Fatal(err)
		}
		activate(b.ID, token, 403)
		list(1)
		view(f.member.ID)
	})
}

func TestPortalIdentitySwitch(t *testing.T) {
	runPortalBFF(t, func(f *fixture, portal *httptest.Server, csrf string) {
		if err := f.store.SetAdministrator(t.Context(), identity.OperatorPrincipal(), f.otherMember.OrganizationID, f.otherMember.ID, true); err != nil {
			t.Fatal(err)
		}
		call := func(path, body string, want int) map[string]any {
			t.Helper()
			return portalAction(t, f, portal, "POST", path, csrf, body, want)
		}
		page := portalAction(t, f, portal, "GET", "identities", csrf, "", 200)
		if len(page["items"].([]any)) != 2 {
			t.Fatal("missing eligible identity")
		}
		portalAction(t, f, portal, "GET", "identities", "", "", 403)
		portalAction(t, f, portal, "GET", "identities?after=wrong", csrf, "", 400)
		for _, body := range []string{`{"memberId":null}`, `{"MemberId":"` + f.otherMember.ID + `"}`, `{"memberId":"` + f.otherMember.ID + `","memberId":"` + f.otherMember.ID + `"}`} {
			call("identity-switch", body, 400)
		}
		call("identity-switch", `{"memberId":"`+f.member.ID+`"}`, 403)
		call("identity-switch", `{"memberId":"`+newID()+`"}`, 403)
		start := func() string {
			t.Helper()
			return call("identity-switch", `{"memberId":"`+f.otherMember.ID+`"}`, 200)["authorizationUrl"].(string)
		}
		stage := func(address string) string {
			t.Helper()
			u, _ := url.Parse(address)
			q := u.Query()
			if q.Has("prompt") || q.Get("memberid_organization") != f.otherMember.OrganizationID || q.Get("scope") != "openid memberid.management offline_access" || q.Get("login_hint") != f.otherMember.ID || q.Get("max_age") != "14400" {
				t.Fatal("unexpected targeted switch request")
			}
			callback := switchCallback(t, f, address)
			r := f.call(f.browser, "GET", callback, nil, nil)
			ref := strings.TrimPrefix(r.header.Get("Location"), "/#finish=")
			if !strings.HasPrefix(ref, "action.") || ref == q.Get("state") {
				t.Fatal("unclean handoff")
			}
			r = f.call(f.browser, "GET", callback, nil, nil)
			if r.header.Get("Location") != "/?loginError=invalid_login" {
				t.Fatal("accepted replay")
			}
			return `{"state":"` + ref + `"}`
		}
		// Expiring just the SSO cookie does not end the live portal grant.
		withoutSSO := browserClient()
		withoutSSO.Transport = f.browser.Transport
		auth := f.call(withoutSSO, "GET", start(), nil, nil)
		f.status(auth, 302)
		returned := f.call(withoutSSO, "GET", auth.header.Get("Location"), nil, nil)
		if returned.status == 303 {
			returned = f.call(withoutSSO, "GET", returned.header.Get("Location"), nil, nil)
		}
		f.status(returned, 200)
		if !strings.Contains(returned.body, "password") {
			t.Fatal("missing sign-in did not require authentication")
		}
		for _, reason := range []string{"consent_required", "interaction_required"} {
			auth, _ := url.Parse(start())
			callback := portal.URL + "/auth/callback?error=" + reason + "&state=" + auth.Query().Get("state")
			if f.call(f.browser, "GET", callback, nil, nil).header.Get("Location") != "/?loginError=action_failed" {
				t.Fatal("OIDC error not recognized")
			}
			portalAction(t, f, portal, "GET", "session", csrf, "", 200)
		}
		denied := stage(start())
		if _, err := f.store.Database().Exec(t.Context(), "DELETE FROM administrators WHERE member_id=resource_uuid($1,'mbr')", f.otherMember.ID); err != nil {
			t.Fatal(err)
		}
		call("complete", denied, 403)
		portalAction(t, f, portal, "GET", "session", csrf, "", 200)
		if err := f.store.SetAdministrator(t.Context(), identity.OperatorPrincipal(), f.otherMember.OrganizationID, f.otherMember.ID, true); err != nil {
			t.Fatal(err)
		}
		first, second := stage(start()), stage(start())
		snapshot := portalAction(t, f, portal, "GET", "session", csrf, "", 200)
		old := f.browser
		stale := browserClient()
		stale.Transport = old.Transport
		u, _ := url.Parse(portal.URL)
		stale.Jar.SetCookies(u, old.Jar.Cookies(u))
		if call("complete", first, 200)["destination"] != "/" {
			t.Fatal("unexpected return path")
		}
		portalAction(t, f, portal, "GET", "session", csrf, "", 403)
		call("complete", second, 403)
		f.browser = stale
		call("complete", second, 401)
		f.browser = old
		view := jsonObject(t, f.call(f.browser, "GET", portal.URL+"/bff/v1/session", nil, nil))
		if view["actor"].(map[string]any)["memberId"] != f.otherMember.ID || view["csrf"] == csrf || view["absoluteExpiresAt"] != snapshot["absoluteExpiresAt"] {
			t.Fatal("wrong session after switch")
		}
		csrf = view["csrf"].(string)
		call("complete", second, 409)
		call("complete", first, 409)
		// Local logout removes only the active grant, without fallback.
		selectAccount := func() string {
			t.Helper()
			r := f.call(f.browser, "GET", portal.URL+"/bff/v1/accounts", nil, nil)
			f.status(r, 200)
			return jsonObject(t, r)["csrf"].(string)
		}
		oldSelection := selectAccount()
		portalAction(t, f, portal, "POST", "logout", csrf, "", 204)
		f.status(f.call(f.browser, "GET", portal.URL+"/bff/v1/session", nil, nil), 401)
		back := `{"memberId":"` + f.member.ID + `"}`
		portalAction(t, f, portal, "POST", "accounts/switch", oldSelection, back, 403)
		portalAction(t, f, portal, "POST", "accounts/switch", selectAccount(), back, 204)
		f.status(f.call(f.browser, "GET", portal.URL+"/bff/v1/session", nil, nil), 200)
	})
}

func TestPortalAccountLink(t *testing.T) {
	runPortalBFF(t, func(f *fixture, portal *httptest.Server, csrf string) {
		if err := f.store.SetAdministrator(t.Context(), identity.OperatorPrincipal(), f.otherMember.OrganizationID, f.otherMember.ID, true); err != nil {
			t.Fatal(err)
		}
		call := func(path, body string, want int) map[string]any {
			t.Helper()
			return portalAction(t, f, portal, "POST", path, csrf, body, want)
		}
		call("account-link", `{"memberId":"`+f.otherMember.ID+`"}`, 400)
		for _, m := range []identity.Member{f.otherMember, f.member} {
			challenge := call("account-link", "", 200)
			u, _ := url.Parse(challenge["authorizationUrl"].(string))
			state := u.Query().Get("state")
			challenge["state"] = state
			callback := confirmationCallback(t, f, challenge, m)
			r := f.call(f.browser, "GET", callback, nil, nil)
			ref := strings.TrimPrefix(r.header.Get("Location"), "/#finish=")
			if !strings.HasPrefix(ref, "action.") || ref == state {
				t.Fatal("did not stage fresh authorization")
			}
			body := `{"state":"` + ref + `"}`
			if m.ID == f.member.ID {
				target := call("complete", body, 200)["destination"].(string)
				if target != f.server.URL+"/account?memberId="+m.ID {
					t.Fatal("unexpected personal destination")
				}
				f.status(f.call(f.browser, "GET", target, nil, nil), 200)
			} else {
				call("complete", body, 403)
			}
			call("complete", body, 409)
			portalAction(t, f, portal, "GET", "session", csrf, "", 200)
		}
	})
}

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
	if err != nil || u.Query().Get("scope") != "openid memberid.management" || u.Query().Get("prompt") != "login" || u.Query().Get("max_age") != "300" ||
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
