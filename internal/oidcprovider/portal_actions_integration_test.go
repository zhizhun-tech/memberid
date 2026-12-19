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

func portalAction(t *testing.T, f *fixture, server *httptest.Server, method, path, csrf, body string, want int) map[string]any {
	t.Helper()
	r, err := http.NewRequest(method, server.URL+"/bff/v1/"+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", server.URL)
	r.Header.Set("X-CSRF-Token", csrf)
	response, err := f.browser.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	var result map[string]any
	if err = json.NewDecoder(response.Body).Decode(&result); err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != want || response.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("%s returned %d (%v), want %d", path, response.StatusCode, result["code"], want)
	}
	return result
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
			if q.Get("prompt") != "none" || q.Get("login_hint") != f.otherMember.ID || q.Get("max_age") != "14400" {
				t.Fatal("unexpected silent request")
			}
			r := f.call(f.browser, "GET", address, nil, nil)
			f.status(r, 302)
			r = f.call(f.browser, "GET", r.header.Get("Location"), nil, nil)
			f.status(r, 303)
			r = f.call(f.browser, "GET", r.header.Get("Location"), nil, nil)
			f.status(r, 302)
			callback := r.header.Get("Location")
			r = f.call(f.browser, "GET", callback, nil, nil)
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
		f.status(returned, 302)
		location, _ := url.Parse(returned.header.Get("Location"))
		if location.Query().Get("error") != "login_required" {
			t.Fatal("silent sign-in without SSO")
		}
		r := f.call(f.browser, "GET", location.String(), nil, nil)
		if r.header.Get("Location") != "/?loginError=action_failed" {
			t.Fatal("missing error")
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
