//go:build integration

package oidcprovider

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/identity"
)

func TestOIDCRedirectEdits(t *testing.T) {
	a := newAccessFixture(t)
	ctx, org, other := t.Context(), a.member.OrganizationID, a.otherMember.OrganizationID
	r := a.register(org, "https://reports.example.test")
	a.decide(org, r.ID, bothAPIScopes, 200)
	a.decide(other, r.ID, `[{"authority":"consumer","scopes":["read"]}]`, 200)
	scope := r.ResourceURI + "/read"
	issue := func(m identity.Member) string {
		t.Helper()
		code, proof := a.apiCode(m, scope)
		res := a.exchange(exampleClientID, code, proof)
		a.status(res, 200)
		return jsonObject(t, res)["refresh_token"].(string)
	}
	first, second := issue(a.member), issue(a.otherMember)
	reg, err := a.store.OIDCClient(ctx, exampleClientID)
	if err != nil {
		t.Fatal(err)
	}
	rev := reg.Revision
	current := reg.Application()
	edit := func(increment int64, redirects ...string) {
		t.Helper()
		in := map[string]any{"expectedRevision": rev, "displayName": current.DisplayName, "redirectUris": redirects,
			"postLogoutRedirectUris": append([]string{}, current.PostLogoutRedirectURIs...), "refresh": current.Refresh}
		data, err := json.Marshal(in)
		if err != nil {
			t.Fatal(err)
		}
		path := appRoot + org + "/oidc-applications/" + exampleClientID
		got := a.manage("PATCH", path, string(data), 200)
		rev += increment
		if got["application"].(map[string]any)["revision"] != float64(rev) {
			t.Fatal("unexpected edit revision", got)
		}
		if increment > 0 {
			a.manage("PATCH", path, string(data), 409)
		}
	}
	const next = "https://login.new.example.test/callback"
	start := func(m identity.Member, uri, prompt string) (reply, string) {
		t.Helper()
		res, proof := a.authorization(exampleClientID, "openid offline_access "+scope, url.Values{"prompt": {prompt}, "redirect_uri": {uri}, "memberid_organization": {m.OrganizationID}})
		for range 5 {
			location := res.header.Get("Location")
			if res.status != 302 && res.status != 303 || strings.HasPrefix(location, uri+"?") {
				break
			}
			res = a.call(a.browser, "GET", location, nil, nil)
		}
		return res, proof
	}
	redeem := func(code, proof, uri string, status int) {
		t.Helper()
		form := apiCodeForm(code, proof)
		form.Set("redirect_uri", uri)
		res := a.call(browserClient(), "POST", "/oauth/token", form, map[string]string{"Authorization": basicCredential(exampleClientID, a.secret)})
		a.status(res, status)
	}
	// Begin on the original address. Adding a second destination affects
	// neither the pending request nor an already issued code.
	pending, proof := start(a.member, callback, "consent")
	a.status(pending, 200)
	code, verifier := a.apiCode(a.otherMember, scope)
	edit(1, callback, next)
	history := func() int {
		events, err := a.store.ManagementEvents(ctx, org, "", 0)
		if err != nil || len(events) == 0 || events[0].Action != "oidc.application.update" || !strings.Contains(string(events[0].Changes), next) {
			t.Fatal("missing redirect history", err)
		}
		return len(events)
	}
	before := history()
	edit(0, next, callback)
	if history() != before {
		t.Fatal("no-op produced a duplicate event")
	}
	redeem(code, verifier, callback, 200)
	redeem(a.completeAt(pending, a.member.ID, callback), proof, callback, 200)

	// A new origin is available to both organizations without new approval.
	for _, m := range []identity.Member{a.member, a.otherMember} {
		silent, p := start(m, next, "none")
		u, err := url.Parse(silent.header.Get("Location"))
		if err != nil || !strings.HasPrefix(silent.header.Get("Location"), next+"?") || u.Query().Get("code") == "" {
			t.Fatal("silent sign-in changed", silent.status, u.Query().Get("error"))
		}
		redeem(u.Query().Get("code"), p, next, 200)
	}
	oldCode, oldProof := a.apiCode(a.otherMember, scope)
	goneCode, goneProof := a.apiCode(a.member, scope)
	oldPage, _ := start(a.member, callback, "consent")
	keepPage, keepProof := start(a.member, next, "consent")
	ready, readyProof := start(a.otherMember, next, "consent")
	keepCode := a.completeAt(ready, a.otherMember.ID, next)
	edit(1, next)
	redeem(goneCode, goneProof, callback, 400)
	res, _ := a.authorization(exampleClientID, "openid", url.Values{"redirect_uri": {callback}})
	if res.status != 400 || res.header.Get("Location") != "" {
		t.Fatal("sent error to removed callback")
	}
	redeem(keepCode, readyProof, next, 200)
	redeem(a.completeAt(keepPage, a.member.ID, next), keepProof, next, 200)
	first = a.apiRefresh(first, "", r.DefaultURI, 200)["refresh_token"].(string)
	second = a.apiRefresh(second, "", r.DefaultURI, 200)["refresh_token"].(string)
	edit(1, next, callback)
	redeem(oldCode, oldProof, callback, 400)
	rejected := a.submit(oldPage.body, "continue", url.Values{"member": {a.member.ID}, "consent": {"yes"}})
	if rejected.status < 400 || rejected.header.Get("Location") != "" {
		t.Fatal("resumed an interrupted request", rejected.status)
	}
	fresh, p := a.apiCode(a.member, scope)
	redeem(fresh, p, next, 400)
	a.decide(other, r.ID, `[{"authority":"consumer","scopes":[]}]`, 200)
	a.invalidRefresh(exampleClientID, second)
	a.apiRefresh(first, "", r.DefaultURI, 200)
}
