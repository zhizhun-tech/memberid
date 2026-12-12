//go:build integration

package oidcprovider

import (
	"net/url"
	"strings"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/identity"
)

func TestInstallationFooterPages(t *testing.T) {
	f := newFixture(t)
	get := func(path string) reply { return f.call(f.browser, "GET", path, nil, nil) }
	if r := get("/signed-out"); r.body != "Signed out of MemberID. You may close this page.\n" {
		t.Fatal("unconfigured sign-out result changed")
	}
	target := "https://example.invalid/privacy?a=1&b=2#terms"
	f.service.configuration.Footer.Items = []config.FooterItem{
		{Text: "© <Example>"}, {Text: "Terms & privacy", URL: &target}, {Text: "Support"},
	}
	check := func(r reply, status int) {
		t.Helper()
		f.status(r, status)
		_, footer, ok := strings.Cut(r.body, "</main>")
		if !ok || strings.Count(r.body, "<footer") != 1 {
			t.Fatal("expected one footer after the page controls")
		}
		for _, marker := range []string{
			"<footer", "<span>© &lt;Example&gt;</span>",
			`href="https://example.invalid/privacy?a=1&amp;b=2#terms"`,
			">Terms &amp; privacy</a>", "<span>Support</span>", "</footer>",
		} {
			_, footer, ok = strings.Cut(footer, marker)
			if !ok {
				t.Fatalf("missing or out-of-order footer content %q", marker)
			}
		}
	}
	enableDingTalk(t, f, true)
	check(get("/login"), 200)
	check(f.signIns(), 401)
	if err := f.store.SetAdministrator(t.Context(), identity.OperatorPrincipal(), f.member.OrganizationID, f.member.ID, true); err != nil {
		t.Fatal(err)
	}
	server := consoleFixture(t, f)
	check(get(server.URL+"/auth/callback"), 400)
	login := consoleLoginTo(t, f, server, f.member.ID, "/members")
	if login.header.Get("Location") != "/members" || strings.Contains(login.body, "site-footer") {
		t.Fatal("footer changed console redirect")
	}
	index := get(server.URL + "/members")
	f.status(index, 200)
	if !strings.Contains(index.body, `"url":"https://example.invalid/privacy`) || strings.Contains(index.body, f.service.configuration.Secrets.ProtocolKey) {
		t.Fatal("signed-in console must receive only public footer data")
	}
	for _, path := range []string{"/.well-known/openid-configuration", server.URL + "/api/session"} {
		r := get(path)
		f.status(r, 200)
		if strings.Contains(r.body, "example.invalid/privacy") || strings.Contains(r.body, "site-footer") {
			t.Fatal("footer leaked into a protocol or API response")
		}
	}
	for _, path := range []string{"/account", signInsPath, phoneAccountPath, accountPath} {
		check(get(path+"?memberId="+f.member.ID), 200)
	}
	sp := enableSAML(t, f)
	consent := samlPage(t, f, sp)
	check(consent, 200)
	post := f.submit(consent.body, "continue", url.Values{"member": {f.member.ID}, "consent": {"yes"}})
	verifySAMLResponse(t, f, sp, post)
	if strings.Contains(post.body, "site-footer") || !strings.Contains(post.body, ".submit()") {
		t.Fatal("footer changed automatic SAML submission")
	}
	page := get("/oauth/logout")
	check(page, 200)
	check(f.logoutConfirmation(page, "cancel"), 200)
	redirect := f.logoutConfirmation(page, "confirm")
	f.status(redirect, 302)
	if redirect.header.Get("Location") != f.server.URL+"/signed-out" {
		t.Fatal("footer changed logout redirect")
	}
	check(get("/signed-out"), 200)
}
