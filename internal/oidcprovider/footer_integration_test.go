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
	if r := get("/signed-out"); !strings.Contains(r.body, "Sign-out complete") || !strings.Contains(r.body, `href="/login"`) || strings.Contains(r.body, "<footer") {
		t.Fatal("missing account navigation or unexpected footer on sign-out result")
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
	server := adminFixture(t, f)
	server.signIn(f, f.member.ID)
	actor := server.request("GET", "/api/v1/me", "", 200)
	if _, ok := actor["footer"]; ok {
		t.Fatal("footer leaked into an API response")
	}
	for _, path := range []string{"/.well-known/openid-configuration"} {
		r := get(path)
		f.status(r, 200)
		if strings.Contains(r.body, "example.invalid/privacy") || strings.Contains(r.body, "site-footer") {
			t.Fatal("footer leaked into a protocol or API response")
		}
	}
	for _, path := range []string{"/account", signInsPath, permissionsPath, phoneAccountPath, accountPath} {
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
