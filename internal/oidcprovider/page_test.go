package oidcprovider

import (
	"bytes"
	"html/template"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/identity"
)

func TestWriteHTMLPage(t *testing.T) {
	login := pageData{
		ProviderEnabled: true, Providers: []identity.Provider{{Type: "dingtalk"}},
		Request: &authorizationRequest{}, Nonce: "example-nonce",
	}
	brokenProvider := struct {
		pageData
		Providers []string
	}{login, []string{"missing provider fields"}}
	for _, tc := range []struct {
		page           *template.Template
		valid, invalid any
	}{
		{loginPage, login, brokenProvider},
		{accountPage, accountPageData{}, struct{}{}},
		{phoneAccountPage, phoneAccountPageData{}, struct{}{}},
		{accountHomePage, map[string]any{"Member": identity.Member{}, "Navigation": accountNavigation{Current: "methods"}}, struct{}{}},
		{logoutPage, logoutPageData{Request: "example-confirmation", Impact: &logoutImpact{Title: "End this sign-in?"}}, struct{}{}},
	} {
		t.Run(tc.page.Name(), func(t *testing.T) {
			var want bytes.Buffer
			if err := tc.page.Execute(&want, tc.valid); err != nil {
				t.Fatal(err)
			}
			success := httptest.NewRecorder()
			success.Header().Set("Content-Security-Policy", "default-src 'none'")
			writeHTMLPage(success, tc.page, tc.valid)
			if strings.Contains(success.Body.String(), "site-footer") {
				t.Fatal("unconfigured page reserved a footer")
			}
			if success.Code != http.StatusOK || !bytes.Equal(success.Body.Bytes(), want.Bytes()) ||
				success.Header().Get("Content-Type") != "text/html; charset=utf-8" || success.Header().Get("Content-Security-Policy") != "default-src 'none'" {
				t.Fatal("successful render changed the response")
			}
			failure := httptest.NewRecorder()
			writeHTMLPage(failure, tc.page, tc.invalid)
			if failure.Code != http.StatusInternalServerError || failure.Body.String() != "Unable to display this page.\n" ||
				failure.Header().Get("Content-Type") != "text/plain; charset=utf-8" {
				t.Fatal("template failure must return a generic text error and discard partial HTML")
			}
		})
	}
}

func TestMethodProviderLabels(t *testing.T) {
	var body bytes.Buffer
	page := methodsPageData{Methods: []linkedMethod{
		{Name: "DingTalk", Detail: "DingTalk", Used: true},
		{Name: "Feishu", Detail: "Operations"},
	}}
	if err := accountHomePage.Execute(&body, page); err != nil {
		t.Fatal(err)
	}
	if strings.Count(body.String(), "DingTalk") != 1 || !strings.Contains(body.String(), "Feishu · <bdi>Operations</bdi>") {
		t.Fatal("show custom provider names without repeating the method")
	}
}

func TestAccountNavigationDistinguishesEqualNames(t *testing.T) {
	for _, current := range []string{"member-one", "member-two"} {
		var body bytes.Buffer
		data := accountNavigation{Current: "methods", Name: "Same <Name>", OrgName: "Same Team", MemberID: current, OrgID: "team-" + current}
		for _, partial := range []string{"account-nav", "account-identity"} {
			if err := accountHomePage.ExecuteTemplate(&body, partial, data); err != nil {
				t.Fatal(err)
			}
		}
		for _, marker := range []string{
			"Same &lt;Name&gt;", "Same Team", "<code>" + current + "</code>", "<code>team-" + current + "</code>",
			`href="/login"`, `href="/account?memberId=` + current + `" aria-current="page"`,
			`href="/account/sign-ins?memberId=` + current + `"`, `href="/account/permissions?memberId=` + current + `"`,
		} {
			if !strings.Contains(body.String(), marker) {
				t.Errorf("missing %q in account navigation", marker)
			}
		}
	}
}

func TestExternalBrowserGuidance(t *testing.T) {
	providers := []identity.Provider{{Type: "dingtalk", DisplayName: "DingTalk"}, {Type: "feishu", DisplayName: "Feishu"}}
	login := pageData{Request: &authorizationRequest{}, ProviderEnabled: true, Providers: providers}
	check := func(page *template.Template, data any, buttons int, purpose string) {
		t.Helper()
		var body bytes.Buffer
		if err := page.Execute(&body, data); err != nil {
			t.Fatal(err)
		}
		html := body.String()
		if strings.Count(html, `aria-describedby="external-browser"`) != buttons {
			t.Fatal("missing or misplaced browser guidance", purpose)
		}
		if buttons == 0 {
			if strings.Contains(html, `id="external-browser"`) {
				t.Fatal("guidance without an available action")
			}
			return
		}
		if strings.Count(html, `id="external-browser"`) != 1 || strings.Index(html, `id="external-browser"`) > strings.Index(html, `aria-describedby="external-browser"`) || !strings.Contains(html, purpose) || !strings.Contains(html, "Keep this browser window open") || !strings.Contains(html, "If you closed it") {
			t.Fatal("missing guidance before authorization", purpose)
		}
	}
	check(loginPage, login, 2, "finish signing in")
	login.Providers = nil
	check(loginPage, login, 0, "no providers")
	for _, provider := range providers {
		link := accountPageData{ProviderLabel: provider.DisplayName, CanLink: true, Providers: []identity.Provider{provider}}
		check(accountPage, link, 1, "finish linking "+provider.DisplayName)
		link.CanLink = false
		check(accountPage, link, 0, "unavailable")
	}
}

func TestLoginPageShowsOnlyCurrentStep(t *testing.T) {
	tests := []struct {
		name    string
		data    pageData
		visible []string
		hidden  []string
	}{
		{
			name:    "organization selection",
			data:    pageData{PasswordEnabled: true, PhoneEnabled: true, ProviderEnabled: true, OrganizationRequired: true},
			visible: []string{`id="organization"`, `value="choose-organization"`, `id="username"`},
			hidden:  []string{`id="phone"`, `id="code"`, `id="member"`, `value="cancel"`, `value="continue"`},
		},
		{
			name:    "authentication choices",
			data:    pageData{PasswordEnabled: true, PhoneEnabled: true, ProviderEnabled: true, Action: "/login/org_example", Providers: []identity.Provider{{ID: "provider", Type: "dingtalk", DisplayName: "DingTalk"}}},
			visible: []string{`id="username"`, `id="phone"`, `id="code"`, `value="verify" disabled`, `aria-controls="sms"`},
			hidden:  []string{`id="organization"`, `id="member"`, `value="cancel"`, `value="continue"`},
		},
		{
			name:    "phone verification",
			data:    pageData{PasswordEnabled: true, PhoneEnabled: true, ProviderEnabled: true, Pending: true, PhonePending: true},
			visible: []string{`id="phone"`, `id="code"`, `value="cancel"`},
			hidden:  []string{`id="username"`, `id="organization"`, `id="member"`, `value="continue"`},
		},
		{
			name:    "external verification",
			data:    pageData{PasswordEnabled: true, PhoneEnabled: true, ProviderEnabled: true, Pending: true},
			visible: []string{`value="cancel"`},
			hidden:  []string{`id="username"`, `id="phone"`, `id="organization"`, `id="code"`, `id="member"`, `value="continue"`},
		},
		{
			name:    "verified identity",
			data:    pageData{PasswordEnabled: true, PhoneEnabled: true, ProviderEnabled: true, Verified: true},
			visible: []string{`id="member"`, `value="continue"`, `value="cancel"`},
			hidden:  []string{`id="username"`, `id="phone"`, `id="organization"`, `id="code"`},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			data := test.data
			data.Request = &authorizationRequest{}
			var body bytes.Buffer
			if err := loginPage.Execute(&body, data); err != nil {
				t.Fatal(err)
			}
			for _, marker := range test.visible {
				if !strings.Contains(body.String(), marker) {
					t.Errorf("visible control %s is missing", marker)
				}
			}
			for _, marker := range test.hidden {
				if strings.Contains(body.String(), marker) {
					t.Errorf("inactive control %s is rendered", marker)
				}
			}
		})
	}
}
