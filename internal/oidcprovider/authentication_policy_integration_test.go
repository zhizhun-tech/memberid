//go:build integration

package oidcprovider

import (
	"encoding/json"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/crewjam/saml"
	"github.com/zhizhun-tech/memberid/internal/identity"
)

func TestApplicationAuthenticationPolicy(t *testing.T) {
	s := newSAMLIdentityFixture(t)
	org := s.member.OrganizationID
	server := managementFixture(t, s.fixture, s.fixture.store, s.ding, s.feishu)
	server.signIn(s.fixture, s.member.ID)
	admin := s.browser
	base := "/api/v1/organizations/" + org
	samlPath := base + "/saml-service-providers/" + s.sp.ID + "/authentication-policy"
	oidcPath := base + "/oidc-applications/" + exampleClientID + "/authentication-policy"
	put := func(path, body string, status int) {
		t.Helper()
		browser := s.browser
		s.browser = admin
		defer func() { s.browser = browser }()
		server.request("PUT", path, body, status)
	}
	second := server.request("POST", base+"/providers/dingtalk", `{"displayName":"Alternate","tenantId":"example-corp","clientId":"alternate-client","clientSecret":"synthetic-alternate","enabled":true}`, 200)["id"].(string)
	providers, err := s.store.Providers(t.Context(), s.otherMember.OrganizationID)
	if err != nil || len(providers) == 0 {
		t.Fatal(err)
	}
	restricted := `{"publisherMethods":["dingtalk","feishu"],"methods":["dingtalk"],"dingTalkProviderIds":["` + s.providers["dingtalk"] + `"]}`
	put(samlPath, strings.Replace(restricted, s.providers["dingtalk"], providers[0].ID, 1), 400)
	put(samlPath, strings.Replace(restricted, s.providers["dingtalk"], s.providers["feishu"], 1), 400)
	put(samlPath, `{"methods":[]}`, 400)
	put(strings.Replace(samlPath, org, s.otherMember.OrganizationID, 1), restricted, 403)
	page := s.authenticate("password")
	first := verifySAMLResponse(t, s.fixture, s.sp, s.completeSAML(page))
	page = samlPage(t, s.fixture, s.sp)
	put(samlPath, restricted, 200)
	stale := s.completeSAML(page)
	if strings.Contains(stale.body, "SAMLResponse") {
		t.Fatal("stale password accepted")
	}
	page = samlPage(t, s.fixture, s.sp)
	if !strings.Contains(page.body, s.providers["dingtalk"]) || strings.Contains(page.body, second) || strings.Contains(page.body, `value="password"`) || strings.Contains(page.body, `value="send"`) {
		t.Fatal("offered a disallowed sign-in")
	}
	s.status(s.submit(page.body, "password", url.Values{"username": {"saml-member"}, "password": {s.password}}), 403)
	s.status(s.submit(page.body, "send", url.Values{"phone": {"+8619900000001"}}), 403)
	s.status(s.submitDirect(page, "/login/"+org, "dingtalk", url.Values{"organization": {org}, "provider": {second}}), 403)
	passive := samlURL(t, s.fixture, s.sp, func(a *saml.AuthnRequest) { a.IsPassive = new(true) })
	start := s.call(s.browser, "GET", passive, nil, nil)
	s.status(start, 303)
	denied := verifySAMLResponse(t, s.fixture, s.sp, s.call(s.browser, "GET", start.header.Get("Location"), nil, nil))
	if denied.Assertion != nil || denied.Status.StatusCode.StatusCode.Value != saml.StatusNoPassive {
		t.Fatal("passive login reused password")
	}
	// The same session can still sign into the unrestricted OIDC client.
	oidcPage, verifier := s.loginPage(exampleClientID, "openid")
	code := s.complete(oidcPage, s.member.ID)
	put(oidcPath, restricted, 200)
	s.status(s.exchange(exampleClientID, code, verifier), 400)
	oidcPage, _ = s.loginPage(exampleClientID, "openid")
	if strings.Contains(oidcPage.body, `value="password"`) || !strings.Contains(oidcPage.body, s.providers["dingtalk"]) {
		t.Fatal("OIDC policy not applied")
	}
	approved := s.authenticate("dingtalk")
	after := verifySAMLResponse(t, s.fixture, s.sp, s.completeSAML(approved))
	if after.Assertion.Subject.NameID.Value != first.Assertion.Subject.NameID.Value {
		t.Fatal("NameID changed")
	}
	oidcPage, verifier = s.loginPage(exampleClientID, "openid")
	s.status(s.exchange(exampleClientID, s.complete(oidcPage, s.member.ID), verifier), 200)
	put(oidcPath, strings.Replace(restricted, s.providers["dingtalk"], second, 1), 200)
	oidcPage, _ = s.loginPage(exampleClientID, "openid")
	if strings.Contains(oidcPage.body, s.providers["dingtalk"]) || !strings.Contains(oidcPage.body, second) {
		t.Fatal("session from different source accepted")
	}
	var count int
	if err := s.store.Database().QueryRow(t.Context(), `SELECT count(*) FROM management_events WHERE action LIKE '%.authentication.update' AND organization_id=$1`, org).Scan(&count); err != nil || count != 3 {
		t.Fatal("policy audit", count, err)
	}
}

func TestSharedAuthenticationPolicy(t *testing.T) {
	s := newSAMLIdentityFixture(t)
	org, other := s.member.OrganizationID, s.otherMember.OrganizationID
	s.sp.EnrollmentMode = identity.SAMLOpen
	sp, err := s.store.PutSAMLServiceProvider(t.Context(), identity.OperatorPrincipal(), s.sp, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.store.SetSAMLEnablement(t.Context(), identity.OperatorPrincipal(), other, sp.ID, true); err != nil {
		t.Fatal(err)
	}
	if err := s.store.SetAdministrator(t.Context(), identity.OperatorPrincipal(), other, s.otherMember.ID, true); err != nil {
		t.Fatal(err)
	}
	providers, err := s.store.Providers(t.Context(), other)
	if err != nil || len(providers) == 0 {
		t.Fatal(err)
	}
	server := managementFixture(t, s.fixture, s.fixture.store, s.ding, s.feishu)
	for _, m := range []identity.Member{s.member, s.otherMember} {
		server.signIn(s.fixture, m.ID)
		path := "/api/v1/organizations/" + m.OrganizationID + "/saml-service-providers/" + sp.ID + "/authentication-policy"
		provider := s.providers["dingtalk"]
		if m.OrganizationID == other {
			provider = providers[0].ID
			current := server.request("GET", path, "", 200)
			data, _ := json.Marshal(current)
			if strings.Contains(string(data), s.providers["dingtalk"]) {
				t.Fatal("owner source disclosed")
			}
			server.request("PUT", path, `{"publisherMethods":["password"],"methods":["password"]}`, 403)
		}
		server.request("PUT", path, `{"publisherMethods":["dingtalk"],"methods":["password","dingtalk"],"dingTalkProviderIds":["`+provider+`"]}`, 200)
		check := appRoot + m.OrganizationID + "/applications/" + sp.ID + "/configuration-check"
		got := server.request("GET", check, "", 200)
		raw, _ := json.Marshal(got)
		if len(got["methods"].([]any)) != 1 || got["methods"].([]any)[0] != "dingtalk" || got["owner"] != (m.OrganizationID == org) || strings.Contains(string(raw), s.providers["dingtalk"]) || strings.Contains(string(raw), providers[0].ID) {
			t.Fatal(got)
		}
		if m.OrganizationID == other {
			server.request("GET", appRoot+org+"/applications/"+sp.ID+"/configuration-check", "", 403)
			server.request("PUT", path, `{"publisherMethods":["dingtalk"],"methods":["password"]}`, 200)
			denied := server.request("GET", check, "", 200)
			if len(denied["methods"].([]any)) != 0 || !slices.Contains(denied["blockers"].([]any), any("noMethod")) {
				t.Fatal(denied)
			}
			server.request("PUT", path, `{"publisherMethods":["dingtalk"],"methods":["dingtalk"],"dingTalkProviderIds":["`+provider+`"]}`, 200)
		}
	}
	for _, id := range []string{org, other} {
		p, err := identity.ApplicationAuthentication(t.Context(), s.store.Database(), true, id, sp.ID)
		if err != nil || p.Allows("password", "") || p.Allows("dingtalk", s.providers["dingtalk"]) != (id == org) || p.Allows("dingtalk", providers[0].ID) != (id == other) {
			t.Fatal(id, p, err)
		}
	}
}
