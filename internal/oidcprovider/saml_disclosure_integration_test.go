//go:build integration

package oidcprovider

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"strings"
	"testing"

	"github.com/crewjam/saml"
	"github.com/zhizhun-tech/memberid/internal/identity"
)

// Start a real organization-scoped request and retain the continuation so
// management edits can be exercised between admission and issuance.
func (f *fixture) startSAMLUse(sp identity.SAMLServiceProvider, org string, passive bool) string {
	f.t.Helper()
	path := "/saml/organizations/" + org + "/sso"
	request := samlURL(f.t, f, sp, func(input *saml.AuthnRequest) {
		input.Destination = f.server.URL + path
		input.IsPassive = &passive
	})
	start := f.call(f.browser, "GET", path+strings.TrimPrefix(request, "/saml/sso"), nil, nil)
	f.status(start, 303)
	return start.header.Get("Location")
}

func (f *fixture) samlConsentPage(sp identity.SAMLServiceProvider, m identity.Member) reply {
	f.t.Helper()
	page := f.call(f.browser, "GET", f.startSAMLUse(sp, m.OrganizationID, false), nil, nil)
	f.status(page, 200)
	return page
}

func (f *fixture) acceptSAML(page reply, m identity.Member) reply {
	f.t.Helper()
	return f.submit(page.body, "continue", url.Values{"member": {m.ID}, "consent": {"yes"}})
}

const emailURI = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress"

func checkSAMLFields(t *testing.T, response saml.Response, want map[string]string) string {
	t.Helper()
	if response.Assertion == nil {
		t.Fatal("expected a signed assertion")
	}
	got := map[string]string{}
	for _, statement := range response.Assertion.AttributeStatements {
		for _, attr := range statement.Attributes {
			format := "urn:oasis:names:tc:SAML:2.0:attrname-format:basic"
			if attr.Name == emailURI {
				format = "urn:oasis:names:tc:SAML:2.0:attrname-format:uri"
			}
			if _, dup := got[attr.Name]; dup || len(attr.Values) != 1 || attr.NameFormat != format {
				t.Fatal("ambiguous SAML attribute", attr.Name)
			}
			got[attr.Name] = attr.Values[0].Value
		}
	}
	if !maps.Equal(got, want) {
		t.Fatalf("attributes %v, want %v", got, want)
	}
	return response.Assertion.Subject.NameID.Value
}

func TestSAMLSharedDisclosure(t *testing.T) {
	a := newAccessFixture(t)
	ctx, op := t.Context(), identity.OperatorPrincipal()
	enableSAML(t, a.fixture)
	m, n := a.member, a.otherMember
	org, other, third := m.OrganizationID, n.OrganizationID, a.store.SystemOrganizationID()
	base := appRoot + org + "/saml-service-providers"
	created := a.manage("POST", base, `{"displayName":"Shared","entityId":"urn:example:shared","acsUrl":"https://shared.example.test/acs","enabled":true,"allowUnsignedRequests":true,"allowMissingUsername":true,"enrollmentMode":"open"}`, 201)
	id := created["id"].(string)
	path := base + "/" + id
	enrollment := func(owner string) string { return appRoot + owner + "/saml-service-providers/" + id + "/enablement" }
	disclosure := func(owner string, attrs string) int64 {
		t.Helper()
		value := a.manage("GET", appRoot+owner+"/saml-application-uses/"+id, "", 200)
		current := value["disclosure"].(map[string]any)
		fields, err := json.Marshal(current["attributes"])
		if err != nil || string(fields) != attrs {
			t.Fatal("wrong local disclosure", value, err)
		}
		return int64(current["revision"].(float64))
	}
	const all = `["DisplayName","Email","OrganizationID"]`
	ownerRevision := disclosure(org, all)
	a.manage("PUT", enrollment(other), `{"enabled":true}`, 200)
	rev := disclosure(other, all)
	a.manage("PUT", enrollment(third), `{"enabled":true,"attributes":[]}`, 200)
	disclosure(third, "[]")
	read := func() identity.SAMLServiceProvider {
		t.Helper()
		sp, err := a.store.SAMLServiceProvider(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return sp
	}
	sp := read()
	store := func() {
		t.Helper()
		var err error
		sp, err = a.store.PutSAMLServiceProvider(ctx, op, sp, false)
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, member := range []identity.Member{m, n} {
		if _, err := a.store.SetMemberPassword(ctx, op, member.OrganizationID, member.ID, "alex"); err != nil {
			t.Fatal(err)
		}
	}
	sp.UsernameTemplates = identity.SAMLUsernameTemplates{org: "home-{username}", other: "other-{username}"}
	store()
	setEmail := func(member identity.Member, address string, revision int64) {
		t.Helper()
		if _, err := a.store.PutMemberEmail(ctx, op, member.OrganizationID, member.ID, identity.MemberEmailInput{Address: address, Revision: revision}); err != nil {
			t.Fatal(err)
		}
	}
	setEmail(m, "home@example.test", 0)
	page, nPage := a.samlConsentPage(sp, m), a.samlConsentPage(sp, n)
	sp.DisplayName = "Corrected"
	store()
	revision := sp.Revision
	events := func() int {
		history, err := a.store.ManagementEvents(ctx, org, "", 0)
		if err != nil {
			t.Fatal(err)
		}
		return len(history)
	}
	before := events()
	store()
	if sp.Revision != revision || events() != before {
		t.Fatal("equivalent registration emitted another revision or event")
	}
	finish := func(p reply, member identity.Member, fields map[string]string) string {
		t.Helper()
		return checkSAMLFields(t, verifySAMLResponse(t, a.fixture, sp, a.acceptSAML(p, member)), fields)
	}
	home := map[string]string{"name": m.DisplayName, "email": "home@example.test", "org_id": org, "username": "home-alex"}
	away := map[string]string{"name": n.DisplayName, "org_id": other, "username": "other-alex"}
	first, second := finish(page, m, home), finish(nPage, n, away)
	if first == second {
		t.Fatal("overlapping usernames linked Members")
	}
	setEmail(n, "other@example.test", 0)
	nPage = a.samlConsentPage(sp, n)
	if !strings.Contains(nPage.body, "Email") {
		t.Fatal("missing local email disclosure")
	}
	change := func(owner string, revision int64, attributes string, status int) {
		t.Helper()
		a.manage("PUT", enrollment(owner), fmt.Sprintf(`{"enabled":true,"expectedRevision":%d,"attributes":%s}`, revision, attributes), status)
	}
	const limited = `["DisplayName","OrganizationID"]`
	change(other, rev, limited, 200)
	change(other, rev, all, 409)
	rev = disclosure(other, limited)
	if finish(nPage, n, away) != second {
		t.Fatal("narrowing changed NameID")
	}
	page, nPage = a.samlConsentPage(sp, m), a.samlConsentPage(sp, n)
	if strings.Contains(nPage.body, "Email") || !strings.Contains(page.body, "Email") {
		t.Fatal("wrong disclosure at consent")
	}
	sp.UsernameTemplates[org] = "new-{username}"
	store()
	deny := func(result reply) {
		t.Helper()
		if strings.Contains(result.body, "SAMLResponse") {
			t.Fatal("issued for an obsolete request")
		}
	}
	deny(a.acceptSAML(page, m))
	if finish(nPage, n, away) != second {
		t.Fatal("another organization's edit interrupted login")
	}
	home["username"] = "new-alex"
	if finish(a.samlConsentPage(sp, m), m, home) != first {
		t.Fatal("mapping changed NameID")
	}
	nPage = a.samlConsentPage(sp, n)
	change(other, rev, all, 200)
	deny(a.acceptSAML(nPage, n))
	away["email"] = "other@example.test"
	finish(a.samlConsentPage(sp, n), n, away)
	change(other, disclosure(other, all), "[]", 200)
	empty := map[string]string{"username": "other-alex"}
	finish(a.samlConsentPage(sp, n), n, empty)
	change(org, ownerRevision, "[]", 200)
	a.manage("PUT", path, fmt.Sprintf(`{"id":%q,"revision":%d,"entityId":%q,"acsUrl":%q,"enabled":true,"allowUnsignedRequests":true,"attributes":%s}`, id, sp.Revision, sp.EntityID, sp.ACSURL, all), 409)
	disclosure(org, "[]")
	change(org, disclosure(org, "[]"), all, 200)
	page = a.samlConsentPage(sp, m)
	sp.ACSURL = "https://replacement.example.test/acs"
	store()
	deny(a.acceptSAML(page, m))
	if finish(a.samlConsentPage(sp, m), m, home) != first || finish(a.samlConsentPage(sp, n), n, empty) != second {
		t.Fatal("ACS update changed identity")
	}
	sp.Preauthorized = true
	store()
	doPassive := func(location string) reply { return a.call(a.browser, "GET", location, nil, nil) }
	passive := func(member identity.Member, fields map[string]string) string {
		t.Helper()
		return checkSAMLFields(t, verifySAMLResponse(t, a.fixture, sp, doPassive(a.startSAMLUse(sp, member.OrganizationID, true))), fields)
	}
	stale := a.startSAMLUse(sp, org, true)
	sp.ACSURL = "https://current.example.test/acs"
	store()
	deny(doPassive(stale))
	if passive(m, home) != first || passive(n, empty) != second {
		t.Fatal("passive identity changed")
	}
	setEmail(m, "", 1)
	delete(home, "email")
	passive(m, home)
	pending := a.startSAMLUse(sp, other, true)
	sp.UsernameTemplates[org] = "edited-{username}"
	store()
	checkSAMLFields(t, verifySAMLResponse(t, a.fixture, sp, doPassive(pending)), empty)
	disclosure(third, "[]")
}

func TestSAMLOutputNames(t *testing.T) {
	a := newAccessFixture(t)
	separate := enableSAML(t, a.fixture)
	m, n := a.member, a.otherMember
	org, other := m.OrganizationID, n.OrganizationID
	for _, member := range []identity.Member{m, n} {
		if _, err := a.store.SetMemberPassword(t.Context(), identity.OperatorPrincipal(), member.OrganizationID, member.ID, "alex"); err != nil {
			t.Fatal(err)
		}
		if _, err := a.store.PutMemberEmail(t.Context(), identity.OperatorPrincipal(), member.OrganizationID, member.ID, identity.MemberEmailInput{Address: "alex@example.test"}); err != nil {
			t.Fatal(err)
		}
	}
	base := appRoot + org + "/saml-service-providers"
	const settings = `"entityId":"urn:example:names","acsUrl":"https://named.example.test/acs","enabled":true,"allowUnsignedRequests":true,"allowMissingUsername":true,"enrollmentMode":"open"`
	created := a.manage("POST", base, `{`+settings+`,"outputNames":{"Email":"User.Email"}}`, 201)
	id := created["id"].(string)
	path := base + "/" + id
	foreign := appRoot + other + "/saml-service-providers/" + id
	a.manage("PUT", foreign+"/enablement", `{"enabled":true,"attributes":["DisplayName"]}`, 200)
	a.manage("PUT", foreign+"/enablement", `{"enabled":true,"outputNames":{"Email":"leak"}}`, 400)
	read := func() identity.SAMLServiceProvider {
		t.Helper()
		sp, err := a.store.SAMLServiceProvider(t.Context(), id)
		if err != nil {
			t.Fatal(err)
		}
		return sp
	}
	sp := read()
	if a.manage("GET", path, "", 200)["outputNames"].(map[string]any)["Email"] != "User.Email" {
		t.Fatal("missing override")
	}
	body := func(names string) string {
		return fmt.Sprintf(`{%s,"id":%q,"revision":%d,"usernameTemplates":{%q:"home-{username}",%q:"away-{username}"}%s}`, settings, id, sp.Revision, org, other, names)
	}
	for _, invalid := range []string{`{"Email":"name"}`, `{"Email":"x","Username":"x"}`, `{"Email":""}`, `{"Email":"includes space"}`, `{"Email":"/relative"}`, `{"Email":"https://"}`, `{"NameID":"subject"}`} {
		a.manage("PUT", path, body(`,"outputNames":`+invalid), 400)
	}
	stale := body("")
	a.manage("PUT", foreign, stale, 404)
	a.manage("PUT", path, stale, 200)
	a.manage("PUT", path, stale, 409)
	sp = read()
	finish := func(p reply, member identity.Member, want map[string]string) string {
		t.Helper()
		return checkSAMLFields(t, verifySAMLResponse(t, a.fixture, sp, a.acceptSAML(p, member)), want)
	}
	home := map[string]string{"User.Email": "alex@example.test", "username": "home-alex", "name": m.DisplayName, "org_id": org}
	away := map[string]string{"username": "away-alex", "name": n.DisplayName}
	first := finish(a.samlConsentPage(sp, m), m, home)
	second := finish(a.samlConsentPage(sp, n), n, away)
	page, otherPage := a.samlConsentPage(sp, m), a.samlConsentPage(sp, n)
	a.manage("PUT", path, body(`,"outputNames":{"Email":"`+emailURI+`","Username":"User.Login"}`), 200)
	sp = read()
	home[emailURI] = home["User.Email"]
	delete(home, "User.Email")
	for _, v := range []map[string]string{home, away} {
		v["User.Login"] = v["username"]
		delete(v, "username")
	}
	if finish(page, m, home) != first || finish(otherPage, n, away) != second {
		t.Fatal("names changed identity")
	}
	response := verifySAMLResponse(t, a.fixture, separate, a.acceptSAML(a.samlConsentPage(separate, m), m))
	if checkSAMLFields(t, response, map[string]string{"name": m.DisplayName}) == first {
		t.Fatal("SP identity shared")
	}
	a.manage("PUT", path, body(`,"outputNames":{}`), 200)
	sp = read()
	revision := sp.Revision
	a.manage("PUT", path, body(`,"outputNames":{"Email":"email"}`), 200)
	if read().Revision != revision || len(sp.OutputNames) != 0 {
		t.Fatal("default override changed effective registration")
	}
	if finish(a.samlConsentPage(sp, m), m, map[string]string{"email": "alex@example.test", "username": "home-alex", "name": m.DisplayName, "org_id": org}) != first {
		t.Fatal("reset changed identity")
	}
}
