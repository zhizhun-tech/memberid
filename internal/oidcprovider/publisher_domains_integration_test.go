//go:build integration

package oidcprovider

import (
	"fmt"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/identity"
)

func (f *fixture) publisherDomain(owner, name string) string {
	f.t.Helper()
	var id string
	if err := f.store.Database().QueryRow(f.t.Context(), `INSERT INTO organization_domains(organization_id,name,verified_at)
 VALUES($1,$2,now()) RETURNING id::text`, identity.ParseKey[identity.Organization](owner), name).Scan(&id); err != nil {
		f.t.Fatal(err)
	}
	return id
}

func setPublisher(before, next string) string {
	return fmt.Sprintf(`{"operation":"set","expectedDomainId":%q,"domainId":%q}`, before, next)
}

func domainDecision(view map[string]any, action string) string {
	return fmt.Sprintf(`{"operation":%q,"review":%q,"reason":"Reviewed ownership evidence"}`, action, view["review"])
}

func TestApplicationPublisherDomains(t *testing.T) {
	a := newApplicationAPI(t)
	org, other := a.owner.OrganizationID, a.consumer.OrganizationID
	owner, consumer := appRoot+org, appRoot+other
	app := "/oidc-applications/" + exampleClientID
	path := owner + app + "/publisher-domain"
	if initial := a.request(a.owner, "GET", path, "", 200); initial["domainId"] != "" || initial["name"] != "" {
		t.Fatal(initial)
	}
	first := a.publisherDomain(org, "first.example.test")
	second := a.publisherDomain(org, "second.example.test")
	foreign := a.publisherDomain(other, "foreign.example.test")
	pending := a.request(a.owner, "POST", owner+"/domains", `{"name":"pending.example.test"}`, 200)
	a.request(a.consumer, "PUT", path, setPublisher("", foreign), 403)
	a.request(a.owner, "PUT", path, setPublisher("", foreign), 404)
	a.request(a.owner, "PUT", path, setPublisher("", pending["id"].(string)), 404)
	a.request(a.owner, "PUT", path, `{"operation":"set","expectedDomainId":""}`, 400)
	if selected := a.request(a.owner, "PUT", path, setPublisher("", first), 200); selected["name"] != "first.example.test" {
		t.Fatal(selected)
	}
	a.request(a.owner, "PUT", path, setPublisher("", second), 409)
	blocked := a.request(a.owner, "POST", owner+"/domains/"+first, `{"operation":"remove"}`, 200)
	if blocked["outcome"] != "inUse" || blocked["references"].([]any)[0] != "OIDC "+exampleClientID {
		t.Fatal(blocked)
	}
	consent := func(name string) {
		t.Helper()
		start, _ := a.authorization(exampleClientID, "openid profile", url.Values{"prompt": {"consent"}, "login_hint": {a.owner.ID}})
		a.status(start, 302)
		page := a.call(a.browser, "GET", start.header.Get("Location"), nil, nil)
		a.status(page, 200)
		if strings.Contains(page.body, "Verified publisher domain") != (name != "") || name != "" && !strings.Contains(page.body, "<bdi>"+name+"</bdi>") || strings.Contains(page.body, pending["txtValue"].(string)) || strings.Contains(page.body, "foreign.example.test") {
			t.Fatal("wrong publisher on the consent page")
		}
	}
	consent("first.example.test")
	a.request(a.owner, "PUT", owner+app+"/audience", `{"audience":"enrollable","expectedRevision":1}`, 200)
	use := consumer + "/oidc-application-uses/" + exampleClientID
	check := func(want any) {
		t.Helper()
		view := a.request(a.consumer, "GET", use, "", 200)
		if view["publisherDomain"] != want || view["ownerOrganizationId"] != org || view["domainId"] != nil || view["txtValue"] != nil {
			t.Fatal(view)
		}
	}
	check("first.example.test")
	lookalike := "Example Teams"
	if _, err := a.store.UpdateOrganization(t.Context(), identity.OperatorPrincipal(), a.third.OrganizationID, identity.OrganizationChange{DisplayName: &lookalike}); err != nil {
		t.Fatal(err)
	}
	regs := appRoot + a.third.OrganizationID + "/oidc-applications"
	otherApp := a.request(a.third, "POST", regs, `{"displayName":"Workspace","audience":"enrollable","redirectUris":["https://workspace.example.test/cb"]}`, 200)["application"].(map[string]any)["clientId"].(string)
	third := a.publisherDomain(a.third.OrganizationID, "teams.example.test")
	a.request(a.third, "PUT", regs+"/"+otherApp+"/publisher-domain", setPublisher("", third), 200)
	if view := a.request(a.consumer, "GET", consumer+"/oidc-application-uses/"+otherApp, "", 200); view["ownerName"] != lookalike || view["publisherDomain"] != "teams.example.test" || view["ownerOrganizationId"] != a.third.OrganizationID {
		t.Fatal("wrong publisher for a similar name", view)
	}
	check("first.example.test")
	a.request(a.consumer, "PUT", consumer+app+"/enablement", `{"enabled":true}`, 200)
	a.request(a.consumer, "PUT", consumer+app+"/publisher-domain", setPublisher(first, foreign), 404)
	a.request(a.platform, "PUT", path, setPublisher(first, second), 200)
	check("second.example.test")
	a.request(a.owner, "POST", owner+"/domains/"+first, `{"operation":"remove"}`, 200)
	a.request(a.owner, "PUT", path, setPublisher(second, first), 404)
	a.request(a.owner, "PUT", path, fmt.Sprintf(`{"operation":"clear","expectedDomainId":%q}`, second), 200)
	check(nil)
	consent("")
	a.request(a.owner, "PUT", path, setPublisher("", second), 200)
	endpoint := owner + "/domains/" + second + "/review"
	a.request(a.owner, "GET", endpoint, "", 403)
	before := a.request(a.platform, "GET", endpoint, "", 200)
	if len(before["references"].([]any)) != 1 {
		t.Fatal(before)
	}
	a.request(a.owner, "POST", endpoint, domainDecision(before, "release"), 403)
	paused := a.request(a.platform, "POST", endpoint, domainDecision(before, "suspend"), 200)
	check(nil)
	consent("")
	a.request(a.platform, "POST", endpoint, domainDecision(before, "release"), 409)
	kept := a.request(a.platform, "POST", endpoint, domainDecision(paused, "dismiss"), 200)
	check("second.example.test")
	a.request(a.platform, "POST", endpoint, domainDecision(kept, "release"), 200)
	a.publisherDomain(other, "second.example.test")
	check(nil)
	consent("")
	if got := a.request(a.owner, "GET", path, "", 200); got["domainId"] != "" || got["name"] != "" {
		t.Fatal(got)
	}
}

func TestPortalPublisherDomain(t *testing.T) {
	runPortalBFF(t, func(f *fixture, portal *httptest.Server, csrf string) {
		org := f.member.OrganizationID
		path := "organizations/" + org + "/oidc-applications/" + exampleClientID + "/publisher-domain"
		id := f.publisherDomain(org, "portal.example.test")
		portalAction(t, f, portal, "GET", "organizations/"+org+"/domains/"+id+"/review", csrf, "", 403)
		portalAction(t, f, portal, "PUT", path, csrf, setPublisher("", id), 200)
		got := portalAction(t, f, portal, "GET", path, csrf, "", 200)
		if got["domainId"] != id || got["name"] != "portal.example.test" {
			t.Fatal(got)
		}
	})
}

func TestPortalDomainReview(t *testing.T) {
	runPortalAs(t, true, new(testDingTalk), new(testFeishu), func(f *fixture, portal *httptest.Server, csrf string) {
		org := f.member.OrganizationID
		id := f.publisherDomain(org, "review.example.test")
		path := "organizations/" + org + "/domains/" + id + "/review"
		current := portalAction(t, f, portal, "GET", path, csrf, "", 200)
		for _, operation := range []string{"challenge", "suspend", "dismiss", "release"} {
			current = portalAction(t, f, portal, "POST", path, csrf, domainDecision(current, operation), 200)
			if current["txtValue"] != nil || current["released"] != (operation == "release") || current["suspended"] != (operation == "suspend") {
				t.Fatal(current)
			}
		}
		portalAction(t, f, portal, "GET", path, csrf, "", 404)
	})
}
