//go:build integration

package oidcprovider

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/identity"
)

func TestOrganizationConsentReenrollment(t *testing.T) {
	a := newAccessFixture(t)
	org, other := a.member.OrganizationID, a.otherMember.OrganizationID
	r := a.register(org, "https://consents.example.test")
	a.decide(org, r.ID, bothAPIScopes, 200)
	a.selectToken(apiCodeForm(a.apiCode(a.otherMember, r.ScopeToken("read"), r.ResourceURI)), r.ResourceURI, "", r.ScopeToken("read"))
	const approve = `[{"authority":"consumer","scopes":["read"],"preauthorized":true}]`
	a.decide(org, r.ID, approve, 200)
	a.decide(other, r.ID, approve, 200)
	list := func(org, source string) []any {
		t.Helper()
		return a.manage("GET", appRoot+org+"/api-consents/"+exampleClientID+"?source="+source, "", 200)["items"].([]any)
	}
	check := func(count int, coverage string) {
		t.Helper()
		personal := list(other, "personal")
		if len(list(org, "organization")) != 1 || len(list(other, "organization")) != count ||
			len(personal) != 1 || personal[0].(map[string]any)["organizationCoverage"] != coverage {
			t.Fatal("incorrect organization consent or independent Member coverage")
		}
	}
	check(1, "online")
	path := appRoot + other + "/oidc-applications/" + exampleClientID + "/enablement"
	a.manage("PUT", path, `{"enabled":false}`, 200)
	a.manage("PUT", path, `{"enabled":true}`, 200)
	check(0, "none")
	var closed bool
	if err := a.store.Database().QueryRow(t.Context(), `SELECT withdrawn_order IS NOT NULL FROM oauth_organization_consents
 WHERE organization_id=$1 AND client_id=$2`, identity.ParseKey[identity.Organization](other), identity.ParseKey[identity.OIDCApplication](exampleClientID)).Scan(&closed); err != nil || !closed {
		t.Fatal("previous consent interval was not closed", err)
	}
	a.decide(other, r.ID, approve, 200)
	check(1, "online")
	// Simulate an existing installation with an unclosed earlier activation.
	eventSQL(t, a.fixture, fmt.Sprintf("UPDATE oidc_application_enablements SET activation_id=gen_random_uuid() WHERE organization_id='%s' AND client_id='%s'", other, exampleClientID))
	check(0, "none")
	a.decide(other, r.ID, approve, 200)
	check(1, "online")
	var intervals int
	if err := a.store.Database().QueryRow(t.Context(), `SELECT count(*) FROM oauth_organization_consents
 WHERE organization_id=$1 AND client_id=$2`, identity.ParseKey[identity.Organization](other), identity.ParseKey[identity.OIDCApplication](exampleClientID)).Scan(&intervals); err != nil || intervals != 3 {
		t.Fatal("fresh consent must not extend an earlier activation", err)
	}
}

func TestApplicationConsents(t *testing.T) {
	a := newAccessFixture(t)
	org, other := a.member.OrganizationID, a.otherMember.OrganizationID
	r := a.register(org, "https://consents.example.test")
	a.decide(org, r.ID, `[{"authority":"client","scopes":["read","write"]}]`, 200)
	path := func(id string) string { return appRoot + id + "/api-consents/" + exampleClientID }
	list := func(id, source string) []identity.ApplicationConsent {
		t.Helper()
		raw, _ := json.Marshal(a.manage("GET", path(id)+"?source="+source, "", 200))
		var page identity.ApplicationConsents
		if err := json.Unmarshal(raw, &page); err != nil || page.OrganizationID != id || page.OrganizationName == "" || page.ClientName == "" || page.ClientID != exampleClientID || page.Source != source || page.Items == nil {
			t.Fatal("wrong consent context", err)
		}
		return page.Items
	}
	read := func() identity.ApplicationConsent {
		t.Helper()
		for _, row := range list(org, "personal") {
			if row.Permission == "read" && row.MemberID == a.member.ID && row.ResourceID == r.ID && row.ScopeID == r.Scopes[0].ID && row.Offline && row.Review != "" {
				return row
			}
		}
		t.Fatal("missing Member approval")
		return identity.ApplicationConsent{}
	}
	withdraw := func(id string, row identity.ApplicationConsent, status int) {
		t.Helper()
		a.manage("POST", path(id)+"/withdraw", fmt.Sprintf(`{"consentId":%q,"expectedReview":%q}`, row.ConsentID, row.Review), status)
	}
	a.manage("GET", path(org), "", 400)
	a.manage("GET", path(org)+"?source=personal&after=invalid", "", 400)
	a.manage("GET", path(org)+"?source=personal&all=true", "", 400)
	if len(list(org, "organization")) != 0 || len(list(org, "personal")) != 0 {
		t.Fatal("declaration or identity consent reported as API consent")
	}
	permission := r.ResourceURI + "/read"
	initial := a.approveAPI(permission)
	rt := initial["refresh_token"].(string)
	a.approveAPI(r.ResourceURI + "/read " + r.ResourceURI + "/write")
	_, otherRT := a.selectToken(apiCodeForm(a.apiCode(a.otherMember, r.ScopeToken("read"), r.ResourceURI)), r.ResourceURI, "", r.ScopeToken("read"))
	before := read()
	a.setConsentPolicy(org, "administrators")
	if read() != before || before.OrganizationCoverage != "none" || len(list(org, "personal")) != 2 {
		t.Fatal("policy changed earlier approvals")
	}
	withdraw(other, before, 409)
	withdraw(org, before, 200)
	events, err := a.store.ManagementEvents(t.Context(), org, a.member.ID, 0)
	if err != nil || len(events) == 0 || events[0].Actor == "" || events[0].Action != "oauth.consent.withdraw" {
		t.Fatal("missing withdrawal audit", err)
	}
	var changes map[string]any
	if json.Unmarshal(events[0].Changes, &changes) != nil || changes["outcome"] != "withdrawn" || changes["scopeId"] != before.ScopeID || changes["clientId"] != exampleClientID {
		t.Fatal("wrong withdrawal audit")
	}
	if rows := list(org, "personal"); len(rows) != 1 || rows[0].Permission != "write" {
		t.Fatal("wrong personal approval withdrawn")
	}
	if rows := list(other, "personal"); len(rows) != 1 || rows[0].MemberID != a.otherMember.ID {
		t.Fatal("affected another organization")
	}
	a.selectToken(otherRT, r.ResourceURI, "", r.ScopeToken("read"))
	a.apiRefresh(rt, permission, "", 400)
	a.assertAPIResponse(a.apiRefresh(rt, r.ResourceURI+"/write", "", 200), r, r.ResourceURI+"/write", "write")
	a.setConsentPolicy(org, "members")
	renewed := a.approveAPI(permission)["refresh_token"].(string)
	fresh := read()
	if fresh.ConsentID == before.ConsentID {
		t.Fatal("reused a withdrawn approval")
	}
	withdraw(org, before, 409)
	a.decide(org, r.ID, `[{"authority":"consumer","scopes":["read"],"preauthorized":true}]`, 200)
	withdraw(org, fresh, 409)
	online := read()
	if online.OrganizationCoverage != "online" {
		t.Fatal("missing online approval")
	}
	withdraw(org, online, 200)
	a.apiRefresh(renewed, permission, "", 400)
	silent, _ := a.scopeLogin(org, r.ScopeToken("read"), "none", r.ResourceURI)
	consentedCode(t, silent)
	rows := list(org, "organization")
	if len(rows) != 1 || rows[0].Offline || rows[0].MemberID != "" || rows[0].ScopeID != before.ScopeID {
		t.Fatal("organization approval lost")
	}
	renewed = a.approveAPI(permission)["refresh_token"].(string)
	a.decide(org, r.ID, `[{"authority":"consumer","scopes":["read"],"preauthorized":true,"offlineConsent":true}]`, 200)
	offline := read()
	if offline.OrganizationCoverage != "offline" {
		t.Fatal("missing offline approval")
	}
	withdraw(org, offline, 200)
	a.assertAPIResponse(a.apiRefresh(renewed, permission, "", 200), r, permission, "read")
	if !list(org, "organization")[0].Offline {
		t.Fatal("independent offline approval lost")
	}
	// Another twenty personal approvals for this permission span two pages
	// with the original Member's remaining write approval.
	for i := range 20 {
		m, err := a.store.CreateMember(t.Context(), identity.OperatorPrincipal(), org, fmt.Sprintf("Approver %d", i))
		if err != nil {
			t.Fatal(err)
		}
		eventSQL(t, a.fixture, fmt.Sprintf(`INSERT INTO oauth_personal_consents(organization_id,member_id,client_id,scope_id,recipient,permission,offline,approved_order)
 VALUES('%s','%s','%s','%s','%s','%s',true,nextval('authentication_order'))`, org, m.ID, exampleClientID, before.ScopeID, r.ResourceURI, r.ScopeToken("read")))
	}
	route := path(org) + "?source=personal"
	first := a.manage("GET", route, "", 200)
	items := first["items"].([]any)
	if len(items) != 20 || first["nextAfter"] != items[19].(map[string]any)["consentId"] {
		t.Fatal("missing cursor")
	}
	last := a.manage("GET", route+"&after="+first["nextAfter"].(string), "", 200)
	if len(last["items"].([]any)) != 1 || last["nextAfter"] != nil {
		t.Fatal("wrong last page")
	}
	var chosen identity.ApplicationConsent
	for _, item := range list(org, "personal") {
		if item.Permission == "read" {
			chosen = item
			break
		}
	}
	withdraw(org, chosen, 200)
	remaining := list(org, "personal")
	if len(remaining) != 20 {
		t.Fatal("another Member lost their decision")
	}
	for _, item := range remaining {
		if item.MemberID == chosen.MemberID {
			t.Fatal("retained the selected Member's decision")
		}
	}
}
