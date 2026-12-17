//go:build integration

package oidcprovider

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"testing"

	"github.com/crewjam/saml"
	"github.com/zhizhun-tech/memberid/internal/identity"
)

func TestSAMLMemberAdmission(t *testing.T) {
	f := newConfiguredFixture(t, true)
	ctx, op, m := t.Context(), identity.OperatorPrincipal(), f.member
	sp := enableSAML(t, f)
	if err := f.store.SetAdministrator(ctx, op, m.OrganizationID, m.ID, true); err != nil {
		t.Fatal(err)
	}
	server := consoleFixture(t, f)
	consoleLogin(t, f, server, m.ID)
	csrf := consoleJSON(t, f, server, "GET", "/api/session", "", "", 200)["csrf"].(string)
	call := func(method, route, body string, status int) map[string]any {
		t.Helper()
		return consoleJSON(t, f, server, method, route, csrf, body, status)
	}
	base := "/api/organizations/" + m.OrganizationID
	path := base + "/saml-service-providers/" + sp.ID + "/member-admission"
	call("GET", base+"/oidc-applications/"+sp.ID+"/member-admission", "", 404)
	call("GET", "/api/organizations/"+f.otherMember.OrganizationID+"/saml-service-providers/"+sp.ID+"/member-admission", "", 403)
	change := func(rev int64, members, groups []string, status int) {
		t.Helper()
		data, err := json.Marshal(identity.AdmissionChange{Mode: "selected", Revision: rev, MemberIDs: members, GroupIDs: groups})
		if err != nil {
			t.Fatal(err)
		}
		call("PUT", path, string(data), status)
	}
	joiner, err := f.store.CreateMember(ctx, op, m.OrganizationID, "Other")
	if err != nil {
		t.Fatal(err)
	}
	group := func() string {
		t.Helper()
		id := call("POST", base+"/groups", `{"displayName":"On duty"}`, 200)["id"].(string)
		call("PUT", base+"/groups/"+id+"/members/"+m.ID, `{"revision":1}`, 200)
		return id
	}
	remove := func(id string) {
		t.Helper()
		route := base + "/groups/" + id
		preview := call("GET", route, "", 200)
		apps := preview["applications"].([]any)
		if len(apps) != 1 || apps[0].(map[string]any)["protocol"] != "saml" || apps[0].(map[string]any)["id"] != sp.ID {
			t.Fatal(preview)
		}
		call("DELETE", route, `{"revision":2,"memberCount":1}`, 409)
		call("DELETE", route, fmt.Sprintf(`{"revision":2,"memberCount":1,"applicationImpact":%q}`, preview["applicationImpact"]), 200)
	}
	submit := func(page reply) reply {
		t.Helper()
		return f.submit(page.body, "continue", url.Values{"member": {m.ID}, "consent": {"yes"}})
	}
	first := verifySAMLResponse(t, f, sp, submit(samlPage(t, f, sp))).Assertion.Subject.NameID.Value
	sp.Preauthorized = true
	sp, err = f.store.PutSAMLServiceProvider(ctx, op, sp, false)
	if err != nil {
		t.Fatal(err)
	}
	startPassive := func() string {
		t.Helper()
		start := f.call(f.browser, "GET", samlURL(t, f, sp, func(input *saml.AuthnRequest) { input.IsPassive = new(true) }), nil, nil)
		f.status(start, 303)
		return start.header.Get("Location")
	}
	finish := func(location string, allowed bool) {
		t.Helper()
		response := verifySAMLResponse(t, f, sp, f.call(f.browser, "GET", location, nil, nil))
		if allowed {
			if response.Assertion == nil || response.Assertion.Subject.NameID.Value != first {
				t.Fatal("lost session or changed subject")
			}
		} else if response.Assertion != nil || response.Status.StatusCode.StatusCode.Value != saml.StatusNoPassive {
			t.Fatal("passive access revived")
		}
	}
	none := []string{}
	g1, g2 := group(), group()
	change(1, []string{f.otherMember.ID}, none, 404)
	change(1, []string{m.ID}, []string{g1, g2}, 200)
	change(1, none, none, 409)
	if match := call("GET", path+"/members/"+joiner.ID, "", 200); match["direct"] != false || len(match["groups"].([]any)) != 0 {
		t.Fatal(match)
	}
	if match := call("GET", path+"/members/"+m.ID, "", 200); match["direct"] != true || len(match["groups"].([]any)) != 2 {
		t.Fatal(match)
	}
	diagnosis := checkApplication(t, f, server, m.OrganizationID, m.ID, sp.ID, "clear")
	if !diagnosis.Admission.Direct || len(diagnosis.Admission.Groups) != 2 {
		t.Fatal(diagnosis.Admission)
	}
	pending := startPassive()
	remove(g1)
	finish(pending, true)
	change(3, none, []string{g2}, 200)
	interactive, passive := samlPage(t, f, sp), startPassive()
	remove(g2)
	checkApplication(t, f, server, m.OrganizationID, m.ID, sp.ID, "blocked")
	group()
	if policy := call("GET", path, "", 200); policy["mode"] != "selected" || len(policy["groups"].([]any)) != 0 {
		t.Fatal(policy)
	}
	finish(startPassive(), false)
	if denied := samlPage(t, f, sp); !strings.Contains(denied.body, "Ask your administrator") || strings.Contains(denied.body, "On duty") {
		t.Fatal("missing private admission denial")
	}
	change(5, []string{m.ID}, none, 200)
	if old := submit(interactive); strings.Contains(old.body, "SAMLResponse") || !strings.Contains(old.body, "cannot currently sign in") {
		t.Fatal("revived interactive sign-in", old.status)
	}
	finish(passive, false)
	finish(startPassive(), true)
	var count int
	if err := f.store.Database().QueryRow(ctx, "SELECT count(*) FROM management_events WHERE organization_id=$1 AND target_uuid=$2 AND action LIKE 'saml.serviceProvider.admission.%'", m.OrganizationID, sp.ID).Scan(&count); err != nil || count != 5 {
		t.Fatal(count, err)
	}
	// A generic request has not picked a consumer yet. Only the other
	// organization qualifies and its new activation must reject the old request.
	sp.EnrollmentMode = identity.SAMLOpen
	sp, err = f.store.PutSAMLServiceProvider(ctx, op, sp, false)
	if err != nil {
		t.Fatal(err)
	}
	enroll := func(enabled bool) {
		t.Helper()
		if err := f.store.SetSAMLEnablement(ctx, op, f.otherMember.OrganizationID, sp.ID, enabled); err != nil {
			t.Fatal(err)
		}
	}
	enroll(true)
	change(6, none, none, 200)
	old := startPassive()
	enroll(false)
	enroll(true)
	finish(old, false)
	other := verifySAMLResponse(t, f, sp, f.call(f.browser, "GET", startPassive(), nil, nil))
	if other.Assertion == nil || other.Assertion.Subject.NameID.Value == first {
		t.Fatal("shared SP lost independent consumer")
	}
	another, err := f.store.PutSAMLServiceProvider(ctx, op, identity.SAMLServiceProvider{OrganizationID: m.OrganizationID, EntityID: "urn:another", ACSURL: "https://another.example.test/acs", Enabled: true, AllowMissingUsername: true, AllowUnsignedRequests: true}, false)
	if err != nil {
		t.Fatal(err)
	}
	if response := verifySAMLResponse(t, f, another, submit(samlPage(t, f, another))); response.Assertion == nil {
		t.Fatal("unrelated application denied")
	}
}
