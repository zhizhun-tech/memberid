//go:build integration

package oidcprovider

import (
	"fmt"
	"strings"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/identity"
)

func TestLocalSAMLAttributeMappings(t *testing.T) {
	a := newAccessFixture(t)
	second := enableSAML(t, a.fixture)
	m, n := a.member, a.otherMember
	org, other := m.OrganizationID, n.OrganizationID
	if _, err := a.store.PutMemberEmail(t.Context(), identity.OperatorPrincipal(), org, m.ID, identity.MemberEmailInput{Address: "alex@example.test"}); err != nil {
		t.Fatal(err)
	}
	const create = `{"key":"staff_code","label":"Badge"}`
	field := a.manage("POST", fieldPath(org), create, 200)["id"].(string)
	foreign := a.manage("POST", fieldPath(other), create, 200)["id"].(string)
	a.setField(m, field, "aB12", 0, 200)
	a.setField(n, foreign, "private", 0, 200)
	setWork := func(p identity.Member, value string, revision int) {
		a.manage("PUT", appRoot+p.OrganizationID+"/members/"+p.ID+"/work-profile", fmt.Sprintf(`{"employeeId":%q,"department":"IT","jobTitle":"Staff","employeeHireDate":"","revision":%d}`, value, revision), 200)
	}
	setWork(m, "008", 0)
	setWork(n, "009", 0)
	base := appRoot + org + "/saml-service-providers"
	const settings = `"entityId":"urn:example:mapped","acsUrl":"https://mapped.example.test/acs","displayName":"Payroll","enabled":true,"allowUnsignedRequests":true,"allowMissingUsername":true,"enrollmentMode":"open"`
	outputs := `{"staff":"staff_no","company":"Company","prefix":"alias","login":"login_name","cap":"capital","low":"small","card":"card","start":"hired","mail":"contact"}`
	created := a.manage("POST", base, "{"+settings+`,"additionalOutputs":`+outputs+"}", 201)
	id := created["id"].(string)
	read := func() identity.SAMLServiceProvider {
		v, err := a.store.SAMLServiceProvider(t.Context(), id)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	sp := read()
	register := func(names string, want int) {
		t.Helper()
		a.manage("PUT", base+"/"+id, fmt.Sprintf(`{%s,"id":%q,"revision":%d,"additionalOutputs":%s}`, settings, id, sp.Revision, names), want)
		sp = read()
	}
	register(`{"staff":"email"}`, 400)
	register(`{"staff":"bad name"}`, 400)
	register(`{"staff":"number","other":"number"}`, 400)
	register(outputs, 200)
	if sp.Revision != 1 {
		t.Fatal("equivalent registration")
	}
	second.DisplayName = "Tickets"
	second.AdditionalOutputs = map[string]string{"ticket": "reference", "company": "company"}
	second, err := a.store.PutSAMLServiceProvider(t.Context(), identity.OperatorPrincipal(), second, false)
	if err != nil {
		t.Fatal(err)
	}
	use := func(tenant, app string) string {
		return appRoot + tenant + "/saml-service-providers/" + app + "/enablement"
	}
	revision := func(tenant, app string) int {
		t.Helper()
		info := a.manage("GET", appRoot+tenant+"/saml-application-uses/"+app, "", 200)
		if info["additionalOutputs"] == nil {
			t.Fatal("missing shared output names")
		}
		return int(info["disclosure"].(map[string]any)["revision"].(float64))
	}
	put := func(tenant, app string, rev int, attrs, rules string, status int) {
		t.Helper()
		a.manage("PUT", use(tenant, app), fmt.Sprintf(`{"enabled":true,"attributes":%s,"expectedRevision":%d,"mappings":%s}`, attrs, rev, rules), status)
	}
	const show = `["DisplayName","Email"]`
	const names = `["DisplayName"]`
	awayRules := `[{"output":"staff","operation":"copy","source":"employeeId"},{"output":"company","operation":"constant","argument":"Away"}]`
	a.manage("PUT", use(other, id), `{"enabled":true,"attributes":[],"mappings":`+awayRules+"}", 200)
	rev := revision(org, id)
	for _, bad := range []string{
		`{"output":"staff","operation":"copy","source":"` + foreign + `"}`,
		`{"output":"staff","operation":"join","source":"department","second":"` + foreign + `"}`,
		`{"output":"staff","operation":"copy","source":"managementRoles"}`,
		`{"output":"staff","operation":"emailPrefix","source":"employeeId"}`,
		`{"output":"missing","operation":"copy","source":"department"}`,
		`{"output":"staff","operation":"constant","argument":"v","source":"Email"}`,
		`{"output":"staff","operation":"copy","source":"department"},{"output":"staff","operation":"copy","source":"employeeId"}`,
	} {
		put(org, id, rev, show, "["+bad+"]", 400)
	}
	homeRules := fmt.Sprintf(`[
 {"output":"staff","operation":"copy","source":%q},
 {"output":"company","operation":"constant","argument":"Home-A"},
 {"output":"prefix","operation":"emailPrefix","source":"Email"},
 {"output":"login","operation":"join","source":"Email","second":"department","argument":"+"},
 {"output":"cap","operation":"upper","source":%q},
 {"output":"low","operation":"lower","source":%q},
 {"output":"card","operation":"join","source":"department","second":%q,"argument":" "},
 {"output":"start","operation":"copy","source":"employeeHireDate"},
 {"output":"mail","operation":"copy","source":"Email"}]`, field, field, field, field)
	oldPage := a.samlConsentPage(sp, m)
	put(org, id, rev, show, homeRules, 200)
	if strings.Contains(a.acceptSAML(oldPage, m).body, "SAMLResponse") {
		t.Fatal("old interaction released more information")
	}
	put(org, id, rev, show, homeRules, 409)
	rev = revision(org, id)
	put(org, id, rev, show, homeRules, 200)
	if revision(org, id) != rev {
		t.Fatal("identical save advanced revision")
	}
	ticketRules := fmt.Sprintf(`[{"output":"ticket","operation":"join","source":"jobTitle","second":%q,"argument":"-"},{"output":"company","operation":"constant","argument":"HQ"}]`, field)
	stale := a.field(org, "staff_code")
	put(org, second.ID, revision(org, second.ID), names, ticketRules, 200)
	a.deleteField(org, stale, 409)
	sign := func(app identity.SAMLServiceProvider, person identity.Member, want map[string]string) string {
		t.Helper()
		page := a.samlConsentPage(app, person)
		return checkSAMLFields(t, verifySAMLResponse(t, a.fixture, app, a.acceptSAML(page, person)), want)
	}
	home := map[string]string{"name": m.DisplayName, "staff_no": "aB12", "Company": "Home-A", "email": "alex@example.test", "contact": "alex@example.test", "alias": "alex", "login_name": "alex@example.test+IT", "capital": "AB12", "small": "ab12", "card": "IT aB12"}
	away := map[string]string{"staff_no": "009", "Company": "Away"}
	ticket := map[string]string{"name": m.DisplayName, "reference": "Staff-aB12", "company": "HQ"}
	first, otherID, ticketID := sign(sp, m, home), sign(sp, n, away), sign(second, m, ticket)
	if first == otherID || ticketID == first {
		t.Fatal("shared NameID")
	}
	a.manage("PUT", fieldPath(org), fmt.Sprintf(`{"id":%q,"label":"Local badge","revision":1}`, field), 200)
	page := a.samlConsentPage(sp, m)
	if !strings.Contains(page.body, "Local badge") || !strings.Contains(page.body, "department") || strings.Contains(page.body, "Home-A") {
		t.Fatal("wrong consent inputs")
	}
	outputs = strings.Replace(outputs, `"staff_no"`, fmt.Sprintf("%q", emailURI), 1)
	register(outputs, 200)
	home[emailURI] = home["staff_no"]
	delete(home, "staff_no")
	away[emailURI] = away["staff_no"]
	delete(away, "staff_no")
	if checkSAMLFields(t, verifySAMLResponse(t, a.fixture, sp, a.acceptSAML(page, m)), home) != first {
		t.Fatal("renaming changed NameID")
	}
	put(org, second.ID, revision(org, second.ID), names, "[]", 200)
	if len(a.field(org, "staff_code")["mappings"].([]any)) != 4 || sign(sp, m, home) != first {
		t.Fatal("removing one mapping affected another application")
	}
	put(org, second.ID, revision(org, second.ID), names, ticketRules, 200)
	pending := a.samlConsentPage(sp, m)
	put(org, id, rev, names, homeRules, 200)
	for _, k := range []string{"email", "contact", "login_name", "alias"} {
		delete(home, k)
	}
	if checkSAMLFields(t, verifySAMLResponse(t, a.fixture, sp, a.acceptSAML(pending, m)), home) != first {
		t.Fatal("narrowing changed NameID")
	}
	homeRules = strings.Replace(homeRules, "Home-A", "Home-B", 1)
	put(org, id, revision(org, id), names, homeRules, 200)
	home["Company"] = "Home-B"
	if sign(sp, n, away) != otherID {
		t.Fatal("local edit crossed organizations")
	}
	setWork(n, "", 1)
	delete(away, emailURI)
	sign(sp, n, away)
	setWork(n, "0007", 2)
	away[emailURI] = "0007"
	a.setField(m, field, "bC23", 1, 200)
	home[emailURI], home["card"], home["capital"], home["small"] = "bC23", "IT bC23", "BC23", "bc23"
	ticket["reference"] = "Staff-bC23"
	impact := a.field(org, "staff_code")
	deps := fmt.Sprint(impact["mappings"])
	if !strings.Contains(deps, id) || !strings.Contains(deps, second.ID) || !strings.Contains(deps, "reference") || !strings.Contains(deps, "join") || !strings.Contains(deps, "Payroll") || !strings.Contains(deps, "Tickets") || len(impact["mappings"].([]any)) != 5 {
		t.Fatal(deps)
	}
	if sign(sp, m, home) != first || sign(second, m, ticket) != ticketID {
		t.Fatal("impact preview changed access")
	}
	rev = revision(org, id)
	pending = a.samlConsentPage(sp, m)
	a.deleteField(org, impact, 200)
	delete(ticket, "reference")
	for _, k := range []string{emailURI, "capital", "small", "card"} {
		delete(home, k)
	}
	checkSAMLFields(t, verifySAMLResponse(t, a.fixture, sp, a.acceptSAML(pending, m)), home)
	if revision(org, id) == rev {
		t.Fatal("stale mapping editor not detected")
	}
	fresh := a.manage("POST", fieldPath(org), create, 200)["id"].(string)
	if field == fresh {
		t.Fatal("reassigned field")
	}
	a.setField(m, fresh, "recreated", 0, 200)
	put(org, id, revision(org, id), names, homeRules, 400)
	if sign(sp, m, home) != first || sign(second, m, ticket) != ticketID || sign(sp, n, away) != otherID {
		t.Fatal("impact exceeded local mapping set")
	}
	register(`{"staff":"staff_no"}`, 200)
	register(outputs, 200)
	delete(home, "Company")
	sign(sp, m, home)
	// Edit the two sets separately. The additional name is safe only while
	// the default name has an override.
	a.manage("PUT", base+"/"+id, fmt.Sprintf(`{%s,"id":%q,"revision":%d,"outputNames":{"Email":"managedEmail"}}`, settings, id, sp.Revision), 200)
	sp = read()
	register(`{"staff":"email"}`, 200)
	a.manage("PUT", base+"/"+id, fmt.Sprintf(`{%s,"id":%q,"revision":%d,"outputNames":{}}`, settings, id, sp.Revision), 400)
	var safe bool
	err = a.store.Database().QueryRow(t.Context(), `SELECT count(*)=3 AND bool_and(changes::text NOT LIKE '%Home-%')
 AND bool_or(changes->'addedOrChangedOutputs'='["company"]'::jsonb)
 FROM management_events WHERE action='saml.serviceProvider.disclosure.update' AND changes->>'id'=$1 AND changes->>'ownerOrganizationId' IS NULL`, id).Scan(&safe)
	if err != nil || !safe {
		t.Fatal("mapping audit", err)
	}
}
