//go:build integration

package oidcprovider

import (
	"fmt"
	"net/url"
	"strings"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/identity"
)

func TestMemberWorkProfile(t *testing.T) {
	a := newAccessFixture(t)
	m, n := a.member, a.otherMember
	sp := enableSAML(t, a.fixture)
	sp.EnrollmentMode = identity.SAMLOpen
	sp, err := a.store.PutSAMLServiceProvider(t.Context(), identity.OperatorPrincipal(), sp, false)
	if err != nil {
		t.Fatal(err)
	}
	a.manage("PUT", appRoot+n.OrganizationID+"/saml-service-providers/"+sp.ID+"/enablement", `{"enabled":true,"attributes":["DisplayName"]}`, 200)
	profile := func(m identity.Member) string {
		return appRoot + m.OrganizationID + "/members/" + m.ID + "/work-profile"
	}
	signed := func(m identity.Member) string {
		t.Helper()
		page := a.samlConsentPage(sp, m)
		return checkSAMLFields(t, verifySAMLResponse(t, a.fixture, sp, a.acceptSAML(page, m)), map[string]string{"name": m.DisplayName})
	}
	home, away := signed(m), signed(n)
	if home == away {
		t.Fatal("shared NameID")
	}
	for i, v := range []identity.Member{m, n} {
		path := profile(v)
		local := a.manage("POST", appRoot+v.OrganizationID+"/member-fields", `{"key":"staff_code","label":"Local code"}`, 200)
		a.manage("PUT", appRoot+v.OrganizationID+"/members/"+v.ID+"/custom-fields", fmt.Sprintf(`{"fieldId":%q,"value":"never-shared","revision":0}`, local["id"]), 200)
		if p := a.manage("GET", path, "", 200); p["revision"] != float64(0) || p["employeeId"] != "" {
			t.Fatal(p)
		}
		body := fmt.Sprintf(`{"employeeId":"00037","department":"Unit%d","jobTitle":"Analyst","employeeHireDate":"2025-01-02T01:30:00Z","revision":0}`, i)
		a.manage("PUT", path, `{"revision":0}`, 400)
		a.manage("PUT", path, strings.Replace(body, "2025-01-02T01:30:00Z", "tomorrow", 1), 400)
		a.manage("PUT", path, body, 200)
		a.manage("PUT", path, body, 409)
		same := strings.Replace(body, `"revision":0`, `"revision":1`, 1)
		if got := a.manage("PUT", path, same, 200); got["revision"] != float64(1) || got["employeeId"] != "00037" {
			t.Fatal(got)
		}
		start, proof := a.authorization(exampleClientID, "openid profile", url.Values{"memberid_organization": {v.OrganizationID}})
		a.status(start, 302)
		page := a.call(a.browser, "GET", start.header.Get("Location"), nil, nil)
		if page.status == 303 {
			page = a.call(a.browser, "GET", page.header.Get("Location"), nil, nil)
		}
		a.status(page, 200)
		page = a.selectOrganization(page, v.OrganizationID)
		token := a.exchange(exampleClientID, a.complete(page, v.ID), proof)
		a.status(token, 200)
		tokens := jsonObject(t, token)
		user := a.userinfo(tokens["access_token"].(string))
		a.status(user, 200)
		for _, claims := range []map[string]any{a.signedClaims(tokens["id_token"].(string)), jsonObject(t, user)} {
			if claims["sub"] != v.ID || strings.Contains(fmt.Sprint(claims), "00037") || strings.Contains(fmt.Sprint(claims), "never-shared") || claims["department"] != nil || claims["employeeHireDate"] != nil || claims["jobTitle"] != nil {
				t.Fatal("unexpected work claims or subject")
			}
		}
	}
	if signed(m) != home || signed(n) != away {
		t.Fatal("work profiles changed NameID")
	}
	a.manage("PUT", profile(m), `{"employeeId":"","department":"","jobTitle":"","employeeHireDate":"","revision":1}`, 200)
	if p := a.manage("GET", profile(m), "", 200); p["revision"] != float64(2) || p["employeeId"] != "" || p["employeeHireDate"] != "" {
		t.Fatal(p)
	}
	if p := a.manage("GET", profile(n), "", 200); p["department"] != "Unit1" || p["employeeId"] != "00037" {
		t.Fatal(p)
	}
	var audited bool
	err = a.store.Database().QueryRow(t.Context(), `SELECT count(*)=2 AND bool_and(changes->'fields' ? 'employeeId' AND changes::text NOT LIKE '%00037%')
 FROM management_events WHERE member_uuid=$1 AND action='member.workProfile.update'`, m.ID).Scan(&audited)
	if err != nil || !audited {
		t.Fatal("unexpected work profile audit", err)
	}
}
