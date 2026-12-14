//go:build integration

package oidcprovider

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/identity"
	"github.com/zhizhun-tech/memberid/internal/managementapi"
)

func TestMemberManagementAPI(t *testing.T) {
	f := newFixture(t)
	ctx, operator := t.Context(), identity.OperatorPrincipal()
	platform, err := f.store.CreateMember(ctx, operator, f.store.SystemOrganizationID(), "Platform administrator")
	if err != nil {
		t.Fatal(err)
	}
	factor, err := f.store.EnsureFactor(ctx, "phone", "", "+8619900000001")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.BindFactor(ctx, operator, platform.OrganizationID, platform.ID, factor.ID); err != nil {
		t.Fatal(err)
	}
	if err := f.store.SetAdministrator(ctx, operator, platform.OrganizationID, platform.ID, true); err != nil {
		t.Fatal(err)
	}
	client := config.Client{SecretSHA256: config.SecretHash(f.secret), RedirectURIs: []string{callback}, SubjectKind: "member", ManagementAccess: true}
	app, err := f.store.CreateOIDCClient(ctx, operator, identity.OIDCClientRegistration{Client: client, OwnerOrganizationID: platform.OrganizationID, System: true}, f.service.configuration.OIDCURLPolicy())
	if err != nil {
		t.Fatal(err)
	}
	ops := identity.NewManagementService(f.store, nil, nil, 0)
	api := httptest.NewServer(managementapi.BearerHandler(ops, f.service.configuration, ManagementTokenVerifier(f.service.configuration, f.store)))
	t.Cleanup(api.Close)
	call := func(method, path, token, body string, status int) map[string]any {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, method, api.URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		res, err := api.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		if res.StatusCode != status {
			t.Fatalf("%s %s: HTTP %d, want %d", method, path, res.StatusCode, status)
		}
		var result map[string]any
		if status == 200 {
			if err := json.NewDecoder(res.Body).Decode(&result); err != nil {
				t.Fatal(err)
			}
		}
		return result
	}
	authorize := func(m identity.Member) (access, id string) {
		t.Helper()
		password, err := f.store.SetMemberPassword(ctx, operator, m.OrganizationID, m.ID, "management-test")
		if err != nil {
			t.Fatal(err)
		}
		f.browser = browserClient()
		r, verifier := f.authorization(app.ClientID, "openid "+identity.ManagementScope, url.Values{"resource": {f.server.URL + identity.ManagementResourcePath}})
		f.status(r, 302)
		page := f.selectOrganization(f.call(f.browser, "GET", r.header.Get("Location"), nil, nil), m.OrganizationID)
		page = f.submit(page.body, "password", url.Values{"username": {"management-test"}, "password": {password}})
		f.status(page, 200)
		res := f.exchange(app.ClientID, f.complete(page, m.ID), verifier)
		f.status(res, 200)
		tokens := jsonObject(t, res)
		return tokens["access_token"].(string), tokens["id_token"].(string)
	}
	const orgs = "/api/organizations"
	ordinary := f.tokens()
	call("GET", orgs, ordinary["access_token"].(string), "", 401)
	root, id := authorize(platform)
	call("GET", orgs, id, "", 401)
	wrongOrg := f.signedClaims(root)
	wrongOrg["org_id"] = f.member.OrganizationID
	call("GET", orgs, f.signClaims(wrongOrg), "", 401)
	call("POST", orgs, root, `{"name":"Managed organization"}`, 200)
	enrollment := `{"idempotencyKey":"` + newID() + `","name":"Enrolled organization","authenticationFactorId":"` + factor.ID + `"}`
	const enroll = "/api/organization-enrollments"
	receipt := call("POST", enroll, root, enrollment, 200)
	org := receipt["organizationId"].(string)
	if call("POST", enroll, root, enrollment, 200)["organizationId"] != org ||
		call("GET", orgs+"/"+org+"/enrollment", root, "", 200)["memberId"] != receipt["memberId"] {
		t.Fatal("enrollment replay or lookup changed the receipt")
	}
	var events int
	if err := f.store.Database().QueryRow(ctx, "SELECT count(*) FROM management_events WHERE actor=$1 AND organization_id=$2 AND action='organization.enroll'", platform.ID, org).Scan(&events); err != nil || events != 1 {
		t.Fatal("expected one enrollment event for the signed-in Member", events, err)
	}
	local, _ := authorize(f.member)
	own := orgs + "/" + f.member.OrganizationID
	call("GET", own, local, "", 401)
	if err := f.store.SetAdministrator(ctx, operator, f.member.OrganizationID, f.member.ID, true); err != nil {
		t.Fatal(err)
	}
	call("GET", own, local, "", 200)
	call("PATCH", own, local, `{"name":"Renamed by administrator"}`, 200)
	call("GET", orgs+"/"+org, local, "", 403)
	call("POST", orgs, local, `{"name":"Denied"}`, 403)
	call("POST", enroll, local, enrollment, 403)
	call("GET", orgs+"/"+org+"/enrollment", local, "", 403)
	// Retain another eligible administrator while removing this Member's role.
	backup, err := f.store.CreateMember(ctx, operator, f.member.OrganizationID, "Backup administrator")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.SetMemberPassword(ctx, operator, backup.OrganizationID, backup.ID, "backup"); err != nil {
		t.Fatal(err)
	}
	if err := f.store.SetAdministrator(ctx, operator, backup.OrganizationID, backup.ID, true); err != nil {
		t.Fatal(err)
	}
	if err := f.store.SetAdministrator(ctx, operator, f.member.OrganizationID, f.member.ID, false); err != nil {
		t.Fatal(err)
	}
	call("GET", own, local, "", 401)
}
