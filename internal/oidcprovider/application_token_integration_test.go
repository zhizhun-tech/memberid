//go:build integration

package oidcprovider

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/identity"
	"github.com/zhizhun-tech/memberid/internal/managementapi"
)

func TestOrganizationApplicationIdentities(t *testing.T) {
	f := newFixture(t)
	ctx, op := t.Context(), identity.OperatorPrincipal()
	system := f.store.SystemOrganizationID()
	root, err := f.store.CreateMember(ctx, op, system, "", "Granting administrator")
	if err != nil {
		t.Fatal(err)
	}
	factor, err := f.store.EnsureFactor(ctx, "phone", "phone:e164", "+8619900000001")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.BindFactor(ctx, op, system, root.ID, factor.ID); err != nil {
		t.Fatal(err)
	}
	for _, m := range []identity.Member{root, f.member} {
		if err := f.store.SetAdministrator(ctx, op, m.OrganizationID, m.ID, true); err != nil {
			t.Fatal(err)
		}
	}
	console := consoleFixture(t, f)
	consoleLogin(t, f, console, f.member.ID)
	csrf := consoleJSON(t, f, console, "GET", "/api/session", "", "", 200)["csrf"].(string)
	orgA, orgB := f.member.OrganizationID, f.otherMember.OrganizationID
	result := consoleJSON(t, f, console, "POST", "/api/organizations/"+orgA+"/oidc-applications", csrf, `{"displayName":"Shared worker","clientCredentials":true,"audience":"enrollable","redirectUris":[]}`, 200)
	clientID := result["application"].(map[string]any)["clientId"].(string)
	secret := result["clientSecret"].(string)
	authorization := "Basic " + base64.StdEncoding.EncodeToString([]byte(clientID+":"+secret))
	route := func(org string) string {
		return "/api/organizations/" + org + "/application-identities/" + clientID + "/administrator"
	}
	role := func(org string, enabled bool, status int) string {
		t.Helper()
		body := `{"enabled":false}`
		if enabled {
			body = `{"enabled":true}`
		}
		r := consoleJSON(t, f, console, "PUT", route(org), csrf, body, status)
		id, _ := r["id"].(string)
		return id
	}
	token := func(org string, status int) string {
		t.Helper()
		form := url.Values{"grant_type": {"client_credentials"}, "memberid_organization": {org}, "scope": {identity.ManagementScope}, "resource": {f.server.URL + identity.ManagementResourcePath}}
		r := f.call(browserClient(), "POST", "/oauth/token", form, map[string]string{"Authorization": authorization})
		f.status(r, status)
		if status != 200 {
			return ""
		}
		v := jsonObject(t, r)
		raw := v["access_token"].(string)
		if v["id_token"] != nil || v["refresh_token"] != nil || f.signedClaims(raw)["org_id"] != org {
			t.Fatal("unexpected application token response")
		}
		return raw
	}
	ops := identity.NewManagementService(f.store, nil, nil, 0)
	api := httptest.NewServer(managementapi.BearerHandler(ops, f.service.configuration, ManagementTokenVerifier(f.service.configuration, f.store)))
	defer api.Close()
	change := func(access, org string, status int) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, "POST", api.URL+"/api/organizations/"+org+"/members", strings.NewReader(`{"displayName":"Created by worker"}`))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+access)
		req.Header.Set("Content-Type", "application/json")
		res, err := api.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		if res.StatusCode != status {
			t.Fatalf("application change in %s: got %d want %d", org, res.StatusCode, status)
		}
	}
	token(orgA, 400)
	aID := role(orgA, true, 200)
	a := token(orgA, 200)
	change(a, orgA, 200)
	change(a, orgB, 403)
	role(orgB, true, 403)
	role(system, true, 403)
	token(orgB, 400)
	consoleLogin(t, f, console, root.ID)
	csrf = consoleJSON(t, f, console, "GET", "/api/session", "", "", 200)["csrf"].(string)
	consoleJSON(t, f, console, "PUT", "/api/organizations/"+orgB+"/oidc-applications/"+clientID+"/enablement", csrf, `{"enabled":true}`, 200)
	token(orgB, 400)
	bID := role(orgB, true, 200)
	b := token(orgB, 200)
	if !identity.ValidID(aID, identity.ApplicationIdentityKind) || bID == aID {
		t.Fatal("organizations shared an application identity")
	}
	change(b, orgB, 200)
	change(b, orgA, 403)
	role(orgA, false, 200)
	change(a, orgA, 401)
	change(b, orgB, 200)
	if role(orgA, true, 200) != aID {
		t.Fatal("reassignment changed the stable subject")
	}
	change(a, orgA, 401)
	systemID := role(system, true, 200)
	platform := token(system, 200)
	change(platform, orgA, 200)
	if f.signedClaims(platform)["sub"] != systemID || systemID == root.ID {
		t.Fatal("platform application impersonated a Member")
	}
	var actor, grantor string
	if err := f.store.Database().QueryRow(ctx, "SELECT actor FROM management_events WHERE action='member.create' AND organization_id=$1 ORDER BY id DESC LIMIT 1", orgA).Scan(&actor); err != nil || actor != systemID {
		t.Fatal(actor, err)
	}
	if err := f.store.Database().QueryRow(ctx, "SELECT actor FROM management_events WHERE action='applicationIdentity.administrator' AND changes->>'id'=$1", systemID).Scan(&grantor); err != nil || grantor != root.ID {
		t.Fatal(grantor, err)
	}
	introspect := func(raw string) bool {
		t.Helper()
		r := f.call(browserClient(), "POST", "/oauth/introspect", url.Values{"token": {raw}}, map[string]string{"Authorization": authorization})
		f.status(r, 200)
		return jsonObject(t, r)["active"] == true
	}
	if !introspect(b) {
		t.Fatal("issued app token is inactive")
	}
	f.status(f.call(browserClient(), "POST", "/oauth/revoke", url.Values{"token": {b}}, map[string]string{"Authorization": authorization}), 200)
	if introspect(b) {
		t.Fatal("revoked app token is active")
	}
	change(b, orgB, 401)
}
