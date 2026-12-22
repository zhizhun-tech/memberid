//go:build integration

package oidcprovider

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/zhizhun-tech/memberid/internal/identity"
	"github.com/zhizhun-tech/memberid/internal/managementapi"
)

func (f *fixture) applicationToken(authorization, org string, status int) string {
	f.t.Helper()
	form := url.Values{"grant_type": {"client_credentials"}, "memberid_organization": {org}, "scope": {identity.ManagementScope}, "resource": {f.server.URL + identity.ManagementResourcePath}}
	r := f.call(browserClient(), "POST", "/oauth/token", form, map[string]string{"Authorization": authorization})
	f.status(r, status)
	if status != 200 {
		return ""
	}
	v := jsonObject(f.t, r)
	raw := v["access_token"].(string)
	if v["id_token"] != nil || v["refresh_token"] != nil || f.signedClaims(raw)["org_id"] != org {
		f.t.Fatal("unexpected application token response")
	}
	return raw
}

func TestOrganizationApplicationIdentities(t *testing.T) {
	f := newFixture(t)
	ctx, op := t.Context(), identity.OperatorPrincipal()
	system := f.store.SystemOrganizationID()
	root, err := f.store.CreateMember(ctx, op, system, "Granting administrator")
	if err != nil {
		t.Fatal(err)
	}
	factor, err := f.store.EnsureFactor(ctx, "phone", "", "+8619900000001")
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
	admin := adminFixture(t, f)
	admin.signIn(f, f.member.ID)
	memberAccess := admin.access
	orgA, orgB := f.member.OrganizationID, f.otherMember.OrganizationID
	result := admin.request("POST", "/api/v1/organizations/"+orgA+"/oidc-applications", `{"displayName":"Shared worker","clientCredentials":true,"audience":"enrollable","redirectUris":[]}`, 200)
	clientID := result["application"].(map[string]any)["clientId"].(string)
	secret := result["clientSecret"].(string)
	authorization := "Basic " + base64.StdEncoding.EncodeToString([]byte(clientID+":"+secret))
	route := func(org string) string {
		return "/api/v1/organizations/" + org + "/application-identities/" + clientID + "/administrator"
	}
	role := func(org string, enabled bool, status int) string {
		t.Helper()
		body := `{"enabled":false}`
		if enabled {
			body = `{"enabled":true}`
		}
		r := admin.request("PUT", route(org), body, status)
		id, _ := r["id"].(string)
		return id
	}
	token := func(org string, status int) string {
		t.Helper()
		return f.applicationToken(authorization, org, status)
	}
	ops := identity.NewManagementService(f.store, nil, nil, 0)
	api := httptest.NewServer(managementapi.BearerHandler(ops, f.service.configuration, ManagementTokenVerifier(f.service.configuration, f.store)))
	defer api.Close()
	change := func(access, org string, status int) {
		t.Helper()
		if expiry := int64(f.signedClaims(access)["exp"].(float64)); expiry <= time.Now().Unix() || expiry > time.Now().Add(10*time.Minute).Unix() {
			t.Fatal("expected an unexpired application token with at most ten minutes remaining")
		}
		req, err := http.NewRequestWithContext(ctx, "POST", api.URL+"/api/v1/organizations/"+org+"/members", strings.NewReader(`{"displayName":"Created by worker"}`))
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
	var ownerSubject string
	if err := f.store.Database().QueryRow(ctx, "SELECT owner_identity_id FROM oidc_application_enablements WHERE client_id=$1 AND organization_id=$2", clientID, orgA).Scan(&ownerSubject); err != nil {
		t.Fatal(err)
	}
	aID := role(orgA, true, 200)
	if aID != ownerSubject {
		t.Fatal("assignment replaced automatic owner identity")
	}
	a := token(orgA, 200)
	change(a, orgA, 201)
	groupPath := "/api/v1/organizations/" + orgA + "/groups"
	call := directoryRequests(t, f)
	revoke := "/api/v1/organizations/" + orgA + "/members/" + f.member.ID + "/sign-ins/revoke"
	otherRevoke := "/api/v1/organizations/" + orgB + "/members/" + f.otherMember.ID + "/sign-ins/revoke"
	call(a, "POST", otherRevoke, "{}", 403)
	call(a, "GET", groupPath, "", 200)
	call(a, "POST", groupPath, `{"displayName":"Worker group"}`, 200)
	call(a, "GET", "/api/v1/events?organizationId="+orgA, "", 200)
	call(a, "GET", "/api/v1/organizations/"+orgB+"/groups", "", 403)
	call(a, "GET", "/api/v1/authentication-events", "", 403)
	for _, path := range []string{"/api/v1/me", "/api/v1/me/identities"} {
		f.status(f.call(api.Client(), "GET", api.URL+path, nil, map[string]string{"Authorization": "Bearer " + a}), 403)
	}
	change(a, orgB, 403)
	role(orgB, true, 403)
	role(system, true, 403)
	token(orgB, 400)
	admin.signIn(f, root.ID)
	admin.request("PUT", "/api/v1/organizations/"+orgB+"/oidc-applications/"+clientID+"/enablement", `{"enabled":true}`, 200)
	token(orgB, 400)
	bID := role(orgB, true, 200)
	b := token(orgB, 200)
	if !identity.ValidID(aID, identity.ApplicationIdentityKind) || bID == aID {
		t.Fatal("organizations shared an application identity")
	}
	change(b, orgB, 201)
	change(b, orgA, 403)
	wrongOrg := f.signedClaims(b)
	wrongOrg["org_id"] = orgA
	change(f.signClaims(wrongOrg), orgB, 401)
	call(a, "POST", revoke, "{}", 200)
	admin.call("GET", "/api/v1/me", memberAccess, "", 401)
	events, err := f.store.ManagementEvents(ctx, orgA, f.member.ID, 0)
	if err != nil || len(events) == 0 || events[0].Actor != aID || events[0].Action != "member.signIns.revoke" {
		t.Fatal("missing application revocation actor", err)
	}
	role(orgA, false, 200)
	call(a, "POST", revoke, "{}", 401)
	call(a, "GET", groupPath, "", 401)
	change(a, orgA, 401)
	token(orgA, 400)
	change(b, orgB, 201)
	if role(orgA, true, 200) != aID {
		t.Fatal("reassignment changed the stable subject")
	}
	change(a, orgA, 401)
	f.status(f.call(api.Client(), "GET", api.URL+"/api/v1/me", nil, map[string]string{"Authorization": "Bearer " + a}), 401)
	change(token(orgA, 200), orgA, 201)
	systemID := role(system, true, 200)
	platform := token(system, 200)
	change(platform, orgA, 201)
	call(platform, "POST", otherRevoke, "{}", 200)
	if f.signedClaims(platform)["sub"] != systemID || systemID == root.ID {
		t.Fatal("platform application impersonated a Member")
	}
	var actor, actorName, grantor string
	if err := f.store.Database().QueryRow(ctx, "SELECT actor,snapshot->>'actorName' FROM management_events WHERE action='member.create' AND organization_id=$1 ORDER BY id DESC LIMIT 1", orgA).Scan(&actor, &actorName); err != nil || actor != systemID || actorName != "Shared worker" {
		t.Fatal(actor, actorName, err)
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
	// An independently allocated grant token with the same identifier must
	// not select either identity or revoke the other record.
	tokenID := f.signedClaims(b)["jti"].(string)
	if err := f.service.storage.RevokeToken(ctx, tokenID, f.member.ID, clientID); err != nil {
		t.Fatal(err)
	}
	if !introspect(b) {
		t.Fatal("another subject revoked the application token")
	}
	tag, err := f.store.Database().Exec(ctx, "INSERT INTO oidc_access_tokens(id,grant_id,data,expires_at) SELECT $1,grant_id,data,expires_at FROM oidc_access_tokens LIMIT 1", tokenID)
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatal("missing management access token", err)
	}
	if introspect(b) {
		t.Fatal("ambiguous token was active")
	}
	change(b, orgB, 401)
	if err := f.service.storage.RevokeToken(ctx, tokenID, bID, clientID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.Database().Exec(ctx, "DELETE FROM oidc_access_tokens WHERE id=$1", tokenID); err != nil {
		t.Fatal(err)
	}
	if !introspect(b) {
		t.Fatal("issued app token is inactive")
	}
	f.status(f.call(browserClient(), "POST", "/oauth/revoke", url.Values{"token": {b}}, map[string]string{"Authorization": authorization}), 200)
	if introspect(b) {
		t.Fatal("revoked app token is active")
	}
	change(b, orgB, 401)

	// Reuse the same two tokens across registration edits.
	item := "/api/v1/organizations/" + orgA + "/oidc-applications/" + clientID
	revision := 1
	edit := func(fields string) {
		t.Helper()
		admin.request("PATCH", item, fmt.Sprintf(`{"expectedRevision":%d,%s}`, revision, fields), 200)
		revision++
	}
	const renamed = `"displayName":"Renamed worker"`
	const redirect = "https://worker.example.test/callback"
	edit(fmt.Sprintf(`"displayName":"Shared worker","redirectUris":[%q]`, callback))
	a, b = token(orgA, 200), token(orgB, 200)
	checkBoth := func(status int) {
		t.Helper()
		change(a, orgA, status)
		change(b, orgB, status)
	}
	checkBoth(201)
	edit(fmt.Sprintf(`%s,"redirectUris":[%q]`, renamed, callback))
	checkBoth(201)
	oldURI, _ := f.authorization(clientID, "openid", nil)
	f.status(oldURI, 302)
	registration := fmt.Sprintf(`%s,"redirectUris":[%q]`, renamed, redirect)
	edit(registration)
	checkBoth(201)
	oldURI, _ = f.authorization(clientID, "openid", nil)
	f.status(oldURI, 400)
	newURI, _ := f.authorization(clientID, "openid", url.Values{"redirect_uri": {redirect}})
	f.status(newURI, 302)
	if !strings.Contains(newURI.header.Get("Location"), "/login") {
		t.Fatal("updated redirect URI did not reach login")
	}

	edit(registration + `,"audience":"ownerOnly"`)
	change(a, orgA, 201)
	change(b, orgB, 401)
	token(orgB, 400)
	edit(registration + `,"audience":"enrollable"`)
	change(a, orgA, 201)
	change(b, orgB, 401)
	b = token(orgB, 200)

	for _, transition := range []struct {
		disable, enable string
		denied          int
	}{
		{`"enabled":false`, `"enabled":true`, 401},
		{registration + `,"clientCredentials":false`, registration + `,"clientCredentials":true`, 400},
	} {
		checkBoth(201)
		edit(transition.disable)
		checkBoth(401)
		token(orgA, transition.denied)
		token(orgB, transition.denied)
		edit(transition.enable)
		checkBoth(401)
		a, b = token(orgA, 200), token(orgB, 200)
	}
	checkBoth(201)
	rotated := admin.request("POST", item+"/rotate-secret", fmt.Sprintf(`{"expectedRevision":%d}`, revision), 200)
	checkBoth(401)
	token(orgA, 401)
	authorization = "Basic " + base64.StdEncoding.EncodeToString([]byte(clientID+":"+rotated["clientSecret"].(string)))
	a, b = token(orgA, 200), token(orgB, 200)
	checkBoth(201)
}
