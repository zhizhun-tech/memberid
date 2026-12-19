//go:build integration

package oidcprovider

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/identity"
)

func TestGrantDisplayNameFallbacks(t *testing.T) {
	f := newConfiguredFixture(t, true)
	tokens := f.refreshTokens()
	_, grantID := f.grantTarget(tokens["refresh_token"].(string))
	if err := f.store.SetAdministrator(t.Context(), identity.OperatorPrincipal(), f.member.OrganizationID, f.member.ID, true); err != nil {
		t.Fatal(err)
	}
	server := consoleFixture(t, f)
	consoleLogin(t, f, server, f.member.ID)
	path := "/api/organizations/" + f.member.OrganizationID + "/members/" + f.member.ID + "/grants"
	const removed = "019535d9-3df7-49fb-b466-fa907fa17f94"
	if _, err := f.store.Database().Exec(t.Context(), "INSERT INTO resource_ids(id,kind,retired) VALUES($1,'oidcApplication',true)", removed); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ id, saved, want string }{
		{exampleClientID, "Previous name", exampleClientID},
		{removed, "Saved name", "Saved name"},
		{removed, "", removed},
	} {
		if _, err := f.store.Database().Exec(t.Context(), `UPDATE oidc_grants SET client_id=$2,
			data=data || jsonb_build_object('clientId',$3::text,'clientName',$4::text) WHERE id=$1`,
			grantID, identity.ParseKey[identity.OIDCApplication](tc.id), tc.id, tc.saved); err != nil {
			t.Fatal(err)
		}
		page := f.signIns()
		f.status(page, 200)
		if !strings.Contains(page.body, tc.want) {
			t.Fatal("missing account grant label", tc.want)
		}
		response := consoleJSON(t, f, server, "GET", path, "", "", 200)
		found := false
		for _, raw := range response["items"].([]any) {
			item := raw.(map[string]any)
			if item["id"] == grantID {
				found = item["clientId"] == tc.id && item["clientName"] == tc.want
			}
		}
		if !found {
			t.Fatal("missing management grant label", tc.want)
		}
	}
}

func TestConsoleMemberGrantsAreScopedMetadata(t *testing.T) {
	f := newConfiguredFixture(t, true)
	tokens := f.refreshTokens()
	for _, tc := range []struct{ client, scopes, member string }{{exampleClientID, "openid profile", f.member.ID}, {secondClientID, "openid", f.otherMember.ID}, {registrationClientID, "openid registration_identity", ""}} {
		page, verifier := f.loginPage(tc.client, tc.scopes)
		code := f.complete(page, tc.member)
		f.status(f.exchange(tc.client, code, verifier), 200)
	}
	if err := f.store.SetAdministrator(t.Context(), identity.OperatorPrincipal(), f.member.OrganizationID, f.member.ID, true); err != nil {
		t.Fatal(err)
	}
	server := consoleFixture(t, f)
	consoleLogin(t, f, server, f.member.ID)
	base := "/api/organizations/" + f.member.OrganizationID + "/members/" + f.member.ID + "/grants"
	result := consoleJSON(t, f, server, "GET", base, "", "", 200)
	items := result["items"].([]any)
	if len(items) != 3 {
		t.Fatal("foreign or factor grants entered member view", items)
	}
	appIDs := []string{}
	for _, raw := range items {
		item := raw.(map[string]any)
		if len(item) != 7 || item["state"] != "active" || item["authenticatedAt"] == nil || item["expiresAt"] == nil {
			t.Fatal(item)
		}
		if item["clientId"] == exampleClientID {
			appIDs = append(appIDs, item["id"].(string))
		} else if item["clientId"] != f.consoleID {
			t.Fatal(item)
		}
	}
	encoded, _ := json.Marshal(result)
	for _, forbidden := range []string{tokens["access_token"].(string), tokens["refresh_token"].(string), "sessionId", "factorId", "authenticationFactorId", "secretHash", "secret_hash"} {
		if strings.Contains(string(encoded), forbidden) {
			t.Fatal("private grant data exposed")
		}
	}
	first := consoleJSON(t, f, server, "GET", base+"?limit=1", "", "", 200)
	after := first["nextAfter"].(string)
	if len(first["items"].([]any)) != 1 || after == "" {
		t.Fatal(first)
	}
	remaining := consoleJSON(t, f, server, "GET", base+"?limit=100&after="+url.QueryEscape(after), "", "", 200)
	if len(remaining["items"].([]any)) != 2 || remaining["nextAfter"] != nil {
		t.Fatal(remaining)
	}
	consoleJSON(t, f, server, "GET", base+"?limit=101", "", "", 400)
	inspect := func(id string) map[string]any {
		t.Helper()
		return consoleJSON(t, f, server, "GET", base+"/"+id+"/api-scopes", "", "", 200)
	}
	if result := inspect(appIDs[0]); result["status"] != "checked" || len(result["resources"].([]any)) != 0 {
		t.Fatal(result)
	}
	consoleJSON(t, f, server, "GET", "/api/organizations/"+f.otherMember.OrganizationID+"/members/"+f.otherMember.ID+"/grants/"+appIDs[0]+"/api-scopes", "", "", 403)
	consoleJSON(t, f, server, "GET", base+"?after="+strings.ReplaceAll(after, "-", ""), "", "", 400)
	consoleJSON(t, f, server, "GET", "/api/organizations/"+f.otherMember.OrganizationID+"/members/"+f.otherMember.ID+"/grants", "", "", 403)
	consoleJSON(t, f, server, "GET", "/api/organizations/"+f.member.OrganizationID+"/members/"+f.otherMember.ID+"/grants", "", "", 404)
	empty, err := f.store.CreateMember(t.Context(), identity.OperatorPrincipal(), f.member.OrganizationID, "No grants")
	if err != nil {
		t.Fatal(err)
	}
	none := consoleJSON(t, f, server, "GET", "/api/organizations/"+empty.OrganizationID+"/members/"+empty.ID+"/grants", "", "", 200)
	if len(none["items"].([]any)) != 0 {
		t.Fatal(none)
	}
	if _, err := f.store.Database().Exec(t.Context(), `UPDATE oidc_grants SET revoked_at=clock_timestamp() WHERE id=$1`, appIDs[0]); err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.Database().Exec(t.Context(), `UPDATE oidc_grants SET expires_at=clock_timestamp()-interval '1 second' WHERE id=$1`, appIDs[1]); err != nil {
		t.Fatal(err)
	}
	if inspect(appIDs[0])["status"] != "revoked" || inspect(appIDs[1])["status"] != "expired" {
		t.Fatal("inactive grant state")
	}
	result = consoleJSON(t, f, server, "GET", base, "", "", 200)
	for _, raw := range result["items"].([]any) {
		item := raw.(map[string]any)
		if item["id"] == appIDs[0] && item["state"] != "revoked" || item["id"] == appIDs[1] && item["state"] != "expired" {
			t.Fatal(item)
		}
	}
	// An operator grant-inspection principal cannot enter the Member console boundary.
	if _, err := identity.NewManagementService(f.store, nil, nil, 0).MemberGrants(t.Context(), identity.OperatorPrincipal(), f.member.OrganizationID, f.member.ID, "", 50); err != identity.ErrForbidden {
		t.Fatal(err)
	}
}
