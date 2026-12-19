//go:build integration

package oidcprovider

import (
	"encoding/base64"
	"fmt"
	"reflect"
	"slices"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/identity"
)

func TestEnrolledOrganizations(t *testing.T) {
	f := newFixture(t)
	ctx, op := t.Context(), identity.OperatorPrincipal()
	owner, consumer := f.member.OrganizationID, f.otherMember.OrganizationID
	name := "Example Library"
	for _, m := range []identity.Member{f.member, f.otherMember} {
		if err := f.store.SetAdministrator(ctx, op, m.OrganizationID, m.ID, true); err != nil {
			t.Fatal(err)
		}
		if _, err := f.store.UpdateOrganization(ctx, op, m.OrganizationID, identity.OrganizationChange{DisplayName: &name}); err != nil {
			t.Fatal(err)
		}
	}
	hidden, err := f.store.CreateOrganization(ctx, op, name)
	if err != nil {
		t.Fatal(err)
	}
	console := consoleFixture(t, f)
	var csrf string
	login := func(id string) {
		t.Helper()
		consoleLogin(t, f, console, id)
		csrf = consoleJSON(t, f, console, "GET", "/api/session", "", "", 200)["csrf"].(string)
	}
	login(f.member.ID)
	base := "/api/organizations/" + owner
	register := func(label string) (string, string) {
		t.Helper()
		r := consoleJSON(t, f, console, "POST", base+"/oidc-applications", csrf,
			fmt.Sprintf(`{"displayName":%q,"clientCredentials":true,"audience":"enrollable","redirectUris":["https://app.example.test/callback"]}`, label), 200)
		id := r["application"].(map[string]any)["clientId"].(string)
		return id, "Basic " + base64.StdEncoding.EncodeToString([]byte(id+":"+r["clientSecret"].(string)))
	}
	client, auth := register("Catalog")
	second, otherAuth := register("Other catalog")
	identityPath := base + "/application-identities/" + client
	grant := func(id string, enabled bool) {
		t.Helper()
		path := base + "/application-identities/" + id
		r := consoleJSON(t, f, console, "PUT", path+"/enrollment-read", csrf, fmt.Sprintf(`{"enabled":%t}`, enabled), 200)
		if r["enrollmentRead"] != enabled || !reflect.DeepEqual(r, consoleJSON(t, f, console, "GET", path, "", "", 200)) {
			t.Fatal("grant inspection mismatch")
		}
	}
	const directory = "/v1/enrolled-organizations/"
	const search = directory + "search"
	call := directoryRequests(t, f)
	call("", "POST", search, `{}`, 401)
	f.applicationToken(auth, owner, 400)
	grant(client, true)
	grant(second, true)
	token := f.applicationToken(auth, owner, 200)
	other := f.applicationToken(otherAuth, owner, 200)
	grant(client, true)
	call(token, "PUT", identityPath+"/enrollment-read", `{"enabled":true}`, 403)
	call(token, "GET", "/v1/organizations", "", 403)
	call(token, "GET", base+"/groups", "", 403)
	call(token, "POST", "/v1/organizations/"+owner+"/member-directory/search", `{}`, 403)
	call(token, "PUT", "/v1/organizations/"+consumer+"/oidc-applications/"+client+"/enablement", `{"enabled":true}`, 403)
	for _, body := range []string{`{"clientId":"other"}`, `{"limit":0}`, `{"limit":101}`, `{"after":"invalid"}`} {
		call(token, "POST", search, body, 400)
	}
	call(token, "GET", directory+"invalid", "", 400)
	call(token, "GET", directory+owner+"?clientId="+second, "", 400)
	item := func(id, display string) map[string]any {
		rel := "consumer"
		if id == owner {
			rel = "owner"
		}
		return map[string]any{"organizationId": id, "displayName": display, "relationship": rel}
	}
	expect := func(got, want map[string]any) {
		t.Helper()
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("got %+v, want %+v", got, want)
		}
	}
	ownerOnly := map[string]any{"items": []any{item(owner, name)}}
	expect(call(token, "POST", search, `{}`, 200), ownerOnly)
	expect(call(token, "POST", search, `{"limit":1}`, 200), ownerOnly)
	expect(call(token, "GET", directory+owner, "", 200), item(owner, name))
	expect(call(token, "GET", directory+hidden.ID, "", 404), call(token, "GET", directory+consumer, "", 404))
	expect(call(token, "POST", search, fmt.Sprintf(`{"query":%q}`, hidden.ID), 200), map[string]any{"items": []any{}})

	// The consuming administrator enrolls from the console. Nobody has
	// authenticated with either application.
	login(f.otherMember.ID)
	use := "/api/organizations/" + consumer + "/oidc-applications/" + client
	consumerIdentity := "/api/organizations/" + consumer + "/application-identities/" + client
	consoleJSON(t, f, console, "PUT", consumerIdentity+"/enrollment-read", csrf, `{"enabled":true}`, 403)
	consoleJSON(t, f, console, "PUT", consumerIdentity+"/member-directory-read", csrf, `{"enabled":true}`, 200)
	call(f.applicationToken(auth, consumer, 200), "POST", search, `{}`, 403)
	enroll := func(enabled bool) {
		t.Helper()
		consoleJSON(t, f, console, "PUT", use+"/enablement", csrf, fmt.Sprintf(`{"enabled":%t}`, enabled), 200)
	}
	enroll(true)
	consoleJSON(t, f, console, "PUT", use+"/sign-in-policy", csrf, `{"policy":"block"}`, 200)
	ids := []string{owner, consumer}
	slices.Sort(ids)
	expect(call(token, "POST", search, `{"query":"LIBRARY","limit":1}`, 200), map[string]any{"items": []any{item(ids[0], name)}, "nextAfter": ids[0]})
	expect(call(token, "POST", search, fmt.Sprintf(`{"query":"library","limit":1,"after":%q}`, ids[0]), 200), map[string]any{"items": []any{item(ids[1], name)}})
	expect(call(other, "POST", search, `{}`, 200), ownerOnly)
	call(other, "GET", directory+consumer, "", 404)
	renamed := "Updated library"
	if _, err := f.store.UpdateOrganization(ctx, op, consumer, identity.OrganizationChange{DisplayName: &renamed}); err != nil {
		t.Fatal(err)
	}
	expect(call(token, "GET", directory+consumer, "", 200), item(consumer, renamed))
	expect(call(token, "POST", search, fmt.Sprintf(`{"query":%q}`, consumer), 200), map[string]any{"items": []any{item(consumer, renamed)}})
	enroll(false)
	call(token, "GET", directory+consumer, "", 404)
	expect(call(token, "POST", search, `{}`, 200), ownerOnly)
	expect(call(token, "POST", search, fmt.Sprintf(`{"query":%q}`, consumer), 200), map[string]any{"items": []any{}})
	enroll(true)
	call(token, "GET", directory+consumer, "", 200)

	login(f.member.ID)
	for revision, audience := range []string{"ownerOnly", "enrollable"} {
		consoleJSON(t, f, console, "PATCH", base+"/oidc-applications/"+client, csrf, fmt.Sprintf(`{"expectedRevision":%d,"displayName":"Catalog","audience":%q,"redirectUris":["https://app.example.test/callback"]}`, revision+1, audience), 200)
		expect(call(token, "POST", search, `{}`, 200), ownerOnly)
		call(token, "GET", directory+consumer, "", 404)
	}
	grant(client, false)
	call(token, "POST", search, `{}`, 401)
	f.applicationToken(auth, owner, 400)
	grant(client, true)
	call(token, "POST", search, `{}`, 401)
	call(other, "POST", search, `{}`, 200)

	// An unrelated directory grant neither implies this grant nor loses
	// its own token when enrollment access changes.
	grant(client, false)
	consoleJSON(t, f, console, "PUT", identityPath+"/member-directory-read", csrf, `{"enabled":true}`, 200)
	members := f.applicationToken(auth, owner, 200)
	grant(client, true)
	call(members, "POST", search, `{}`, 403)
	both := f.applicationToken(auth, owner, 200)
	call(both, "POST", search, `{}`, 200)
	grant(client, false)
	call(both, "POST", search, `{}`, 403)
	grant(client, true)
	call(both, "POST", search, `{}`, 403)
	for _, access := range []string{both, members} {
		call(access, "POST", "/v1/organizations/"+owner+"/member-directory/search", `{}`, 200)
	}
}
