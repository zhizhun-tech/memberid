//go:build integration

package oidcprovider

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/identity"
	"github.com/zhizhun-tech/memberid/internal/managementapi"
)

func TestApplicationMemberDirectory(t *testing.T) {
	f := newFixture(t)
	ctx, op := t.Context(), identity.OperatorPrincipal()
	org, other := f.member.OrganizationID, f.otherMember.OrganizationID
	for _, m := range []identity.Member{f.member, f.otherMember} {
		if err := f.store.SetAdministrator(ctx, op, m.OrganizationID, m.ID, true); err != nil {
			t.Fatal(err)
		}
	}
	pick, err := f.store.CreateMember(ctx, op, org, f.member.DisplayName)
	if err != nil {
		t.Fatal(err)
	}
	factor, err := f.store.EnsureFactor(ctx, "phone", "", "+8619900000427")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.BindFactor(ctx, op, org, pick.ID, factor.ID); err != nil {
		t.Fatal(err)
	}
	console := consoleFixture(t, f)
	var csrf string
	login := func(member string) {
		t.Helper()
		consoleLogin(t, f, console, member)
		csrf = consoleJSON(t, f, console, "GET", "/api/session", "", "", 200)["csrf"].(string)
	}
	login(f.member.ID)
	base := "/api/organizations/" + org
	register := func(name string) (string, string) {
		t.Helper()
		reg := consoleJSON(t, f, console, "POST", base+"/oidc-applications", csrf, fmt.Sprintf(`{"displayName":%q,"clientCredentials":true,"audience":"enrollable","redirectUris":[]}`, name), 200)
		id := reg["application"].(map[string]any)["clientId"].(string)
		return id, "Basic " + base64.StdEncoding.EncodeToString([]byte(id+":"+reg["clientSecret"].(string)))
	}
	client, auth := register("Member picker")
	worker, workerAuth := register("Provisioner")
	assignment := base + "/application-identities/" + client
	grant := func(organization string, enabled bool, status int) map[string]any {
		t.Helper()
		return consoleJSON(t, f, console, "PUT", "/api/organizations/"+organization+"/application-identities/"+client+"/member-directory-read", csrf, fmt.Sprintf(`{"enabled":%t}`, enabled), status)
	}
	f.applicationToken(auth, org, 400)
	grant(other, true, 403)
	grant(f.store.SystemOrganizationID(), true, 403)
	granted := grant(org, true, 200)
	if granted["memberDirectoryRead"] != true || granted["directoryProvisioning"] != false || granted["assigned"] != false ||
		!reflect.DeepEqual(granted, consoleJSON(t, f, console, "GET", assignment, "", "", 200)) {
		t.Fatal("unexpected application identity", granted)
	}
	a := f.applicationToken(auth, org, 200)
	grant(org, true, 200) // Repeating an assignment keeps the token valid.
	f.applicationToken(workerAuth, org, 400)
	consoleJSON(t, f, console, "PUT", base+"/application-identities/"+worker+"/directory-provisioning", csrf, `{"enabled":true}`, 200)
	provisioner := f.applicationToken(workerAuth, org, 200)
	call := directoryRequests(t, f)
	v1 := "/v1/organizations/" + org
	directory := v1 + "/member-directory/"
	search, check := directory+"search", v1+"/member-eligibility"
	input := fmt.Sprintf(`{"memberIds":[%q,%q]}`, pick.ID, f.otherMember.ID)
	call(provisioner, "POST", search, `{}`, 403)
	call(provisioner, "GET", directory+pick.ID, "", 403)
	call(provisioner, "POST", check, input, 403)
	canonical := "/api" + check
	call(provisioner, "POST", canonical, input, 403)
	call(a, "POST", "/api/v1/organizations/"+other+"/member-eligibility", input, 403)
	call(a, "GET", "/api/v1/organizations/"+org+"/members", "", 403)
	for _, denied := range [][3]string{
		{"GET", "/api/organizations", ""},
		{"GET", base + "/members", ""},
		{"GET", v1 + "/members/" + pick.ID, ""},
		{"GET", v1 + "/members/" + pick.ID + "/bindings", ""},
		{"PATCH", v1 + "/members/" + pick.ID, `{"displayName":"Denied"}`},
		{"POST", base + "/members", `{"displayName":"Denied"}`},
		{"GET", base + "/dingtalk-directory/sources", ""},
		{"POST", base + "/dingtalk-directory/provision", `{"selection":"denied"}`},
		{"PUT", base + "/members/" + pick.ID + "/administrator", `{"enabled":true}`},
		{"PUT", assignment + "/administrator", `{"enabled":true}`},
		{"PUT", assignment + "/member-directory-read", `{"enabled":false}`},
		{"GET", assignment, ""},
		{"POST", "/v1/organizations/" + other + "/member-directory/search", `{}`},
		{"GET", "/v1/organizations/" + other + "/member-directory/" + f.otherMember.ID, ""},
		{"POST", "/v1/organizations/" + other + "/member-eligibility", input},
	} {
		call(a, denied[0], denied[1], denied[2], 403)
	}
	item := func(id, name string) map[string]any { return map[string]any{"memberId": id, "displayName": name} }
	expect := func(got, want map[string]any) {
		t.Helper()
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("got %+v, want %+v", got, want)
		}
	}
	ids := []string{pick.ID, f.member.ID}
	slices.Sort(ids)
	expect(call(a, "POST", search, `{"query":"EXAMPLE","limit":1}`, 200), map[string]any{
		"items": []any{item(ids[0], pick.DisplayName)}, "nextAfter": ids[0],
	})
	expect(call(a, "POST", search, fmt.Sprintf(`{"query":"EXAMPLE","limit":1,"after":%q}`, ids[0]), 200),
		map[string]any{"items": []any{item(ids[1], pick.DisplayName)}})
	expect(call(a, "POST", search, fmt.Sprintf(`{"query":%q}`, pick.ID), 200), map[string]any{"items": []any{item(pick.ID, pick.DisplayName)}})
	expect(call(a, "POST", search, fmt.Sprintf(`{"query":%q}`, f.otherMember.ID), 200), map[string]any{"items": []any{}})
	call(a, "GET", directory+f.otherMember.ID, "", 404)
	call(a, "GET", directory+"invalid", "", 400)
	for _, body := range []string{`{"limit":0}`, `{"limit":101}`, `{"after":"invalid"}`, `{"administrator":true}`} {
		call(a, "POST", search, body, 400)
	}
	call(a, "POST", check, `{"memberIds":[]}`, 400)
	expect(call(a, "POST", check, input, 200), map[string]any{"eligibleMemberIds": []any{pick.ID}})
	expect(call(a, "POST", canonical, input, 200), map[string]any{"eligibleMemberIds": []any{pick.ID}})
	name := "Renamed Member"
	if _, err := f.store.UpdateMember(ctx, op, org, pick.ID, identity.MemberChange{DisplayName: &name}); err != nil {
		t.Fatal(err)
	}
	expect(call(a, "GET", directory+pick.ID, "", 200), item(pick.ID, name))
	if _, err := f.store.SetManualBlock(ctx, op, org, pick.ID, true); err != nil {
		t.Fatal(err)
	}
	expect(call(a, "POST", check, input, 200), map[string]any{"eligibleMemberIds": []any{}})

	// A consumer must enroll explicitly. Blocking interactive sign-in cannot
	// revoke the backend grant or change its token generations.
	login(f.otherMember.ID)
	use := "/api/organizations/" + other + "/oidc-applications/" + client
	grant(other, true, 403)
	f.applicationToken(auth, other, 400)
	consoleJSON(t, f, console, "PUT", use+"/enablement", csrf, `{"enabled":true}`, 200)
	grant(other, true, 200)
	b := f.applicationToken(auth, other, 200)
	consoleJSON(t, f, console, "PUT", use+"/sign-in-policy", csrf, `{"policy":"block"}`, 200)
	login(f.member.ID)
	grant(org, false, 200)
	call(a, "POST", search, `{}`, 401)
	call(a, "GET", directory+pick.ID, "", 401)
	call(a, "POST", check, input, 401)
	call(a, "POST", canonical, input, 401)
	f.applicationToken(auth, org, 400)
	expect(call(b, "GET", "/v1/organizations/"+other+"/member-directory/"+f.otherMember.ID, "", 200), item(f.otherMember.ID, f.otherMember.DisplayName))
	expect(grant(org, true, 200), granted)
	call(a, "POST", search, `{}`, 401)
	consoleJSON(t, f, console, "PUT", assignment+"/directory-provisioning", csrf, `{"enabled":true}`, 200)
	both := f.applicationToken(auth, org, 200)
	call(both, "GET", directory+pick.ID, "", 200)
	call(both, "GET", base+"/dingtalk-directory/sources", "", 200)
	if grant(org, false, 200)["directoryProvisioning"] != true {
		t.Fatal("revocation removed an independent grant")
	}
	call(both, "GET", directory+pick.ID, "", 403)
	call(both, "GET", base+"/dingtalk-directory/sources", "", 200)
	remaining := f.applicationToken(auth, org, 200)
	call(remaining, "GET", directory+pick.ID, "", 403)
	call(remaining, "GET", base+"/dingtalk-directory/sources", "", 200)

	// The consumer's read-only token must stay invalid after republication.
	registration := base + "/oidc-applications/" + client
	for revision, audience := range []string{"ownerOnly", "enrollable"} {
		consoleJSON(t, f, console, "PATCH", registration, csrf, fmt.Sprintf(`{"expectedRevision":%d,"displayName":"Member picker","audience":%q,"redirectUris":[]}`, revision+1, audience), 200)
	}
	lookup := "/v1/organizations/" + other + "/member-directory/" + f.otherMember.ID
	call(b, "GET", lookup, "", 401)
	f.applicationToken(auth, other, 400)
	login(f.otherMember.ID)
	consoleJSON(t, f, console, "PUT", use+"/enablement", csrf, `{"enabled":true}`, 200)
	f.applicationToken(auth, other, 400)
	grant(other, true, 200)
	fresh := f.applicationToken(auth, other, 200)
	call(fresh, "GET", lookup, "", 200)
	call(b, "GET", lookup, "", 401)
	consoleJSON(t, f, console, "PUT", use+"/enablement", csrf, `{"enabled":false}`, 200)
	call(fresh, "GET", lookup, "", 401)
	consoleJSON(t, f, console, "PUT", use+"/enablement", csrf, `{"enabled":true}`, 200)
	f.applicationToken(auth, other, 400)
	grant(other, true, 200)
	call(fresh, "GET", lookup, "", 401)
	fresh = f.applicationToken(auth, other, 200)
	login(f.member.ID)
	consoleJSON(t, f, console, "POST", registration+"/rotate-secret", csrf, `{"expectedRevision":3}`, 200)
	call(fresh, "GET", lookup, "", 401)
}

func directoryRequests(t *testing.T, f *fixture) func(token, method, path, body string, status int) map[string]any {
	api := httptest.NewServer(managementapi.BearerHandler(identity.NewManagementService(f.store, nil, nil, 0), f.service.configuration, ManagementTokenVerifier(f.service.configuration, f.store)))
	t.Cleanup(api.Close)
	return func(token, method, path, body string, status int) map[string]any {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), method, api.URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		req.Header.Set("Content-Type", "application/json")
		res, err := api.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		var data map[string]any
		if err := json.NewDecoder(res.Body).Decode(&data); err != nil || res.StatusCode != status {
			t.Fatalf("%s %s: got %d, want %d: %v %v", method, path, res.StatusCode, status, data, err)
		}
		return data
	}
}
