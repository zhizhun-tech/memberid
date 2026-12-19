//go:build integration

package oidcprovider

import (
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/identity"
)

func TestGroupDirectory(t *testing.T) {
	f := newFixture(t)
	ctx, op := t.Context(), identity.OperatorPrincipal()
	owner, consumer := f.member.OrganizationID, f.otherMember.OrganizationID
	f.updateClient(exampleClientID, func(c *config.Client) { c.ClientCredentials = true })
	f.shareExampleApplication(true)
	auth := basicCredential(exampleClientID, f.secret)
	console := consoleFixture(t, f)
	var csrf, base string
	login := func(m identity.Member) {
		t.Helper()
		if err := f.store.SetAdministrator(ctx, op, m.OrganizationID, m.ID, true); err != nil {
			t.Fatal(err)
		}
		consoleLogin(t, f, console, m.ID)
		csrf = consoleJSON(t, f, console, "GET", "/api/session", "", "", 200)["csrf"].(string)
		base = "/api/organizations/" + m.OrganizationID
	}
	admin := func(method, path, body string) map[string]any {
		t.Helper()
		return consoleJSON(t, f, console, method, base+path, csrf, body, 200)
	}
	const assignment = "/application-identities/" + exampleClientID
	const grantPath = assignment + "/group-directory-read"
	grant := func(enabled bool) {
		t.Helper()
		result := admin("PUT", grantPath, fmt.Sprintf(`{"enabled":%t}`, enabled))
		if result["groupDirectoryRead"] != enabled || !reflect.DeepEqual(result, admin("GET", assignment, "")) {
			t.Fatal("grant inspection mismatch", result)
		}
	}
	selectGroups := func(client string, ids ...string) {
		t.Helper()
		path := "/oidc-applications/" + client + "/group-visibility"
		current := admin("GET", path, "")
		body, err := json.Marshal(identity.GroupVisibilityChange{
			Revision: int64(current["revision"].(float64)), ActivationID: current["activationId"].(string), GroupIDs: ids,
		})
		if err != nil {
			t.Fatal(err)
		}
		admin("PUT", path, string(body))
	}
	create := func() string {
		t.Helper()
		return admin("POST", "/groups", `{"displayName":"Editors","description":"Private"}`)["id"].(string)
	}
	call := directoryRequests(t, f)
	v1 := "/v1/organizations/" + owner
	directory := v1 + "/group-directory/"
	search, batch := directory+"search", directory+"lookup"
	otherDirectory := "/v1/organizations/" + consumer + "/group-directory/"
	item := func(id, name string) map[string]any { return map[string]any{"id": id, "displayName": name} }
	expect := func(got, want map[string]any) {
		t.Helper()
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("got %+v, want %+v", got, want)
		}
	}
	empty := map[string]any{"items": []any{}}
	login(f.member)
	f.applicationToken(auth, owner, 400)
	call("", "POST", search, `{}`, 401)
	consoleJSON(t, f, console, "PUT", "/api/organizations/"+consumer+grantPath, csrf, `{"enabled":true}`, 403)
	grant(true)
	a := f.applicationToken(auth, owner, 200)
	grant(true)
	expect(call(a, "POST", search, `{}`, 200), empty)
	ids := []string{create(), create()}
	slices.Sort(ids)
	first, last, hidden := ids[0], ids[1], create()
	selectGroups(exampleClientID, ids...)
	visibility := admin("GET", "/oidc-applications/"+exampleClientID+"/group-visibility", "")
	if visibility["groupDirectoryRead"] != true || visibility["groupDirectoryAvailable"] != true {
		t.Fatal("wrong console grant state", visibility)
	}
	for _, denied := range [][3]string{
		{"GET", base + "/groups/" + first, ""},
		{"GET", base + "/members/" + f.member.ID + "/groups", ""},
		{"GET", base + "/members/" + f.member.ID + "/groups/candidates", ""},
		{"GET", base + "/members/" + f.member.ID + "/sign-in-checks?applicationId=" + exampleClientID + "&includeAccess=true", ""},
		{"POST", base + "/groups", `{"displayName":"Denied"}`},
		{"PUT", base + "/groups/" + first, `{"displayName":"Denied","revision":1}`},
		{"PUT", base + grantPath, `{"enabled":false}`},
		{"PUT", base + "/oidc-applications/" + exampleClientID + "/sign-in-policy", `{"policy":"block"}`},
		{"GET", base + "/members", ""},
		{"POST", v1 + "/member-directory/search", `{}`},
		{"POST", "/v1/enrolled-organizations/search", `{}`},
		{"GET", base + "/dingtalk-directory/sources", ""},
		{"POST", otherDirectory + "search", `{}`},
	} {
		call(a, denied[0], denied[1], denied[2], 403)
	}
	// A backend-only application can select the same groups. Its successful
	// enrollment lookup grants no access to the group directory.
	reg := admin("POST", "/oidc-applications", `{"displayName":"Catalog","clientCredentials":true,"redirectUris":[]}`)
	worker := reg["application"].(map[string]any)["clientId"].(string)
	workerAuth := basicCredential(worker, reg["clientSecret"].(string))
	selectGroups(worker, ids...)
	workerPath := "/application-identities/" + worker
	admin("PUT", workerPath+"/enrollment-read", `{"enabled":true}`)
	enrollments := f.applicationToken(workerAuth, owner, 200)
	call(enrollments, "GET", "/v1/enrolled-organizations/"+owner, "", 200)
	call(enrollments, "POST", search, `{}`, 403)
	admin("PUT", workerPath+"/group-directory-read", `{"enabled":true}`)
	call(enrollments, "GET", directory+first, "", 403)
	both := f.applicationToken(workerAuth, owner, 200)
	call(both, "GET", directory+first, "", 200)
	admin("PUT", workerPath+"/group-directory-read", `{"enabled":false}`)
	call(both, "POST", search, `{}`, 403)
	admin("PUT", workerPath+"/group-directory-read", `{"enabled":true}`)
	call(both, "POST", search, `{}`, 403)
	call(both, "GET", "/v1/enrolled-organizations/"+owner, "", 200)
	for _, body := range []string{`{"clientId":"other"}`, `{"limit":0}`, `{"limit":101}`, `{"after":"invalid"}`} {
		call(a, "POST", search, body, 400)
	}
	for _, body := range []string{`{}`, `{"groupIds":[]}`, `{"groupIds":["invalid"]}`, fmt.Sprintf(`{"groupIds":[%q,%q]}`, first, first)} {
		call(a, "POST", batch, body, 400)
	}
	call(a, "GET", directory+"invalid", "", 400)
	call(a, "GET", directory+first+"?clientId="+worker, "", 400)
	expect(call(a, "POST", search, `{"query":" EDIT ","limit":1}`, 200), map[string]any{"items": []any{item(first, "Editors")}, "nextAfter": first})
	expect(call(a, "POST", search, fmt.Sprintf(`{"query":"edit","after":%q,"limit":1}`, first), 200), map[string]any{"items": []any{item(last, "Editors")}})
	expect(call(a, "POST", search, fmt.Sprintf(`{"query":%q}`, first), 200), map[string]any{"items": []any{item(first, "Editors")}})
	expect(call(a, "POST", search, fmt.Sprintf(`{"query":%q}`, hidden), 200), empty)
	selectGroups(exampleClientID, first)
	call(a, "GET", directory+last, "", 404)
	expect(call(a, "POST", search, `{}`, 200), map[string]any{"items": []any{item(first, "Editors")}})
	admin("PUT", "/groups/"+first, `{"revision":1,"displayName":"Renamed","description":"Private"}`)
	expect(call(a, "GET", directory+first, "", 200), item(first, "Renamed"))
	preview := admin("GET", "/groups/"+first, "")
	admin("DELETE", "/groups/"+first, fmt.Sprintf(`{"revision":2,"memberCount":0,"applicationImpact":%q}`, preview["applicationImpact"]))
	replacement := admin("POST", "/groups", `{"displayName":"Renamed"}`)["id"].(string)
	if replacement == first {
		t.Fatal("retired ID was reused")
	}
	expect(call(a, "POST", search, `{}`, 200), empty)
	call(a, "GET", directory+replacement, "", 404)
	selectGroups(exampleClientID, last)
	grant(false)
	call(a, "POST", search, `{}`, 401)
	f.applicationToken(auth, owner, 400)
	grant(true)
	call(a, "POST", search, `{}`, 401)
	a = f.applicationToken(auth, owner, 200)

	login(f.otherMember)
	foreign := create()
	const use = "/oidc-applications/" + exampleClientID
	admin("PUT", use+"/sign-in-policy", `{"policy":"block"}`)
	selectGroups(exampleClientID, foreign)
	grant(true)
	b := f.applicationToken(auth, consumer, 200)
	call(b, "POST", search, `{}`, 403)
	call(b, "GET", otherDirectory+last, "", 404)
	expect(call(b, "POST", otherDirectory+"search", `{}`, 200), map[string]any{"items": []any{item(foreign, "Editors")}})
	missing := call(a, "GET", directory+first, "", 404)
	expect(call(a, "GET", directory+hidden, "", 404), missing)
	expect(call(a, "GET", directory+foreign, "", 404), missing)
	expect(call(a, "POST", batch, fmt.Sprintf(`{"groupIds":[%q,%q,%q,%q]}`, foreign, hidden, last, first), 200), map[string]any{"items": []any{item(last, "Editors")}})
	expect(call(a, "POST", batch, fmt.Sprintf(`{"groupIds":[%q,%q,%q]}`, foreign, hidden, first), 200), empty)
	admin("PUT", use+"/enablement", `{"enabled":false}`)
	call(b, "POST", otherDirectory+"search", `{}`, 401)
	consoleJSON(t, f, console, "PUT", base+grantPath, csrf, `{"enabled":true}`, 403)
	admin("PUT", use+"/enablement", `{"enabled":true}`)
	f.applicationToken(auth, consumer, 400)
	grant(true)
	call(b, "POST", otherDirectory+"search", `{}`, 401)
	expect(call(f.applicationToken(auth, consumer, 200), "POST", otherDirectory+"search", `{}`, 200), empty)
	call(a, "GET", directory+last, "", 200)
}

func TestGroupDirectoryIndependentOfAPIScopePolicy(t *testing.T) {
	f := newAccessFixture(t)
	f.updateClient(exampleClientID, func(c *config.Client) { c.ClientCredentials = true })
	org := f.member.OrganizationID
	base := "/api/v1/organizations/" + org
	resource := f.register(org, "https://catalog.example.test")
	f.decide(org, resource.ID, bothAPIScopes, 200)
	group := f.manage("POST", base+"/groups", `{"displayName":"Editors"}`, 200)["id"].(string)
	f.manage("PUT", base+"/groups/"+group+"/members/"+f.member.ID, `{"revision":1}`, 200)
	f.selectScope(org, resource, "read", nil, []string{group})
	scope := resource.ScopeToken("read")
	form := apiCodeForm(f.apiCode(f.member, scope, resource.ResourceURI))
	token, _ := f.selectToken(form, resource.ResourceURI, "", scope)
	reader := directoryReader{t: t, http: f.server.Client(), issuer: f.server.URL, org: org, client: exampleClientID, secret: f.secret}
	directory := "/Groups/" + group
	reader.request(token, "GET", directory, "", 401)
	grant := base + "/directory-grants/" + exampleClientID
	f.manage("PUT", grant, `{"expectedRevision":0,"enrollmentRead":false,"memberAccess":"none","groupDirectoryRead":true,"expectedGroupSelectionRevision":1}`, 200)
	app := reader.token("memberid.groups.read")
	reader.request(app, "GET", directory, "", 404)
	path := base + "/oidc-applications/" + exampleClientID + "/group-visibility"
	visibility := f.manage("GET", path, "", 200)
	f.manage("PUT", path, fmt.Sprintf(`{"revision":1,"activationId":%q,"groupIds":[%q]}`, visibility["activationId"], group), 200)
	f.selectScope(org, resource, "read", nil, nil)
	reader.request(app, "GET", directory, "", 200)
}
