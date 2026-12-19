//go:build integration

package oidcprovider

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/google/uuid"
	api "github.com/zhizhun-tech/memberid/internal/contracts/generated/scim"
	"github.com/zhizhun-tech/memberid/internal/identity"
)

func TestSCIMGroups(t *testing.T) {
	a := newApplicationAPI(t)
	reader := newDirectoryReader(t, a)
	// Give this reader a valid interactive redirect as well. A client with
	// no redirect could never demonstrate the effect of the sign-in policy.
	a.request(a.owner, "PATCH", appRoot+a.owner.OrganizationID+"/oidc-applications/"+reader.client,
		fmt.Sprintf(`{"expectedRevision":1,"displayName":"Reader","redirectUris":[%q]}`, callback), 200)
	reader.org = a.consumer.OrganizationID
	base := appRoot + reader.org
	use := base + "/oidc-applications/" + reader.client
	admin := func(method, path, body string) map[string]any {
		t.Helper()
		return a.request(a.consumer, method, path, body, 200)
	}
	selectGroups := func(actor identity.Member, client string, ids ...string) {
		t.Helper()
		path := appRoot + actor.OrganizationID + "/oidc-applications/" + client + "/group-visibility"
		before := a.request(actor, "GET", path, "", 200)
		data, err := json.Marshal(map[string]any{"revision": before["revision"], "activationId": before["activationId"], "groupIds": ids})
		if err != nil {
			t.Fatal(err)
		}
		a.request(actor, "PUT", path, string(data), 200)
	}
	admin("PUT", use+"/enablement", `{"enabled":true}`)
	grant := base + "/directory-grants/" + reader.client
	current := admin("GET", grant, "")
	admin("PUT", grant, fmt.Sprintf(`{"expectedRevision":0,"expectedActivationId":%q,"memberAccess":"read","groupDirectoryRead":true,"expectedGroupSelectionRevision":1}`, current["activationId"]))
	groups := base + "/groups"
	empty := admin("POST", groups, `{"displayName":"A%_Team","description":"Confidential"}`)["id"].(string)
	hidden := admin("POST", groups, `{"displayName":"Secret"}`)["id"].(string)
	admin("PUT", groups+"/"+hidden+"/members/"+a.consumer.ID, `{"revision":1}`)
	foreign := a.request(a.owner, "POST", appRoot+a.owner.OrganizationID+"/groups", `{"displayName":"A%_Team"}`, 200)["id"].(string)
	selectGroups(a.owner, reader.client, foreign)
	// A second application has a different selection in the same organization.
	other := admin("POST", base+"/oidc-applications", `{"displayName":"Other","clientCredentials":true,"redirectUris":[]}`)["application"].(map[string]any)["clientId"].(string)
	selectGroups(a.consumer, other, hidden)

	call := reader.request
	token := reader.token("memberid.groups.read")
	members := reader.token("memberid.members.read")
	checkGroupDiscovery(t, reader, members)
	call(token, "GET", "/Users", "", 403)
	call(members, "GET", "/Groups/"+empty, "", 403)
	call(members, "GET", "/Groups?count=0", "", 403)
	call(members, "POST", "/Groups/.search", `{}`, 403)
	read := func(path string) map[string]any {
		t.Helper()
		return call(token, "GET", path, "", 200)
	}
	expectPage := func(page map[string]any, total int, ids ...string) {
		t.Helper()
		items := page["Resources"].([]any)
		if page["totalResults"] != float64(total) || page["itemsPerPage"] != float64(len(ids)) || len(items) != len(ids) {
			t.Fatal("unexpected visible counts", page)
		}
		for i, id := range ids {
			if items[i].(map[string]any)["id"] != id {
				t.Fatal("unexpected visible ID", page)
			}
		}
	}
	expectPage(read("/Groups"), 0)
	selectGroups(a.consumer, reader.client, empty)
	authorize := func(prompt string) reply {
		t.Helper()
		result, _ := a.authorization(reader.client, "openid", url.Values{"prompt": {prompt}, "login_hint": {a.consumer.ID}})
		for i := 0; i < 4 && (result.status == 302 || result.status == 303) && !strings.HasPrefix(result.header.Get("Location"), callback); i++ {
			result = a.call(a.browser, "GET", result.header.Get("Location"), nil, nil)
		}
		return result
	}
	admin("PUT", use+"/sign-in-policy", `{"policy":"allow"}`)
	consent := authorize("consent")
	a.status(consent, 200)
	a.complete(a.selectOrganization(consent, reader.org), a.consumer.ID)
	requireAuthorizationError(t, authorize("none"), "consent_required")
	admin("PUT", use+"/sign-in-policy", `{"policy":"block"}`)
	requireAuthorizationError(t, authorize("none"), "login_required")
	call(members, "GET", "/Users/"+a.consumer.ID, "", 200)
	page := read("/Groups")
	expectPage(page, 1, empty)
	item := read("/Groups/" + empty)
	if !reflect.DeepEqual(item, page["Resources"].([]any)[0]) || !reflect.DeepEqual(item, map[string]any{
		"id": empty, "displayName": "A%_Team", "schemas": []any{scimGroupSchema},
		"meta": map[string]any{"resourceType": "Group", "location": reader.issuer + "/scim/v2/Groups/" + empty},
	}) {
		t.Fatal(item)
	}
	for _, p := range []string{"members,members.value,memberCount,description,userName", scimUserSchema + ":displayName"} {
		if got := read("/Groups/" + empty + "?attributes=" + url.QueryEscape(p)); len(got) != 2 || got["id"] != empty || got["schemas"] == nil {
			t.Fatal(got)
		}
	}
	missing := call(token, "GET", "/Groups/"+uuid.NewString(), "", 404)
	assertHidden := func(ids ...string) {
		t.Helper()
		for _, id := range ids {
			if !reflect.DeepEqual(call(token, "GET", "/Groups/"+id, "", 404), missing) {
				t.Fatal("distinguishable hidden group")
			}
		}
	}
	assertHidden(hidden, foreign, "invalid")
	filter := func(expr string) string { return "/Groups?filter=" + url.QueryEscape(expr) }
	for _, expr := range []string{`displayName eq "Secret"`, `id eq "` + hidden + `" or id eq "` + foreign + `"`, `id eq "bad"`} {
		expectPage(read(filter(expr)), 0)
	}
	for _, expr := range []string{`displayName co "%_T"`, `displayName sw "a%_"`, `displayName eq "A%_team"`, scimGroupSchema + `:id eq "` + empty + `"`} {
		expectPage(read(filter(expr)), 1, empty)
	}
	for _, expr := range []string{`members.value eq "Secret"`, `memberCount eq "1"`, `description eq "Secret"`} {
		bad := call(token, "GET", filter(expr), "", 400)
		if bad["scimType"] != "invalidFilter" || strings.Contains(fmt.Sprint(bad), "Secret") {
			t.Fatal(bad)
		}
	}
	checkGroupClient(t, reader, token, empty, hidden, foreign)

	// Membership remains private even after the populated group is selected.
	selectGroups(a.consumer, reader.client, empty, hidden)
	first, last := min(empty, hidden), max(empty, hidden)
	expectPage(read("/Groups?count=1&startIndex=2"), 2, last)
	expectPage(read("/Groups?count=0"), 2)
	expectPage(read("/Groups"), 2, first, last)
	if group := read("/Groups/" + hidden); len(group) != 4 || group["displayName"] != "Secret" {
		t.Fatal(group)
	}
	if user := call(members, "GET", "/Users/"+a.consumer.ID+"?attributes=groups", "", 200); len(user) != 2 {
		t.Fatal(user)
	}
	selectGroups(a.consumer, reader.client, empty)
	assertHidden(hidden)
	admin("PUT", groups+"/"+empty, `{"revision":1,"displayName":"Renamed"}`)
	if read("/Groups/" + empty)["displayName"] != "Renamed" {
		t.Fatal("stale name")
	}
	preview := admin("GET", groups+"/"+empty, "")
	admin("DELETE", groups+"/"+empty, fmt.Sprintf(`{"revision":2,"memberCount":0,"applicationImpact":%q}`, preview["applicationImpact"]))
	replacement := admin("POST", groups, `{"displayName":"Renamed"}`)["id"].(string)
	if replacement == empty {
		t.Fatal("reused retired id")
	}
	assertHidden(empty, replacement)
	expectPage(read("/Groups"), 0)
	selectGroups(a.consumer, reader.client, replacement)
	expectPage(read("/Groups"), 1, replacement)
	admin("PUT", use+"/enablement", `{"enabled":false}`)
	call(token, "GET", "/Groups", "", 401)
	admin("PUT", use+"/enablement", `{"enabled":true}`)
	call(token, "GET", "/Groups/"+replacement, "", 401)
	if got := admin("GET", use+"/group-visibility", ""); len(got["groups"].([]any)) != 0 {
		t.Fatal("restored selection")
	}
}

func checkGroupDiscovery(t *testing.T, reader directoryReader, token string) {
	t.Helper()
	for path, id := range map[string]string{"/ResourceTypes": "Group", "/Schemas": scimGroupSchema} {
		single := reader.request(token, "GET", path+"/"+id, "", 200)
		list := reader.request(token, "GET", path, "", 200)
		found := false
		for _, v := range list["Resources"].([]any) {
			found = found || reflect.DeepEqual(single, v)
		}
		if !found || single["id"] != id || single["name"] != "Group" {
			t.Fatal("missing Group discovery")
		}
		if path == "/ResourceTypes" {
			if single["endpoint"] != "/Groups" || single["schema"] != scimGroupSchema {
				t.Fatal(single)
			}
			continue
		}
		attributes := single["attributes"].([]any)
		if len(attributes) != 2 {
			t.Fatal("incorrect Group fields", attributes)
		}
		for _, v := range attributes {
			field := v.(map[string]any)
			if (field["name"] != "id" && field["name"] != "displayName") || field["required"] != true || field["mutability"] != "readOnly" {
				t.Fatal(field)
			}
		}
	}
}

func checkGroupClient(t *testing.T, reader directoryReader, token, selected, hidden, foreign string) {
	t.Helper()
	client, err := api.NewClientWithResponses(reader.issuer, api.WithHTTPClient(reader.http))
	if err != nil {
		t.Fatal(err)
	}
	auth := func(_ context.Context, r *http.Request) error {
		r.Header.Set("Authorization", "Bearer "+token)
		return nil
	}
	read, err := client.GetDirectoryGroupWithResponse(t.Context(), selected, nil, auth)
	if err != nil || read.ApplicationScimJSON200 == nil {
		t.Fatal("missing Group", err)
	}
	item := read.ApplicationScimJSON200
	if item.ID != selected || *item.Meta.Location != read.HTTPResponse.Header.Get("Content-Location") || item.Schemas[0] != scimGroupSchema {
		t.Fatal(item)
	}
	terms := []string{fmt.Sprintf(`id eq %q`, hidden), fmt.Sprintf(`id eq %q`, foreign)}
	for len(terms) < 99 {
		terms = append(terms, fmt.Sprintf(`id eq %q`, uuid.NewString()))
	}
	terms = append(terms, fmt.Sprintf(`id eq %q`, selected))
	expr := strings.Join(terms, " or ")
	list, err := client.ListDirectoryGroupsWithResponse(t.Context(), &api.ListDirectoryGroupsParams{Filter: &expr}, auth)
	if err != nil || list.ApplicationScimJSON200 == nil || list.ApplicationScimJSON200.TotalResults != 1 || !reflect.DeepEqual(list.ApplicationScimJSON200.Resources, []api.Group{*item}) {
		t.Fatal("filtered Group list", err)
	}
	req := api.SearchRequest{Schemas: []api.SearchRequestSchemas{scimSearchSchema}, Filter: &expr, Attributes: &[]string{scimGroupSchema + ":displayName", "members", "description"}}
	search, err := client.SearchDirectoryGroupsWithApplicationScimPlusJSONBodyWithResponse(t.Context(), req, auth)
	if err != nil || search.ApplicationScimJSON200 == nil {
		t.Fatal("missing search response", err)
	}
	want := *item
	want.Meta = nil
	if search.ApplicationScimJSON200.TotalResults != 1 || !reflect.DeepEqual(search.ApplicationScimJSON200.Resources, []api.Group{want}) {
		t.Fatal("unexpected Group search projection")
	}
	expr += fmt.Sprintf(` or id eq %q`, uuid.NewString())
	bad, err := client.SearchDirectoryGroupsWithApplicationScimPlusJSONBodyWithResponse(t.Context(), req, auth)
	if err != nil || bad.ApplicationScimJSON400 == nil || *bad.ApplicationScimJSON400.ScimType != "invalidFilter" {
		t.Fatal("expected invalidFilter", err)
	}
}
