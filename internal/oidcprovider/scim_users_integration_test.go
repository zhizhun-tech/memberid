//go:build integration

package oidcprovider

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/google/uuid"
	api "github.com/zhizhun-tech/memberid/internal/contracts/generated/scim"
	"github.com/zhizhun-tech/memberid/internal/identity"
)

// The reader only knows the HTTPS issuer and its own client credentials.
// The management listener and its store are never available to it.
type directoryReader struct {
	t                           *testing.T
	http                        *http.Client
	issuer, org, client, secret string
}

func (c directoryReader) token(scope string) string {
	c.t.Helper()
	form := url.Values{"grant_type": {"client_credentials"}, "memberid_organization": {c.org}, "resource": {c.issuer + "/scim/v2"}, "scope": {scope}}
	result := c.oauth("/oauth/token", form, 200)
	if token, ok := result["access_token"].(string); ok && token != "" {
		return token
	}
	c.t.Fatal("no SCIM token")
	return ""
}

func (c directoryReader) oauth(endpoint string, form url.Values, want int) map[string]any {
	c.t.Helper()
	r, err := http.NewRequestWithContext(c.t.Context(), "POST", c.issuer+endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		c.t.Fatal(err)
	}
	r.SetBasicAuth(c.client, c.secret)
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	res, err := c.http.Do(r)
	if err != nil {
		c.t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != want {
		c.t.Fatalf("%s returned %d, want %d", endpoint, res.StatusCode, want)
	}
	var result map[string]any
	if endpoint != "/oauth/revoke" && json.NewDecoder(res.Body).Decode(&result) != nil {
		c.t.Fatal("invalid OAuth response")
	}
	return result
}

func (c directoryReader) request(token, method, path, body string, want int) map[string]any {
	c.t.Helper()
	r, err := http.NewRequestWithContext(c.t.Context(), method, c.issuer+"/scim/v2"+path, strings.NewReader(body))
	if err != nil {
		c.t.Fatal(err)
	}
	r.Header.Set("Authorization", "Bearer "+token)
	r.Header.Set("Accept", "application/scim+json")
	if body != "" {
		r.Header.Set("Content-Type", "application/scim+json")
	}
	res, err := c.http.Do(r)
	if err != nil {
		c.t.Fatal(err)
	}
	defer res.Body.Close()
	data, err := io.ReadAll(res.Body)
	var v map[string]any
	if want == 0 && (res.StatusCode == 200 || res.StatusCode == 429) {
		want = res.StatusCode
	}
	if err != nil || json.Unmarshal(data, &v) != nil || res.StatusCode != want || res.Header.Get("Cache-Control") != "no-store" || res.Header.Get("Content-Type") != "application/scim+json" || uuid.Validate(res.Header.Get("X-Request-ID")) != nil {
		c.t.Fatalf("unexpected SCIM response %d, want %d", res.StatusCode, want)
	}
	if want >= 400 && (v["status"] != strconv.Itoa(want) || !reflect.DeepEqual(v["schemas"], []any{"urn:ietf:params:scim:api:messages:2.0:Error"})) {
		c.t.Fatal("invalid SCIM error")
	}
	if (want == 401 || want == 403) && !strings.HasPrefix(res.Header.Get("WWW-Authenticate"), "Bearer") {
		c.t.Fatal("missing bearer challenge")
	}
	if want == 429 {
		retry, err := strconv.Atoi(res.Header.Get("Retry-After"))
		if err != nil || retry < 1 || retry > 60 {
			c.t.Fatal("invalid retry interval")
		}
	}
	return v
}

func newDirectoryReader(t *testing.T, a *applicationAPI) directoryReader {
	t.Helper()
	org := a.owner.OrganizationID
	created := a.request(a.owner, "POST", appRoot+org+"/oidc-applications", `{"displayName":"Reader","clientCredentials":true,"audience":"enrollable","redirectUris":[]}`, 200)
	server := httptest.NewUnstartedServer(nil)
	cfg := *a.service.configuration
	cfg.Issuer = "https://" + server.Listener.Addr().String()
	provider, err := New(&cfg, a.service.store, nil, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	server.Config.Handler = provider
	server.StartTLS()
	t.Cleanup(server.Close)
	return directoryReader{t, server.Client(), server.URL, org, created["application"].(map[string]any)["clientId"].(string), created["clientSecret"].(string)}
}

func TestSCIMUsers(t *testing.T) {
	a := newApplicationAPI(t)
	ctx := t.Context()
	reader := newDirectoryReader(t, a)
	principal, err := ManagementTokenVerifier(a.service.configuration, a.store)(ctx, a.tokens[a.platform.ID])
	if err != nil {
		t.Fatal(err)
	}
	service := identity.NewManagementService(a.store, nil, nil, 0)
	grant := func(enabled bool) {
		t.Helper()
		if _, err := service.SetMemberDirectoryRead(ctx, principal, reader.org, reader.client, enabled); err != nil {
			t.Fatal(err)
		}
	}
	grant(true)
	// No factors or sign-in eligibility. Duplicate names must remain distinct.
	var known string
	for i := range 101 {
		name := fmt.Sprintf("Person %03d", i)
		if i < 2 {
			name = "A%_lice"
		}
		m, err := a.store.CreateMember(ctx, identity.OperatorPrincipal(), reader.org, name)
		if err != nil {
			t.Fatal(err)
		}
		known = m.ID
	}
	lookup := reader.token("memberid.members.lookup")
	full := reader.token("memberid.members.read")
	call := reader.request
	path := "/Users/" + known
	before := call(full, "GET", path, "", 200)
	field := a.request(a.owner, "POST", appRoot+reader.org+"/member-fields", `{"key":"staff_code","label":"Local code"}`, 200)
	a.request(a.owner, "PUT", appRoot+reader.org+"/members/"+known+"/custom-fields",
		`{"fieldId":"`+field["id"].(string)+`","value":"local-only","revision":0}`, 200)
	a.request(a.owner, "PUT", appRoot+reader.org+"/members/"+known+"/work-profile",
		`{"employeeId":"00037","department":"Finance","jobTitle":"Analyst","employeeHireDate":"2025-01-02T01:30:00Z","revision":0}`, 200)
	if !reflect.DeepEqual(before, call(full, "GET", path, "", 200)) {
		t.Fatal("local work profile changed SCIM output")
	}
	call(a.tokens[a.owner.ID], "GET", path, "", 401)
	call("invalid", "GET", "/ServiceProviderConfig", "", 401)
	config := call(lookup, "GET", "/ServiceProviderConfig", "", 200)
	if config["filter"].(map[string]any)["maxResults"] != float64(100) {
		t.Fatal("wrong filtering limit")
	}
	for _, key := range []string{"bulk", "patch", "sort", "etag", "changePassword"} {
		if config[key].(map[string]any)["supported"] != false {
			t.Fatalf("advertised %s", key)
		}
	}
	for collection, id := range map[string]string{"/ResourceTypes": "User", "/Schemas": scimUserSchema} {
		single := call(lookup, "GET", collection+"/"+id, "", 200)
		list := call(lookup, "GET", collection+"?count=0", "", 200)
		found := false
		for _, resource := range list["Resources"].([]any) {
			found = found || reflect.DeepEqual(resource, single)
		}
		if !found || single["id"] != id || single["displayName"] != nil {
			t.Fatal("inconsistent discovery response")
		}
	}
	call(lookup, "GET", "/Schemas?filter=unsupported", "", 403)
	call(lookup, "GET", "/ResourceTypes/Unknown", "", 404)
	user := call(lookup, "GET", path, "", 200)
	if len(user) != 5 || user["id"] != known || user["userName"] != known || user["displayName"] != "Person 100" || user["meta"].(map[string]any)["location"] != reader.issuer+"/scim/v2"+path {
		t.Fatal(user)
	}
	projected := call(lookup, "GET", path+"?attributes=emails,phoneNumbers,active,groups,displayName", "", 200)
	if len(projected) != 3 || projected["displayName"] != "Person 100" || projected["id"] != known {
		t.Fatal(projected)
	}
	excluded := call(lookup, "GET", path+"?excludedAttributes=id,schemas,userName,displayName,meta.location", "", 200)
	if len(excluded) != 3 || excluded["id"] != known || !reflect.DeepEqual(excluded["meta"], map[string]any{"resourceType": "User"}) {
		t.Fatal(excluded)
	}
	absent := call(lookup, "GET", "/Users/"+uuid.NewString(), "", 404)
	for _, id := range []string{a.consumer.ID, "bad", "A" + known[1:]} {
		if !reflect.DeepEqual(call(lookup, "GET", "/Users/"+id, "", 404), absent) {
			t.Fatal("revealed hidden identity")
		}
	}
	exact := "/Users?filter=" + url.QueryEscape(`id eq "`+known+`"`)
	for _, p := range []string{"/Users", exact, "/Users?count=0", "/Users?attributes=id", "/Users?excludedAttributes=displayName", "/Users?filter=bad"} {
		call(lookup, "GET", p, "", 403)
	}
	const search = `{"schemas":["urn:ietf:params:scim:api:messages:2.0:SearchRequest"],"filter":"displayName sw \"a%_\"","attributes":["displayName"]}`
	call(lookup, "POST", "/Users/.search", search, 403)
	call(full, "GET", "/Users?organizationId="+a.consumer.OrganizationID, "", 400)
	call(full, "GET", "/Users?count=0&COUNT=1", "", 400)
	call(full, "GET", "/Users?attributes=id&excludedAttributes=userName", "", 400)
	if call(full, "POST", "/Users/.search", `{"schemas":["urn:ietf:params:scim:api:messages:2.0:SearchRequest"],"filter":""}`, 400)["scimType"] != "invalidFilter" {
		t.Fatal("empty search was not rejected as a filter error")
	}
	call(full, "POST", "/Users/.search", "", 415)
	call(full, "POST", "/Users/.search", strings.Repeat("x", maxSCIMInput+1), 413)
	call(full, "GET", "/Users?filter="+strings.Repeat("x", maxSCIMInput+1), "", 414)
	result := call(full, "POST", "/Users/.search", search, 200)
	repeated := result["Resources"].([]any)
	if result["totalResults"] != float64(2) || len(repeated) != 2 || len(repeated[0].(map[string]any)) != 3 || repeated[0].(map[string]any)["id"] == repeated[1].(map[string]any)["id"] {
		t.Fatal(result)
	}
	for _, filter := range []string{`displayName eq "A%_lice"`, `displayName CO "%_l"`, `userName eq "` + known + `"`, `id eq "` + known + `"`} {
		want := 1
		if strings.HasPrefix(filter, "displayName") {
			want = 2
		}
		if got := call(full, "GET", "/Users?filter="+url.QueryEscape(filter), "", 200)["totalResults"]; got != float64(want) {
			t.Fatalf("filter count %v, want %d", got, want)
		}
	}
	bad := call(full, "GET", "/Users?filter="+url.QueryEscape(`emails eq "hidden"`), "", 400)
	if bad["scimType"] != "invalidFilter" || strings.Contains(fmt.Sprint(bad), "hidden") {
		t.Fatal(bad)
	}
	if v := call(full, "GET", "/Users?filter="+url.QueryEscape(`id eq "`+a.consumer.ID+`"`), "", 200); v["totalResults"] != float64(0) {
		t.Fatal("foreign count")
	}
	verifySCIMClient(t, reader, full, known)
	for _, p := range []string{"/Users?count=0", "/Users?count=-1", "/Users?startIndex=103"} {
		v := call(full, "GET", p, "", 200)
		if v["totalResults"] != float64(102) || v["itemsPerPage"] != float64(0) || len(v["Resources"].([]any)) != 0 {
			t.Fatal(v)
		}
	}
	for i := 0; i <= 60; i++ {
		if call(full, "GET", "/Users?count=0", "", 0)["status"] == "429" {
			break
		}
		if i == 60 {
			t.Fatal("did not throttle")
		}
	}
	call(reader.token("memberid.members.read"), "POST", "/Users/.search", search, 429)
	call(full, "GET", path, "", 200)
	grant(false)
	call(full, "GET", path, "", 401)
	call(lookup, "GET", path, "", 401)
	grant(true)
	call(full, "GET", path, "", 401)
	replacement := reader.token("memberid.members.lookup")
	call(replacement, "GET", path, "", 200)
	a.service.store.Close()
	call(replacement, "GET", path, "", 503)
}

func verifySCIMClient(t *testing.T, reader directoryReader, token, id string) {
	t.Helper()
	apiClient, err := api.NewClientWithResponses(reader.issuer, api.WithHTTPClient(reader.http))
	if err != nil {
		t.Fatal(err)
	}
	auth := func(_ context.Context, r *http.Request) error {
		r.Header.Set("Authorization", "Bearer "+token)
		return nil
	}
	denied, err := apiClient.GetUserWithResponse(t.Context(), id, nil)
	if err != nil || denied.ApplicationScimJSON401 == nil || denied.ApplicationScimJSON401.Status != "401" || denied.HTTPResponse.Header.Get("WWW-Authenticate") == "" {
		t.Fatal("missing authentication challenge", err)
	}
	read, err := apiClient.GetUserWithResponse(t.Context(), id, nil, auth)
	if err != nil || read.ApplicationScimJSON200 == nil {
		t.Fatal("missing User", err)
	}
	u := read.ApplicationScimJSON200
	if u.ID != id || *u.UserName != id || *u.DisplayName != "Person 100" || *u.Meta.ResourceType != "User" || *u.Meta.Location != read.HTTPResponse.Header.Get("Content-Location") || u.Schemas[0] != scimUserSchema {
		t.Fatal(u)
	}
	prev := ""
	for _, page := range []struct {
		params       *api.ListUsersParams
		start, count int
	}{
		{nil, 1, 50}, {&api.ListUsersParams{StartIndex: new(51), Count: new(1000)}, 51, 52},
		{&api.ListUsersParams{StartIndex: new(-1), Count: new(101)}, 1, 100},
	} {
		r, err := apiClient.ListUsersWithResponse(t.Context(), page.params, auth)
		if err != nil || r.ApplicationScimJSON200 == nil {
			t.Fatal("missing UserList", err)
		}
		list := r.ApplicationScimJSON200
		if list.StartIndex != page.start || list.ItemsPerPage != page.count || len(list.Resources) != page.count || list.TotalResults != 102 {
			t.Fatal("invalid pagination", list.TotalResults, list.ItemsPerPage)
		}
		if page.start == 1 {
			prev = ""
		}
		for _, u := range list.Resources {
			if u.ID <= prev || *u.UserName != u.ID {
				t.Fatal("invalid permanent order")
			}
			prev = u.ID
		}
	}
}
