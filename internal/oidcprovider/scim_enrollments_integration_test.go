//go:build integration

package oidcprovider

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"reflect"
	"slices"
	"testing"

	"github.com/google/uuid"
	api "github.com/zhizhun-tech/memberid/internal/contracts/generated/scim"
)

// Keep the issuer URL, TLS verification and client credentials identical on
// two ingress paths. Neither reader has a route to the management listener.
func issuerReader(t *testing.T, c directoryReader, proxy bool) directoryReader {
	t.Helper()
	issuer, err := url.Parse(c.issuer)
	if err != nil {
		t.Fatal(err)
	}
	addr := issuer.Host
	if proxy {
		upstream := httputil.NewSingleHostReverseProxy(issuer)
		upstream.Transport = c.http.Transport
		server := httptest.NewTLSServer(upstream)
		t.Cleanup(server.Close)
		addr = server.Listener.Addr().String()
		c.http = server.Client()
	}
	transport := c.http.Transport.(*http.Transport).Clone()
	transport.DialContext = func(ctx context.Context, network, target string) (net.Conn, error) {
		if target != issuer.Host {
			return nil, errors.New("issuer only")
		}
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	t.Cleanup(transport.CloseIdleConnections)
	c.http = &http.Client{Transport: transport}
	return c
}

func TestSCIMEnrolledOrganizations(t *testing.T) {
	a := newApplicationAPI(t)
	reader := newDirectoryReader(t, a)
	direct := issuerReader(t, reader, false)
	proxied := issuerReader(t, reader, true)
	owner, consumer, third := reader.org, a.consumer.OrganizationID, a.third.OrganizationID
	own := appRoot + owner + "/directory-grants/" + reader.client
	use := appRoot + consumer + "/oidc-applications/" + reader.client
	const enrollment = "memberid.enrollments.read"
	const root = "/EnrolledOrganizations"
	// A second application of the same publisher has a different customer.
	other := newDirectoryReader(t, a)
	a.request(a.third, "PUT", appRoot+third+"/oidc-applications/"+other.client+"/enablement", `{"enabled":true}`, 200)
	a.request(a.owner, "PUT", own, `{"expectedRevision":0,"memberAccess":"read","groupDirectoryRead":true,"expectedGroupSelectionRevision":1,"enrollmentRead":true}`, 200)
	group := a.request(a.owner, "POST", appRoot+owner+"/groups", `{"displayName":"Team"}`, 200)
	visibility := appRoot + owner + "/oidc-applications/" + reader.client + "/group-visibility"
	selection := a.request(a.owner, "GET", visibility, "", 200)
	a.request(a.owner, "PUT", visibility, fmt.Sprintf(`{"revision":1,"activationId":%q,"groupIds":[%q]}`, selection["activationId"], group["id"]), 200)
	token := direct.token(enrollment)
	get := func(path string) map[string]any {
		t.Helper()
		return direct.request(token, "GET", path, "", 200)
	}
	if v := get(root); v["totalResults"] != float64(1) || v["Resources"].([]any)[0].(map[string]any)["id"] != owner {
		t.Fatal("expected only the owner", v)
	}
	missing := direct.request(token, "GET", root+"/"+uuid.NewString(), "", 404)
	absent := func(id string) {
		t.Helper()
		if !reflect.DeepEqual(direct.request(token, "GET", root+"/"+id, "", 404), missing) {
			t.Fatal("distinguishable hidden organization")
		}
		if v := get(root + "?filter=" + url.QueryEscape(`id eq "`+id+`"`)); v["totalResults"] != float64(0) {
			t.Fatal("hidden organization counted")
		}
	}
	absent(consumer)
	a.request(a.consumer, "PUT", use+"/enablement", `{"enabled":true}`, 200)
	a.request(a.consumer, "PUT", use+"/sign-in-policy", `{"policy":"block"}`, 200)
	customerGrant := appRoot + consumer + "/directory-grants/" + reader.client
	activation := a.request(a.consumer, "GET", customerGrant, "", 200)["activationId"]
	a.request(a.consumer, "PUT", customerGrant, fmt.Sprintf(`{"expectedRevision":0,"expectedActivationId":%q,"memberAccess":"none","groupDirectoryRead":false,"enrollmentRead":true}`, activation), 400)
	for _, scope := range []string{enrollment, "memberid.members.read"} {
		proxied.oauth("/oauth/token", url.Values{"grant_type": {"client_credentials"}, "memberid_organization": {consumer}, "resource": {reader.issuer + "/scim/v2"}, "scope": {scope}}, 400)
	}
	absent(third)
	absent("invalid")
	direct.request(token, "GET", "/Users/"+a.consumer.ID, "", 403)
	direct.request(token, "GET", "/Groups", "", 403)
	noEnrollment := proxied.token("memberid.members.read")
	direct.request(noEnrollment, "GET", root+"/"+owner, "", 403)
	direct.request(noEnrollment, "GET", root+"?count=0", "", 403)
	direct.request(noEnrollment, "POST", root+"/.search", `{}`, 403)
	direct.request(noEnrollment, "GET", "/Users/"+a.consumer.ID, "", 404)

	ids := []string{owner, consumer}
	slices.Sort(ids)
	for i, id := range ids {
		item := get(root + "/" + id)
		name, relationship := "Example Team", "owner"
		if id == consumer {
			name, relationship = "Second Team", "consumer"
		}
		want := map[string]any{"id": id, "displayName": name, "relationship": relationship, "schemas": []any{scimEnrollmentSchema},
			"meta": map[string]any{"resourceType": "EnrolledOrganization", "location": reader.issuer + "/scim/v2" + root + "/" + id}}
		page := get(fmt.Sprintf("%s?count=1&startIndex=%d", root, i+1))
		if !reflect.DeepEqual(item, want) || page["totalResults"] != float64(2) || !reflect.DeepEqual(page["Resources"], []any{want}) {
			t.Fatal("incorrect or excessive enrollment disclosure", item, page)
		}
	}
	if v := get(root + "?count=0"); v["totalResults"] != float64(2) || len(v["Resources"].([]any)) != 0 {
		t.Fatal(v)
	}
	bad := direct.request(token, "GET", root+"?filter="+url.QueryEscape(`id eq "`+owner+`" or id eq "`+consumer+`"`), "", 400)
	if bad["scimType"] != "invalidFilter" {
		t.Fatal(bad)
	}
	for _, c := range []directoryReader{direct, proxied} {
		checkEnrollmentDiscovery(t, c, token, consumer)
		checkDirectoryIngress(t, c)
	}

	a.request(a.consumer, "PUT", use+"/enablement", `{"enabled":false}`, 200)
	absent(consumer)
	if v := get(root); v["totalResults"] != float64(1) {
		t.Fatal(v)
	}
	both := proxied.token("memberid.members.read " + enrollment)
	grant := func(revision int, enabled bool) {
		t.Helper()
		a.request(a.owner, "PUT", own, fmt.Sprintf(`{"expectedRevision":%d,"memberAccess":"read","groupDirectoryRead":false,"enrollmentRead":%t}`, revision, enabled), 200)
	}
	grant(1, false)
	grant(2, true)
	direct.request(token, "GET", root, "", 401)
	proxied.request(both, "GET", root, "", 403)
	direct.request(both, "GET", "/Users/"+a.owner.ID, "", 200)
	proxied.request(direct.token(enrollment), "GET", root, "", 200)
}

func checkEnrollmentDiscovery(t *testing.T, c directoryReader, token, consumer string) {
	t.Helper()
	const schema = "https://github.com/zhizhun-tech/memberid#EnrolledOrganization-2.0"
	typ := c.request(token, "GET", "/ResourceTypes/EnrolledOrganization", "", 200)
	if typ["schema"] != schema || typ["endpoint"] != "/EnrolledOrganizations" || typ["id"] != "EnrolledOrganization" {
		t.Fatal(typ)
	}
	path := "/Schemas/" + url.PathEscape(schema)
	def := c.request(token, "GET", path, "", 200)
	attrs := def["attributes"].([]any)
	if def["id"] != schema || def["meta"].(map[string]any)["location"] != c.issuer+"/scim/v2"+path || len(attrs) != 3 {
		t.Fatal(def)
	}
	for _, attr := range attrs {
		field := attr.(map[string]any)
		if field["mutability"] != "readOnly" || field["required"] != true || field["name"] == "relationship" && !reflect.DeepEqual(field["canonicalValues"], []any{"owner", "consumer"}) {
			t.Fatal(field)
		}
	}
	for collection, item := range map[string]map[string]any{"/Schemas": def, "/ResourceTypes": typ} {
		list := c.request(token, "GET", collection, "", 200)
		if list["totalResults"] != float64(3) || !slices.ContainsFunc(list["Resources"].([]any), func(v any) bool { return reflect.DeepEqual(v, item) }) {
			t.Fatal("inconsistent discovery", list)
		}
	}
	client, err := api.NewClientWithResponses(c.issuer, api.WithHTTPClient(c.http))
	if err != nil {
		t.Fatal(err)
	}
	auth := func(_ context.Context, r *http.Request) error {
		r.Header.Set("Authorization", "Bearer "+token)
		return nil
	}
	discovery, err := client.GetSchemaWithResponse(t.Context(), schema, auth)
	if err != nil || discovery.ApplicationScimJSON200 == nil || discovery.ApplicationScimJSON200.ID != schema || discovery.HTTPResponse.Header.Get("Content-Location") != c.issuer+"/scim/v2"+path {
		t.Fatal("invalid extension schema", err)
	}
	got, err := client.GetEnrolledOrganizationWithResponse(t.Context(), consumer, nil, auth)
	if err != nil || got.ApplicationScimJSON200 == nil || *got.ApplicationScimJSON200.Meta.Location != got.HTTPResponse.Header.Get("Content-Location") {
		t.Fatal("invalid enrollment lookup", err)
	}
	filter := schema + `:displayName sw "second"`
	list, err := client.ListEnrolledOrganizationsWithResponse(t.Context(), &api.ListEnrolledOrganizationsParams{Filter: &filter}, auth)
	if err != nil || list.ApplicationScimJSON200 == nil || !reflect.DeepEqual(list.ApplicationScimJSON200.Resources, []api.EnrolledOrganization{*got.ApplicationScimJSON200}) {
		t.Fatal("filtered enrollments", err)
	}
	req := api.SearchRequest{Schemas: []api.SearchRequestSchemas{scimSearchSchema}, Filter: &filter, Attributes: &[]string{schema + ":relationship", "allowed", "members", "admin"}}
	search, err := client.SearchEnrolledOrganizationsWithApplicationScimPlusJSONBodyWithResponse(t.Context(), req, auth)
	item := *got.ApplicationScimJSON200
	item.Meta, item.DisplayName = nil, nil
	if err != nil || search.ApplicationScimJSON200 == nil || !reflect.DeepEqual(search.ApplicationScimJSON200.Resources, []api.EnrolledOrganization{item}) {
		t.Fatal("projected enrollment search", err)
	}
}

func checkDirectoryIngress(t *testing.T, c directoryReader) {
	t.Helper()
	token := c.token("memberid.members.read memberid.groups.read memberid.enrollments.read")
	form := url.Values{"token": {token}}
	if c.oauth("/oauth/introspect", form, 200)["active"] != true {
		t.Fatal("inactive directory token")
	}
	c.request(token, "GET", "/ServiceProviderConfig", "", 200)
	collections := []string{"/Users", "/Groups", "/EnrolledOrganizations"}
	for _, path := range collections {
		list := c.request(token, "GET", path, "", 200)
		search := c.request(token, "POST", path+"/.search", `{"schemas":["urn:ietf:params:scim:api:messages:2.0:SearchRequest"]}`, 200)
		if len(list["Resources"].([]any)) == 0 || !reflect.DeepEqual(list, search) {
			t.Fatal("GET/POST mismatch", path)
		}
		c.request(token, "GET", path+"?filter=unsupported", "", 400)
		c.request(token, "GET", path+"/"+uuid.NewString(), "", 404)
	}
	c.oauth("/oauth/revoke", form, 200)
	if c.oauth("/oauth/introspect", form, 200)["active"] != false {
		t.Fatal("revoked directory token still active")
	}
	for _, path := range collections {
		c.request(token, "GET", path, "", 401)
	}
}
