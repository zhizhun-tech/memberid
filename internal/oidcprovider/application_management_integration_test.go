//go:build integration

package oidcprovider

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"

	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/contracts"
	"github.com/zhizhun-tech/memberid/internal/identity"
	"github.com/zhizhun-tech/memberid/internal/managementapi"
)

const appRoot = "/api/v1/organizations/"

type applicationAPI struct {
	*fixture
	server                           *httptest.Server
	operations                       map[string]*openapi3.Operation
	paths                            http.ServeMux
	owner, consumer, third, platform identity.Member
	tokens                           map[string]string
	clientID                         string
}

// Exercise the deployed management grants with independent administrators.
// The four grants share one phone factor but authorize distinct Members.
func newApplicationAPI(t *testing.T) *applicationAPI {
	f, store := newServiceFixture(t, false, identity.Initialize, true)
	ctx, op := t.Context(), identity.OperatorPrincipal()
	third, err := f.store.CreateOrganization(ctx, op, "Other publisher")
	if err != nil {
		t.Fatal(err)
	}
	factor, err := f.store.EnsureFactor(ctx, "phone", "", "+8619900000001")
	if err != nil {
		t.Fatal(err)
	}
	member := func(org string) identity.Member {
		t.Helper()
		m, err := f.store.CreateMember(ctx, op, org, "Administrator")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.store.BindFactor(ctx, op, org, m.ID, factor.ID); err != nil {
			t.Fatal(err)
		}
		return m
	}
	client := config.Client{
		SecretSHA256: config.SecretHash(f.secret), RedirectURIs: []string{callback},
		SubjectKind: "member", ManagementAccess: true, Preauthorized: true,
	}
	app, err := f.store.CreateOIDCClient(ctx, op, identity.OIDCClientRegistration{
		Client: client, OwnerOrganizationID: f.store.SystemOrganizationID(), System: true,
	}, f.service.configuration.OIDCURLPolicy())
	if err != nil {
		t.Fatal(err)
	}
	a := &applicationAPI{
		fixture: f, owner: f.member, consumer: f.otherMember,
		third: member(third.ID), platform: member(f.store.SystemOrganizationID()),
		tokens: map[string]string{}, clientID: app.ClientID, operations: map[string]*openapi3.Operation{},
	}
	ops := identity.NewManagementService(store, nil, nil, 0)
	a.server = httptest.NewTLSServer(managementapi.BearerHandler(ops, f.service.configuration, ManagementTokenVerifier(f.service.configuration, store)))
	t.Cleanup(a.server.Close)
	doc, err := contracts.Management.Document()
	if err != nil {
		t.Fatal(err)
	}
	spec, err := openapi3.NewLoader().LoadFromData(doc)
	if err != nil {
		t.Fatal(err)
	}
	for path, item := range spec.Paths.Map() {
		for method, operation := range item.Operations() {
			pattern := method + " " + path
			a.paths.Handle(pattern, http.NotFoundHandler())
			a.operations[pattern] = operation
		}
	}
	f.tokens()
	for _, m := range []identity.Member{a.owner, a.consumer, a.third, a.platform} {
		if err := f.store.SetAdministrator(ctx, op, m.OrganizationID, m.ID, true); err != nil {
			t.Fatal(err)
		}
		auth, verifier := f.authorization(a.clientID, "openid "+identity.ManagementScope, url.Values{"resource": {f.server.URL + identity.ManagementResourcePath}, "login_hint": {m.ID}, "prompt": {"none"}})
		f.status(auth, 302)
		page := f.call(f.browser, "GET", auth.header.Get("Location"), nil, nil)
		f.status(page, 303)
		redirect := f.call(f.browser, "GET", page.header.Get("Location"), nil, nil)
		f.status(redirect, 302)
		loc, err := url.Parse(redirect.header.Get("Location"))
		if err != nil {
			t.Fatal(err)
		}
		grant := f.exchange(a.clientID, loc.Query().Get("code"), verifier)
		f.status(grant, 200)
		a.tokens[m.ID] = jsonObject(t, grant)["access_token"].(string)
	}
	return a
}

func (a *applicationAPI) request(actor identity.Member, method, path, body string, want int) map[string]any {
	t := a.t
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, a.server.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+a.tokens[actor.ID])
	req.Header.Set("Content-Type", "application/json")
	resp, err := a.server.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	if resp.StatusCode != want {
		t.Fatalf("%s %s: got %d (%v), want %d", method, path, resp.StatusCode, out["code"], want)
	}
	_, pattern := a.paths.Handler(req)
	operation := a.operations[pattern]
	if operation == nil {
		t.Fatalf("unmapped request %s %s", method, path)
	}
	media := "application/json"
	if want >= 400 {
		media = "application/problem+json"
		if out["requestId"] != resp.Header.Get("X-Request-ID") || out["status"] != float64(want) {
			t.Fatal("missing problem correlation")
		}
	} else if body != "" {
		var in map[string]any
		if json.Unmarshal([]byte(body), &in) != nil || operation.RequestBody.Value.Content[media].Schema.Value.VisitJSON(in) != nil {
			t.Fatalf("%s does not describe the accepted request", operation.OperationID)
		}
	}
	if resp.Header.Get("Content-Type") != media || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("invalid headers on %s", operation.OperationID)
	}
	response := operation.Responses.Status(want)
	if response == nil {
		t.Fatalf("undocumented status %d on %s", want, operation.OperationID)
	}
	if err := response.Value.Content[media].Schema.Value.VisitJSON(out); err != nil {
		// Avoid printing schema validation errors containing one-time credentials.
		if se, ok := err.(*openapi3.SchemaError); ok {
			t.Fatalf("%s response mismatch at %v (%s)", operation.OperationID, se.JSONPointer(), se.SchemaField)
		}
		t.Fatalf("%s response mismatch", operation.OperationID)
	}
	return out
}

func TestApplicationManagementOIDC(t *testing.T) {
	a := newApplicationAPI(t)
	owner, consumer := appRoot+a.owner.OrganizationID, appRoot+a.consumer.OrganizationID
	regs := owner + "/oidc-applications"
	create := `{"displayName":"Workspace","redirectUris":["https://rp.example.test/cb"]}`
	a.request(a.third, "GET", regs, "", 403)
	a.request(a.owner, "GET", regs+"?clientId=other", "", 400)
	a.request(a.owner, "POST", regs, `{"displayName":"x","displayName":"y"}`, 400)
	a.request(a.owner, "POST", regs, `{"displayName":"x","managementAccess":true}`, 400)
	created := a.request(a.owner, "POST", regs, create, 200)
	id := created["application"].(map[string]any)["clientId"].(string)
	path := regs + "/" + id
	enrolled := consumer + "/oidc-applications/" + id
	a.request(a.owner, "GET", regs, "", 200)
	a.request(a.owner, "GET", path+"/audience", "", 200)
	a.request(a.consumer, "PUT", enrolled+"/enablement", `{"enabled":true}`, 404)
	a.request(a.consumer, "POST", enrolled+"/rotate-secret", `{"expectedRevision":1}`, 404)
	secret := a.request(a.owner, "POST", path+"/rotate-secret", `{"expectedRevision":1}`, 200)
	if secret["clientSecret"] == created["clientSecret"] || secret["clientSecret"] == "" {
		t.Fatal("no new credential")
	}
	a.request(a.owner, "POST", path+"/rotate-secret", `{"expectedRevision":1}`, 409)
	a.request(a.owner, "PATCH", path, `{"expectedRevision":2,"displayName":"Renamed","redirectUris":["https://rp.example.test/cb"]}`, 200)
	a.request(a.owner, "PUT", path+"/audience", `{"expectedRevision":3,"audience":"enrollable"}`, 200)
	use := consumer + "/oidc-application-uses"
	a.request(a.consumer, "GET", use+"/"+id, "", 200)
	a.request(a.consumer, "PUT", enrolled+"/enablement", `{"enabled":true}`, 200)
	a.request(a.consumer, "GET", use, "", 200)
	a.request(a.consumer, "GET", consumer+"/oidc-sign-in-policy", "", 200)
	a.request(a.consumer, "PUT", consumer+"/oidc-sign-in-policy", `{"allowEnrolledExternal":false}`, 200)
	a.request(a.consumer, "PUT", enrolled+"/sign-in-policy", `{"policy":"allow"}`, 200)
	a.request(a.consumer, "GET", enrolled+"/sign-in-policy", "", 200)
	checkApplicationPolicies(t, a, enrolled)
	visibility := enrolled + "/group-visibility"
	settings := a.request(a.consumer, "GET", visibility, "", 200)
	write := fmt.Sprintf(`{"revision":1,"activationId":%q,"groupIds":[]}`, settings["activationId"])
	a.request(a.consumer, "PUT", visibility, write, 200)
	a.request(a.consumer, "PUT", enrolled+"/enablement", `{"enabled":false}`, 200)
	a.request(a.consumer, "GET", visibility, "", 404)
	a.request(a.consumer, "PUT", enrolled+"/enablement", `{"enabled":true}`, 200)
	a.request(a.consumer, "PUT", visibility, write, 409)
	a.request(a.owner, "PUT", path+"/status", `{"expectedRevision":4,"enabled":false}`, 200)
	const global = "/api/v1/oidc-applications"
	a.request(a.owner, "GET", global, "", 403)
	a.request(a.platform, "GET", global, "", 200)
	root := a.request(a.platform, "POST", global, create, 200)
	rootPath := global + "/" + root["application"].(map[string]any)["clientId"].(string)
	a.request(a.platform, "PATCH", rootPath, `{"expectedRevision":1,"enabled":false}`, 200)
	a.request(a.platform, "POST", rootPath+"/rotate-secret", `{"expectedRevision":2}`, 200)
	const destinations = "/api/v1/oidc-private-logout-destinations"
	a.request(a.owner, "GET", destinations, "", 403)
	dst := a.request(a.platform, "POST", destinations, `{"hostname":"rp.example.test","networks":["10.0.0.0/8"],"enabled":true}`, 200)
	d := destinations + "/" + dst["id"].(string)
	a.request(a.platform, "GET", destinations, "", 200)
	a.request(a.platform, "PUT", d, `{"hostname":"rp.example.test","networks":["10.0.0.0/8"],"enabled":false,"expectedRevision":1}`, 200)
	a.request(a.platform, "DELETE", d, `{"expectedRevision":2}`, 200)
}

func checkApplicationPolicies(t *testing.T, a *applicationAPI, path string) {
	t.Helper()
	auth := path + "/authentication-policy"
	a.request(a.consumer, "GET", auth, "", 200)
	a.request(a.consumer, "PUT", auth, `{"methods":["phone"],"publisherMethods":["password","phone","dingtalk","feishu"]}`, 200)
	ad := path + "/member-admission"
	policy := a.request(a.consumer, "GET", ad, "", 200)
	write := fmt.Sprintf(`{"revision":1,"activationId":%q,"mode":"selected","memberIds":[],"groupIds":[]}`, policy["activationId"])
	a.request(a.consumer, "PUT", ad, write, 200)
	a.request(a.consumer, "PUT", ad, write, 409)
	a.request(a.consumer, "GET", ad+"/members/"+a.consumer.ID, "", 200)
}

func TestApplicationManagementSAML(t *testing.T) {
	a := newApplicationAPI(t)
	owner, consumer := appRoot+a.owner.OrganizationID, appRoot+a.consumer.OrganizationID
	a.request(a.owner, "GET", owner+"/saml-identity-provider", "", 200)
	base := owner + "/saml-service-providers"
	const details = `"entityId":"urn:example:saml","acsUrl":"https://rp.example.test/acs","displayName":"Partner","allowUnsignedRequests":true,"enabled":true,"enrollmentMode":"open","additionalOutputs":{"staff":"staff_no"}`
	reg := a.request(a.owner, "POST", base, "{"+details+"}", 201)
	id := reg["id"].(string)
	path := base + "/" + id
	a.request(a.owner, "GET", base+"?limit=1", "", 200)
	a.request(a.owner, "GET", path, "", 200)
	a.request(a.third, "GET", path, "", 403)
	put := fmt.Sprintf(`{"id":%q,"revision":1,%s}`, id, details)
	if unchanged := a.request(a.owner, "PUT", path, put, 200); unchanged["revision"] != float64(1) {
		t.Fatal("no-op advanced the registration")
	}
	a.request(a.owner, "PUT", path, strings.Replace(put, "Partner", "Corrected", 1), 200)
	a.request(a.owner, "PUT", path, put, 409)
	item := consumer + "/saml-service-providers/" + id
	uses := consumer + "/saml-application-uses"
	domain := a.publisherDomain(a.owner.OrganizationID, "saml.example.test")
	a.request(a.owner, "PUT", path+"/publisher-domain", setPublisher("", domain), 200)
	if view := a.request(a.consumer, "GET", uses+"/"+id, "", 200); view["publisherDomain"] != "saml.example.test" {
		t.Fatal(view)
	}
	a.request(a.consumer, "PUT", item+"/publisher-domain", setPublisher("", domain), 404)
	review := owner + "/domains/" + domain + "/review"
	current := a.request(a.platform, "GET", review, "", 200)
	a.request(a.platform, "POST", review, domainDecision(current, "release"), 200)
	if view := a.request(a.owner, "GET", path+"/publisher-domain", "", 200); view["domainId"] != "" || view["name"] != "" {
		t.Fatal("retained publisher", view)
	}
	a.request(a.consumer, "PUT", item+"/enablement", `{"enabled":true}`, 200)
	a.request(a.consumer, "GET", uses, "", 200)
	use := a.request(a.consumer, "GET", uses+"/"+id, "", 200)
	local := use["disclosure"].(map[string]any)
	disable := fmt.Sprintf(`{"enabled":true,"attributes":[],"mappings":[{"output":"staff","operation":"copy","source":"employeeId"}],"expectedRevision":%.0f}`, local["revision"])
	a.request(a.consumer, "PUT", path, put, 403)
	a.request(a.consumer, "PUT", item+"/enablement", `{"enabled":true,"additionalOutputs":{"staff":"change"}}`, 400)
	a.request(a.owner, "PUT", item+"/enablement", disable, 403)
	a.request(a.consumer, "PUT", item+"/enablement", disable, 200)
	if a.request(a.owner, "GET", owner+"/saml-application-uses/"+id, "", 200)["disclosure"].(map[string]any)["mappings"] != nil {
		t.Fatal("leaked local mappings to publisher")
	}
	a.request(a.consumer, "PUT", item+"/enablement", disable, 409)
	name := uses + "/" + id + "/name-ids/" + a.consumer.ID
	if a.request(a.consumer, "GET", name, "", 200)["value"] != "" {
		t.Fatal("inspection allocated a NameID")
	}
	a.request(a.third, "PUT", name, "{}", 403)
	value := a.request(a.consumer, "PUT", name, "{}", 200)["value"]
	checkApplicationPolicies(t, a, item)
	a.request(a.consumer, "PUT", item+"/enablement", `{"enabled":false}`, 200)
	a.request(a.consumer, "GET", name, "", 404)
	a.request(a.consumer, "PUT", item+"/enablement", `{"enabled":true}`, 200)
	if value == "" || a.request(a.consumer, "PUT", name, "{}", 200)["value"] != value {
		t.Fatal("lost stable NameID")
	}
	events, err := a.store.ManagementEvents(t.Context(), a.consumer.OrganizationID, a.consumer.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	allocations := 0
	for _, event := range events {
		if event.Action == "saml.nameId.allocate" {
			allocations++
			if event.Actor != a.consumer.ID || event.Snapshot.CallingClientID != a.clientID || event.Snapshot.RequestID == "" {
				t.Fatal("missing Member, client or request attribution")
			}
		}
	}
	if allocations != 1 {
		t.Fatalf("got %d NameID allocations", allocations)
	}
	// Withdrawal can change the publisher's registration revision.
	a.request(a.owner, "POST", path+"/retire", `{"revision":2}`, 409)
	state := a.request(a.owner, "GET", path, "", 200)
	a.request(a.owner, "POST", path+"/retire", fmt.Sprintf(`{"revision":%.0f}`, state["revision"]), 200)
	a.request(a.consumer, "GET", name, "", 404)
}
