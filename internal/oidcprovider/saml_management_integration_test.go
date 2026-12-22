//go:build integration

package oidcprovider

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/identity"
)

func TestSAMLConsumerAdminWorkflow(t *testing.T) {
	f := newFixture(t)
	sp := enableSAML(t, f)
	consumer := f.otherMember
	ctx := t.Context()
	if err := f.store.SetAdministrator(ctx, identity.OperatorPrincipal(), consumer.OrganizationID, consumer.ID, true); err != nil {
		t.Fatal(err)
	}
	server := adminFixture(t, f)
	base := "/api/v1/organizations/" + consumer.OrganizationID
	server.signIn(f, consumer.ID)
	preview := base + "/saml-application-uses/" + sp.ID
	enrollment := base + "/saml-service-providers/" + sp.ID + "/enablement"
	server.request("GET", preview, "", 404)
	selectConsumers := func(ids ...string) {
		t.Helper()
		sp.EnrollmentMode, sp.ApprovedOrganizationIDs = identity.SAMLSelected, ids
		var err error
		sp, err = f.store.PutSAMLServiceProvider(ctx, identity.OperatorPrincipal(), sp, false)
		if err != nil {
			t.Fatal(err)
		}
	}
	selectConsumers(f.store.SystemOrganizationID())
	server.request("GET", preview, "", 404)
	server.request("PUT", enrollment, `{"enabled":true}`, 404)
	selectConsumers(consumer.OrganizationID, f.store.SystemOrganizationID())
	use := server.request("GET", preview, "", 200)
	if len(use) != 6 || use["applicationId"] != sp.ID || use["ownerOrganizationId"] != sp.OrganizationID || use["use"] != "available" {
		t.Fatal("unexpected consumer preview", use)
	}
	server.request("GET", base+"/saml-service-providers/"+sp.ID, "", 404)
	server.call("PUT", enrollment, "invalid", `{"enabled":true}`, 401)
	server.request("PUT", enrollment, `{"enabled":true}`, 200)
	attempt, err := json.Marshal(identity.SAMLServiceProviderInput{ID: sp.ID, EntityID: sp.EntityID, ACSURL: sp.ACSURL, Enabled: true, AllowUnsignedRequests: true, SigningCertificates: []string{}, ApprovedOrganizationIDs: []string{}, EnrollmentMode: identity.SAMLOpen, UsernameTemplates: identity.SAMLUsernameTemplates{consumer.OrganizationID: "{username}"}, Attributes: []string{}, Revision: sp.Revision})
	if err != nil {
		t.Fatal(err)
	}
	server.request("PUT", "/api/v1/organizations/"+sp.OrganizationID+"/saml-service-providers/"+sp.ID, string(attempt), 403)
	server.request("PUT", base+"/saml-service-providers/"+sp.ID, string(attempt), 404)
	items := server.request("GET", base+"/saml-application-uses", "", 200)["items"].([]any)
	if len(items) != 1 || items[0].(map[string]any)["use"] != "enabled" {
		t.Fatal(items)
	}
	server.request("PUT", enrollment, `{"enabled":false}`, 200)
	if _, err := f.store.Database().Exec(ctx, "DELETE FROM management_events WHERE action='saml.serviceProvider.enablement.update' AND organization_id=$1", consumer.OrganizationID); err != nil {
		t.Fatal(err)
	}
	if got := server.request("GET", preview, "", 200)["use"]; got != "withdrawn" {
		t.Fatal(got)
	}
	server.request("PUT", enrollment, `{"enabled":true}`, 200)
	sp, err = f.store.SAMLServiceProvider(ctx, sp.ID)
	if err != nil {
		t.Fatal(err)
	}
	selectConsumers()
	server.request("GET", preview, "", 404)
	server.request("PUT", enrollment, `{"enabled":true}`, 404)
	selectConsumers(consumer.OrganizationID)
	if got := server.request("GET", preview, "", 200)["use"]; got != "available" {
		t.Fatal("reapproval restored enrollment", got)
	}
}

func TestSAMLAPIManagementAndInFlightInvalidation(t *testing.T) {
	f := newFixture(t)
	sp := enableSAML(t, f)
	if err := f.store.SetAdministrator(t.Context(), identity.OperatorPrincipal(), f.member.OrganizationID, f.member.ID, true); err != nil {
		t.Fatal(err)
	}
	server := adminFixture(t, f)
	server.signIn(f, f.member.ID)
	base := "/api/v1/organizations/" + sp.OrganizationID + "/saml-service-providers"
	path := base + "/" + sp.ID
	foreign := "/api/v1/organizations/" + f.otherMember.OrganizationID + "/saml-service-providers"
	server.request("GET", base, "", 200)
	server.request("GET", path, "", 200)
	server.request("GET", foreign, "", 403)
	server.request("GET", foreign+"/"+sp.ID, "", 403)
	input := identity.SAMLServiceProviderInput{AllowMissingUsername: true, ID: sp.ID, EntityID: sp.EntityID, ACSURL: sp.ACSURL, Enabled: true, AllowUnsignedRequests: true, SigningCertificates: []string{}, ApprovedOrganizationIDs: []string{}, UsernameTemplates: identity.SAMLUsernameTemplates{}, Attributes: sp.Attributes, Revision: sp.Revision}
	body := func() string {
		value, err := json.Marshal(input)
		if err != nil {
			t.Fatal(err)
		}
		return string(value)
	}
	server.call("PUT", path, "invalid", body(), 401)
	server.request("PUT", foreign+"/"+sp.ID, body(), 403)
	server.request("POST", foreign+"/"+sp.ID+"/retire", `{"revision":1}`, 403)
	// The same SSO browser starts a request before the administrator changes trust.
	page := samlPage(t, f, sp)
	input.ACSURL = "https://sp.example.test/changed-acs"
	changed := server.request("PUT", path, body(), 200)
	if changed["revision"] != float64(2) {
		t.Fatal(changed)
	}
	result := f.submit(page.body, "continue", url.Values{"member": {f.member.ID}, "consent": {"yes"}})
	if strings.Contains(result.body, "SAMLResponse") {
		t.Fatal("old continuation issued after ACS change")
	}
	f.status(f.call(f.browser, "GET", samlURL(t, f, sp, nil), nil, nil), 400)
	server.request("PUT", path, body(), 409)
	sp.ACSURL, sp.Revision = input.ACSURL, 2
	page = samlPage(t, f, sp)
	verified := verifySAMLResponse(t, f, sp, f.submit(page.body, "continue", url.Values{"member": {f.member.ID}, "consent": {"yes"}}))
	if verified.Assertion == nil {
		t.Fatal("current registration did not work")
	}
	page = samlPage(t, f, sp)
	server.request("POST", path+"/retire", `{"revision":2}`, 200)
	result = f.submit(page.body, "continue", url.Values{"member": {f.member.ID}, "consent": {"yes"}})
	if strings.Contains(result.body, "SAMLResponse") {
		t.Fatal("retired registration issued assertion")
	}
	f.status(f.call(f.browser, "GET", samlURL(t, f, sp, nil), nil, nil), 400)
	input.ID, input.EntityID, input.Revision = "caller-assigned", "https://created.example.test", 0
	server.request("POST", base, body(), 400)
	input.ID = ""
	created := server.request("POST", base, body(), 201)
	if !identity.ValidID(created["id"].(string), identity.ApplicationKind) {
		t.Fatal("missing generated SP ID")
	}
	// Retaining the browser cookie does not retain a revoked management grant.
	if _, err := f.store.Database().Exec(t.Context(), "UPDATE oidc_grants SET revoked_at=clock_timestamp() WHERE data->>'memberId'=$1", f.member.ID); err != nil {
		t.Fatal(err)
	}
	server.request("GET", base, "", 401)
	input.EntityID = "https://revoked.example.test"
	server.request("POST", base, body(), 401)
}
