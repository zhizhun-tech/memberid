//go:build integration

package oidcprovider

import (
	"net/url"
	"strings"
	"testing"

	"github.com/crewjam/saml"
	"github.com/zhizhun-tech/memberid/internal/identity"
)

func TestSAMLLegacyNameIDAllowCreateAndPolicy(t *testing.T) {
	f := newFixture(t)
	sp := enableSAML(t, f)
	sp.NameIDFormat = "unspecified"
	var err error
	sp, err = f.store.PutSAMLServiceProvider(t.Context(), identity.OperatorPrincipal(), sp, false)
	if err != nil {
		t.Fatal(err)
	}
	const oldValue = "old<&>账户-42"
	if _, err := f.store.ProvisionSAMLNameID(t.Context(), identity.OperatorPrincipal(), sp.OrganizationID, sp.ID, f.member.ID, oldValue, sp.Revision); err != nil {
		t.Fatal(err)
	}
	f.tokens()
	allow := false
	format := string(saml.UnspecifiedNameIDFormat)
	start := f.call(f.browser, "GET", samlURL(t, f, sp, func(r *saml.AuthnRequest) {
		r.NameIDPolicy = &saml.NameIDPolicy{Format: &format, AllowCreate: &allow}
	}), nil, nil)
	f.status(start, 303)
	page := f.call(f.browser, "GET", start.header.Get("Location"), nil, nil)
	result := verifySAMLResponse(t, f, sp, f.submit(page.body, "continue", url.Values{"member": {f.member.ID}, "consent": {"yes"}}))
	if result.Status.StatusCode.Value != saml.StatusSuccess || result.Assertion.Subject.NameID.Value != oldValue {
		t.Fatal("pre-provisioned value was not reused with AllowCreate=false")
	}
	format = string(saml.PersistentNameIDFormat)
	result = verifySAMLResponse(t, f, sp, f.call(f.browser, "GET", samlURL(t, f, sp, func(r *saml.AuthnRequest) {
		r.NameIDPolicy = &saml.NameIDPolicy{Format: &format}
	}), nil, nil))
	if result.Status.StatusCode.StatusCode.Value != saml.StatusInvalidNameIDPolicy {
		t.Fatal("incompatible format did not produce a signed policy error")
	}
}

func TestSAMLConsumerNameIDBeforeFirstAssertion(t *testing.T) {
	f := newFixture(t)
	ctx, op, m := t.Context(), identity.OperatorPrincipal(), f.otherMember
	sp := enableSAML(t, f)
	sp.EnrollmentMode = identity.SAMLOpen
	var err error
	sp, err = f.store.PutSAMLServiceProvider(ctx, op, sp, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.SetAdministrator(ctx, op, m.OrganizationID, m.ID, true); err != nil {
		t.Fatal(err)
	}
	server := consoleFixture(t, f)
	consoleLoginTo(t, f, server, m.ID, "/organizations/"+m.OrganizationID+"/saml-service-providers")
	csrf := consoleJSON(t, f, server, "GET", "/api/session", "", "", 200)["csrf"].(string)
	base := "/api/organizations/" + m.OrganizationID + "/saml-application-uses/" + sp.ID + "/name-ids/"
	path := base + m.ID
	consoleJSON(t, f, server, "GET", path, "", "", 404)
	if err := f.store.SetSAMLEnablement(ctx, op, m.OrganizationID, sp.ID, true); err != nil {
		t.Fatal(err)
	}
	consoleJSON(t, f, server, "GET", base+f.member.ID, "", "", 404)
	consoleJSON(t, f, server, "PUT", base+f.member.ID, csrf, "{}", 404)
	consoleJSON(t, f, server, "PUT", path, "wrong", "{}", 403)
	consoleJSON(t, f, server, "PUT", path, csrf, `{"value":"chosen"}`, 400)
	if got := consoleJSON(t, f, server, "GET", path, "", "", 200); got["value"] != "" || got["displayName"] != m.DisplayName {
		t.Fatal(got)
	}
	mapped := consoleJSON(t, f, server, "PUT", path, csrf, "{}", 200)
	value, ok := mapped["value"].(string)
	if !ok || value == "" || len(mapped) != 2 || mapped["nameIdFormat"] != "persistent" {
		t.Fatal(mapped)
	}
	if got := consoleJSON(t, f, server, "GET", path, "", "", 200); got["value"] != value || len(got) != 3 {
		t.Fatal(got)
	}
	destination := "/saml/organizations/" + m.OrganizationID + "/sso"
	request := samlURL(t, f, sp, func(input *saml.AuthnRequest) {
		input.Destination = f.server.URL + destination
		input.NameIDPolicy = &saml.NameIDPolicy{AllowCreate: new(false)}
	})
	start := f.call(f.browser, "GET", destination+strings.TrimPrefix(request, "/saml/sso"), nil, nil)
	f.status(start, 303)
	page := f.call(f.browser, "GET", start.header.Get("Location"), nil, nil)
	response := verifySAMLResponse(t, f, sp, f.submit(page.body, "continue", url.Values{"member": {m.ID}, "consent": {"yes"}}))
	if response.Assertion == nil || response.Assertion.Subject.NameID.Value != value {
		t.Fatal("first assertion did not use the preallocated NameID")
	}
	if err := f.store.SetSAMLEnablement(ctx, op, m.OrganizationID, sp.ID, false); err != nil {
		t.Fatal(err)
	}
	consoleJSON(t, f, server, "GET", path, "", "", 404)
	consoleJSON(t, f, server, "PUT", path, csrf, "{}", 404)
}
