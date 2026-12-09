//go:build integration

package management

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/identity"
)

func TestSAMLSelectedEnrollmentHTTP(t *testing.T) {
	f := newFixture(t)
	ctx, operator := t.Context(), identity.OperatorPrincipal()
	owner, _ := f.provision(t)
	b, _ := f.provision(t)
	c, _ := f.provision(t)
	base := "/v1/organizations/" + owner.ID + "/saml-service-providers"
	input := identity.SAMLServiceProviderInput{EntityID: "urn:example:shared", ACSURL: "https://sp.example.test/acs", Enabled: true, AllowUnsignedRequests: true, Published: true, SigningCertificates: []string{}, ApprovedOrganizationIDs: []string{}, Attributes: []string{}}
	var sp identity.SAMLServiceProvider
	write := func(method, path string, status int) {
		t.Helper()
		body, err := json.Marshal(input)
		if err != nil {
			t.Fatal(err)
		}
		var result identity.SAMLServiceProvider
		f.call(t, method, path, string(body), status, &result)
		if status < 300 {
			sp = result
			input.ID, input.Revision = sp.ID, sp.Revision
		}
	}
	write("POST", base, 201)
	path := base + "/" + sp.ID
	if sp.EnrollmentMode != identity.SAMLOpen {
		t.Fatal("legacy publication changed")
	}
	for _, id := range []string{b.ID, c.ID} {
		if err := f.store.SetSAMLEnablement(ctx, operator, id, sp.ID, true); err != nil {
			t.Fatal(err)
		}
	}
	activation, err := sp.OrganizationActivation(ctx, f.store.Database(), b.ID)
	if err != nil {
		t.Fatal(err)
	}
	input.Published = false
	input.EnrollmentMode = "invalid"
	write("PUT", path, 400)
	input.EnrollmentMode = identity.SAMLSelected
	missing, err := identity.NewID(identity.OrganizationKind)
	if err != nil {
		t.Fatal(err)
	}
	for _, ids := range [][]string{{b.ID, b.ID}, {owner.ID}, {"alias"}, {missing}} {
		input.ApprovedOrganizationIDs = ids
		write("PUT", path, 400)
	}
	input.ApprovedOrganizationIDs = []string{b.ID}
	write("PUT", path, 200)
	var read identity.SAMLServiceProvider
	f.call(t, "GET", path, "", 200, &read)
	if !slices.Equal(read.ApprovedOrganizationIDs, []string{b.ID}) || read.EnrollmentMode != identity.SAMLSelected {
		t.Fatal(read)
	}
	if err := sp.CheckActivation(ctx, f.store.Database(), b.ID, activation); err != nil {
		t.Fatal(err)
	}
	if err := f.store.SetSAMLEnablement(ctx, operator, c.ID, sp.ID, true); !errors.Is(err, identity.ErrNotFound) {
		t.Fatal("unapproved enrollment", err)
	}
	input.EnrollmentMode, input.ApprovedOrganizationIDs = "", []string{}
	write("PUT", path, 409)
	input.EnrollmentMode = identity.SAMLOpen
	write("PUT", path, 200)
	if _, err := sp.OrganizationActivation(ctx, f.store.Database(), c.ID); !errors.Is(err, identity.ErrIneligible) {
		t.Fatal("reopening restored C", err)
	}
	if err := sp.CheckActivation(ctx, f.store.Database(), b.ID, activation); err != nil {
		t.Fatal(err)
	}
	input.EnrollmentMode = identity.SAMLOwnerOnly
	write("PUT", path, 200)
	input.EnrollmentMode = identity.SAMLOpen
	write("PUT", path, 200)
	if _, err := sp.OrganizationActivation(ctx, f.store.Database(), b.ID); !errors.Is(err, identity.ErrIneligible) {
		t.Fatal("republication restored B", err)
	}
	history, err := f.store.ManagementEvents(ctx, owner.ID, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, event := range history {
		if event.Action == "saml.serviceProvider.configure" && strings.Contains(string(event.Previous), b.ID) && !strings.Contains(string(event.Changes), b.ID) && event.Actor == f.memberID {
			return
		}
	}
	t.Fatal("approval removal missing from owner history")
}

func TestSAMLRegistrationManagementHTTP(t *testing.T) {
	f := newFixture(t)
	org, _ := f.provision(t)
	other, _ := f.provision(t)
	base := "/v1/organizations/" + org.ID + "/saml-service-providers"
	input := identity.SAMLServiceProviderInput{DisplayName: "Example SP", EntityID: "https://sp.example.test/metadata", ACSURL: "https://sp.example.test/acs", Enabled: true, AllowUnsignedRequests: true, SigningCertificates: []string{}, ApprovedOrganizationIDs: []string{}, Attributes: []string{}}
	body := func() string {
		data, err := json.Marshal(input)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	var sp identity.SAMLServiceProvider
	f.call(t, "POST", base, body(), 201, &sp)
	if sp.OrganizationID != org.ID || sp.Revision != 1 {
		t.Fatal(sp)
	}
	f.call(t, "POST", base, body(), 409, nil)
	input.ID = sp.ID
	f.call(t, "GET", base+"/"+input.ID, "", 200, &sp)
	f.call(t, "GET", "/v1/organizations/"+other.ID+"/saml-service-providers/"+input.ID, "", 404, nil)
	var page identity.Page[identity.SAMLServiceProvider]
	f.call(t, "GET", base+"?limit=1", "", 200, &page)
	if len(page.Items) != 1 {
		t.Fatal(page)
	}
	for _, query := range []string{"?limit=0", "?limit=101", "?limit=1&limit=2", "?organizationId=" + other.ID, "?after=", "?after=%ZZ"} {
		f.call(t, "GET", base+query, "", 400, nil)
	}
	input.Revision = 1
	input.NameIDFormat = "unspecified"
	input.Enabled = false
	input.ACSURL = "https://sp.example.test/new-acs"
	f.call(t, "PUT", base+"/"+input.ID, body(), 200, &sp)
	if sp.Enabled || sp.ACSURL != input.ACSURL || sp.Revision != 2 || sp.NameIDFormat != "unspecified" {
		t.Fatal(sp)
	}
	f.call(t, "PUT", base+"/"+input.ID, body(), 409, nil)
	f.call(t, "PUT", base+"/wrong-id", body(), 400, nil)
	input.Revision = 2
	input.NameIDFormat = "emailAddress"
	f.call(t, "PUT", base+"/"+input.ID, body(), 400, nil)
	input.NameIDFormat = "unspecified"
	for _, extra := range []string{`"organizationId":"` + other.ID + `"`, `"retired":true`, `"actor":"installation-operator"`, `"nameIdFormat":"emailAddress"`, `"enabled":true`} {
		f.call(t, "PUT", base+"/"+input.ID, strings.TrimSuffix(body(), "}")+","+extra+"}", 400, nil)
	}
	for _, invalid := range []string{"https://*.example.test/acs", "http://127.0.0.1/acs", "https://sp.example.test/acs#fragment", "javascript:alert(1)"} {
		input.ACSURL = invalid
		f.call(t, "PUT", base+"/"+input.ID, body(), 400, nil)
	}
	input.ACSURL = sp.ACSURL
	input.SigningCertificates = []string{"-----BEGIN PRIVATE KEY-----\nsynthetic\n-----END PRIVATE KEY-----"}
	f.call(t, "PUT", base+"/"+input.ID, body(), 400, nil)
	input.SigningCertificates = []string{}
	input.AllowUnsignedRequests = false
	f.call(t, "PUT", base+"/"+input.ID, body(), 400, nil)
	f.call(t, "POST", base+"/"+input.ID+"/retire", `{"revision":1}`, 409, nil)
	f.call(t, "POST", base+"/"+input.ID+"/retire", `{"revision":2}`, 200, &sp)
	if !sp.Retired || sp.Enabled || sp.Revision != 3 {
		t.Fatal(sp)
	}
	f.call(t, "POST", base+"/"+input.ID+"/retire", `{"revision":3}`, 409, nil)
	input.AllowUnsignedRequests, input.Enabled, input.Revision = true, true, 3
	f.call(t, "PUT", base+"/"+input.ID, body(), 409, nil)
	history, err := f.store.ManagementEvents(t.Context(), org.ID, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, event := range history {
		if event.Action == "saml.serviceProvider.configure" {
			count++
			if event.Actor != f.memberID {
				t.Fatal("wrong actor", event)
			}
		}
	}
	if count != 3 {
		t.Fatal("failed requests were audited as changes", count)
	}
}
