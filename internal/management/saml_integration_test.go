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

func TestSAMLUsernameTemplatesHTTP(t *testing.T) {
	f := newFixture(t)
	ctx, operator := t.Context(), identity.OperatorPrincipal()
	owner, _ := f.provision(t)
	b, _ := f.provision(t)
	base := "/api/v1/organizations/" + owner.ID + "/saml-service-providers"
	input := identity.SAMLServiceProviderInput{EntityID: "urn:example:usernames", ACSURL: "https://sp.example.test/acs", Enabled: true, AllowUnsignedRequests: true, EnrollmentMode: identity.SAMLSelected, ApprovedOrganizationIDs: []string{b.ID}, SigningCertificates: []string{}, Attributes: []string{}, UsernameTemplates: identity.SAMLUsernameTemplates{owner.ID: "{username}"}}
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
	read := func() identity.SAMLServiceProvider {
		t.Helper()
		var result identity.SAMLServiceProvider
		f.call(t, "GET", path, "", 200, &result)
		return result
	}
	if got := read(); got.AllowMissingUsername || len(got.UsernameOrganizations) != 1 || got.UsernameOrganizations[0].OrganizationID != owner.ID || got.UsernameTemplates[owner.ID] != "{username}" {
		t.Fatal(got)
	}
	input.UsernameTemplates[b.ID] = "partner-{username}"
	write("PUT", path, 400)
	enable := func(active bool) {
		t.Helper()
		if err := f.store.SetSAMLEnablement(ctx, operator, b.ID, sp.ID, active); err != nil {
			t.Fatal(err)
		}
	}
	enable(true)
	for _, bad := range []string{"{email}", "{username}{username}", "literal", "{username} ", "{username}/x", "-x{username}", strings.Repeat("a", 64) + "{username}"} {
		input.UsernameTemplates[b.ID] = bad
		write("PUT", path, 400)
	}
	for _, raw := range []string{`"x":null`, `"x":"{username}","x":"{username}"`} {
		f.call(t, "POST", base, `{"usernameTemplates":{`+strings.ReplaceAll(raw, "x", owner.ID)+`},"entityId":"urn:example:bad","acsUrl":"https://sp.example.test/acs","allowUnsignedRequests":true}`, 400, nil)
	}
	input.UsernameTemplates[b.ID] = "partner-{username}"
	input.AllowMissingUsername = true
	write("PUT", path, 200)
	if got := read(); !got.AllowMissingUsername || len(got.UsernameOrganizations) != 2 || got.UsernameOrganizations[1].OrganizationID != b.ID || got.UsernameOrganizations[1].DisplayName != b.DisplayName || got.UsernameTemplates[b.ID] != "partner-{username}" {
		t.Fatal(got)
	}
	history, err := f.store.ManagementEvents(ctx, owner.ID, "", 0)
	if err != nil || len(history) == 0 || !strings.Contains(string(history[0].Changes), "partner-{username}") || strings.Contains(string(history[0].Previous), "partner-{username}") {
		t.Fatal("missing template audit", err)
	}
	var before, after map[string]any
	if json.Unmarshal(history[0].Previous, &before) != nil || json.Unmarshal(history[0].Changes, &after) != nil ||
		before["allowMissingUsername"] != false || after["allowMissingUsername"] != true {
		t.Fatal("missing before/after username policy audit")
	}
	enable(false)
	history, err = f.store.ManagementEvents(ctx, owner.ID, "", 0)
	if err != nil || len(history) == 0 || history[0].Actor != b.ID || history[0].Action != "saml.serviceProvider.usernameTemplate.withdraw" || !strings.Contains(string(history[0].Previous), "partner-{username}") {
		t.Fatal("missing automatic removal audit", err)
	}
	enable(true)
	write("PUT", path, 409)
	got := read()
	if len(got.UsernameTemplates) != 1 || got.UsernameTemplates[owner.ID] != "{username}" {
		t.Fatal("withdrawal restored a template", got)
	}
	input.Revision = got.Revision
	write("PUT", path, 200)
	input.ApprovedOrganizationIDs = []string{}
	write("PUT", path, 200)
	if got := read(); len(got.UsernameTemplates) != 1 || len(got.UsernameOrganizations) != 1 {
		t.Fatal(got)
	}
}

func TestSAMLSelectedEnrollmentHTTP(t *testing.T) {
	f := newFixture(t)
	ctx, operator := t.Context(), identity.OperatorPrincipal()
	owner, _ := f.provision(t)
	b, _ := f.provision(t)
	c, _ := f.provision(t)
	base := "/api/v1/organizations/" + owner.ID + "/saml-service-providers"
	input := identity.SAMLServiceProviderInput{EntityID: "urn:example:shared", ACSURL: "https://sp.example.test/acs", Enabled: true, AllowUnsignedRequests: true, Published: true, SigningCertificates: []string{}, ApprovedOrganizationIDs: []string{}, UsernameTemplates: identity.SAMLUsernameTemplates{}, Attributes: []string{}}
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
	admission := "/api/v1/organizations/" + b.ID + "/saml-service-providers/" + sp.ID + "/member-admission"
	data, err := json.Marshal(identity.AdmissionChange{Mode: "selected", Revision: 1, ActivationID: activation, MemberIDs: []string{}, GroupIDs: []string{}})
	if err != nil {
		t.Fatal(err)
	}
	f.call(t, "PUT", admission, string(data), 200, nil)
	var policy identity.AdmissionPolicy
	f.call(t, "GET", path+"/member-admission", "", 200, &policy)
	if policy.Mode != "all" {
		t.Fatal(policy)
	}
	input.Enabled = false
	write("PUT", path, 200)
	f.call(t, "GET", admission, "", 200, &policy)
	if policy.Mode != "selected" {
		t.Fatal(policy)
	}
	input.Enabled = true
	write("PUT", path, 200)
	input.Published = false
	input.EnrollmentMode = "invalid"
	write("PUT", path, 400)
	input.EnrollmentMode = identity.SAMLSelected
	missing := identity.ResourceUUID{6: 0x40, 8: 0x80}.Encode(identity.OrganizationKind)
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
	f.call(t, "GET", admission, "", 404, nil)
	if err := f.store.SetSAMLEnablement(ctx, operator, b.ID, sp.ID, true); err != nil {
		t.Fatal(err)
	}
	f.call(t, "PUT", admission, string(data), 409, nil)
	f.call(t, "GET", admission, "", 200, &policy)
	if policy.Mode != "all" || policy.ActivationID == activation {
		t.Fatal(policy)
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
	base := "/api/v1/organizations/" + org.ID + "/saml-service-providers"
	input := identity.SAMLServiceProviderInput{DisplayName: "Example SP", EntityID: "https://sp.example.test/metadata", ACSURL: "https://sp.example.test/acs", Enabled: true, AllowUnsignedRequests: true, SigningCertificates: []string{}, ApprovedOrganizationIDs: []string{}, UsernameTemplates: identity.SAMLUsernameTemplates{}, Attributes: []string{}}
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
	f.call(t, "GET", "/api/v1/organizations/"+other.ID+"/saml-service-providers/"+input.ID, "", 404, nil)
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
