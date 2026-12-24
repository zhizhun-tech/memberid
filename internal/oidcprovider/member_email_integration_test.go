//go:build integration

package oidcprovider

import (
	"net/url"
	"strings"
	"testing"

	"github.com/crewjam/saml"
	"github.com/zhizhun-tech/memberid/internal/identity"
)

func assertSAMLEmail(t *testing.T, response saml.Response, expected string) {
	t.Helper()
	if response.Assertion == nil {
		t.Fatal("missing success assertion")
	}
	count := 0
	for _, statement := range response.Assertion.AttributeStatements {
		for _, attribute := range statement.Attributes {
			if attribute.Name == "email" {
				count++
				if attribute.NameFormat != "urn:oasis:names:tc:SAML:2.0:attrname-format:basic" || len(attribute.Values) != 1 || attribute.Values[0].Value != expected {
					t.Fatal("incorrect managed email attribute")
				}
			}
			if attribute.Name == "EmailVerified" || attribute.Name == "email_verified" {
				t.Fatal("invented mailbox verification")
			}
		}
	}
	if expected == "" && count != 0 || expected != "" && count != 1 {
		t.Fatal("incorrect email release count", count)
	}
}

func TestSAMLManagedEmailReleaseAndCurrentValue(t *testing.T) {
	f := newFixture(t)
	sp := enableSAML(t, f)
	setEmail := func(address string, revision int64) {
		t.Helper()
		if _, err := f.store.PutMemberEmail(t.Context(), identity.OperatorPrincipal(), f.member.OrganizationID, f.member.ID, identity.MemberEmailInput{Address: address, Revision: revision}); err != nil {
			t.Fatal(err)
		}
	}
	setEmail("first@example.test", 0)
	page := f.verifyPhone(samlPage(t, f, sp))
	complete := func(page reply, expected string) saml.Response {
		t.Helper()
		response := verifySAMLResponse(t, f, sp, f.submit(page.body, "continue", url.Values{"member": {f.member.ID}, "consent": {"yes"}}))
		assertSAMLEmail(t, response, expected)
		return response
	}
	first := complete(page, "")
	sp.Attributes = []string{"DisplayName", "Email"}
	setSAMLAttributes(t, f, sp, sp.OrganizationID, sp.Attributes)
	page = samlPage(t, f, sp)
	setEmail("changed@example.test", 1)
	second := complete(page, "changed@example.test")
	if second.Assertion.Subject.NameID.Value != first.Assertion.Subject.NameID.Value {
		t.Fatal("email changed NameID")
	}
	page = samlPage(t, f, sp)
	setEmail("", 2)
	complete(page, "")
	// Equal emails across independent organizations never identify one Member.
	setEmail("shared@example.test", 3)
	if _, err := f.store.PutMemberEmail(t.Context(), identity.OperatorPrincipal(), f.otherMember.OrganizationID, f.otherMember.ID, identity.MemberEmailInput{Address: "shared@example.test"}); err != nil {
		t.Fatal(err)
	}
	other := sp
	other.ID, other.EntityID, other.OrganizationID, other.Revision = "", "https://other.example.test/metadata", f.otherMember.OrganizationID, 0
	other, err := f.store.PutSAMLServiceProvider(t.Context(), identity.OperatorPrincipal(), other, false)
	if err != nil {
		t.Fatal(err)
	}
	page = samlPage(t, f, other)
	response := verifySAMLResponse(t, f, other, f.submit(page.body, "continue", url.Values{"member": {f.otherMember.ID}, "consent": {"yes"}}))
	assertSAMLEmail(t, response, "shared@example.test")
	if response.Assertion.Subject.NameID.Value == first.Assertion.Subject.NameID.Value {
		t.Fatal("email merged organization identities")
	}
}

func TestMemberEmailManagementAuthority(t *testing.T) {
	f := newFixture(t)
	if err := f.store.SetAdministrator(t.Context(), identity.OperatorPrincipal(), f.member.OrganizationID, f.member.ID, true); err != nil {
		t.Fatal(err)
	}
	server := adminFixture(t, f)
	server.signIn(f, f.member.ID)
	base := "/api/v1/organizations/" + f.member.OrganizationID + "/members/" + f.member.ID
	body := `{"address":"managed@example.test","revision":0}`
	server.call("PUT", base+"/email", "invalid", body, 401)
	server.request("PUT", "/api/v1/organizations/"+f.otherMember.OrganizationID+"/members/"+f.otherMember.ID+"/email", body, 403)
	server.request("PATCH", base, `{"email":"forged@example.test"}`, 400)
	server.request("PUT", base+"/email", `{"address":"managed@example.test","revision":0,"mailboxVerified":true}`, 400)
	value := server.request("PUT", base+"/email", body, 200)
	if value["updatedBy"] != f.member.ID || value["mailboxVerified"] != false {
		t.Fatal("management email provenance", value)
	}
	detail := server.request("GET", base+"?view=detail", "", 200)
	if detail["email"].(map[string]any)["address"] != "managed@example.test" {
		t.Fatal("missing email detail")
	}
	server.request("PUT", base+"/email", body, 409)
	if _, err := f.store.Database().Exec(t.Context(), "DELETE FROM administrators WHERE member_id=resource_uuid($1,'mbr')", f.member.ID); err != nil {
		t.Fatal(err)
	}
	server.request("PUT", base+"/email", `{"address":"revoked@example.test","revision":1}`, 403)
}

func TestOIDCManagedEmail(t *testing.T) {
	f, management := newServiceFixture(t, true, identity.Initialize, true)
	service := identity.NewManagementService(management, nil, nil, 0)
	org := f.member.OrganizationID
	setPolicy := func(policy string) {
		t.Helper()
		if _, err := service.OIDCEmailSharing(t.Context(), identity.OperatorPrincipal(), org, exampleClientID, &identity.EmailSharing{Policy: policy}); err != nil {
			t.Fatal(err)
		}
	}
	setEmail := func(address string, revision int64) {
		t.Helper()
		if _, err := f.store.PutMemberEmail(t.Context(), identity.OperatorPrincipal(), org, f.member.ID, identity.MemberEmailInput{Address: address, Revision: revision}); err != nil {
			t.Fatal(err)
		}
	}
	check := func(tokens map[string]any, expected string) {
		t.Helper()
		for _, key := range []string{"id_token", "access_token"} {
			if raw, ok := tokens[key].(string); ok {
				claims := f.signedClaims(raw)
				if claims["email"] != nil || claims["email_verified"] != nil {
					t.Fatal("email leaked to", key)
				}
			}
		}
		info := f.userinfo(tokens["access_token"].(string))
		f.status(info, 200)
		claims := jsonObject(t, info)
		if claims["sub"] != f.member.ID || claims["name"] != f.member.DisplayName {
			t.Fatal("unrelated access lost")
		}
		if expected == "" {
			for _, k := range []string{"email", "email_verified"} {
				if _, present := claims[k]; present {
					t.Fatal("unexpected", k)
				}
			}
		} else if claims["email"] != expected || claims["email_verified"] != false {
			t.Fatal("wrong managed email or verification status", claims)
		}
	}
	tokens := func(r reply) map[string]any {
		t.Helper()
		f.status(r, 200)
		return jsonObject(t, r)
	}
	const scopes = "openid profile email"
	silent := func(scopes string) (reply, string) {
		r, proof := f.authorization(exampleClientID, scopes, url.Values{"prompt": {"none"}})
		for i := 0; i < 5 && !strings.HasPrefix(r.header.Get("Location"), callback) && (r.status == 302 || r.status == 303); i++ {
			r = f.call(f.browser, "GET", r.header.Get("Location"), nil, nil)
		}
		return r, proof
	}
	repeat := func(scopes string) map[string]any {
		t.Helper()
		r, proof := silent(scopes)
		return tokens(f.exchange(exampleClientID, consentedCode(t, r), proof))
	}

	setPolicy("disabled")
	page, proof := f.loginPage(exampleClientID, scopes+" offline_access")
	old := tokens(f.exchange(exampleClientID, f.complete(f.verifyPhone(page), f.member.ID), proof))
	pending, p := f.loginPage(exampleClientID, scopes)
	code, verifier := silent(scopes)
	setEmail("first@example.test", 0)
	setPolicy("member")
	check(old, "")
	check(tokens(f.refresh(exampleClientID, old["refresh_token"].(string), "")), "")
	check(tokens(f.exchange(exampleClientID, consentedCode(t, code), verifier)), "")
	check(tokens(f.exchange(exampleClientID, f.complete(pending, f.member.ID), p)), "")
	missing, _ := silent(scopes)
	requireAuthorizationError(t, missing, "consent_required")

	page, proof = f.loginPage(exampleClientID, scopes+" offline_access")
	if !strings.Contains(page.body, "managed address") {
		t.Fatal("missing email disclosure")
	}
	current := tokens(f.exchange(exampleClientID, f.complete(page, f.member.ID), proof))
	check(current, "first@example.test")
	check(old, "")
	check(repeat("openid profile"), "")
	setEmail("changed@example.test", 1)
	check(current, "changed@example.test")
	check(tokens(f.refresh(exampleClientID, current["refresh_token"].(string), "openid profile")), "")
	setEmail("", 2)
	check(current, "")
	setEmail("new@example.test", 3)
	check(current, "new@example.test")

	online := repeat(scopes)
	setPolicy("organization")
	f.withdrawPersonal(identity.ManagedEmailConsent)
	if !strings.Contains(f.permissions().body, "organization independently approves online access") {
		t.Fatal("missing organization email approval after personal withdrawal")
	}
	check(online, "new@example.test")
	check(current, "")
	approved := repeat(scopes)
	check(approved, "new@example.test")
	forced, _ := f.authorization(exampleClientID, scopes, url.Values{"prompt": {"consent"}})
	review := f.call(f.browser, "GET", forced.header.Get("Location"), nil, nil)
	f.status(review, 200)
	if !strings.Contains(review.body, `name="consent"`) {
		t.Fatal("organization preauthorization skipped explicit review")
	}
	requireAuthorizationError(t, f.submit(review.body, "decline", nil), "access_denied")
	check(approved, "new@example.test")
	missing, _ = silent(scopes + " offline_access")
	requireAuthorizationError(t, missing, "consent_required")
	setPolicy("member")
	check(approved, "")
	if strings.Contains(f.permissions().body, identity.ManagedEmailConsent) {
		t.Fatal("retired email approval still listed")
	}
	setPolicy("organization")
	check(approved, "")
	latest := repeat(scopes)
	check(latest, "new@example.test")
	setPolicy("disabled")
	check(latest, "")
	setPolicy("organization")
	check(latest, "")
}

func TestOIDCEmailRequiresSpecificApproval(t *testing.T) {
	f := newFixture(t)
	// This client already has generic online preauthorization.
	page, proof := f.loginPage(secondClientID, "openid email")
	page = f.verifyPhone(page)
	if !strings.Contains(page.body, `name="consent"`) {
		t.Fatal("generic preauthorization expanded to email")
	}
	tokens := f.exchange(secondClientID, f.complete(page, f.otherMember.ID), proof)
	f.status(tokens, 200)
	access := jsonObject(t, tokens)["access_token"].(string)
	lookup := func() map[string]any {
		info := f.userinfo(access)
		f.status(info, 200)
		return jsonObject(t, info)
	}
	if profile := lookup(); profile["email"] != nil || profile["email_verified"] != nil {
		t.Fatal("missing address released")
	}
	for _, member := range []identity.Member{f.member, f.otherMember} {
		if _, err := f.store.PutMemberEmail(t.Context(), identity.OperatorPrincipal(), member.OrganizationID, member.ID, identity.MemberEmailInput{Address: "shared@example.test"}); err != nil {
			t.Fatal(err)
		}
	}
	if profile := lookup(); profile["sub"] != f.otherMember.ID || profile["email"] != "shared@example.test" || profile["email_verified"] != false {
		t.Fatal("wrong first assignment or subject")
	}
	service := identity.NewManagementService(f.store, nil, nil, 0)
	for _, policy := range []string{"disabled", "member"} {
		if _, err := service.OIDCEmailSharing(t.Context(), identity.OperatorPrincipal(), f.otherMember.OrganizationID, secondClientID, &identity.EmailSharing{Policy: policy}); err != nil {
			t.Fatal(err)
		}
		if profile := lookup(); profile["email"] != nil || profile["email_verified"] != nil {
			t.Fatal("withdrawn email revived")
		}
	}
	page, _ = f.loginPage(secondClientID, "openid email")
	if !strings.Contains(page.body, `name="consent"`) {
		t.Fatal("disabled personal consent restored")
	}

	page, proof = f.loginPage(registrationClientID, "openid email")
	factor := f.exchange(registrationClientID, f.complete(page, ""), proof)
	f.status(factor, 200)
	info := f.userinfo(jsonObject(t, factor)["access_token"].(string))
	f.status(info, 200)
	if profile := jsonObject(t, info); profile["email"] != nil || profile["email_verified"] != nil {
		t.Fatal("factor-only subject disclosed a Member address")
	}
}
