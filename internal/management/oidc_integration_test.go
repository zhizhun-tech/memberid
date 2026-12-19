//go:build integration

package management

import (
	"errors"
	"fmt"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/identity"
)

func TestOrdinaryOIDCAudienceAndEnrollment(t *testing.T) {
	f := newFixture(t)
	ctx, operator := t.Context(), identity.OperatorPrincipal()
	owner, err := f.store.CreateOrganization(ctx, operator, "Publisher")
	if err != nil {
		t.Fatal(err)
	}
	customer, err := f.store.CreateOrganization(ctx, operator, "Customer")
	if err != nil {
		t.Fatal(err)
	}
	service := identity.NewManagementService(f.store, nil, nil, 0)
	app, err := service.CreateOIDCApplication(ctx, operator, owner.ID, identity.OIDCApplication{DisplayName: "Workspace", RedirectURIs: []string{"https://rp.example.test/cb"}}, config.SecretHash(config.RandomSecret()), identity.OIDCURLPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	path := func(org string) string { return "/api/v1/organizations/" + org + "/oidc-applications/" + app.ClientID }
	var value oidcAudience
	f.call(t, "GET", path(owner.ID)+"/audience", "", 200, &value)
	if value.Audience != "ownerOnly" || value.OwnerOrganizationID != owner.ID || value.Revision != 1 {
		t.Fatal(value)
	}
	f.call(t, "PUT", path(customer.ID)+"/enablement", `{"enabled":true}`, 404, nil)
	f.call(t, "PUT", path(customer.ID)+"/audience", `{"expectedRevision":1,"audience":"enrollable"}`, 404, nil)
	f.call(t, "PUT", path(owner.ID)+"/audience", `{"expectedRevision":1,"audience":"enrollable"}`, 200, &value)
	if value.Audience != "enrollable" || value.Revision != 2 {
		t.Fatal(value)
	}
	f.call(t, "PUT", path(owner.ID)+"/audience", `{"expectedRevision":1,"audience":"ownerOnly"}`, 409, nil)
	f.call(t, "PUT", path(customer.ID)+"/enablement", `{"enabled":true}`, 200, nil)
	admission := path(customer.ID) + "/member-admission"
	var original identity.AdmissionPolicy
	f.call(t, "GET", admission, "", 200, &original)
	if original.Mode != "all" || original.ActivationID == "" {
		t.Fatal(original)
	}
	visibility := path(customer.ID) + "/group-visibility"
	var list identity.GroupVisibility
	f.call(t, "GET", visibility, "", 200, &list)
	if list.ActivationID != original.ActivationID || len(list.Groups) != 0 {
		t.Fatal(list)
	}
	save := fmt.Sprintf(`{"revision":1,"activationId":%q,"groupIds":[]}`, list.ActivationID)
	f.call(t, "PUT", visibility, save, 200, nil)
	member, err := f.store.CreateMember(ctx, operator, customer.ID, "Customer Member")
	if err != nil {
		t.Fatal(err)
	}
	body := fmt.Sprintf(`{"mode":"selected","revision":1,"activationId":%q,"memberIds":[],"groupIds":[]}`, original.ActivationID)
	f.call(t, "PUT", admission, body, 200, nil)
	var ownerPolicy identity.AdmissionPolicy
	f.call(t, "GET", path(owner.ID)+"/member-admission", "", 200, &ownerPolicy)
	if ownerPolicy.Mode != "all" {
		t.Fatal("consumer changed owner admission")
	}
	defaultPath := "/api/v1/organizations/" + customer.ID + "/oidc-sign-in-policy"
	appPath := path(customer.ID) + "/sign-in-policy"
	var defaults struct {
		Allowed bool `json:"allowEnrolledExternal"`
	}
	f.call(t, "GET", defaultPath, "", 200, &defaults)
	if !defaults.Allowed {
		t.Fatal("enrolled apps did not default to allowed")
	}
	f.call(t, "PUT", defaultPath, `{}`, 400, nil)
	f.call(t, "PUT", defaultPath, `{"allowEnrolledExternal":false}`, 200, nil)
	var effective struct {
		Policy  string `json:"policy"`
		Allowed bool   `json:"signInAllowed"`
	}
	f.call(t, "GET", appPath, "", 200, &effective)
	if effective.Policy != "inherit" || effective.Allowed {
		t.Fatal("default was not applied", effective)
	}
	f.call(t, "PUT", appPath, `{"policy":"allow"}`, 200, nil)
	f.call(t, "GET", appPath, "", 200, &effective)
	if effective.Policy != "allow" || !effective.Allowed {
		t.Fatal("override was not applied", effective)
	}
	f.call(t, "PUT", path(customer.ID)+"/enablement", `{"enabled":false}`, 200, nil)
	f.call(t, "GET", admission, "", 404, nil)
	f.call(t, "GET", visibility, "", 404, nil)
	f.call(t, "GET", appPath, "", 404, nil)
	f.call(t, "PUT", appPath, `{"policy":"allow"}`, 404, nil)
	f.call(t, "PUT", path(customer.ID)+"/enablement", `{"enabled":true}`, 200, nil)
	f.call(t, "PUT", admission, body, 409, nil)
	f.call(t, "PUT", visibility, save, 409, nil)
	var fresh identity.AdmissionPolicy
	f.call(t, "GET", admission, "", 200, &fresh)
	if fresh.Mode != "all" || fresh.Revision != 1 || fresh.ActivationID == original.ActivationID {
		t.Fatal("re-enrollment inherited policy", fresh)
	}
	if err := identity.CheckMemberAdmission(ctx, f.store.Database(), customer.ID, app.ClientID, member.ID, 0); !errors.Is(err, identity.ErrIneligible) {
		t.Fatal("re-enrollment lost the invalidation of a pending authorization", err)
	}
	f.call(t, "PUT", path(owner.ID)+"/status", `{"expectedRevision":2,"enabled":false}`, 200, nil)
}
