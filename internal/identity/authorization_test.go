package identity

import (
	"errors"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/authorization"
)

func TestManagementWritePermissionBoundaries(t *testing.T) {
	org, _ := NewID(OrganizationKind)
	member, _ := NewID(MemberKind)
	otherOrg, _ := NewID(OrganizationKind)
	base := "organizations/" + org
	permissions := managementPermissions(ManagementActor{OrganizationID: org})
	for _, test := range []struct {
		target, action string
		allow          bool
	}{
		{"organizations", "create", false}, {base, "update", true}, {base, "status.update", false},
		{base + "/members", "create", true}, {base + "/members/" + member, "update", true},
		{base + "/members/" + member, "status.update", true},
		{base + "/members/" + member + "/bindings", "create", false},
		{base + "/roleAssignments", "create", true}, {base + "/roleAssignments/members/" + member, "delete", true},
		{base + "/roleAssignments/members/" + member, "update", false},
		{"organizations/" + otherOrg + "/members", "create", false},
	} {
		err := authorization.Check(permissions, authorization.Requirement{Target: test.target, Action: test.action})
		if (err == nil) != test.allow {
			t.Errorf("%s %s: %v", test.action, test.target, err)
		}
	}
	name, status, blocked := "Example", "enabled", false
	requirements, err := memberUpdateRequirements(org, member, MemberChange{DisplayName: &name, ManualBlocked: &blocked})
	if err != nil {
		t.Fatal(err)
	}
	if err := authorization.Check([]authorization.Permission{permission(base+"/members/?", "update")}, requirements...); !errors.Is(err, authorization.ErrDenied) {
		t.Fatal("explicit unchanged status did not require status.update", err)
	}
	for _, action := range []string{"organization.create", "organization.update", "member.create", "member.update", "unknown"} {
		if _, err := managementWriteRequirements(action, org, member, ManagementChange{Status: &status, DisplayName: &name, ManualBlocked: &blocked}); !errors.Is(err, ErrInvalid) {
			t.Fatal("unsupported fields accepted", action, err)
		}
	}
	if err := (&Store{}).SetAdministrator(t.Context(), Principal{}, org, member, true); !errors.Is(err, ErrForbidden) {
		t.Fatal("unauthenticated principal acquired administrator entry", err)
	}
}

func TestBuiltInWildcardDepthBoundaries(t *testing.T) {
	org, _ := NewID(OrganizationKind)
	member, _ := NewID(MemberKind)
	base := "organizations/" + org
	permissions := managementPermissions(ManagementActor{OrganizationID: org})
	// Check raw grants as well as the operation registry: a notation change must
	// not grant authority over deeper resources if they are registered later.
	for _, test := range []struct {
		target, action string
		allow          bool
	}{
		{base + "/members/" + member, "get", true},
		{base + "/members", "get", false},
		{base + "/members/" + member + "/bindings", "get", false},
		{base + "/members/" + member + "/bindings", "list", true},
		{base + "/members/" + member + "/nested/bindings", "list", false},
		{base + "/roleAssignments/members/" + member, "delete", true},
		{base + "/roleAssignments", "delete", false},
		{base + "/roleAssignments/members/" + member + "/details", "delete", false},
		{base + "/providers/feishu", "create", true},
		{base + "/providers", "create", false},
		{base + "/providers/feishu/018e9d2c-5431-47b0-8787-672da18bc650", "create", false},
		{base + "/providers/feishu/018e9d2c-5431-47b0-8787-672da18bc650", "status.update", true},
		{base + "/providers/feishu", "status.update", false},
		{base + "/providers/feishu/example/credentials", "update", false},
	} {
		required := authorization.Requirement{Target: test.target, Action: test.action}
		err := authorization.Check(permissions, required)
		if test.allow && err != nil || !test.allow && !errors.Is(err, authorization.ErrDenied) {
			t.Errorf("%s %s: %v", test.action, test.target, err)
		}
	}
	if err := checkManagementPermissions(managementPermissions(ManagementActor{Platform: true}),
		authorization.Requirement{Target: "organizations", Action: "create"},
		authorization.Requirement{Target: base + "/providers/feishu/018e9d2c-5431-47b0-8787-672da18bc650", Action: "status.update"},
	); err != nil {
		t.Fatal("platform wildcard lost multi-segment authority", err)
	}
}

func TestCompositeMemberReadRequiresEveryComponent(t *testing.T) {
	org, _ := NewID(OrganizationKind)
	member, _ := NewID(MemberKind)
	base := "organizations/" + org
	requirements := memberReadRequirements(org, member)
	permissions := []authorization.Permission{
		permission(base+"/members/"+member, "get"),
		permission(base+"/members/"+member+"/bindings", "list"),
		permission(base+"/members/"+member+"/email", "get"),
		permission(base+"/members/"+member+"/lifecycle", "get"),
		permission(base+"/roleAssignments", "list"),
	}
	if err := checkManagementPermissions(permissions, requirements...); err != nil {
		t.Fatal(err)
	}
	for omitted := range permissions {
		partial := append([]authorization.Permission{}, permissions[:omitted]...)
		partial = append(partial, permissions[omitted+1:]...)
		if err := checkManagementPermissions(partial, requirements...); !errors.Is(err, ErrForbidden) {
			t.Fatalf("missing component %d allowed composite: %v", omitted, err)
		}
	}
	if err := checkManagementPermissions([]authorization.Permission{permission(base+"/members", "list")}, memberReadRequirements(org, "")...); !errors.Is(err, ErrForbidden) {
		t.Fatal("member listing implicitly included full assignment directory", err)
	}
	if err := checkManagementPermissions([]authorization.Permission{permission(base+"/members/?", "get")}, authorization.Requirement{Target: base + "/members", Action: "list"}); !errors.Is(err, ErrForbidden) {
		t.Fatal("instance get implied collection listing", err)
	}
}

func TestProviderActionsSeparateCreationConfigurationAndStatus(t *testing.T) {
	org, _ := NewID(OrganizationKind)
	base := "organizations/" + org + "/providers/dingtalk"
	create := providerWriteRequirements(org, "dingtalk", "", true)
	if err := checkManagementPermissions([]authorization.Permission{permission(base, "create")}, create...); err != nil {
		t.Fatal("initial enabled is part of creation", err)
	}
	update := providerWriteRequirements(org, "dingtalk", "018e9d2c-5431-47b0-8787-672da18bc650", true)
	if err := checkManagementPermissions([]authorization.Permission{permission(base+"/?", "update")}, update...); !errors.Is(err, ErrForbidden) {
		t.Fatal("submitted enabled did not require status authority", err)
	}
	if err := checkManagementPermissions(managementPermissions(ManagementActor{OrganizationID: org}), update...); err != nil {
		t.Fatal(err)
	}
	credentials := providerWriteRequirements(org, "dingtalk", "018e9d2c-5431-47b0-8787-672da18bc650", false)
	if err := checkManagementPermissions([]authorization.Permission{permission(base+"/?", "update")}, credentials...); err != nil {
		t.Fatal("credential-only update required status authority", err)
	}
	deleteSource := providerResource.require(actionDelete, org, "dingtalk", "018e9d2c-5431-47b0-8787-672da18bc650")
	if err := checkManagementPermissions([]authorization.Permission{permission(base+"/?", "update", "status.update")}, deleteSource); !errors.Is(err, ErrForbidden) {
		t.Fatal("configuration permissions allowed permanent deletion", err)
	}
	if err := checkManagementPermissions(managementPermissions(ManagementActor{OrganizationID: org}), deleteSource); err != nil {
		t.Fatal("organization administrator cannot delete its source", err)
	}
}

func TestAccountAuthorityIsLimitedToSelectedSelf(t *testing.T) {
	org, _ := NewID(OrganizationKind)
	member, _ := NewID(MemberKind)
	other, _ := NewID(MemberKind)
	factor, _ := NewID(FactorKind)
	target := "organizations/" + org + "/members/" + member
	permissions := accountPermissions(org, member)
	for _, test := range []struct {
		target, action string
		allow          bool
	}{
		{target, "get", true}, {target + "/bindings", "create", true},
		{target, "update", false}, {target + "/bindings", "list", false},
		{target + "/bindings/00000000-0000-4000-8000-000000000001", "delete", false},
		{"organizations/" + org + "/members/" + other, "get", false},
		{"organizations/" + org + "/roleAssignments", "create", false},
		{"organizations", "create", false}, {"memberDirectory", "list", false},
	} {
		err := checkManagementPermissions(permissions, authorization.Requirement{Target: test.target, Action: test.action})
		if (err == nil) != test.allow {
			t.Errorf("%s %s: %v", test.action, test.target, err)
		}
	}
	if err := checkManagementPermissions(managementPermissions(ManagementActor{Platform: true}), authorization.Requirement{Target: target + "/bindings/af_" + factor, Action: "delete"}); !errors.Is(err, ErrInvalid) {
		t.Fatal("prefixed factor accepted as binding ID", err)
	}
	// Even platform/installation credentials cannot substitute for a verified
	// account-flow context at self-service binding entry points.
	for _, principal := range []Principal{{}, OperatorPrincipal(), (ManagementActor{MemberID: member, GrantID: "synthetic-grant", Platform: true}).Principal()} {
		if err := LinkPhone(t.Context(), nil, principal, Verification{}, PhoneLinkTarget{}); !errors.Is(err, ErrForbidden) {
			t.Fatal(err)
		}
		if _, err := (&DingTalkVerifier{}).Link(t.Context(), nil, principal, DingTalkLoginProof{}, member); !errors.Is(err, ErrForbidden) {
			t.Fatal(err)
		}
	}
}
