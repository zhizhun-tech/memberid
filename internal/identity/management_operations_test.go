package identity

import (
	"errors"
	"slices"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/authorization"
)

func TestManagementOperationMatrix(t *testing.T) {
	applicationID, _ := NewID(ApplicationKind)
	key, _ := newResourceKey[Provider]()
	providerID := key.String()
	resourceID, _ := NewID(APIResourceKind)
	factorID, _ := NewID(FactorKind)
	organizationID, _ := NewID(OrganizationKind)
	foreignOrganizationID, _ := NewID(OrganizationKind)
	memberID, _ := NewID(MemberKind)
	group, _ := newResourceKey[MemberGroup]()
	groupID := group.String()
	account, _ := newResourceKey[ServiceAccount]()
	accountID := account.String()
	applicationIdentityID, _ := NewID(ApplicationIdentityKind)
	otherMemberID, _ := NewID(MemberKind)
	otherOrganizationID, _ := NewID(OrganizationKind)
	const bindingID = "00000000-0000-4000-8000-000000000001"
	for _, targetOrganization := range []string{organizationID, otherOrganizationID} {
		base := "organizations/" + targetOrganization
		// Literal paths and actions are an independent contract: deriving expected
		// results from the registry would hide a shared builder/registry mistake.
		cases := []struct {
			resource               managementResource
			ids                    []string
			target                 string
			supported, admin, self []string
		}{
			{apiAccessResource, []string{targetOrganization, applicationID, resourceID}, base + "/apiAccess/" + applicationID + "/" + resourceID, []string{"get", "update"}, []string{"get", "update"}, nil},
			{apiDelegations, []string{targetOrganization}, base + "/apiDelegations", []string{"create", "get", "update"}, []string{"create", "get", "update"}, nil},
			{apiVerifiers, []string{targetOrganization, resourceID}, base + "/apiResources/" + resourceID + "/verifiers", []string{"list", "update"}, []string{"list", "update"}, nil},
			{apiResourceCollection, []string{targetOrganization}, base + "/apiResources", []string{"create", "list"}, []string{"create", "list"}, nil},
			{apiResource, []string{targetOrganization, resourceID}, base + "/apiResources/" + resourceID, []string{"get", "update", "status.update", "delete", "restore", "purge"}, []string{"get", "update", "status.update", "delete", "restore", "purge"}, nil},
			{organizationOIDCClientsResource, []string{targetOrganization}, base + "/oidcApplications", []string{"list", "create", "signInPolicy.update"}, []string{"list", "create", "signInPolicy.update"}, nil},
			{organizationOIDCClientResource, []string{targetOrganization, applicationID}, base + "/oidcApplications/" + applicationID, []string{"update", "status.update", "delete", "credential.rotate", "enablement.update", "signInPolicy.update"}, []string{"update", "status.update", "delete", "credential.rotate", "enablement.update", "signInPolicy.update"}, nil},
			{logoutDestinations, nil, "privateLogoutDestinations", []string{"list", "create", "update", "delete"}, nil, nil},
			{oidcClientsResource, nil, "oidcApplications", []string{"create", "list"}, nil, nil},
			{oidcClientResource, []string{applicationID}, "oidcApplications/" + applicationID, []string{"update", "status.update", "delete", "credential.rotate"}, nil, nil},
			{factorResource, []string{factorID}, "authenticationFactors/" + factorID, []string{"get"}, nil, nil},
			{organizationsResource, nil, "organizations", []string{"create", "list"}, nil, nil},
			{organizationResource, []string{targetOrganization}, base, []string{"get", "update", "status.update"}, []string{"get", "update"}, nil},
			{organizationSlugResource, []string{targetOrganization}, base + "/loginSlug", []string{"create", "update"}, []string{"create"}, nil},
			{membersResource, []string{targetOrganization}, base + "/members", []string{"create", "list"}, []string{"create", "list"}, nil},
			{groupsResource, []string{targetOrganization}, base + "/groups", []string{"create", "list"}, []string{"create", "list"}, nil},
			{organizationDomains, []string{targetOrganization}, base + "/domains", []string{"create", "list"}, []string{"create", "list"}, nil},
			{organizationDomain, []string{targetOrganization, bindingID}, base + "/domains/" + bindingID, []string{"update", "delete", "review"}, []string{"update", "delete"}, nil},
			{serviceAccountsResource, []string{targetOrganization}, base + "/serviceAccounts", []string{"create", "list"}, []string{"create", "list"}, nil},
			{serviceAccountResource, []string{targetOrganization, accountID}, base + "/serviceAccounts/" + accountID, []string{"get", "update", "status.update", "credential.rotate"}, []string{"get", "update", "status.update", "credential.rotate"}, nil},
			{serviceEnrollmentResource, []string{targetOrganization, accountID}, base + "/serviceEnrollments/" + accountID, []string{"get", "update"}, []string{"get", "update"}, nil},
			{serviceGrantResource, []string{targetOrganization, accountID, resourceID}, base + "/serviceGrants/" + accountID + "/" + resourceID, []string{"get", "update"}, []string{"get", "update"}, nil},
			{serviceAccessResource, []string{targetOrganization, applicationID}, base + "/serviceAccess/" + applicationID, []string{"get", "update"}, []string{"get", "update"}, nil},
			{groupResource, []string{targetOrganization, groupID}, base + "/groups/" + groupID, []string{"get", "update", "delete"}, []string{"get", "update", "delete"}, nil},
			{groupMemberResource, []string{targetOrganization, groupID, memberID}, base + "/groups/" + groupID + "/members/" + memberID, []string{"create", "delete"}, []string{"create", "delete"}, nil},
			{memberResource, []string{targetOrganization, memberID}, base + "/members/" + memberID, []string{"get", "update", "status.update"}, []string{"get", "update", "status.update"}, []string{"get"}},
			{memberLoginNameResource, []string{targetOrganization, memberID}, base + "/members/" + memberID + "/loginName", []string{"create", "update"}, []string{"create", "update"}, []string{"create"}},
			{memberPasswordResource, []string{targetOrganization, memberID}, base + "/members/" + memberID + "/password", []string{"create", "update"}, nil, []string{"update"}},
			{memberLifecycleResource, []string{targetOrganization, memberID}, base + "/members/" + memberID + "/lifecycle", []string{"get", "update"}, []string{"get", "update"}, nil},
			{memberEmailResource, []string{targetOrganization, memberID}, base + "/members/" + memberID + "/email", []string{"get", "update"}, []string{"get", "update"}, nil},
			{memberWorkProfileResource, []string{targetOrganization, memberID}, base + "/members/" + memberID + "/work-profile", []string{"get", "update"}, []string{"get", "update"}, nil},
			{memberFieldsCollection, []string{targetOrganization}, base + "/member-fields", []string{"list", "create"}, []string{"list", "create"}, nil},
			{memberFieldResource, []string{targetOrganization, resourceID}, base + "/member-fields/" + resourceID, []string{"update", "delete"}, []string{"update", "delete"}, nil},
			{memberValuesResource, []string{targetOrganization, memberID}, base + "/members/" + memberID + "/custom-fields", []string{"get", "update"}, []string{"get", "update"}, nil},
			{memberConsentResource, []string{targetOrganization, memberID}, base + "/members/" + memberID + "/consents", []string{"list", "update", "delete"}, nil, []string{"list", "update", "delete"}},
			{memberSignInsResource, []string{targetOrganization, memberID}, base + "/members/" + memberID + "/signIns", []string{"delete"}, []string{"delete"}, []string{"delete"}},
			{memberGrantsResource, []string{targetOrganization, memberID}, base + "/members/" + memberID + "/grants", []string{"list"}, []string{"list"}, nil},
			{directoryBindingsResource, []string{targetOrganization, memberID}, base + "/members/" + memberID + "/directory-bindings", []string{"create"}, []string{"create"}, nil},
			{directoryBindingResource, []string{targetOrganization, memberID, bindingID}, base + "/members/" + memberID + "/directory-bindings/" + bindingID, []string{"delete"}, []string{"delete"}, nil},
			{bindingsResource, []string{targetOrganization, memberID}, base + "/members/" + memberID + "/bindings", []string{"create", "list"}, []string{"list"}, []string{"create"}},
			{bindingResource, []string{targetOrganization, memberID, bindingID}, base + "/members/" + memberID + "/bindings/" + bindingID, []string{"delete"}, nil, nil},
			{roleAssignmentsResource, []string{targetOrganization}, base + "/roleAssignments", []string{"create", "list"}, []string{"create", "list"}, nil},
			{memberRoleAssignmentResource, []string{targetOrganization, memberID}, base + "/roleAssignments/members/" + memberID, []string{"delete"}, []string{"delete"}, nil},
			{applicationRoleAssignmentResource, []string{targetOrganization, applicationIdentityID}, base + "/roleAssignments/applicationIdentities/" + applicationIdentityID, []string{"delete"}, []string{"delete"}, nil},
			{providersResource, []string{targetOrganization}, base + "/providers", []string{"list"}, []string{"list"}, nil},
			{samlNameIDResource, []string{targetOrganization, memberID, applicationID}, base + "/members/" + memberID + "/samlNameIds/" + applicationID, []string{"get", "create"}, []string{"get", "create"}, nil},
			{samlServiceProvidersResource, []string{targetOrganization}, base + "/samlServiceProviders", []string{"create", "list"}, []string{"create", "list"}, nil},
			{samlServiceProviderResource, []string{targetOrganization, applicationID}, base + "/samlServiceProviders/" + applicationID, []string{"get", "update", "status.update", "delete", "enablement.update", "signInPolicy.update"}, []string{"get", "update", "status.update", "delete", "enablement.update", "signInPolicy.update"}, nil},
			{providerTypeResource, []string{targetOrganization, "dingtalk"}, base + "/providers/dingtalk", []string{"create"}, []string{"create"}, nil},
			{providerTypeResource, []string{targetOrganization, "feishu"}, base + "/providers/feishu", []string{"create"}, []string{"create"}, nil},
			{providerResource, []string{targetOrganization, "dingtalk", providerID}, base + "/providers/dingtalk/" + providerID, []string{"update", "status.update", "credential.check", "delete"}, []string{"update", "status.update", "credential.check", "delete"}, nil},
			{providerResource, []string{targetOrganization, "feishu", providerID}, base + "/providers/feishu/" + providerID, []string{"update", "status.update", "credential.check", "delete"}, []string{"update", "status.update", "credential.check", "delete"}, nil},
			{organizationEventsResource, []string{targetOrganization}, base + "/managementEvents", []string{"list"}, []string{"list"}, nil},
			{memberDirectoryResource, nil, "memberDirectory", []string{"list"}, nil, nil},
			{managementEventsResource, nil, "managementEvents", []string{"list"}, nil, nil},
			{authenticationEventsResource, nil, "authenticationEvents", []string{"list"}, nil, nil},
			{authenticationEventResource, []string{"event-example"}, "authenticationEvents/event-example", []string{"get"}, nil, nil},
			{organizationAuthenticationEventsResource, []string{targetOrganization}, base + "/authenticationEvents", []string{"list"}, []string{"list"}, nil},
			{organizationAuthenticationEventResource, []string{targetOrganization, "event-example"}, base + "/authenticationEvents/event-example", []string{"get"}, []string{"get"}, nil},
		}
		covered := map[managementResource]bool{}
		for _, test := range cases {
			covered[test.resource] = true
			registered := slices.Clone(managementOperations[test.resource])
			expected := slices.Clone(test.supported)
			slices.Sort(registered)
			slices.Sort(expected)
			if !slices.Equal(registered, expected) {
				t.Errorf("%s: registered actions %v, want %v", test.resource, registered, expected)
			}
			for _, action := range []string{"create", "list", "get", "update", "delete", "restore", "purge", "review", "status.update", "credential.rotate", "enablement.update", "signInPolicy.update", "read", "unknown", "*", "?"} {
				required := authorization.Requirement{Target: test.target, Action: action}
				supported := slices.Contains(test.supported, action)
				built := test.resource.require(action, test.ids...)
				if supported && built != required {
					t.Fatalf("constructed %s: got %+v, want %+v", test.resource, built, required)
				}
				if !supported && registeredManagementOperation(built) {
					t.Fatalf("constructed unsupported operation: %+v", built)
				}
				for _, role := range []struct {
					name        string
					permissions []authorization.Permission
					allow       bool
				}{
					{"platform", managementPermissions(ManagementActor{Platform: true}), supported},
					{"organization", managementPermissions(ManagementActor{OrganizationID: organizationID}), targetOrganization == organizationID && slices.Contains(test.admin, action)},
					{"foreign organization", managementPermissions(ManagementActor{OrganizationID: foreignOrganizationID}), false},
					{"selected self", accountPermissions(targetOrganization, memberID), slices.Contains(test.self, action)},
					{"other self", accountPermissions(targetOrganization, otherMemberID), false},
					{"foreign self", accountPermissions(foreignOrganizationID, memberID), false},
					{"ordinary management", nil, false},
				} {
					var want error
					if !supported {
						want = ErrInvalid
					} else if !role.allow {
						want = ErrForbidden
					}
					if err := checkManagementPermissions(role.permissions, required); !errors.Is(err, want) {
						t.Errorf("%s: %s %s: got %v, want %v", role.name, action, test.target, err, want)
					}
				}
			}
		}
		for resource := range managementOperations {
			if !covered[resource] {
				t.Errorf("resource missing from authority matrix: %s", resource)
			}
		}
		// Every built-in grant must cover a registered operation. This catches
		// stale or misspelled paths/actions even when they fail closed.
		for _, permissions := range [][]authorization.Permission{
			managementPermissions(ManagementActor{Platform: true}),
			managementPermissions(ManagementActor{OrganizationID: organizationID}),
			accountPermissions(organizationID, memberID),
		} {
			if targetOrganization != organizationID {
				continue
			}
			for _, grant := range permissions {
				for _, action := range grant.Actions {
					matched := false
					for _, test := range cases {
						for _, operation := range test.supported {
							matched = matched || checkManagementPermissions([]authorization.Permission{permission(grant.Scope.Pattern, action)}, authorization.Requirement{Target: test.target, Action: operation}) == nil
						}
					}
					if !matched {
						t.Errorf("unused built-in grant: %s %s", grant.Scope.Pattern, action)
					}
				}
			}
		}
	}
}

func TestManagementTargetsRejectMalformedArguments(t *testing.T) {
	org, _ := NewID(OrganizationKind)
	member, _ := NewID(MemberKind)
	factor, _ := NewID(FactorKind)
	platform := managementPermissions(ManagementActor{Platform: true})
	for _, requirement := range []authorization.Requirement{
		organizationResource.require("get"),
		organizationResource.require("get", org, member),
		organizationResource.require("get", org+"/members/"+member),
		organizationResource.require("get", ""),
		organizationResource.require("get", "mbr_"+member),
		memberResource.require("get", org, "?"),
		memberResource.require("get", org, "*"),
		memberResource.require("get", org, "**"),
		bindingResource.require("delete", org, member, "af_"+factor),
		memberRoleAssignmentResource.require("delete", org, "00000000-0000-7000-8000-000000000001"),
		applicationRoleAssignmentResource.require("delete", org, "mbr_"+member),
		{Target: "organizations/" + org + "/roleAssignments/" + member, Action: "delete"},
		providerTypeResource.require("create", org, "unknown"),
		providerResource.require("update", org, "feishu", "old-source"),
		organizationOIDCClientResource.require("update", org, "old-client"),
		samlServiceProviderResource.require("update", org, "old-sp"),
		providerResource.require("update", org, "feishu", "example/nested"),
		providerResource.require("update", org, "feishu", "exam?le"),
		providerResource.require("update", org, "feishu", "example provider"),
		managementResource("unknown").require("get"),
		{Target: "organizations/" + org + "/members/?", Action: "get"},
		{Target: "organizations/" + org + "/providers/feishu/*", Action: "update"},
	} {
		if err := checkManagementPermissions(platform, requirement); !errors.Is(err, ErrInvalid) {
			t.Errorf("malformed target accepted: %+v: %v", requirement, err)
		}
	}
	if got := providerResource.pattern(org, "?", "?"); got != "organizations/"+org+"/providers/?/?" {
		t.Fatal("policy selectors lost single-segment wildcards", got)
	}
	if err := checkManagementPermissions([]authorization.Permission{permission(memberResource.pattern("", "?"), "get")}, memberResource.require("get", org, member)); !errors.Is(err, ErrInvalid) {
		t.Fatal("invalid policy arguments granted authority", err)
	}
}

func TestRoleAssignmentScopesDistinguishPrincipalKinds(t *testing.T) {
	org, _ := NewID(OrganizationKind)
	id, err := newResourceUUID()
	if err != nil {
		t.Fatal(err)
	}
	targets := []authorization.Requirement{
		memberRoleAssignmentResource.require(actionDelete, org, id.Encode(MemberKind)),
		applicationRoleAssignmentResource.require(actionDelete, org, id.Encode(ApplicationIdentityKind)),
	}
	for i, resource := range []managementResource{memberRoleAssignmentResource, applicationRoleAssignmentResource} {
		allowed := []authorization.Permission{permission(resource.pattern(org, "?"), actionDelete)}
		if err := checkManagementPermissions(allowed, targets[i]); err != nil {
			t.Fatal(resource, err)
		}
		if err := checkManagementPermissions(allowed, targets[1-i]); !errors.Is(err, ErrForbidden) {
			t.Fatal("role scope crossed principal kinds", resource, err)
		}
	}
}
