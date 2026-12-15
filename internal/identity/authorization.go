package identity

import (
	"context"
	"errors"

	"github.com/zhizhun-tech/memberid/internal/authorization"
)

func permission(scope string, actions ...string) authorization.Permission {
	return authorization.Permission{Scope: authorization.Scope{Pattern: scope}, Actions: actions}
}

// managementPermissions defines built-in role authority. Assignments are read
// from storage for each operation; these descriptions are not session claims.
func managementPermissions(actor ManagementActor) []authorization.Permission {
	if actor.Platform {
		return []authorization.Permission{permission("*", "*")}
	}
	organizationID := actor.OrganizationID
	return []authorization.Permission{
		permission(organizationResource.pattern(organizationID), actionGet, actionUpdate),
		permission(organizationSlugResource.pattern(organizationID), actionCreate),
		permission(groupsResource.pattern(organizationID), actionList, actionCreate),
		permission(groupResource.pattern(organizationID, "?"), actionGet, actionUpdate, actionDelete),
		permission(groupMemberResource.pattern(organizationID, "?", "?"), actionCreate, actionDelete),
		permission(membersResource.pattern(organizationID), actionList, actionCreate),
		permission(memberResource.pattern(organizationID, "?"), actionGet, actionUpdate, actionStatusUpdate),
		permission(memberLoginNameResource.pattern(organizationID, "?"), actionCreate, actionUpdate),
		permission(memberEmailResource.pattern(organizationID, "?"), actionGet, actionUpdate),
		permission(memberGrantsResource.pattern(organizationID, "?"), actionList),
		permission(bindingsResource.pattern(organizationID, "?"), actionList),
		permission(roleAssignmentsResource.pattern(organizationID), actionList, actionCreate),
		permission(memberRoleAssignmentResource.pattern(organizationID, "?"), actionDelete),
		permission(applicationRoleAssignmentResource.pattern(organizationID, "?"), actionDelete),
		permission(organizationEventsResource.pattern(organizationID), actionList),
		permission(organizationAuthenticationEventResource.pattern(organizationID, "*"), "read"),
		permission(providersResource.pattern(organizationID), actionList),
		permission(providerTypeResource.pattern(organizationID, "?"), actionCreate),
		permission(providerResource.pattern(organizationID, "?", "?"), actionUpdate, actionStatusUpdate, "credential.check", actionDelete),
		permission(apiAccessResource.pattern(organizationID, "?", "?"), actionGet, actionUpdate),
		permission(apiDelegations.pattern(organizationID), actionCreate, actionGet, actionUpdate),
		permission(apiVerifiers.pattern(organizationID, "?"), actionList, actionUpdate),
		permission(apiResourceCollection.pattern(organizationID), actionCreate, actionList),
		permission(apiResource.pattern(organizationID, "?"), actionGet, actionUpdate, actionStatusUpdate),
		permission(organizationOIDCClientsResource.pattern(organizationID), actionList, actionCreate, actionSignInPolicyUpdate),
		permission(organizationOIDCClientResource.pattern(organizationID, "?"), actionUpdate, actionStatusUpdate, "credential.rotate", "enablement.update", actionSignInPolicyUpdate),
		permission(samlNameIDResource.pattern(organizationID, "?", "?"), actionGet, actionCreate),
		permission(samlServiceProvidersResource.pattern(organizationID), actionList, actionCreate),
		permission(samlServiceProviderResource.pattern(organizationID, "?"), actionGet, actionUpdate, actionStatusUpdate, actionDelete, "enablement.update", actionSignInPolicyUpdate),
	}
}

func authorizeAll(ctx context.Context, db queryer, principal Principal, requirements ...authorization.Requirement) error {
	if principal.installation() {
		return checkManagementPermissions([]authorization.Permission{permission("*", "*")}, requirements...)
	}
	if principal.kind == accountPrincipal {
		organizationID, err := accountOrganization(ctx, db, principal)
		if err != nil {
			return err
		}
		return checkManagementPermissions(accountPermissions(organizationID, principal.memberID.String()), requirements...)
	}
	if !principal.management() {
		return ErrForbidden
	}
	actor, err := principal.currentManagementActor(ctx, db)
	if err != nil {
		return err
	}
	return checkManagementPermissions(managementPermissions(actor), requirements...)
}

func checkManagementPermissions(permissions []authorization.Permission, requirements ...authorization.Requirement) error {
	if len(requirements) == 0 {
		return ErrInvalid
	}
	for _, requirement := range requirements {
		if !registeredManagementOperation(requirement) {
			return ErrInvalid
		}
	}
	if err := authorization.Check(permissions, requirements...); errors.Is(err, authorization.ErrDenied) {
		return ErrForbidden
	} else if err != nil {
		return ErrInvalid
	}
	return nil
}

func memberUpdateRequirements(organizationID, memberID string, change MemberChange) ([]authorization.Requirement, error) {
	if !ValidID(organizationID, OrganizationKind) || !ValidID(memberID, MemberKind) || !validMemberChange(change) {
		return nil, ErrInvalid
	}
	var requirements []authorization.Requirement
	if change.DisplayName != nil {
		requirements = append(requirements, memberResource.require(actionUpdate, organizationID, memberID))
	}
	if change.ManualBlocked != nil {
		requirements = append(requirements, memberResource.require(actionStatusUpdate, organizationID, memberID))
	}
	return requirements, nil
}

func managementWriteRequirements(action, organizationID, memberID string, change ManagementChange) ([]authorization.Requirement, error) {
	if change.AllowSelfServiceUsername != nil && action != "organization.update" {
		return nil, ErrInvalid
	}
	switch action {
	case "organization.create":
		if organizationID == "" && memberID == "" && change.DisplayName != nil && validText(*change.DisplayName, 128) && change.Status == nil && change.ManualBlocked == nil {
			return []authorization.Requirement{organizationsResource.require(actionCreate)}, nil
		}
	case "organization.update":
		if memberID == "" && change.ManualBlocked == nil {
			return organizationUpdateRequirements(organizationID, change.organizationChange())
		}
	case "member.create":
		if ValidID(organizationID, OrganizationKind) && memberID == "" && change.DisplayName != nil && validText(*change.DisplayName, 128) && change.Status == nil && change.ManualBlocked == nil {
			return []authorization.Requirement{membersResource.require(actionCreate, organizationID)}, nil
		}
	case "member.update":
		if change.Status == nil {
			return memberUpdateRequirements(organizationID, memberID, MemberChange{DisplayName: change.DisplayName, ManualBlocked: change.ManualBlocked})
		}
	}
	return nil, ErrInvalid
}

func organizationUpdateRequirements(organizationID string, change OrganizationChange) ([]authorization.Requirement, error) {
	if !ValidID(organizationID, OrganizationKind) || change.DisplayName == nil && change.Status == nil && change.AllowSelfServiceUsername == nil {
		return nil, ErrInvalid
	}
	var requirements []authorization.Requirement
	if change.DisplayName != nil || change.AllowSelfServiceUsername != nil {
		requirements = append(requirements, organizationResource.require(actionUpdate, organizationID))
	}
	if change.Status != nil {
		requirements = append(requirements, organizationResource.require(actionStatusUpdate, organizationID))
	}
	return requirements, nil
}

func providerWriteRequirements(organizationID, kind, providerID string, statusSubmitted bool) []authorization.Requirement {
	if providerID == "" {
		return []authorization.Requirement{providerTypeResource.require(actionCreate, organizationID, kind)}
	}
	requirements := []authorization.Requirement{providerResource.require(actionUpdate, organizationID, kind, providerID)}
	if statusSubmitted {
		requirements = append(requirements, providerResource.require(actionStatusUpdate, organizationID, kind, providerID))
	}
	return requirements
}
