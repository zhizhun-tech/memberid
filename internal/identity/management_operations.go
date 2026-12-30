package identity

import (
	"slices"
	"strings"

	"github.com/zhizhun-tech/memberid/internal/authorization"
)

const (
	actionCreate       = "create"
	actionList         = "list"
	actionGet          = "get"
	actionUpdate       = "update"
	actionDelete       = "delete"
	actionStatusUpdate = "status.update"
)

// These templates are internal resource definitions, not runtime scope syntax.
// Callers supply IDs in placeholder order; policy selectors use pattern instead
// of require so a wildcard can never become a concrete operation target.
type managementResource string

const (
	factorResource                           managementResource = "authenticationFactors/{factorId}"
	organizationsResource                    managementResource = "organizations"
	organizationResource                     managementResource = organizationsResource + "/{organizationId}"
	organizationSlugResource                 managementResource = organizationResource + "/loginSlug"
	organizationDomains                      managementResource = organizationResource + "/domains"
	organizationDomain                       managementResource = organizationDomains + "/{id}"
	groupsResource                           managementResource = organizationResource + "/groups"
	serviceAccountsResource                  managementResource = organizationResource + "/serviceAccounts"
	serviceAccountResource                   managementResource = serviceAccountsResource + "/{serviceAccountId}"
	serviceEnrollmentResource                managementResource = organizationResource + "/serviceEnrollments/{id}"
	serviceGrantResource                     managementResource = organizationResource + "/serviceGrants/{id}/{resourceId}"
	serviceAccessResource                    managementResource = organizationResource + "/serviceAccess/{clientId}"
	groupResource                            managementResource = groupsResource + "/{groupId}"
	groupMemberResource                      managementResource = groupResource + "/members/{memberId}"
	membersResource                          managementResource = organizationResource + "/members"
	memberResource                           managementResource = membersResource + "/{memberId}"
	memberLoginNameResource                  managementResource = memberResource + "/loginName"
	memberPasswordResource                   managementResource = memberResource + "/password"
	memberLifecycleResource                  managementResource = memberResource + "/lifecycle"
	memberEmailResource                      managementResource = memberResource + "/email"
	memberWorkProfileResource                managementResource = memberResource + "/work-profile"
	memberFieldsCollection                   managementResource = organizationResource + "/member-fields"
	memberFieldResource                      managementResource = memberFieldsCollection + "/{id}"
	memberValuesResource                     managementResource = memberResource + "/custom-fields"
	memberConsentResource                    managementResource = memberResource + "/consents"
	memberSignInsResource                    managementResource = memberResource + "/signIns"
	memberGrantsResource                     managementResource = memberResource + "/grants"
	directoryBindingsResource                managementResource = memberResource + "/directory-bindings"
	directoryBindingResource                 managementResource = directoryBindingsResource + "/{bindingId}"
	bindingsResource                         managementResource = memberResource + "/bindings"
	bindingResource                          managementResource = bindingsResource + "/{bindingId}"
	roleAssignmentsResource                  managementResource = organizationResource + "/roleAssignments"
	memberRoleAssignmentResource             managementResource = roleAssignmentsResource + "/members/{memberId}"
	applicationRoleAssignmentResource        managementResource = roleAssignmentsResource + "/applicationIdentities/{applicationIdentityId}"
	providersResource                        managementResource = organizationResource + "/providers"
	providerTypeResource                     managementResource = providersResource + "/{providerType}"
	providerResource                         managementResource = providerTypeResource + "/{providerId}"
	samlServiceProvidersResource             managementResource = organizationResource + "/samlServiceProviders"
	samlNameIDResource                       managementResource = memberResource + "/samlNameIds/{serviceProviderId}"
	samlServiceProviderResource              managementResource = samlServiceProvidersResource + "/{serviceProviderId}"
	organizationEventsResource               managementResource = organizationResource + "/managementEvents"
	memberDirectoryResource                  managementResource = "memberDirectory"
	managementEventsResource                 managementResource = "managementEvents"
	authenticationEventsResource             managementResource = "authenticationEvents"
	authenticationEventResource              managementResource = authenticationEventsResource + "/{eventId}"
	organizationAuthenticationEventsResource managementResource = organizationResource + "/authenticationEvents"
	organizationAuthenticationEventResource  managementResource = organizationAuthenticationEventsResource + "/{eventId}"
	apiAccessResource                        managementResource = organizationResource + "/apiAccess/{clientId}/{resourceId}"
	apiDelegations                           managementResource = organizationResource + "/apiDelegations"
	apiVerifiers                             managementResource = apiResource + "/verifiers"
	apiResourceCollection                    managementResource = organizationResource + "/apiResources"
	apiResource                              managementResource = apiResourceCollection + "/{resourceId}"
	organizationOIDCClientsResource          managementResource = organizationResource + "/oidcApplications"
	organizationOIDCClientResource           managementResource = organizationOIDCClientsResource + "/{clientId}"
	logoutDestinations                       managementResource = "privateLogoutDestinations"
	oidcClientsResource                      managementResource = "oidcApplications"
	oidcClientResource                       managementResource = oidcClientsResource + "/{clientId}"
)

// Registered operations constrain even a platform-wide wildcard. Adding a
// permission does not introduce an endpoint or bypass its entry contract.
// Existing assignments use the Member ID as their logical deletion key.
var managementOperations = map[managementResource][]string{
	factorResource:                           {actionGet},
	organizationsResource:                    {actionCreate, actionList},
	organizationResource:                     {actionGet, actionUpdate, actionStatusUpdate},
	organizationSlugResource:                 {actionCreate, actionUpdate},
	organizationDomains:                      {actionList, actionCreate},
	organizationDomain:                       {actionUpdate, actionDelete, "review"},
	groupsResource:                           {actionList, actionCreate},
	serviceAccountsResource:                  {actionList, actionCreate},
	serviceAccountResource:                   {actionGet, actionUpdate, actionStatusUpdate, "credential.rotate"},
	serviceEnrollmentResource:                {actionGet, actionUpdate},
	serviceGrantResource:                     {actionGet, actionUpdate},
	serviceAccessResource:                    {actionGet, actionUpdate},
	groupResource:                            {actionGet, actionUpdate, actionDelete},
	groupMemberResource:                      {actionCreate, actionDelete},
	membersResource:                          {actionCreate, actionList},
	memberResource:                           {actionGet, actionUpdate, actionStatusUpdate},
	memberLoginNameResource:                  {actionCreate, actionUpdate},
	memberPasswordResource:                   {actionCreate, actionUpdate},
	memberLifecycleResource:                  {actionGet, actionUpdate},
	memberEmailResource:                      {actionGet, actionUpdate},
	memberWorkProfileResource:                {actionGet, actionUpdate},
	memberFieldsCollection:                   {actionList, actionCreate},
	memberFieldResource:                      {actionUpdate, actionDelete},
	memberValuesResource:                     {actionGet, actionUpdate},
	memberGrantsResource:                     {actionList},
	memberConsentResource:                    {actionList, actionUpdate, actionDelete},
	memberSignInsResource:                    {actionDelete},
	directoryBindingsResource:                {actionCreate},
	directoryBindingResource:                 {actionDelete},
	bindingsResource:                         {actionList, actionCreate},
	bindingResource:                          {actionDelete},
	roleAssignmentsResource:                  {actionCreate, actionList},
	memberRoleAssignmentResource:             {actionDelete},
	applicationRoleAssignmentResource:        {actionDelete},
	providersResource:                        {actionList},
	providerTypeResource:                     {actionCreate},
	providerResource:                         {actionUpdate, actionStatusUpdate, "credential.check", actionDelete},
	samlServiceProvidersResource:             {actionCreate, actionList},
	samlNameIDResource:                       {actionGet, actionCreate},
	samlServiceProviderResource:              {actionGet, actionUpdate, actionStatusUpdate, actionDelete, "enablement.update", actionSignInPolicyUpdate},
	organizationEventsResource:               {actionList},
	memberDirectoryResource:                  {actionList},
	managementEventsResource:                 {actionList},
	authenticationEventsResource:             {actionList},
	authenticationEventResource:              {actionGet},
	organizationAuthenticationEventsResource: {actionList},
	organizationAuthenticationEventResource:  {actionGet},
	apiAccessResource:                        {actionGet, actionUpdate},
	apiDelegations:                           {actionCreate, actionGet, actionUpdate},
	apiVerifiers:                             {actionList, actionUpdate},
	apiResourceCollection:                    {actionCreate, actionList},
	apiResource:                              {actionGet, actionUpdate, actionStatusUpdate, actionDelete, "restore", "purge"},
	organizationOIDCClientsResource:          {actionList, actionCreate, actionSignInPolicyUpdate},
	organizationOIDCClientResource:           {actionUpdate, actionStatusUpdate, actionDelete, "credential.rotate", "enablement.update", actionSignInPolicyUpdate},
	logoutDestinations:                       {actionList, actionCreate, actionUpdate, actionDelete},
	oidcClientsResource:                      {actionCreate, actionList},
	oidcClientResource:                       {actionUpdate, actionStatusUpdate, actionDelete, "credential.rotate"},
}

func (resource managementResource) require(action string, ids ...string) authorization.Requirement {
	if !slices.Contains(managementOperations[resource], action) {
		return authorization.Requirement{}
	}
	return authorization.Requirement{Target: resource.path(false, ids), Action: action}
}

func (resource managementResource) pattern(ids ...string) string {
	return resource.path(true, ids)
}

// Invalid arguments produce an invalid empty path, never a broader target.
func (resource managementResource) path(pattern bool, ids []string) string {
	if _, ok := managementOperations[resource]; !ok {
		return ""
	}
	parts := strings.Split(string(resource), "/")
	next := 0
	for index, part := range parts {
		if !strings.HasPrefix(part, "{") {
			continue
		}
		if next == len(ids) {
			return ""
		}
		value := ids[next]
		if !(pattern && (value == "?" || value == "*")) && !validManagementPart(part, value) {
			return ""
		}
		parts[index] = value
		next++
	}
	if next != len(ids) {
		return ""
	}
	return strings.Join(parts, "/")
}

func registeredManagementOperation(requirement authorization.Requirement) bool {
	return operationResource(requirement) != ""
}

func operationResource(requirement authorization.Requirement) managementResource {
	parts := strings.Split(requirement.Target, "/")
	for resource, actions := range managementOperations {
		if !slices.Contains(actions, requirement.Action) {
			continue
		}
		template := strings.Split(string(resource), "/")
		if len(parts) != len(template) {
			continue
		}
		matched := true
		for index, part := range template {
			if !validManagementPart(part, parts[index]) {
				matched = false
				break
			}
		}
		if matched {
			return resource
		}
	}
	return ""
}

func validManagementPart(template, value string) bool {
	if strings.ContainsAny(value, "/?*") {
		return false
	}
	switch template {
	case "{organizationId}":
		return ValidID(value, OrganizationKind)
	case "{applicationIdentityId}":
		return ValidID(value, ApplicationIdentityKind)
	case "{memberId}":
		return ValidID(value, MemberKind)
	case "{groupId}":
		return ParseKey[MemberGroup](value).Valid()
	case "{id}":
		return ParseRuntimeUUID(value).Valid
	case "{serviceAccountId}":
		return ParseKey[ServiceAccount](value).Valid()
	case "{factorId}":
		return ValidID(value, FactorKind)
	case "{bindingId}":
		return ParseKey[Binding](value).Valid()
	case "{eventId}":
		return validEventReference(value)
	case "{providerType}":
		return value == "dingtalk" || value == "feishu"
	case "{providerId}":
		return validProviderID(value)
	case "{serviceProviderId}":
		return validSAMLServiceProviderID(value)
	case "{resourceId}":
		return ValidID(value, APIResourceKind)
	case "{clientId}":
		return validOIDCClientID(value)
	default:
		return template == value
	}
}
