# MemberID management roles

The **MemberID management service** manages organizations, Members, identity providers, and application registrations. **MemberID management roles** determine which of these operations a Member can perform. The [administration console](console.md) is the user interface. Its same-origin `/api` checks the signed-in Member's authority. Direct clients use the same operations with a [management access token](management-api.md#signed-in-member-access). The versioned `/v1` integration routes accept the same management tokens and check the same current authority.

Applications and services registered with MemberID cannot learn from sign-in whether a Member is a platform administrator or an organization administrator. MemberID omits management roles from [OIDC ID Tokens, access tokens, and UserInfo](oidc.md) and from [SAML assertions](saml.md). Each application defines and enforces its own roles and permissions.

## Members and administrator assignments

A Member is an organization-owned user identity. Every Member belongs to exactly one organization, including Members of the system organization. The same natural person may have independent Members in different organizations; there is no global User account.

An organization-specific application identity can also receive either built-in management role through an explicit assignment by a Member administrator. Each organization has a distinct application identity and independent grant. See [unattended application access](management-api.md#unattended-application-access).

Member administrator authority is an explicit assignment to a particular Member. Creating a Member, joining an organization, or sharing a phone number or other authentication factor with an administrator does not grant administrator authority. Removing an assignment preserves the Member's identity and historical attribution.

An ordinary Member has no management role. Ordinary Members in either kind of organization can use supported account self-service features subject to their own authentication requirements.

## Role definitions

| Management role | Eligible organization | Responsibility |
| --- | --- | --- |
| Platform administrator | System organization only | Administers MemberID across the installation, including the system organization, all ordinary organizations, and their Members. |
| Organization administrator | Ordinary organizations only | Administers MemberID identity management for the Member's own organization and its Members. |

The [scope levels](management-permissions.md#ownership-and-scope-levels) define which resources each role can manage. The [role matrix](management-operation-catalog.md#management-role-permissions) lists the operations available to each. A role description does not make an unimplemented operation available or exempt an administrator from identity and lifecycle constraints.

## System organization

### Ordinary members are allowed

The system organization can contain Members without administrator assignments. This supports provisioning and revocation without conflating identity with privilege:

1. An operator explicitly creates a system Member.
2. The Member establishes an eligible authentication binding through the documented verification and binding process.
3. An explicit administrator assignment makes that Member a platform administrator.
4. Removing the assignment leaves the Member in the system organization without administrative authority.

System organization membership alone never grants management access. An ordinary system Member cannot access the administration console as an administrator.

Allowing ordinary system Members does not open system organization registration or automatic admission. The system organization remains reserved for explicitly provisioned platform-management identities; it is not a default organization for customers, unaffiliated people, or the operator's entire workforce. Existing [system admission and bootstrap requirements](administration.md#bootstrap-and-recovery) continue to apply.

### No organization administrator role

The system organization has no organization administrator role. Platform administrators manage it directly and have every organization administrator permission in every ordinary organization.

Its Member identities and authentication configuration underpin platform administration. A separate role that could manage all of those resources would also control important parts of platform administrator access. A more limited system-organization administration role would require its own responsibilities and restrictions, which are not part of this model.

## Eligibility and identity lifecycle

An administrator assignment does not establish authentication or make an otherwise ineligible Member eligible. Exercising management authority still requires valid authentication and the applicable current organization, Member, factor, binding, and session checks.

An administrator cannot revoke their own assignment directly. An authorized administrator can remove another Member's assignment, including the last one in an ordinary organization, after [reviewing the impact](administration.md#availability-and-audit) when required. External departure and confirmed provider revocation remain authoritative even when they leave no available administrator. Retaining a Member record or an assignment does not preserve usable management access after its eligibility is lost.

## Current implementation and further design

The current implementation stores administrator assignments separately from Members. An assigned administrator in the system organization is a platform administrator; an assigned administrator in an ordinary organization administers that organization. Members without an assignment have no management authority. There is no generic role-definition or role-assignment API.

The [console access matrix](console.md#first-version-access-model) describes current behavior. The [operation catalog](management-operation-catalog.md) supplies the complete scope/action mapping and enforcement boundaries for management roles, trusted CLI operations, and the installation-wide API credential.

The [scope, CRUD, and wildcard rules](management-permissions.md) and
[operation catalog](management-operation-catalog.md) are documented separately.
Shared service authorization is implemented for the catalogued Member operations.
Generic assignment persistence and public API representation remain separate design work. New capabilities
require explicit catalog entries rather than implied access from a role name.

Built-in role permissions are evaluated in the service; see the [current enforcement status](management-operation-catalog.md#current-enforcement). There is no generic role API, custom-role mechanism, new credential type, or application-authorization service. Application identities use the standard Client Credentials grant and store their assignments separately from Member assignments.
