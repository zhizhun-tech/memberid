# MemberID Admin Portal information architecture

This design defines where administrators manage each object and how they
move between scopes. The [Admin Portal guide](admin-portal.md) describes the
current implementation. Chinese labels identify the intended functions.
The hierarchy leaves page boundaries, navigation controls and layout open.

## Management spaces and personal account

| Area | Who uses it | Scope |
| --- | --- | --- |
| Platform management (平台管理) | Platform administrators | The installation, including all organizations |
| Organization management (组织管理空间) | Organization administrators in their own organization and platform administrators in a selected organization | One named organization |
| Personal account (个人账户) | The signed-in administrator in either space | Their own Member identity and session |

A platform administrator can inspect an organization from the platform or
enter its management space. Keep the signed-in identity, management role
and target organization distinguishable. Entering an organization preserves
the administrator's identity and role. Provide a way back to the platform.
An organization administrator works directly in their own organization.

Keep identity details (身份信息), sign-in methods (登录方式), session details
(登录会话), identity switching (切换身份) and sign-out (退出登录) together
under the personal account. [Switching identity](admin-portal.md#personal-identity)
changes the acting Member and session. Selecting an organization changes
only the management scope.

## Platform management

| Area | Responsibilities |
| --- | --- |
| 组织管理 | List ordinary organizations and the system organization together. Create organizations, inspect details and administrator availability, manage administrators, enable or disable eligible organizations, and enter an organization's management space. |
| 成员管理 | Search, inspect and manage Members across organizations, including when the administrator does not know the organization in advance. Identify the owning organization for each result and action. |
| 应用管理 | Find application registrations across organizations, identify the owner and manage registration settings and platform controls. Open the consuming organization to manage local use. |
| 审计日志 | Review management events (管理日志) and authentication events (登录日志) across organizations or for a selected organization. |
| 平台设置 | Manage installation-wide settings such as private logout destinations (私网退出地址). The system organization holds the platform administrator assignments for both Members and application identities. |

Cross-organization Member management and management inside one organization
share the same Member details and operations. Each Member belongs to exactly
one organization. Keep separate records for the same person in different
organizations. A platform search result already identifies the target
organization, so opening it should not require a second organization search.

### Organization onboarding

The platform administrator starts at **平台管理 → 组织管理 → 新建组织** to
create an ordinary organization. The first organization administrator uses
**a username and password** by default. The platform administrator hands
over the account directly. This workflow does not use invitations.

1. **Create the organization.** Enter the display name and optionally set
   the organization login name (组织登录名). MemberID assigns the organization
   ID. The platform administrator can stop here or continue with the first
   administrator in the same workflow.
2. **Prepare the first administrator's account.** Create a Member in the
   new organization using the person's name. Set their login username
   (登录用户名) and have MemberID generate the initial
   [password](administration.md#organization-scoped-passwords). The portal
   displays the password once.
3. **Grant the organization administrator role.** Review the target
   organization and Member, then explicitly confirm the assignment.
   Creating the Member and issuing credentials confer no management role.
4. **Hand over access.** The platform administrator securely provides the
   Admin Portal address, organization name, organization login name (or ID
   if unset), username and initial password to the designated administrator.
5. **Sign in.** The organization administrator signs in to the Admin Portal
   and enters their organization's management space. They can later use
   **个人账户 → 登录方式** to [link a phone, DingTalk or Feishu](account-linking.md)
   to the same Member where those methods are available.

If assignment was deferred, the platform administrator can return through
**组织管理**, enter the existing organization and continue with a new or
existing Member. Use the same [assignment review](admin-portal.md#review-a-sensitive-change)
to add or change administrators later.

### The system organization

Identify the [system organization](roles.md#system-organization) explicitly
in the organization list and when managing it. It is one organization within
the platform. Use the same organization structure and workflows, with the
following differences.

| Concern | Ordinary organization | System organization |
| --- | --- | --- |
| Explicit administrator assignment to a Member or eligible application identity | Organization administrator | Platform administrator |
| Organization status and login name | Subject to permissions and lifecycle rules | Always enabled, permanent login name `system` |
| Admission and directory import | Configured identity providers and supported employee imports | Special admission rules, no employee import from an external directory |
| Directory grants to applications | Available for eligible applications | Unavailable |

System organization membership alone grants no administrative authority.
Show the platform-wide effect when reviewing a platform administrator assignment.

## Organization management

| Area | Functions | What the administrator manages |
| --- | --- | --- |
| 身份管理 | 成员 · 成员组 · 应用身份 | Member identities, group membership and applications acting in this organization |
| 身份源管理 | Identity provider connections | External sign-in, provider credentials, directory access checks and associated Members |
| 应用管理 | 使用的应用 · 注册的应用 | How the organization uses applications and which registrations it owns |
| API 资源 | Registered APIs | Resource identifiers, permission scopes and token verification credentials |
| 授权管理 | 目录授权 · API 授权 · API 委托 | Data access and API decisions in which this organization participates |
| 审计日志 | 管理日志 · 登录日志 | Management and authentication events for this organization |
| 组织设置 | 基本信息 · 管理员 · 登录策略 | Organization details, administrator assignments, username policy and organization-wide sign-in defaults |

### Identities and identity providers

- **Members (成员)** cover profile, sign-in methods, employment status,
  group membership, application access diagnostics, existing sign-in grants
  and history. Keep update receipts with the operations they describe.
  Distinguish current sign-in eligibility from previously issued grants.
- **Groups (成员组)** cover group details, roster, application references
  and history. A Member can belong to several groups. A group can influence
  access without acting as an administrator.
- **Application identities (应用身份)** represent software acting on its
  own behalf in one organization. The same eligible OIDC client can have
  distinct identities in different organizations. Manage its administrator
  assignment and external provider access here. Link to the corresponding
  application registration or use where the administrator has access.
- **Identity providers (身份源管理)** describe connections to external
  systems. Keep each connection identifiable, even when several use the
  same provider. Reuse the employee import workflow from the Member
  collection and the relevant connection.

### Applications and API resources

An application has one owner and can serve multiple organizations. An
organization can both own and use the same application. Group OIDC and SAML
by the administrator's task and retain protocol-specific details where needed.

| Starting point | Decisions |
| --- | --- |
| 使用的应用 | Enroll or withdraw, set local sign-in and authentication policy, select eligible Members and groups, and diagnose access. |
| 注册的应用 | Manage the registration, protocol settings, credentials or certificates, and which organizations may enroll. |
| API 资源 | Define an API, its scopes and verifier credentials independently of any one application. Multiple applications can use an API, and one application can use several APIs. |

For example, the owner can disable a registration for all organizations.
A consumer can block its own Members from signing in while retaining an
independent directory grant. Keep these decisions distinct even when the
same organization owns and uses the application.

### Authorization

An organization can have authorization decisions to make even when it owns
neither an application nor an API. Give those decisions a common home under
**授权管理**. Preserve the role and visibility of the acting organization.

| Decision | Participants and effect |
| --- | --- |
| [目录授权](directory-access-design.md) | The organization disclosing data decides which directory reads an eligible application can perform. Only the owner can grant access to its application's enrollment list. Member sign-in, administrator rights and external provider access remain separate decisions. |
| [API 授权](management-api.md#api-access-decisions) | The API owner offers scopes to a client. The application owner selects from that offer. The consuming organization approves a subset and specifies eligible Members or groups for each scope. One organization can act in several roles. |
| [API 委托](management-api.md#api-delegations) | The consumer proposes a mapping from an approved source API permission to target API permissions. The application owner, both API owners and consumer must approve. With Member consent, the source API can call the target on the Member's behalf. The application gains no direct target access from the delegation. |

For example, an organization may let its finance team sign in to a reporting
application and approve report exports. If the reporting API needs to read a
separate details API on the Member's behalf, review that route under API 委托.
If the application also needs to look up author names in MemberID, review
that access separately under 目录授权.

## Shared paths to the same operation

Use the [Admin Portal UI principles](../AGENTS.md#admin-portal-ui-design)
across both spaces. Carry the selected organization, object and applicable
role into the shared workflow. Preserve the same permission checks, impact
review and confirmation from every entry point.

| Task | Entry points | Shared behavior |
| --- | --- | --- |
| Manage a Member | 平台管理 → 成员管理 or 身份管理 → 成员 | Open the same Member in the owning organization. Offer actions according to the acting administrator's permissions. |
| Assign an administrator | Organization details, 组织设置 → 管理员 or Member details | Review the same Member assignment and its scope. Application assignments use the corresponding application identity. |
| Diagnose a failed sign-in | Member access or 使用的应用 | Inspect the same Member and application in the consuming organization. |
| Review directory access | 授权管理 → 目录授权 or an eligible owned or enrolled application | Review the same organization and client grant, including configured and effective rights. |
| Review API access | 授权管理 → API 授权, 注册的应用, 使用的应用 or API 资源 | Resolve the same application and resource, then review only the decisions available to the acting organization. |
| Inspect history | 审计日志 or an object's history | Apply the appropriate organization and object filters to the same events. |

## Portal implementation and remaining differences

- The [portal](admin-portal.md) opens **组织管理** on the platform and
  **身份管理 → 成员** in an organization. **平台设置** provides shortcuts to
  the system organization's Member and application administrator assignments.
- The portal links organization creation, Member setup, password issuance
  and role assignment through organization settings and the Member drawer.
  Each step is a separate operation. The existing
  [phone-based enrollment](management-api.md#atomic-organization-enrollment)
  creates an organization and its first Member with a verified phone binding.
  Administrator assignment still requires explicit confirmation.
- The platform currently lists OIDC registrations. SAML registration lists
  are organization-scoped. A combined platform inventory needs additional
  query support.
- The [portal contract](../internal/contracts/bff.json) supports listing
  directory grants within an organization. It looks up an application
  identity by client ID, API access by client and resource IDs, and a
  delegation by delegation ID. Browsing all such records would require
  additional queries limited to authorized participants.
