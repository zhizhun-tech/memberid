# Management operation catalog

This catalog maps existing functionality to the [MemberID management roles](roles.md),
[scope/action rules](management-permissions.md), and [authorization
boundaries](authorization-boundaries.md). The mappings are contracts for
the shared evaluator and the explicit operator/workflow boundaries below; existing
administrator assignments, identity eligibility and lifecycle constraints remain
authoritative. The catalog does not itself add endpoints, token claims, or schema.

The catalog covers the Admin Portal, account linking, and the corresponding versioned
management API and operator commands. Protocol login, token issuance/renewal,
provider callbacks for ordinary login, process setup and signing keys keep their separate documented contracts. Installation-wide OIDC registrations use the `oidcApplications` collection, with list/create and per-client update, status update and credential rotation reserved for platform administrators. The organization-scoped Admin Portal collection `/api/v1/organizations/{organizationId}/oidc-applications` uses `list` and `create` on `O/oidcApplications`. Item changes require `update`, `status.update` or `credential.rotate` on the owned client. Reads filter by owner and writes check the stored owner inside the mutation transaction. Ordinary registrations initially admit their owner. An owner may offer an app for enrollment. Organization administrators use `enablement.update` on a scoped item to enroll or withdraw and `signInPolicy.update` on the scoped collection or item to set their external-app default or local app policy. These changes authorize only the selected organization. Setting an evidence policy or bypassing consent requires platform authority. Organization administrators receive only their own organization in the directory options. The operator CLI retains protected Admin Portal registration and credential management.

Only platform administrators manage the installation's `privateLogoutDestinations` collection. List requires `list`. POST, PUT and DELETE require `create`, `update` and `delete` respectively, with recent authentication for Member writes. See [private logout destinations](management-api.md#private-logout-destinations).

The [application configuration check](management-api.md#check-application-configuration) requires a signed-in administrator with list access to OIDC applications, SAML registrations, providers, Members and groups in the acting organization. The OIDC permission page also checks each pair's API access read permission.

The [API access list](management-api.md#find-an-existing-api-relationship) also requires a signed-in administrator with organization application, Member and group list access. Each pair requires the same read permission as an individual review.

[API approvals](management-api.md#api-access-decisions) require a signed-in administrator with `get` (review and Member preview) or `update` (save) on `O/apiAccess/{clientId}/{resourceId}` and `list` on both organization Members and groups. The server derives the allowed roles from the two registrations and the acting organization's sign-in policy. It checks the reviewed enrollment, approvals and selections, writes each decision, records losses of eligibility and audits the changes in one transaction.

[API delegations](management-api.md#api-delegations) use `create`, `get` and `update` on `O/apiDelegations`. A Member administrator proposes for the consumer or acts for a participating organization. The service derives all roles from stored registrations.

[API resource registration](management-api.md#oauth-api-resources) uses `list` and `create` on `O/apiResources` and `get`, `update`, `status.update`, `delete`, `restore` and `purge` on `O/apiResources/{resourceId}`. Organization administrators are limited to their own organization. Both read and write paths match the stored owner. The [verifier collection](management-api.md#resource-verifiers) uses `list` and `update` on `O/apiResources/{resourceId}/verifiers` and requires a Member administrator. The management service serializes changes with evidence registrations and records the resource ID, URI, revision and permissions in the same transaction.

Organization domains use `list` and `create` on `O/domains`, with `update`
and `delete` on `O/domains/{domainId}` for verification and ordinary
removal. Only a platform administrator has `review` on the item for
[domain dispute review](management-api.md#reviewing-a-disputed-domain).

## Signed-in callers

The operation tables apply to both the Admin Portal session and direct clients using the [management listener with a management access token](management-api.md#signed-in-member-access). An Admin Portal read or write checkpoint below is the same resource service check for a direct caller. Login, logout, identity selection, session and account-link navigation use the browser session only. The BFF sends the current Member's token to the management listener for each management operation.

The management service also accepts explicitly authorized [application identities](management-api.md#unattended-application-access) for routine operations. Their organization determines the built-in role. Reading an application assignment requires `list` on the organization’s role assignments. Granting or revoking it additionally requires a Member administrator and the corresponding `create` or `delete` permission. A client registration or Member sign-in alone grants no role.

## DingTalk employee discovery and provisioning

Directory source listing, employee search and provisioning require a current management administrator with Member creation and provider listing permission in the target organization, or a confidential application with an explicit directory provisioning grant there. A directory-only application cannot use other Member management operations. A signed-in Member administrator grants or revokes the capability. The reserved system organization rejects directory provisioning for all callers. See the [integration contract](management-api.md#provision-a-member-from-the-dingtalk-directory).

## Current enforcement

The scope/action parser supports qualified CRUD actions, read expansion and the
documented whole-segment wildcards. The evaluator requires every target/action
pair and rejects unsupported operations even for platform-wide permissions.
Built-in role permissions live in code; assignments remain in `administrators`.

`internal/identity/management_operations.go` defines the supported resource paths,
identifier kinds, and actions. Protected services construct concrete requirements
from those definitions; built-in policies use the same resource definitions for
their selectors. The operation registry validates against that same catalog,
including for platform-wide grants. Invalid arguments cannot produce a broader
target, and wildcard selectors cannot be used as concrete operation arguments.
The templates are internal Go definitions, not a new public scope syntax.

Field mappings and composite response requirements remain explicit at the service
boundary: updating an existing resource's status requires `status.update`, even
when the submitted value is unchanged. A composite management response including
bindings or role assignments requires their read permissions as well.
The authorization matrix tests pin the literal paths and supported actions for
platform, own-organization, foreign-organization, selected-self, and ordinary
management contexts, including targets in the system organization. Adding an
operation requires extending that matrix and this catalog as well as the code.

| Operations | Enforcement status |
| --- | --- |
| O5-O6: organization updates | Shared scope/action checks at the existing transactional authorization point, including explicitly submitted unchanged status fields. Management requests use named authority. Local commands use protected operator access. |
| O4, M4-M6, A2-A3: organization/Member creation, Member changes and administrator assignments | Shared checks for collection create, field-specific update/status.update, and assignment create/delete. Management API and local Operator Member writes and new update receipts use the same operation mappings with the initiating principal. |
| M10: managed email writes | Transactional `update` authority on `M/email`, local field ownership, expected revision and atomic audit. API writes check the same target permission. |
| M7-M9: Member password and username writes | Admin Portal administrator admission with separate transactional permissions for the login username and password. |
| O1-O3, M1-M3, A1, B1 (Admin Portal), E1-E2: management reads | Shared service checks before querying any response contents. Composite Member responses require all listed pairs; navigation and event defaults select only a view permitted by current authority. |
| P1-P4 and I2: provider management | Shared directory and typed create/update/status checks. The authoritative save check follows upstream verification; versioned requests check the named caller’s provider permissions. |
| S1-S3: account views and binding creation | Shared checks with an account principal restricted to the selected Member. Current SSO/source-binding evidence is resolved from storage; commit retains fresh verification, request, client and lifecycle checks. |
| B2–B5 binding writes and lookup | Platform authority for raw factor IDs. Organization administrators can bind verified directory selections and revoke their own organization’s directory bindings. |
| S4, I4-I7: verification, provisioning, eligibility and provider workflows | Explicit existing workflow contracts, not new delegated Member actions. Enrollment requires platform organization creation authority on the management API; provider observations remain authoritative. |
| Management API and local Operator reads, including B1, B4, I1 and I3/I4 receipt reads; accepted receipt replays | The management API authorizes the named principal against its current target before reading or replaying a receipt. Protected local CLI entries use operator authority. |

The pure evaluator has no permission lock or cross-request allow cache. Its
database-backed tests cover completion after revocation of an admitted bounded
update and denial of the next decision. Existing lifecycle locks remain in place.
The protected `identity.ManagementService` reuses raw store queries that also serve
protocol flows and installation-only interfaces; those raw queries do not accept
arbitrary Member authority. Admin Portal handlers do not retain the raw store or a
database connection. The management listener authenticates a dedicated management access token on `/api/v1`.

## Reading the catalog

- `O` abbreviates `organizations/{organizationId}` and `M` abbreviates
  `organizations/{organizationId}/members/{memberId}` **in this document only**.
  Expand them when constructing a target. Braces denote documentation
  placeholders, not runtime variables or pattern syntax.
- **Platform** means an eligible, explicitly assigned system Member;
  **organization admin** means an eligible administrator of that same ordinary
  organization. **Self** means the concrete Member selected through its current
  eligible authentication binding, not every identity of the same natural person.
- **Platform** and **organization admin** also apply to explicitly assigned application identities in the system and ordinary organizations respectively. **Operator** means protected local deployment access.
- Operation tables use `list` and `get` to identify their different targets.
  Permission descriptions allowing both at the same scope prefer `read`.
- An entry can require several target/action pairs. All must be authorized before
  the bounded operation executes. A semantic `delete` can revoke access while
  preserving historical identity or evidence.

### Authorization checkpoints

| Checkpoint | Current behavior and intended boundary |
| --- | --- |
| Admin Portal read | Resolve the current Admin Portal session, grant and eligible administrator; constrain the requested organization or global view before querying. The shared evaluator checks the listed read targets before response queries, including provider directories. |
| Admin Portal write | Request-entry authentication/CSRF checks precede the service transaction. Its service authorization check is the authoritative operation boundary; writes use `authorizeAll`. Provider configuration reaches this boundary after optional upstream credential verification and before saving. |
| Account view | Resolve the SSO session and explicitly selected eligible Member before rendering the account view. Shared `get` covers only this fixed account representation; an administrator assignment is not required. |
| Account commit | After fresh target-factor verification, validate the current session, request, source binding and Member in the transaction that commits the binding. Shared `create` is checked for the selected Member's binding collection. Opening the page or starting verification does not reserve authority for this later step. |
| Management API / CLI | Check the named principal and target on each management request, including historical receipt reads and replays. Protected local CLI commands enter with operator authority. |

After an operation passes its authoritative check, the [short-operation
completion rule](authorization-boundaries.md#revocation-and-operations-in-progress)
applies. Manual changes recheck [administrator access impact](management-api.md#administrator-access-review) under the management lock. These mappings
do not remove identity checks from an unfinished multi-request verification flow.

## Resource targets

These are authorization paths, not new HTTP URLs or storage tables. Ownership
comes from stored relationships, not caller-supplied path strings.

| Target | Ownership and meaning |
| --- | --- |
| `organizations` | Platform organization collection; creation and platform listing. |
| `O` | One organization; ordinary properties and status share this target. |
| `O/loginSlug` | `PUT /api/v1/organizations/{organizationId}/login-slug` compares `expectedSlug` with the current mapping. An empty expected slug selects `create` for a platform administrator or the target organization’s administrator. It cannot replace an existing mapping. Renaming requires `update`, reserved for platform administrators. The system organization is protected. |
| `O/members`, `M` | Member collection and individual Member. |
| `O/groups`, `O/groups/{groupId}`, `O/groups/{groupId}/members/{memberId}` | Group collection, one group and one membership. Both participants must belong to O. |
| `M/loginName` | One Member’s organization-local login username, including a name awaiting its first password. |
| `M/samlNameIds/{serviceProviderId}` | One enrolled application and one local Member. Signed-in administrators require `get` to inspect and `create` to preallocate. |
| `M/password` | One Member's local password credential. |
| `M/email` | One Member's managed email and provenance; supported actions are `get` and `update`. |
| `M/bindings`, `M/bindings/{bindingId}` | Explicit Member bindings; no authority over the shared factor or its other bindings. |
| `M/directory-bindings`, `M/directory-bindings/{bindingId}` | Verified directory selections and scoped DingTalk or Feishu revocation. |
| `O/roleAssignments` | Administrator assignment collection for listing and granting access. |
| `O/roleAssignments/members/{memberId}` | Revoking a Member assignment in O. |
| `O/roleAssignments/applicationIdentities/{applicationIdentityId}` | Revoking an application identity assignment in O. The service resolves the identity from the organization and client before checking this internal target. |
| `O/providers` | Combined directory of configured provider applications. |
| `O/providers/{providerType}` | Typed destination collection, currently `dingtalk` or `feishu`. |
| `O/providers/{providerType}/{providerId}` | One provider application. Preserve its namespace ID and resolve it with its type and organization. |
| `O/samlServiceProviders`, `O/samlServiceProviders/{serviceProviderId}` | Organization SAML registrations and their trust policy. HTTP paths use `saml-service-providers`. |
| `O/managementEvents` | Organization-owned management history collection, optionally filtered by Member. |
| `memberDirectory` | Platform aggregate Member directory view. Listing this view does not grant individual Member mutations. |
| `managementEvents` | Platform aggregate management history view. It does not make events Member-owned merely because they reference a Member. |
| `authenticationFactors/{factorId}` | Global factor inspected through an operator interface; not a descendant of any one Member. |

The two aggregate views are authorization targets for existing queries, not
additional Member identities or copies of records. An organization administrator
uses its own organization collections; it does not receive either global view.
Provider types group collections within organization ownership and do not add an
identity ownership level.

## Management role permissions

The matrix preserves current Member-facing behavior. Availability through an
operator interface is recorded separately and does not grant that interface to a
Member. All administrative entries require current identity/session eligibility.

| Operation family | Platform administrator | Organization administrator | Member without a management role |
| --- | --- | --- | --- |
| Read organizations | Global collection and any organization | Own organization only | Account-page organization context only |
| Create organization | `create` on `organizations` | No | No |
| Rename organization or configure first username self-service | `update` on any `O` | `update` on own `O` | No |
| Assign or rename an organization login slug | First assignment or rename in any ordinary organization | First assignment in own organization | No |
| Enable/disable organization | `status.update` on ordinary `O` | No | No |
| List/get/create Members | Any organization's collection or Member; global directory | Own organization's collection or Member | Account-page self context only; no management directory |
| Manage groups and memberships | Any organization, including the system organization | Own ordinary organization | No |
| Rename Member | `update` on any `M` | `update` on own organization's `M` | No self-service rename interface |
| Manually block/unblock Member | `status.update` on any `M` | `status.update` on own organization's `M` | No |
| Read bindings and assignment lists | Any organization | Own organization | No administrative list; only the account flow's necessary source context |
| Bind a directory employee or revoke an external binding | Ordinary organizations | Own organization, including self | No administrative operations |
| Assign or rename a Member login name | Any ordinary Member | Own organization, including self | First assignment to self in a fresh account session (`create` only) |
| Set or reset a Member password | `create` / `update` on any `M/password`, including the system organization | No | No |
| Change an existing password with the current password | As self | As self | `update` on own `M/password` through the account form |
| Grant/revoke administrator | `create` / `delete` for assignments in any organization | `create` / `delete` for assignments in own ordinary organization | No |
| List/create/configure providers | Any supported organization: `list`, `create`, `update`, `status.update` on the relevant targets | Same operations within own organization | No |
| Manage Member email | `get` / `update` on any `M/email` | Same operations within own organization | No |
| Manage SAML registrations | Any organization: collection `list`/`create`; item `get`/`update`/`status.update`/`delete` | Same operations within own organization | No |
| Read management events | Global view or any organization's collection | Own organization's collection | No |
| Self-service phone/DingTalk binding | As Self, with the same verification requirements | As Self, with the same verification requirements | `create` on selected Self's binding collection, through the account flow |

The status distinction is in permissions: organization administrators receive
`status.update` for their Members and providers, not for `O` itself. Do not grant
them `status.update` or `*.update` indiscriminately over `O/*`; that would also
cover organization status. Broad scope coverage can instead be paired with
narrow actions, and status authority scoped to the applicable resource kinds.
No additional role-name check is needed after those permission decisions.

System organization membership grants nothing by itself, and there is no system
organization administrator role. Platform authority does not override the rule
that the system organization cannot be disabled. Provider support restrictions also remain:
Feishu configuration and binding in the system organization are not supported.

## SAML registration operations

The Admin Portal collection `/api/v1/organizations/{organizationId}/saml-service-providers` maps to `O/samlServiceProviders`. Listing requires `list`, creation requires `create`, and individual inspection requires `get`. A complete configuration replacement requires both `update` and `status.update` on the item. Permanent retirement uses `delete` authority but preserves the registration and subject reservations; there is no physical-delete endpoint. Organization and entity ID are immutable.

These operations are enforced by `ManagementService` and the registered resource/action catalog. Reads resolve current administrator eligibility before querying the organization's data. Writes acquire the management lock, authorize the caller, lock the current registration, check ownership/revision, and commit the change with its audit record. The management API uses the acting Member or application identity and its current management role. Protected local CLI commands use `installation-operator`. The owner edits the enrollment mode and approval list with the same registration permissions. Consumer administrators use `list` for their own eligible application preview and `enablement.update` for their own enrollment or withdrawal. Neither operation exposes other consumers or their approvals. At issuance the protocol rechecks the login revision and the selected organization's uninterrupted enrollment.

## Organization and Member operations

Management routes below use `/api/v1`. Substitute the expanded `O`
and `M`. Source and test references are indexed by row ID below.

| ID | Existing entry and business operation | Target | Action | Member authority | Conditions and checkpoint |
| --- | --- | --- | --- | --- | --- |
| O1 | `GET /api/v1/organizations`: platform directory | `organizations` | `list` | Platform | Admin Portal read; bounded pagination. |
| O2 | Same route: organization admin navigation | Own `O` | `get` | Organization admin | Admin Portal read; existing code reads one organization and wraps it as a list. This is not a grant to browse the root collection. |
| O3 | `GET /api/v1/O`: organization detail | `O` | `get` | Platform; own organization admin | Admin Portal read; resolve actual organization. |
| O4 | `POST /api/v1/organizations`: create | `organizations` | `create` | Platform | Admin Portal write; reserved system ID cannot be created; initial enabled state is server-generated. |
| O5 | `PATCH /api/v1/O` with `displayName` or `allowSelfServiceUsername` | `O` | `update` | Platform; own organization admin | Admin Portal write; valid name; identity remains stable. |
| O6 | Same PATCH with `status` | `O` | `status.update` | Platform | Admin Portal write; cannot disable system organization. Combining an O5 field with `status` requires O5 and O6. |
| M1 | `GET /api/v1/O/members`: Member directory | `O/members`; `O/roleAssignments` | `list` on both | Platform; own organization admin | Admin Portal read; filter before pagination; current response includes a separate organization-wide `administratorIds` list. |
| M2 | `GET /api/v1/members`: global Member directory | `memberDirectory` | `list` | Platform | Admin Portal read; defined rows include organization name and administrator flag, not arbitrary related objects. |
| M3 | `GET /api/v1/M`: composite Member detail | `M`; `M/bindings`; `O/roleAssignments`; `M/email`; `M/lifecycle` | `get`; `list`; `list`; `get`; `get` | Platform; own organization admin | Admin Portal read; returns the Member, bindings, local username when configured, administrator IDs, and managed email with provenance. Require all pairs before fetching the composite response. |
| L1 | `GET /api/v1/M/lifecycle` | `M/lifecycle` | `get` | Platform or own organization admin | Read authority, provenance, evidence and surviving recovery choices. |
| L2 | `POST /api/v1/M/lifecycle/preview`, `PUT /api/v1/M/lifecycle` | `M/lifecycle` | `update` | Platform or own organization administrator Member | Recent authentication and current review required. Confirm external employment before applying a rehire. |
| M4 | `POST /api/v1/O/members`: create Member | `O/members` | `create` | Platform; own organization admin | Admin Portal write; no administrator assignment or verified binding is created. System Members require platform access. |
| M5 | `PATCH /api/v1/M` with `displayName` | `M` | `update` | Platform; own organization admin | Admin Portal write; organization-bound Member lookup and valid display name. |
| M6 | Same PATCH with `manualBlocked` | `M` | `status.update` | Platform; own organization admin | Admin Portal write; review loss of current access or the last administrator. Clearing manual block does not clear external departure. Combined fields require M5 and M6. |
| M7 | `POST /api/v1/M/password` with `username` | `M/password` | `create` | Platform | Admin Portal write; unique username within the organization and one password credential per Member. |
| M8 | `POST /api/v1/M/password/reset` with an empty JSON object | `M/password` | `update` | Platform | Admin Portal write; retain the username and revoke the Member's grants and password-authenticated SSO sessions. |
| M9 | `PUT /api/v1/M/login-name` with `expectedUsername` and `username` | `M/loginName` | `create` when expected is empty, otherwise `update` | Platform; own organization admin | First assignment works without a password. Rename checks the expected name and releases it immediately. |
| M10 | `PUT /api/v1/M/email`; `GET`/`PUT /api/v1/M/email`; `memberid-operator member email inspect/set` | `M/email` | `get` on read; `update` on write | Admin Portal and API: Platform or own organization admin; CLI: operator | Admin Portal write or installation checkpoint; local field ownership, expected revision and atomic audit. Self-service is denied. |
| M11 | `GET /api/v1/O/directory-sync` | `O/members` and `O/providers` | `list` on both | Platform or own organization admin | Current field outcomes and missing usernames. No raw directory data. |
| M12 | `POST /api/v1/M/directory-sync` | `O/providers` and `M`, plus the [action targets](management-api.md#directory-sync-review) | `list` and `get`, plus `update` on `M`, `M/email` and `M/work-profile` for retry, or `create` on `M/loginName` for first assignment | Platform or own organization admin | Recheck authority after the directory read. |

Both password operations return the username and generated password in a
non-cacheable response after commit. Member detail and operation history do
not return the password. A failed or uncertain request is not retried
automatically.

Writes and composite reads use the shared evaluator. Composite reads require
all listed pairs before fetching contents; they do not return partial responses
by silently dropping a denied component. Listing a defined
representation does not require separate `get` checks on every returned row.
The administrator flag inside a directory row is part of that representation;
the separate full `administratorIds` array is an assignment collection read.

The following management requests use a named management token. For the
smaller Member projections omit the assignment or detail view.

| Management entry | Mapping | Response or action requirements |
| --- | --- | --- |
| `GET /api/v1/organizations` | O1 | Platform lists all organizations. An organization administrator reads their own organization. |
| `GET /api/v1/O` | O3 | `get` on `O`. |
| `POST /api/v1/organizations` | O4 | `create` on `organizations`. |
| `PATCH /api/v1/O` | O5/O6 | `update`, `status.update`, or both, according to submitted fields. |
| `GET /api/v1/O/members` | M1 without assignment bundle | `list` on `O/members`; no assignment-list requirement. |
| `GET /api/v1/M` | M3 without binding/assignment/email bundles | `get` on `M`; no binding-list, assignment-list or email-get requirement. |
| `POST /api/v1/O/members` | M4 | `create` on `O/members`. |
| `PATCH /api/v1/M` | M5/M6 | `update`, `status.update`, or both, according to submitted fields. |

`memberid-operator organization create`, `member create`, and `member block|unblock`
expose O4, M4, and M6 to Operator through the operator checkpoint. These
interfaces do not acquire Admin Portal authentication or delegated Member permissions.

## Member group operations

The [group contract](management-api.md#member-groups) applies to both management interfaces. Every row requires a platform administrator or the target organization’s administrator. Membership provides no self-service permission. Writes recheck authority and record changes in the same transaction.

| ID | Request under `/api/v1/O` | Required permissions | Checkpoint |
| --- | --- | --- | --- |
| G1 | GET or POST `groups` | `list` or `create` on `O/groups` | Scope before listing or creating. |
| G2 | GET `groups/{groupId}` or `groups/{groupId}/candidates` | `get` on `O/groups/{groupId}` and `list` on `O/members` | Resolve the group and limit both directories to O. |
| G3 | PUT or DELETE `groups/{groupId}` | `update` or `delete` on `O/groups/{groupId}` | Match revision under lock. Deletion also requires the confirmed membership count. |
| G4 | PUT or DELETE `groups/{groupId}/members/{memberId}` | `create` or `delete` on `O/groups/{groupId}/members/{memberId}` | Verify both IDs within O and match the group revision. |

## Assignments, providers, bindings, and audit

| ID | Existing entry and business operation | Target | Action | Authority | Conditions and checkpoint |
| --- | --- | --- | --- | --- | --- |
| A1 | Assignment IDs embedded in Admin Portal Member list/detail | `O/roleAssignments` | `list` | Platform; own organization admin | Admin Portal read; this is an explicit requirement in M1/M3. No standalone role-assignment API exists. |
| A2 | `PUT /api/v1/M/administrator`, `enabled=true`; `administrator grant` CLI | `O/roleAssignments` | `create` | Platform; own organization admin; Operator via CLI | Admin Portal write or operator checkpoint; eligible recipient belongs to O; assigned role/scope cannot escape that organization or grant platform authority from an ordinary organization. Existing assignment is an idempotent no-op. |
| A3 | Same PUT with `enabled=false`; `administrator revoke` CLI | Resolved assignment in `O/roleAssignments/members/{memberId}` | `delete` | Same as A2 | Same checkpoints; reject direct self-revocation and review loss of the last administrator. Resolve the assignment by organization and Member; retain current no-op behavior if absent. No in-place assignment `update` is defined. |
| P1 | `GET /api/v1/O/providers`: combined provider directory | `O/providers` | `list` | Platform; own organization admin | Admin Portal read; metadata and callback URLs, never client secrets. |
| P2 | `POST /api/v1/O/providers/{kind}`: configure new provider | `O/providers/{providerType}` | `create` | Platform; own organization admin | Admin Portal write after credential verification; enabled organization, valid provider type/identity and revision; initial `enabled` is part of creation. Independent `autoCreateMembers` and `autoReactivateMembers` default to false. |
| P3 | `PUT /api/v1/O/providers/{kind}/{providerId}`: name, automatic Member creation or credential configuration | `O/providers/{providerType}/{providerId}` | `update` | Platform; own organization admin | Admin Portal write; immutable type/client/tenant identity; expected revision; verify a supplied secret. Empty secret preserves the old credential. Omitted creation and reactivation settings preserve their current values. System admission cannot opt in. |
| P4 | Same PUT: explicitly submitted `enabled` | Same provider target | `status.update` | Same as P3 | Admin Portal write; review disabling a source with active bindings. Current request shape requires both `displayName` and `enabled`, so updates require P3 and P4 even if one value is unchanged. |
| P5 | `POST /api/v1/O/providers/{kind}/{providerId}/check` | Same provider target | `credential.check` | Platform; own organization admin | Read-only application-token check with session and CSRF protection; authorization before and after upstream I/O; no status or binding mutation. |
| P6 | `POST /api/v1/O/providers/dingtalk/{providerId}/directory-check` | Same provider target | `credential.check`, Member creation and provider listing | Platform or own ordinary organization admin | Recheck authority and active source after the scoped lookup. Only definitive application denial can revoke authorization. |
| B1 | Bindings in M3; `GET /api/v1/M/bindings` | `M/bindings` | `list` | Admin Portal and API: Platform or own organization admin | Admin Portal read or private checkpoint; includes active and revoked records, not global factor administration. |
| B2 | `POST /api/v1/M/bindings`; `member bind-factor` CLI | `M/bindings` | `create` | Platform / Operator only | Existing active verified factor, matching organization/provider namespace, correct Member and unoccupied slot. No contact-based proof or implicit identity merge. |
| B3 | `DELETE /api/v1/M/bindings/{factorId}` | `M/directory-bindings/{bindingId}` for DingTalk and Feishu, `M/bindings/{bindingId}` otherwise | `delete` | Platform, own organization admin for directory bindings | Review administrator impact. Preserve the revoked record. |
| B4 | `GET /api/v1/factors/{factorId}`; `factor inspect --phone` CLI | `authenticationFactors/{factorId}` | `get` | Platform / Operator only | Existing factor lookup; neither route creates or verifies a factor. A Member binding grant does not imply this global read. |
| B5 | `POST /api/v1/M/directory-bindings` | `M/directory-bindings` | `create` | Platform or own organization administrator | Recent authentication for interactive administrators and fresh directory verification. No change of authority or return. |
| E1 | `GET /api/v1/events` for one organization, optionally one Member | `O/managementEvents` | `list` | Platform; own organization admin | Admin Portal read; organization restriction precedes Member filtering and pagination. Member reference does not change ownership. |
| E2 | Same route without organization restriction | `managementEvents` | `list` | Platform | Admin Portal read; organization admin requests are always constrained to their own O, never this global view. |
| E3 | `GET /api/v1/authentication-events` | `authenticationEvents` | `list` | Platform | Admin Portal read; retained platform collection. |
| E4 | `GET /api/v1/authentication-events/{eventId}` | `authenticationEvents/{eventId}` | `get` | Platform | Admin Portal read; retained event only. |
| E5 | `GET /api/v1/O/authentication-events` | `O/authenticationEvents` | `list` | Platform; own organization admin | Admin Portal read; ownership and retention precede filters and pagination; safe organization projection. |
| E6 | `GET /api/v1/O/authentication-events/{eventId}` | `O/authenticationEvents/{eventId}` | `get` | Platform; own organization admin | Admin Portal read; foreign, absent and expired IDs are indistinguishable; safe organization projection. |

`kind` in the existing provider routes supplies the canonical `providerType`;
the stored namespace supplies `providerId`. The directory is a combined view,
whereas creation selects a typed collection. There is no Admin Portal provider-delete
or individual provider-get endpoint. A private DingTalk inspection is recorded
separately below. Ordinary `update` does not cover P4, and neither status action
permits forging upstream `authorizationStatus` or directory departure evidence.

## Account linking and workflow steps

| ID | Existing entry | Target and action | Authority and conditions | Checkpoint |
| --- | --- | --- | --- | --- |
| S1 | `GET /account/link/phone` or `/account/link/dingtalk` | Selected `M`, `get` of the fixed account-page context | Self, including administrators acting for themselves; resolve Member through the session's eligible factor binding. No administrative Member, binding, or assignment directory access follows. | Account view; an older session can view but cannot commit a new link. |
| S2 | Phone page POST that successfully verifies and links | `M/bindings`, `create` | Self; fresh source authentication and fresh SMS proof, original source binding, valid browser/form/client context, no occupied or revoked slot replacement. | Account commit; consume proof, create/check factor, create binding and complete request atomically. |
| S3 | DingTalk verification completed at `GET /account/dingtalk/callback` | `M/bindings`, `create` | Self; same source/context requirements and fresh verified provider identity in the selected organization's namespace. | Account commit after provider I/O; no partial factor or binding on failure. |
| S4 | Phone send/cancel and DingTalk start/cancel form submissions | Verification workflow state; no additional management action | Same bound account request, CSRF and documented freshness rules. Sending a challenge, consuming callback state, or canceling does not grant binding authority. | Validate each step; eventual creation still requires S2/S3. |
| S5 | `POST /account` with a login username | `M/loginName`, `create` | Self only, while no username exists and the current organization permits it. No password issuance or rename authority. | Check the browser form and five-minute source authentication, then serialize first assignment with administrator writes and recheck the live session and selected binding. |
| S6 | `POST /account/password` | `M/password`, `update` | Self only with the current password as fresh proof for this operation. No issuance or administrative reset authority. | Check the browser form, recheck the live session, source binding and verified password generation at commit, and preserve sessions and grants. |

For linking and first username assignment, source authentication must still be within the five-minute limit
when committing. Current session or binding revocation, Member ineligibility,
request cancellation, or changed provider/return context can reject a flow that
started earlier. This is consistent with the short-operation rule: the initial
page or verification start is not the final binding authorization point.
The account-page representation includes the selected Member, organization and
necessary source context; it does not expose the Admin Portal detail bundle. Self
does not include another independently owned Member merely through matching
contact attributes. No self-service unbind, rename, or Feishu-link operation is
introduced. Successful linking preserves the subject, original authentication
time, session, and grant lifetimes.

## Private and operator workflow contracts

Each `/api/v1` request checks the named caller’s current authority for its target. The local CLI entries below require Operator.
The entries below account for compound or auxiliary operations without inventing
delegated Member APIs. Read-only POST queries are reads, not resource creation.

| ID | Existing entry | Resource/action mapping or workflow classification | Constraints and checkpoint |
| --- | --- | --- | --- |
| I1 | `GET /api/v1/O/dingtalk-application`; `dingtalk inspect` CLI | `list` on `O/providers` before resolving the provider | Private/operator checkpoint. Omitted provider selector must resolve unambiguously; multiple sources are a conflict. |
| I2 | `PUT /api/v1/O/dingtalk-application`; `dingtalk configure` CLI | `create` on typed provider collection for initial configuration, otherwise `update` on resolved provider | Current operator shape sets credentials and revision, not `displayName` or `enabled`. Existing enabled state is retained; a new application defaults to enabled with automatic Member creation off. Credential rotation preserves the creation policy. Credential verification and revision/lifecycle checks still apply. |
| I3 | `PUT /api/v1/M/updates/{updateId}`; GET at the same path | Each PUT requires M5/M6 according to submitted fields. GET requires `get` on M before reading the immutable receipt. | Management authorization check. original update and receipt commit atomically. Exact accepted PUT replay returns the receipt without changing current Member state. Conflicting reuse is rejected. Receipt recording is an operation effect, not an independently editable grant. |
| I4 | `POST /api/v1/organization-enrollments`, `GET /api/v1/O/enrollment` (Platform) | Compound provisioning: `create` organization, initial Member and explicit binding; GET reads the receipt at `O/enrollment` | Authorize the current platform administrator before replay or creation. Require an active verified phone factor for atomic creation of the new organization, Member and binding. Replays return historical acceptance, not a new authentication or permission. |
| I5 | `POST /api/v1/eligibility`; `POST /api/v1/O/member-eligibility` | Binding list on M for an exact tuple, or Member list in O for a batch | Management authorization check. existing input limits, organization isolation and false/empty results remain. These are not policy-decision APIs and create no authentication evidence or role grants. |
| I6 | `dingtalk allow-system-member` / `cancel-system-member` CLI | Prepare, replace, or cancel a pending system admission workflow; not an administrator assignment or completed binding | Operator checkpoint; existing system Member, exact provider identity, active configured source, no occupied DingTalk binding; approval expires and requires later fresh provider verification. |
| I7 | `dingtalk sync` / `reconcile` CLI; related background processing | Refresh authoritative provider and directory observations; not a Member's manual `status.update` | Existing source credentials, revision and verification contracts. Confirmed external loss of eligibility remains authoritative even if no administrator remains. |

Receipts retain their existing immutable replay contracts. This catalog does not
introduce receipt listing, editing, deletion, or a Member-delegated retry API.
I5-I7 are explicitly retained query/workflow contracts, not new registered Member
actions. Their future delegation, if needed, requires its own design.

Admin Portal `/auth/login`, `/auth/callback`, `/bff/v1/session`, and `/bff/v1/logout` are
session lifecycle endpoints under the [Admin Portal contract](admin-portal.md#session-behavior).
Static assets, callbacks and private `/healthz` are also accounted for outside
the resource action matrix. Private health still requires its credential.
Writing a successful audit event is an effect of an authorized operation, not an
extra `create` permission that administrators must hold on management history.

## Implementation and test evidence

These links identify existing operation code and checks. [Evaluator tests](../internal/authorization/permissions_test.go)
cover scope/action semantics; [management authorization tests](../internal/identity/authorization_integration_test.go)
cover organization/Member writes, assignments, and the revocation boundary.
[Read authorization tests](../internal/identity/management_reads_integration_test.go)
cover service-level navigation, composite reads, audit filters and revocation.
[Provider authorization tests](../internal/identity/provider_authorization_integration_test.go)
cover scope, status, availability, and assignment revocation during verification.
[Account authorization tests](../internal/identity/account_authorization_integration_test.go)
cover selected-Member isolation, current SSO/binding evidence and the separation
from administrator authority. HTTP account tests below exercise successful
linking and failure/rollback through the existing verification workflows.

| Rows | Implementation | Existing automated checks |
| --- | --- | --- |
| G1-G4 | [Shared handlers](../internal/managementapi/groups.go), [group service](../internal/identity/groups.go) | [Scope, concurrency and recovery](../internal/identity/groups_integration_test.go), [Admin Portal and second binding](../internal/oidcprovider/groups_integration_test.go), [management access](../internal/oidcprovider/management_token_integration_test.go). |
| O1-O6, M1-M6, E1-E2 | [Shared management handlers](../internal/managementapi/api.go), [protected read services](../internal/identity/management_reads.go), [management queries](../internal/identity/management.go), [transactional mutations and events](../internal/identity/administrators.go) | [Admin Portal integration](../internal/oidcprovider/management_token_integration_test.go): organization scope, global Member directory, filtered pagination, platform audit, ordinary-Member rejection, and next-request revocation. |
| A1-A3 and availability constraints | [Administrator store](../internal/identity/administrators.go), [administrator CLI](../internal/operatorcli/administrators.go) | [Administrator integration](../internal/identity/administrators_integration_test.go): forged actor fields cannot widen scope; system reservation, current grant checks, concurrent removal with impact review, and system admission. |
| P1-P4, I1-I2 | [Provider Admin Portal routes](../internal/managementapi/providers.go), [provider management checks](../internal/identity/providers.go), [DingTalk configuration](../internal/identity/dingtalk_applications.go), [Feishu configuration](../internal/identity/feishu.go) | [Provider Admin Portal and Feishu integration](../internal/oidcprovider/feishu_integration_test.go), [private DingTalk integration](../internal/management/dingtalk_integration_test.go), [DingTalk CLI integration](../internal/operatorcli/dingtalk_integration_test.go). |
| B1-B5 and ordinary management organization/Member routes | [Management routes](../internal/management/http.go), [identity store](../internal/identity/store.go), [CLI creation/blocking](../internal/operatorcli/manage.go), [binding CLI](../internal/operatorcli/bindings.go) | [Management HTTP integration](../internal/management/http_integration_test.go), [identity-store integration](../internal/identity/store_integration_test.go), [CLI integration](../internal/operatorcli/manage_integration_test.go), [credential separation](../internal/oidcprovider/management_integration_test.go). |
| S1-S4 | [Account selection and DingTalk linking](../internal/oidcprovider/account.go), [phone account flow](../internal/oidcprovider/account_phone.go), [phone binding transaction](../internal/identity/phone_link.go) | [DingTalk account integration](../internal/oidcprovider/account_integration_test.go), [phone account integration](../internal/oidcprovider/account_phone_integration_test.go): freshness, identity changes during verification, replay, cancellation, binding conflicts, organization independence and unchanged grants. |
| I3 | [Receipt HTTP operations](../internal/management/member_updates.go), [immutable update store](../internal/identity/member_updates.go) | [Receipt HTTP integration](../internal/management/member_updates_integration_test.go), [concurrent updates and rollback](../internal/identity/member_updates_integration_test.go). |
| I4-I5 | [Enrollment store](../internal/identity/enrollment.go), [candidate eligibility](../internal/management/eligibility.go), [identity eligibility](../internal/identity/eligibility.go) | [Enrollment HTTP integration](../internal/management/enrollment_integration_test.go), [enrollment transactions](../internal/identity/enrollment_integration_test.go), [eligibility HTTP integration](../internal/management/eligibility_integration_test.go). |
| I6-I7 | [System admission](../internal/identity/system_admission.go), [provider CLI](../internal/operatorcli/dingtalk.go), [provider synchronization](../internal/identity/dingtalk_authorization.go), [directory reconciliation](../internal/identity/dingtalk_reconcile.go) | [System admission guards](../internal/identity/administrators_integration_test.go), [provider authorization](../internal/identity/dingtalk_authorization_integration_test.go), [directory reconciliation](../internal/identity/dingtalk_reconcile_integration_test.go). |

## Coverage and acceptance

Review must verify the following against the catalog and sources:

- Every Admin Portal resource route, related management route and CLI command maps to a
  row or an explicitly classified workflow/session endpoint.
- Organization admin permissions cover Member/provider `status.update` but not
  organization `status.update`; neither system membership nor `O/*` by itself
  grants authority. Ordinary Members receive no administrative directory access.
- `update`, `?.update`, `*.update`, `?`, and `*` have the documented positive
  and negative matches. Read normalization stays within one scope and namespace.
- Creation/listing use collection targets; reads/updates/deletions use actual
  instance targets. Binding lookup uses the stored binding, not a factor ID
  disguised as a binding ID. Mixed-field and composite-read requirements are
  complete, and a denied pair rejects the whole operation.
- Member, provider and assignment changes retain eligibility and lifecycle
  constraints; manual status actions cannot erase external departure or fabricate
  provider verification. Self-service does not inherit operator privileges.

Use the [management operation migration map](management-operation-map.md)
to check both listeners, browser workflows, CLI commands and OpenAPI gaps.
Catalog entries describe permission checks and workflows. A single route can
require several entries and multiple routes can share one check. Future
operations need their own mapping, service check and focused tests. Existing
next-request revocation and administrator impact tests do not prove every possible
in-flight interleaving. Public role-assignment API/ID representation, persistent
permission storage and new capabilities remain separate design work.

## SAML NameID operations

Signed-in administrators use `GET` and `PUT` on `/api/v1/organizations/{organizationId}/saml-application-uses/{serviceProviderId}/name-ids/{memberId}` for an active consumer enrollment. The Member and the permission target belong to that consumer. SP ownership confers no authority over consumer Members. Application identities cannot call these operations. Allocation writes `saml.nameId.allocate` when it creates a reservation.

The installation operator can `inspect` an exact pair after withdrawal or `allocate` for eligible Members of the owner or an enrolled consumer. The separate `memberid-operator saml nameid provision` command imports a legacy value for an owner Member only. Provisioning checks organization ownership, current SP revision, nonretired registration, explicit unspecified format and permanent mapping uniqueness. Its `saml.nameId.provision` audit event commits with the mapping. Admin Portal administrators and installation API credentials cannot invoke this boundary. See [NameID mapping operations](saml-nameid.md).

The Admin Portal Member detail's existing `M/bindings` list permission also covers read-only source identifiers and binding timestamps. It grants no binding edit/transfer authority. `POST /bff/v1/account-link` is a current-session self-service continuation: a bodyless request with CSRF initiates fresh OIDC authentication for the current administrator's Member, and the callback verifies the same subject and recent authentication. The issuer's `/account` chooser and existing link endpoints independently enforce the verified Member evidence; Admin Portal administrator authority is never accepted as binding proof.

`GET /api/v1/organizations/{organizationId}/members/{memberId}/grants` additionally registers `M/grants:list`, available to platform administrators and administrators of that Member's organization. It also requires `M:get`, verifies ownership and filters exact organization/Member subjects before pagination. This is a read-only projection, not admission to the operator grant-inspection or revocation interfaces; factor subjects and shared session identifiers are not exposed.

Deleting a configured external identity source and reading its impact both require `delete` on the scoped provider item. The confirmation is checked against the current revision and impact in the mutation transaction. See the [Admin Portal procedure](admin-portal.md#identity-providers).

## Application authentication policy

The [authentication endpoints](management-api.md#application-authentication-methods) use the appropriate application collection's `list` permission for reads and the scoped item's `signInPolicy.update` plus provider list authority for writes. The transaction checks ownership or enrollment, restricts publisher edits to the owner and audits both versions.
