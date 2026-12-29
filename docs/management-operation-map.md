# Management operation migration map

This is the migration baseline for [#604](https://github.com/zhizhun-tech/memberid/issues/604),
starting at `e38946cf`. The [operation catalog](management-operation-catalog.md)
defines the resource checks. The [management design](management-architecture-design.md)
and [directory design](directory-access-design.md) define the destinations.
The source columns and coverage refer to the pre-cutover listeners. Use
[the current contract](../internal/contracts/management.json) and the
[breaking-change guide](management-cutover.md) for new integrations.

## How to verify the inventory

The [historical registration test](https://github.com/zhizhun-tech/memberid/blob/caf1944e5f49cafb9b15943fc5f0b3f563613b66/internal/console/operation_map_test.go)
checked the two listeners against the baseline. Its source links below are
pinned to that checkout. The current [retirement test](../internal/managementapi/cutover_test.go)
expands the same rows against the running management handler. It checks all
196 retired patterns and the protected probe. Run `go test ./internal/managementapi`
and [verify the current contracts](api-contracts.md) for live route coverage.

| Source | Expand the request column | Pre-cutover caller boundary |
| --- | --- | --- |
| api | Prefix with `/api` | [Shared handlers](https://github.com/zhizhun-tech/memberid/blob/caf1944e5f49cafb9b15943fc5f0b3f563613b66/internal/managementapi/api.go) under either the portal session or the management bearer verifier |
| v1 | Prefix with `/v1` | [Management bearer only](https://github.com/zhizhun-tech/memberid/blob/caf1944e5f49cafb9b15943fc5f0b3f563613b66/internal/management/http.go) |
| both | Expand once for api and once for v1 | Two representations of one business operation |
| web | Literal | [Portal only](https://github.com/zhizhun-tech/memberid/blob/caf1944e5f49cafb9b15943fc5f0b3f563613b66/internal/console/setup.go), including issuer redirects and static files |
| probe | Literal | Management liveness behind the same bearer verifier, returning `status` |

Expand `/O` to `/organizations/{organizationId}` and `/M` to
`/organizations/{organizationId}/members/{memberId}`. The baseline has 128
shared, 57 versioned, one probe and 11 portal-only patterns. **Spec** names
the one covered source. A dash flags every missing operation. For a paired
row the other source is always missing. Web entries belong outside this spec.

Of 65 OpenAPI operations, 60 match literally. For the four authentication
policy operations marked `v1-client` and `v1-SP`, the spec names the last
parameter `clientId` and `serviceProviderId` respectively. The shared policy
helper registers `applicationId`. Preserve the resource kind and use a
consistent placeholder per resource in the new contract. `api-feishu` covers
only the literal `feishu` case as `checkFeishuDirectory`. The registered
`{kind}` also accepts DingTalk, missing from the spec. Use one typed operation
with both supported kinds. Only these five entries receive special matching.
All other spec operations match registered handlers.

**Target** gives the service and, for changed operations, the replacement
method and suffix. Otherwise preserve the request column. Use `/api/v1` for
management, `/scim/v2` at the issuer for SCIM, and replace the old portal
`/api` with `/bff/v1` for BFF calls. Keep `/auth`, static paths and the
probe literal. IDs identify operations within each contract. Repeated IDs
indicate convergence. The owner is the implementing issue in the tracker.

## Rules shared across the map

* **Caller.** Today the [portal](https://github.com/zhizhun-tech/memberid/blob/caf1944e5f49cafb9b15943fc5f0b3f563613b66/internal/console/http.go) uses the session
  Member and checks Origin and CSRF on mutations. The [bearer listener](https://github.com/zhizhun-tech/memberid/blob/caf1944e5f49cafb9b15943fc5f0b3f563613b66/internal/management/bearer.go)
  rejects browser Origin and authenticates before dispatch, including the
  probe. Require the exact management audience, scope, issuer, expiry and
  current grant. For an application, check its organization, active client,
  identity and the particular role or grant. A role covers routine operations
  in scope. It cannot satisfy a Member-only decision. Preserve each existing
  role check at the transaction boundary. The portal, workstation and customer
  backend must get the same decision for the same Member under #609.
* **Shape.** Accept exact JSON fields and distinguish omission from null.
  Preserve strict decoding, limits, selectors and query rules. Unless specified
  below, carry forward the method's typed input and 200 result from the
  [shared](https://github.com/zhizhun-tech/memberid/blob/caf1944e5f49cafb9b15943fc5f0b3f563613b66/internal/managementapi) or [versioned](https://github.com/zhizhun-tech/memberid/blob/caf1944e5f49cafb9b15943fc5f0b3f563613b66/internal/management)
  handler. Preserve bounded pages, non-secret projections and the absence of
  a response body on 204. A read or preview confers no write authority.
* **Failures.** Preserve 400 validation, 415 media type, 401 authentication,
  403 authority, 404 hidden or missing resources, 409 conflicts, 429 throttling
  and 503 dependency failures. Today the shared handler uses `sign_in_required`
  for a lost session and folds ineligibility into `forbidden`. The versioned
  handler can return `invalid_token` or `ineligible`. Keep invalid bearer
  challenges distinct from browser reauthentication and avoid disclosing
  hidden eligibility. Use Problem Details with a stable code and request ID
  on management and BFF. Retain protocol errors on issuer routes.
* **Review.** Enforce [five-minute Member freshness](https://github.com/zhizhun-tech/memberid/blob/caf1944e5f49cafb9b15943fc5f0b3f563613b66/docs/console.md#recent-authentication-for-sensitive-changes)
  for role and directory grant changes, password issuance or reset, client
  secret rotation, provider writes and other protected decisions below.
  A stale Member bearer gets the 401 challenge with `max_age="300"`. A
  refresh never substitutes for authentication. For [administrator impact](management-api.md#administrator-access-review)
  return 409 with impact before committing. After explicit review repeat the
  exact operation with `MemberID-Confirm-Impact`. Recheck losses on role
  removal, block, binding revocation and organization or provider shutdown.
  Check the reviewed revision or evidence where specified. A stale decision
  needs a new review. No automatic replay of a write on timeout, login or
  conflict. Only explicit receipts support recovery of a previously accepted
  result. A revision or confirmation alone is no idempotency key.
* **Audit.** Preserve [management history](https://github.com/zhizhun-tech/memberid/blob/caf1944e5f49cafb9b15943fc5f0b3f563613b66/internal/identity/management_events.go)
  including actor, organization, target identifiers, action, changes, previous
  values, snapshot, confirmed impact and time where applicable. Keep distinct
  application and Member actors. Add authenticated calling client and request
  correlation under #609. Never record secrets, bearer values, session cookies,
  verification proofs or raw request bodies. Keep read checks distinct from
  mutation history. Record scoped SCIM access outcomes separately.

## Registered requests

### Browser state and assets

| Source | Request | Spec | Target | Operation ID | Owner |
| --- | --- | --- | --- | --- | --- |
| web | `GET /auth/login` | - | `BFF` | `startLogin` | #622 |
| web | `GET /auth/callback` | - | `BFF` | `completeLogin` | #622 |
| web | `GET /api/session` | - | `BFF` | `getSession` | #622 |
| web | `POST /api/session/activity` | - | `BFF` | `recordSessionActivity` | #622 |
| web | `GET /api/identities` | - | `BFF` | `listIdentities` | #624 |
| web | `POST /api/identity-switch` | - | `BFF` | `switchIdentity` | #624 |
| web | `POST /api/account-link` | - | `BFF` | `beginAccountLink` | #624 |
| web | `POST /api/cancel-confirmation` | - | `BFF` | `cancelConfirmation` | #624 |
| web | `POST /api/logout` | - | `BFF` | `logout` | #622 |
| web | `GET /` | - | `static` | `servePortalPage` | #623 |
| web | `GET /assets/` | - | `static` | `servePortalAsset` | #623 |
| probe | `GET /healthz` | probe | `probe` | `getManagementHealth` | #607 |

The [session controller](https://github.com/zhizhun-tech/memberid/blob/caf1944e5f49cafb9b15943fc5f0b3f563613b66/web/src/console-session.ts) reads deadlines and
CSRF, reports trusted activity and reacts to logout or an identity change
in another tab. Today the portal backend accesses core state directly. Move
its own state to #621 and use these management calls under #609.

| Browser flow | Downstream contract and check |
| --- | --- |
| Login, callback, resume, activity | `GET /api/v1/me` (`getCurrentAdministrator`) before establishing or continuing authority. Bind code, state, nonce, S256 PKCE and exact callback. Activity advances idle time only |
| Select and switch | `GET /api/v1/me/identities` (`listEligibleIdentities`), then a new code flow and `POST /api/v1/me/identity-switch-checks` (`checkIdentitySwitch`). Recheck client, shared verified phone, selected Member and SSO session. Exchange the source session once. Preserve it on a failed switch |
| Confirm or cancel | The [BFF](portal-bff.md#sensitive-changes) handles the management challenge. Preserve the single-use state, source session, actor and action digest. Return through the shared callback and `POST /bff/v1/complete`. Recheck the target before explicit resubmission. Cancellation consumes local pending state |
| Account link | Authenticate the same Member again and navigate to issuer self-service. Never use administrator authority as proof of factor ownership |
| Logout | Check local CSRF, end just this session and revoke its grant. Keep bounded revocation work if necessary, even after role loss |

The [static handler](https://github.com/zhizhun-tech/memberid/blob/caf1944e5f49cafb9b15943fc5f0b3f563613b66/internal/console/pages.go) accepts the home page,
confirmation and the [portal routes](https://github.com/zhizhun-tech/memberid/blob/caf1944e5f49cafb9b15943fc5f0b3f563613b66/web/src/routes.ts), including scoped
Member and group details. Keep unknown paths, assets and API failures outside
SPA fallback. Serve assets separately in #623.

### Organizations and Members

| Source | Request | Spec | Target | Operation ID | Owner |
| --- | --- | --- | --- | --- | --- |
| both | `GET /organizations` | v1 | `management` | `listOrganizations` | #610 |
| both | `POST /organizations` | v1 | `management` | `createOrganization` | #610 |
| both | `GET /O` | v1 | `management` | `getOrganization` | #610 |
| both | `PATCH /O` | v1 | `management` | `updateOrganization` | #610 |
| api | `PUT /O/login-slug` | - | `management` | `putOrganizationLoginSlug` | #610 |
| both | `POST /organization-enrollments` | v1 | `management` | `enrollOrganization` | #610 |
| both | `GET /O/enrollment` | v1 | `management` | `getOrganizationEnrollment` | #610 |
| api | `GET /members` | - | `management` | `listAllMembers` | #610 |
| both | `GET /O/members` | v1 | `management` | `listMembers` | #610 |
| both | `POST /O/members` | v1 | `management` | `createMember` | #610 |
| both | `GET /M` | v1 | `management` | `getMember` | #610 |
| both | `PATCH /M` | v1 | `management` | `updateMember` | #610 |
| api | `PUT /M/administrator` | - | `management` | `setMemberAdministrator` | #610 |
| both | `PUT /M/email` | v1 | `management` | `putMemberEmail` | #610 |
| v1 | `GET /M/email` | v1 | `management` | `getMemberEmail` | #610 |
| api | `POST /M/password` | - | `management` | `createMemberPassword` | #610 |
| api | `POST /M/password/reset` | - | `management` | `resetMemberPassword` | #610 |
| api | `PUT /M/login-name` | - | `management` | `putMemberLoginName` | #610 |
| api | `PATCH /M/password` | - | `management PUT /M/login-name` | `putMemberLoginName` | #610 |
| api | `GET /M/sign-in-checks` | api | `management` | `checkMemberSignIn` | #610 |
| v1 | `GET /M/lifecycle` | v1 | `management` | `getMemberLifecycle` | #610 |
| both | `POST /M/lifecycle/preview` | v1 | `management` | `previewMemberLifecycle` | #610 |
| both | `PUT /M/lifecycle` | v1 | `management` | `changeMemberLifecycle` | #610 |
| v1 | `GET /M/updates/{updateId}` | v1 | `management` | `getMemberUpdateReceipt` | #610 |
| v1 | `PUT /M/updates/{updateId}` | v1 | `management` | `applyMemberUpdateOnce` | #610 |
| v1 | `GET /M/bindings` | v1 | `management` | `listMemberBindings` | #610 |
| v1 | `POST /M/bindings` | v1 | `management` | `bindMemberFactor` | #610 |
| v1 | `DELETE /M/bindings/{factorId}` | v1 | `management` | `revokeMemberBinding` | #610 |
| v1 | `GET /factors/{factorId}` | v1 | `management` | `getFactor` | #610 |
| v1 | `POST /eligibility` | v1 | `management` | `checkMemberEligibility` | #610 |
| v1 | `POST /O/member-eligibility` | v1 | `management` | `queryEligibleMembers` | #610 |
| api | `GET /M/grants` | - | `management` | `listMemberGrants` | #610 |
| api | `GET /M/grants/{grantId}/api-scopes` | - | `management` | `listGrantAPIScopes` | #610 |

[Catalog O1–O6, M1–M10 and L1–L2](management-operation-catalog.md#organization-and-member-operations)
apply to both listeners. Platform administrators list and create organizations.
Organization administrators get only their organization, including navigation.
Use the named organization for Member operations. Keep global Member browsing
platform-only. Check each submitted field even when unchanged.

| Conflict or special case | Canonical behavior |
| --- | --- |
| Organization and Member creation | Both listeners call `Manage` with `displayName`. Shared returns 200, versioned returns 201. Choose 201 and the server-assigned record. Reject supplied IDs, retain `organization.create` or `member.create` in the same transaction. No receipt or safe blind retry |
| Organization and Member reads | Shared pages use 50 and support Member filters. Versioned pages accept `after` and `limit` (1–100). Preserve filters and bounded paging. Default to the narrow record projection. Request the portal detail or assignment projection explicitly and require every additional permission (M1/M3, A1, B1). Never expand an ordinary client read to include bindings, email or administrator IDs by default |
| Updates | Keep partial field semantics. Require platform status authority for organization status, scoped status authority for Member blocks, ordinary update for profile fields. Preserve lifecycle causes. Compare `expectedSlug` on slug changes. Keep `manualBlocked` independent of provider departure |
| Atomic enrollment and immutable updates (I3–I4) | Keep separate from plain creation and PATCH. Platform enrollment uses `idempotencyKey`, display name and verified phone factor to create organization, Member and binding atomically. Member updates use `updateId` and M5/M6. Reauthorize exact replay and receipt GET, return historical acceptance without another write, reject changed input with 409 |
| Login names and credentials | PATCH password is a rename with nonempty `expectedUsername`. Use PUT login-name with the same expectation. Only explicit empty expectation permits initial naming. Compare email `revision` with `address`, retain provenance and distinct 409 name/email conflicts. Only platform administrators issue or reset passwords. Setup uses `username`, reset uses an empty object, both return a one-time generated value |
| Member administrators (A1–A3) | Resolve assignment in the target organization. `enabled` selects create or delete. Existing desired state is a no-op. Reject self-revocation even with an impact digest |
| Bindings and eligibility (B1–B4, I5) | Scoped binding list. Platform-only factor record, explicit bind by factor ID, revoke the resolved binding with 204. Check exact Member/factor/type separately from bounded candidate IDs. The latter returns only eligible IDs, including for authorized applications with full Member read. Preserve management audience and live enumeration authority. Lookup alone cannot qualify |
| [Lifecycle](member-lifecycle.md#administration) | Read provenance and authority. Require a fresh Member administrator other than the subject for preview and change. Echo the same proposal and confirmation. Recheck evidence and resulting admission before commit |
| Grant and sign-in inspection | Scope by actual organization and Member. Require Member get and grant list for paged grant metadata. Require group and OIDC application list plus each API policy read for per-grant evidence. Keep sign-in checks read-only. Restrict additional `includeAccess` diagnostics to Member administrators and a single application. Never expose a shared session or token |

**Live in /api/v1.** All 32 target operations above are registered. Use the
[canonical examples](management-api.md#organizations-and-members-under-apiv1)
for view selection, receipts, grant evidence and the login-name replacement.
[TestPeopleV1](https://github.com/zhizhun-tech/memberid/blob/caf1944e5f49cafb9b15943fc5f0b3f563613b66/internal/oidcprovider/people_v1_integration_test.go) checks
the real bearer listener with platform and organization administrators, response
schemas, attribution, conflicts and revocation. [TestApplicationMemberDirectory](https://github.com/zhizhun-tech/memberid/blob/caf1944e5f49cafb9b15943fc5f0b3f563613b66/internal/oidcprovider/member_directory_integration_test.go)
checks application candidate eligibility and rejection after withdrawal.
The two former prefixes remain available during migration.

### Groups and history

| Source | Request | Spec | Target | Operation ID | Owner |
| --- | --- | --- | --- | --- | --- |
| api | `GET /O/groups` | - | `management` | `listGroups` | #610 |
| api | `POST /O/groups` | - | `management` | `createGroup` | #610 |
| api | `GET /O/groups/{groupId}` | - | `management` | `getGroup` | #610 |
| api | `PUT /O/groups/{groupId}` | - | `management` | `replaceGroup` | #610 |
| api | `DELETE /O/groups/{groupId}` | - | `management` | `deleteGroup` | #610 |
| api | `GET /O/groups/{groupId}/candidates` | - | `management` | `listGroupCandidates` | #610 |
| api | `GET /O/groups/{groupId}/members` | - | `management` | `listGroupMembers` | #610 |
| api | `POST /O/groups/{groupId}/members/preview` | - | `management` | `previewGroupMembers` | #610 |
| api | `PATCH /O/groups/{groupId}/members` | - | `management` | `changeGroupMembers` | #610 |
| api | `PUT /O/groups/{groupId}/members/{memberId}` | - | `management` | `addGroupMember` | #610 |
| api | `DELETE /O/groups/{groupId}/members/{memberId}` | - | `management` | `removeGroupMember` | #610 |
| api | `GET /M/groups` | - | `management` | `listMemberGroups` | #610 |
| api | `GET /M/groups/candidates` | - | `management` | `listMemberGroupCandidates` | #610 |
| api | `POST /M/groups/preview` | - | `management` | `previewMemberGroups` | #610 |
| api | `PATCH /M/groups` | - | `management` | `changeMemberGroups` | #610 |
| api | `GET /events` | - | `management` | `listManagementEvents` | #610 |
| api | `GET /authentication-events` | - | `management` | `listAuthenticationEvents` | #610 |
| api | `GET /authentication-events/{eventId}` | - | `management` | `getAuthenticationEvent` | #610 |
| api | `GET /O/authentication-events` | - | `management` | `listOrganizationAuthenticationEvents` | #610 |
| api | `GET /O/authentication-events/{eventId}` | - | `management` | `getOrganizationAuthenticationEvent` | #610 |

All 20 rows are available under [`/api/v1`](management-api.md#groups-and-history-under-apiv1).
[TestGroupsV1](https://github.com/zhizhun-tech/memberid/blob/caf1944e5f49cafb9b15943fc5f0b3f563613b66/internal/oidcprovider/groups_v1_integration_test.go) checks the
bearer API, changed application impact, transfer conflicts, audit attribution,
retention and projection. The original `/api` registrations remain in place.

[G1–G4 and the roster extensions](management-api.md#member-groups) require
platform or own-organization authority. A group directory token cannot manage
membership. List/search groups, roster and candidates separately. Check the
group revision on metadata and individual membership changes. For deletion
recheck revision, member count and reviewed application impact. For bulk edits
preview removed access paths, then submit `removalReview` and the group
revision. For transfers from the Member side supply per-group revisions and
`review`. Apply each reviewed change atomically. On conflict reload both
membership and impacts. Retain group and Member links in history.

[E1–E6](management-operation-catalog.md#assignments-providers-bindings-and-audit)
cover management history by organization, Member, group, action and `before`,
and retained authentication events. Only platform administrators get global
history. Scope before pagination and apply the organization-safe projection
to detail as well as list. Foreign, expired and absent detail yield the same 404.

### Providers and provisioning

| Source | Request | Spec | Target | Operation ID | Owner |
| --- | --- | --- | --- | --- | --- |
| api | `GET /O/providers` | - | `management` | `listProviders` | #610 |
| api | `POST /O/providers/{kind}` | - | `management` | `createProvider` | #610 |
| api | `PUT /O/providers/{kind}/{providerId}` | - | `management` | `updateProvider` | #610 |
| api | `POST /O/providers/{kind}/{providerId}/check` | - | `management` | `checkProviderCredentials` | #610 |
| api | `POST /O/providers/{kind}/{providerId}/directory-check` | api-feishu | `management` | `checkProviderDirectory` | #610 |
| api | `GET /O/providers/{kind}/{providerId}/deletion-impact` | - | `management` | `previewProviderDeletion` | #610 |
| api | `DELETE /O/providers/{kind}/{providerId}` | - | `management` | `deleteProvider` | #610 |
| v1 | `GET /O/dingtalk-application` | v1 | `management` | `getDingTalkApplication` | #610 |
| v1 | `PUT /O/dingtalk-application` | v1 | `management` | `configureDingTalkApplication` | #610 |
| api | `GET /O/directory/sources` | api | `management` | `listDirectorySources` | #610 |
| api | `GET /O/dingtalk-directory/sources` | api | `management` | `listDingTalkDirectorySources` | #610 |
| api | `POST /O/dingtalk-directory/search` | api | `management` | `searchDingTalkEmployees` | #610 |
| api | `POST /O/dingtalk-directory/preview` | api | `management` | `previewDingTalkEmployee` | #610 |
| api | `POST /O/dingtalk-directory/provision` | api | `management` | `provisionDingTalkEmployee` | #610 |
| api | `POST /O/dingtalk-directory/batch-evidence` | api | `management` | `verifyDingTalkBatchRow` | #610 |
| api | `POST /O/dingtalk-directory/batch-preview` | api | `management` | `reviewDingTalkBatchRows` | #610 |
| api | `POST /O/dingtalk-directory/batch-confirm` | api | `management` | `confirmDingTalkBatchRow` | #610 |
| api | `GET /O/feishu-directory/sources` | api | `management` | `listFeishuDirectorySources` | #610 |
| api | `POST /O/feishu-directory/search` | api | `management` | `searchFeishuEmployees` | #610 |
| api | `POST /O/feishu-directory/preview` | api | `management` | `previewFeishuEmployee` | #610 |
| api | `POST /O/feishu-directory/provision` | api | `management` | `provisionFeishuEmployee` | #610 |
| api | `POST /O/feishu-directory/batch-evidence` | api | `management` | `verifyFeishuBatchRow` | #610 |
| api | `POST /O/feishu-directory/batch-preview` | api | `management` | `reviewFeishuBatchRows` | #610 |
| api | `POST /O/feishu-directory/batch-confirm` | api | `management` | `confirmFeishuBatchRow` | #610 |

All 24 rows are available under [`/api/v1`](management-api.md#identity-providers-and-employee-provisioning-under-apiv1).
[TestProvidersV1](https://github.com/zhizhun-tech/memberid/blob/caf1944e5f49cafb9b15943fc5f0b3f563613b66/internal/oidcprovider/providers_v1_integration_test.go)
checks real management HTTP and runtime roles with simulated providers,
including credential checks, direct grants, review conflicts, retry and
deletion. The earlier `/api` and `/v1` operations remain during migration.

* **Configuration (P1–P6, I1–I2).** Use provider list, typed create, update
  and status permissions in the named organization. Return callback metadata,
  never stored secrets. Credential checks and directory query checks are
  separate operations. The older DingTalk credential workflow can resolve a
  single unambiguous source and preserve existing activation and creation
  settings. Preserve its narrower credential update semantics. On delete repeat the preview's revision, affected and
  last-sign-in counts with the reviewed impact. Reject drift and preserve the
  provider-loss effects on current Members.
* **[Employee discovery and provisioning](management-api.md#provision-a-member-from-the-dingtalk-directory).**
  List all sources or filter by provider. Require an ordinary organization
  administrator or matching platform authority, or the application's exact
  connection grant. `search` allows discovery and `provision` includes
  confirmation. A direct grant does not allow administrator-only previews.
  Keep query, offset and source-bound selection separate from local Member
  lookup. Reverify before provisioning. In batches obtain evidence per row,
  preview the set and recheck each confirmation against current decisions.
  A preview reserves nothing. Preserve per-row results, `review_changed`,
  directory permission failures, rate limits and provider unavailability.
  Never infer a binding from a display name.

### OIDC and SAML

The following operations are live under [`/api/v1`](management-api.md#oidc-and-saml-under-apiv1).
Expand `/O` to `/organizations/{organizationId}`. Use the versioned audience
and SAML registration responses below. The
[application tests](https://github.com/zhizhun-tech/memberid/blob/caf1944e5f49cafb9b15943fc5f0b3f563613b66/internal/oidcprovider/application_management_integration_test.go)
exercise the owner, consumer, unrelated organization and platform roles,
including enrollment changes and Member-only NameID allocation.

| Source | Request | Spec | Target | Operation ID | Owner |
| --- | --- | --- | --- | --- | --- |
| api | `GET /oidc-applications` | - | `management` | `listOIDCApplications` | #611 |
| api | `POST /oidc-applications` | - | `management` | `createOIDCApplication` | #611 |
| api | `PATCH /oidc-applications/{clientId}` | - | `management` | `updateOIDCApplication` | #611 |
| api | `POST /oidc-applications/{clientId}/rotate-secret` | - | `management` | `rotateOIDCSecret` | #611 |
| api | `GET /O/oidc-applications` | - | `management` | `listOwnedOIDCApplications` | #611 |
| api | `POST /O/oidc-applications` | - | `management` | `createOwnedOIDCApplication` | #611 |
| api | `PATCH /O/oidc-applications/{clientId}` | - | `management` | `updateOwnedOIDCApplication` | #611 |
| api | `POST /O/oidc-applications/{clientId}/rotate-secret` | - | `management` | `rotateOwnedOIDCSecret` | #611 |
| v1 | `PUT /O/oidc-applications/{clientId}/status` | v1 | `management` | `setOIDCStatus` | #611 |
| v1 | `GET /O/oidc-applications/{clientId}/audience` | v1 | `management` | `getOIDCAudience` | #611 |
| both | `PUT /O/oidc-applications/{clientId}/audience` | v1 | `management` | `setOIDCAudience` | #611 |
| api | `GET /O/oidc-application-uses` | - | `management` | `listOIDCUses` | #611 |
| api | `GET /O/oidc-application-uses/{clientId}` | - | `management` | `getOIDCUse` | #611 |
| both | `PUT /O/oidc-applications/{clientId}/enablement` | v1 | `management` | `setOIDCEnrollment` | #611 |
| both | `GET /O/oidc-sign-in-policy` | v1 | `management` | `getOIDCSignInDefault` | #611 |
| both | `PUT /O/oidc-sign-in-policy` | v1 | `management` | `setOIDCSignInDefault` | #611 |
| both | `GET /O/oidc-applications/{clientId}/sign-in-policy` | v1 | `management` | `getOIDCSignInPolicy` | #611 |
| both | `PUT /O/oidc-applications/{clientId}/sign-in-policy` | v1 | `management` | `setOIDCSignInPolicy` | #611 |
| both | `GET /O/oidc-applications/{applicationId}/authentication-policy` | v1-client | `management` | `getOIDCAuthenticationPolicy` | #611 |
| both | `PUT /O/oidc-applications/{applicationId}/authentication-policy` | v1-client | `management` | `setOIDCAuthenticationPolicy` | #611 |
| both | `GET /O/oidc-applications/{applicationId}/member-admission` | - | `management` | `getOIDCAdmission` | #611 |
| both | `PUT /O/oidc-applications/{applicationId}/member-admission` | - | `management` | `putOIDCAdmission` | #611 |
| both | `GET /O/oidc-applications/{applicationId}/member-admission/members/{memberId}` | - | `management` | `evaluateOIDCAdmission` | #611 |
| both | `GET /O/oidc-applications/{clientId}/group-visibility` | - | `management` | `getGroupVisibility` | #611 |
| both | `PUT /O/oidc-applications/{clientId}/group-visibility` | - | `management` | `putGroupVisibility` | #611 |
| api | `GET /oidc-private-logout-destinations` | - | `management` | `listLogoutDestinations` | #611 |
| api | `POST /oidc-private-logout-destinations` | - | `management` | `createLogoutDestination` | #611 |
| api | `PUT /oidc-private-logout-destinations/{id}` | - | `management` | `replaceLogoutDestination` | #611 |
| api | `DELETE /oidc-private-logout-destinations/{id}` | - | `management` | `deleteLogoutDestination` | #611 |
| api | `GET /O/saml-identity-provider` | - | `management` | `getSAMLIdentityProvider` | #611 |
| both | `GET /O/saml-service-providers` | v1 | `management` | `listSAMLServiceProviders` | #611 |
| both | `POST /O/saml-service-providers` | v1 | `management` | `createSAMLServiceProvider` | #611 |
| both | `GET /O/saml-service-providers/{serviceProviderId}` | v1 | `management` | `getSAMLServiceProvider` | #611 |
| both | `PUT /O/saml-service-providers/{serviceProviderId}` | v1 | `management` | `replaceSAMLServiceProvider` | #611 |
| both | `POST /O/saml-service-providers/{serviceProviderId}/retire` | v1 | `management` | `retireSAMLServiceProvider` | #611 |
| api | `GET /O/saml-application-uses` | - | `management` | `listSAMLUses` | #611 |
| api | `GET /O/saml-application-uses/{serviceProviderId}` | - | `management` | `getSAMLUse` | #611 |
| api | `PUT /O/saml-service-providers/{serviceProviderId}/enablement` | - | `management` | `setSAMLEnrollment` | #611 |
| both | `GET /O/saml-service-providers/{applicationId}/authentication-policy` | v1-SP | `management` | `getSAMLAuthenticationPolicy` | #611 |
| both | `PUT /O/saml-service-providers/{applicationId}/authentication-policy` | v1-SP | `management` | `setSAMLAuthenticationPolicy` | #611 |
| both | `GET /O/saml-service-providers/{applicationId}/member-admission` | - | `management` | `getSAMLAdmission` | #611 |
| both | `PUT /O/saml-service-providers/{applicationId}/member-admission` | - | `management` | `putSAMLAdmission` | #611 |
| both | `GET /O/saml-service-providers/{applicationId}/member-admission/members/{memberId}` | - | `management` | `evaluateSAMLAdmission` | #611 |
| api | `GET /O/saml-application-uses/{serviceProviderId}/name-ids/{memberId}` | api | `management` | `inspectEnrolledSAMLNameID` | #611 |
| api | `PUT /O/saml-application-uses/{serviceProviderId}/name-ids/{memberId}` | api | `management` | `allocateEnrolledSAMLNameID` | #611 |

* **Registration.** Keep installation-wide OIDC views platform-scoped and
  owned registrations scoped to their owner. Keep client creation and rotation
  secrets one-time. Require current `expectedRevision` for edits, rotation and
  audience changes. Audience PUT returns the application envelope on api and
  a narrow audience result on v1. Use the latter and reread the owned view
  when needed. Route status changes through the same revision-checked
  update as PATCH. Keep the dedicated status operation's narrow
  `enabled` and `revision` result. Distinguish enabling the client from
  enrolling a consumer. Keep private
  logout destination management platform-only with fresh Member writes,
  revision checks and system-organization history.
* **[SAML registration](management-api.md#saml-service-provider-registration).**
  Shared create returns 200, versioned create 201. Use 201 at revision zero,
  assigned ID and 200 on matching-ID replacement or permanent retirement at
  the reviewed revision. Keep IdP metadata separate from signing key operations.
  For NameID, only Member administrators acting for the enrolled organization
  can inspect or allocate for its Member. PUT with an empty object returns
  the stable value and format. Audit the first allocation. Preserve the
  separate operator paths after withdrawal and for legacy provisioning.
* **Use and policy.** Keep owned and enrolled views distinct. Check actual
  owner or enrollment before decisions. Apply explicit enablement, organization
  sign-in default and per-use overrides independently. Withdrawal removes
  dependent rights. Authentication PUT sends the complete method policy.
  Consumers must echo publisher limits. Admission and OIDC group visibility
  check `revision` and `activationId` with explicit selections. Preserve
  restricted empty sets, Member-specific admission checks and scope-specific
  history. None of these reviews grants API access. Both representations
  use the [same policy handlers](https://github.com/zhizhun-tech/memberid/blob/caf1944e5f49cafb9b15943fc5f0b3f563613b66/internal/management/oidc_sign_in_policy.go).

### API permissions and application identities

The #611 operations below are live at
[`/api/v1`](management-api.md#api-authorization-and-application-identities-under-apiv1).
The [authorization tests](https://github.com/zhizhun-tech/memberid/blob/caf1944e5f49cafb9b15943fc5f0b3f563613b66/internal/oidcprovider/api_management_integration_test.go)
check the distinct resource owner, client owner and consumer reviews, verifier
rotation, delegation and connection grants. The three #616 rows share
the [directory grant contract](management-api.md#directory-grants-under-apiv1).

| Source | Request | Spec | Target | Operation ID | Owner |
| --- | --- | --- | --- | --- | --- |
| api | `GET /O/api-resources` | - | `management` | `listAPIResources` | #611 |
| api | `POST /O/api-resources` | - | `management` | `createAPIResource` | #611 |
| api | `GET /O/api-resources/{resourceId}` | - | `management` | `getAPIResource` | #611 |
| api | `PATCH /O/api-resources/{resourceId}` | - | `management` | `updateAPIResource` | #611 |
| api | `GET /O/api-resources/{resourceId}/verifiers` | - | `management` | `listAPIVerifiers` | #611 |
| api | `POST /O/api-resources/{resourceId}/verifiers` | - | `management` | `createAPIVerifier` | #611 |
| api | `POST /O/api-delegations` | - | `management` | `createAPIDelegation` | #611 |
| api | `GET /O/api-delegations/{delegationId}` | - | `management` | `getAPIDelegation` | #611 |
| api | `PUT /O/api-delegations/{delegationId}` | - | `management` | `replaceAPIDelegation` | #611 |
| api | `GET /O/api-access/{clientId}/{resourceId}` | - | `management` | `getAPIAccess` | #611 |
| api | `PUT /O/api-access/{clientId}/{resourceId}` | - | `management` | `putAPIAccess` | #611 |
| api | `POST /O/api-access/{clientId}/{resourceId}/preview/{memberId}` | - | `management` | `previewMemberAPIAccess` | #611 |
| api | `GET /O/application-identities/{clientId}` | - | `management` | `getApplicationIdentity` | #611 |
| api | `PUT /O/application-identities/{clientId}/administrator` | - | `management` | `setApplicationAdministrator` | #611 |
| api | `PUT /O/application-identities/{clientId}/directory-provisioning` | api | `management` | `setDirectoryProvisioning` | #611 |
| api | `GET /O/application-identities/{clientId}/directory-access/{providerId}` | api | `management` | `getDirectoryAccess` | #611 |
| api | `PUT /O/application-identities/{clientId}/directory-access/{providerId}` | api | `management` | `setDirectoryAccess` | #611 |
| api | `PUT /O/application-identities/{clientId}/member-directory-read` | - | `management PUT /O/directory-grants/{clientId}` | `replaceDirectoryGrant` | #616 |
| api | `PUT /O/application-identities/{clientId}/group-directory-read` | - | `management PUT /O/directory-grants/{clientId}` | `replaceDirectoryGrant` | #616 |
| api | `PUT /O/application-identities/{clientId}/enrollment-read` | - | `management PUT /O/directory-grants/{clientId}` | `replaceDirectoryGrant` | #616 |

* **[Resources and credentials](management-api.md#oauth-api-resources).**
  Authorize the API owner. Use `expectedRevision` for scope replacement or
  status changes. Keep verifier operations restricted to Member administrators
  of the owner, with explicit deployment scope and one-time secrets.
* **[API review](management-api.md#api-access-decisions).** Acting Member
  administrators can offer as resource owner, select as client owner or accept
  for a consumer within the prior ceiling. GET returns review evidence.
  Preview a Member against the proposed decision without saving. PUT submits
  `expectedReview`, explicit decisions and affected Member/group selections.
  Recheck under lock. Return 409 on drift and preserve unrelated approvals.
  [Delegation](management-api.md#api-delegations) uses a separate consumer
  proposal and participant decisions with `expectedRevision`. Reveal actor
  credentials only on source approval. Withdrawal is permanent.
* **[Application identities](https://github.com/zhizhun-tech/memberid/blob/caf1944e5f49cafb9b15943fc5f0b3f563613b66/internal/identity/application_identities.go).**
  Read with assignment-list authority. Require Member administration for
  administrator and directory-read grants. Retain per-connection
  `none`, `search`, `provision` decisions for authorized administrators.
  The legacy provisioning switch snapshots existing DingTalk connections on
  enable and clears those grants on disable. Neither it nor a direct connection
  grant implies local directory read.
* **[Directory grant review](management-api.md#directory-grants-under-apiv1).**
  Use `listDirectoryGrants` (GET collection) and
  `getDirectoryGrant` (GET item) under `/api/v1/O/directory-grants`, keyed by
  client. Review configured and effective rights, relationship, selection,
  revision, readiness and any pending evidence. Replace only directory settings
  with the checked revision, preserving other capabilities. Keep enrollment
  reads owner-only. Separately POST `/{clientId}/migration-decisions`
  (`resolveDirectoryGrantMigration`) for revocation or explicitly reviewed
  enrollment and rights. Never auto-enroll from prior reads. CLI #617 and both
  portal views #597 must use the same operations.

### Application directory reads

| Source | Request | Spec | Target | Operation ID | Owner |
| --- | --- | --- | --- | --- | --- |
| v1 | `GET /O/member-directory/{memberId}` | - | `SCIM GET /Users/{id}` | `getUser` | #619 |
| v1 | `POST /O/member-directory/search` | - | `SCIM POST /Users/.search` | `searchUsers` | #619 |
| v1 | `GET /O/group-directory/{groupId}` | - | `SCIM GET /Groups/{id}` | `getDirectoryGroup` | #620 |
| v1 | `POST /O/group-directory/search` | - | `SCIM POST /Groups/.search` | `searchDirectoryGroups` | #620 |
| v1 | `POST /O/group-directory/lookup` | - | `SCIM POST /Groups/.search` | `searchDirectoryGroups` | #620 |
| v1 | `GET /enrolled-organizations/{organizationId}` | - | `SCIM GET /EnrolledOrganizations/{id}` | `getEnrolledOrganization` | #595 |
| v1 | `POST /enrolled-organizations/search` | - | `SCIM POST /EnrolledOrganizations/.search` | `searchEnrolledOrganizations` | #595 |

These are application-only reads. Issue a new SCIM audience token for one
organization under #618. The path no longer chooses the tenant. Exact User
lookup allows lookup or full read, enumeration needs full read. Return the
permanent UUID as both `id` and `userName` with `displayName`. Apply group
visibility before counting and omit rosters. Replace batch group lookup with
up to 100 distinct ID equalities joined by `or`. Restrict enrolled organizations
to the owner grant and return the relationship. Replace substring/cursor
queries with supported filters and one-based SCIM pages. An arbitrary ID
substring has no exact replacement. Use equality for IDs. Never reuse the
old cursor. Preserve hidden-resource 404, permission 403, invalid-token 401
and SCIM errors. Record operation, outcome, tenant, client, request ID and time.
The [issuer profile](scim.md#migrating-directory-readers) also supports
collection GET and discovery. Existing management tokens cannot cross audiences.

[#930](https://github.com/zhizhun-tech/memberid/issues/930) adds the issuer-only
[`lookupDisplayNames`](scim.md#display-name-lookup) operation at
`POST /scim/v2/DisplayNameLookup`. It has no management predecessor.

## Caller map

### Portal and issuer

The [portal](https://github.com/zhizhun-tech/memberid/blob/caf1944e5f49cafb9b15943fc5f0b3f563613b66/web/src/App.tsx) currently calls the shared surface through
its own listener. For the following actions use explicit BFF methods with
the same management ID, method and suffix under `/bff/v1`. The BFF owns
browser state and maps only the needed fields through the internal SDK
(#612). Route availability alone never adds a BFF method. Keep the workstation
and application-only operations off the browser listener.

| Current workflow | Management operations or workflow family | Browser owner |
| --- | --- | --- |
| Open pages, resume, logout, switch identity, account link, cancel or complete confirmation | [Browser state and assets](#browser-state-and-assets) and issuer flows below | #622–#624 |
| Organization navigation and settings, Member list, search and detail, administrator and credential changes | [Organization and Member operations](#organizations-and-members), including login slug, username, email, password and role changes | [Portal](admin-portal.md#organizations-and-members) · [TestPortalPeople](https://github.com/zhizhun-tech/memberid/blob/caf1944e5f49cafb9b15943fc5f0b3f563613b66/internal/oidcprovider/portal_people_integration_test.go) · #625 |
| Member lifecycle, bindings, sign-in diagnostics and grant inspection | Review and change authority, inspect and change bindings, query eligibility and immutable updates, `checkMemberSignIn`, `listMemberGrants`, `listGrantAPIScopes` | [Member access](admin-portal.md#member-access) · [TestPortalMemberAccess](https://github.com/zhizhun-tech/memberid/blob/caf1944e5f49cafb9b15943fc5f0b3f563613b66/internal/oidcprovider/portal_member_access_integration_test.go) · #625 |
| Edit groups and transfer Members, inspect impact and events | [Groups and history](#groups-and-history) including both roster directions and retained authentication detail | [Portal](admin-portal.md#groups-and-history) · [TestPortalGroupsAndHistory](https://github.com/zhizhun-tech/memberid/blob/caf1944e5f49cafb9b15943fc5f0b3f563613b66/internal/oidcprovider/portal_groups_integration_test.go) · #625 |
| Manage providers and verify connections | [Provider operations](#providers-and-provisioning) through the single DingTalk credential workflow, including deletion review | [Portal](admin-portal.md#identity-providers) · [TestPortalProviders](https://github.com/zhizhun-tech/memberid/blob/caf1944e5f49cafb9b15943fc5f0b3f563613b66/internal/oidcprovider/portal_providers_integration_test.go) · #625 |
| Add employees | [Directory operations](#providers-and-provisioning) including all-source and per-platform lists, search, single provisioning and reviewed imports of 1–50 employees | [Portal](admin-portal.md#employee-import) · [TestPortalEmployees](https://github.com/zhizhun-tech/memberid/blob/caf1944e5f49cafb9b15943fc5f0b3f563613b66/internal/oidcprovider/portal_employees_integration_test.go) · #625 |
| Register, update, publish, disable and rotate OIDC clients. Manage private logout destinations | [Application management](admin-portal.md#manage-applications) covers all 15 matching registration, audience, status and logout operations. [Portal tests](https://github.com/zhizhun-tech/memberid/blob/caf1944e5f49cafb9b15943fc5f0b3f563613b66/internal/oidcprovider/portal_registration_integration_test.go) compare an independent client, actor attribution, rejected revisions and one-time delivery | #626 |
| Enroll or withdraw OIDC applications, set defaults, application login, authentication, admission and visible groups | [Consuming organization](admin-portal.md#manage-applications) covers all 14 OIDC use operations. [Portal tests](https://github.com/zhizhun-tech/memberid/blob/caf1944e5f49cafb9b15943fc5f0b3f563613b66/internal/oidcprovider/portal_use_integration_test.go) cover two organizations, method restrictions, admission, lost access and stale activation IDs | #626 |
| Inspect metadata, register, update, retire, enroll and withdraw SAML applications. Manage policies and NameIDs | [SAML applications](admin-portal.md#manage-applications) covers all 16 SAML operations. [Portal tests](https://github.com/zhizhun-tech/memberid/blob/caf1944e5f49cafb9b15943fc5f0b3f563613b66/internal/oidcprovider/portal_federation_integration_test.go) cover owner revisions, consumer restrictions, admission, subject stability and retirement | #626 |
| Manage API resources, verifiers, access and delegations | [API authorization](admin-portal.md#api-authorization) covers all 12 matching operations. [Portal tests](https://github.com/zhizhun-tech/memberid/blob/caf1944e5f49cafb9b15943fc5f0b3f563613b66/internal/oidcprovider/portal_api_integration_test.go) cover review drift, Member previews, separate actors, rotation and withdrawal | #626 |
| Manage application authority | [Application identities](admin-portal.md#application-identities) covers all five application identity operations. [Portal tests](https://github.com/zhizhun-tech/memberid/blob/caf1944e5f49cafb9b15943fc5f0b3f563613b66/internal/oidcprovider/portal_authority_integration_test.go) cover administrative assignment and provider-specific grants | #626 |
| Review and change directory access from application details or the organization grant list | [Directory grants](admin-portal.md#directory-grants) covers all four #616 operations. [Portal tests](https://github.com/zhizhun-tech/memberid/blob/caf1944e5f49cafb9b15943fc5f0b3f563613b66/internal/oidcprovider/portal_directory_grants_integration_test.go) cover review conflicts, disabled clients, owner and consumer rights, pending decisions and caller attribution | #597 |

[Issuer self-service](https://github.com/zhizhun-tech/memberid/blob/caf1944e5f49cafb9b15943fc5f0b3f563613b66/internal/oidcprovider/http.go) stays at the issuer.
The following workflow IDs identify form handlers, with ownership for the
portal handoff in #624. Use the Member selected by issuer evidence. Check
session, binding, form Origin and CSRF as applicable. Never transfer an
existing binding by matching a contact attribute.

| Existing route, retained | Workflow IDs and behavior |
| --- | --- |
| GET and POST `/account` | `showAccount`, `setFirstLoginName` (S5). Check self-service policy and conflicts |
| GET and POST `/account/link/phone` | `showPhoneLink`, `submitPhoneLink` (S1, S2, S4). Send, cancel or verify before binding |
| GET and POST `/account/link/dingtalk` and `/account/link/feishu` | `showDingTalkLink`, `submitDingTalkLink`, `showFeishuLink`, `submitFeishuLink` (S1, S4). Start or cancel a provider-bound transaction |
| GET `/account/dingtalk/callback` and `/account/feishu/callback` | `completeDingTalkLink`, `completeFeishuLink` (S3 and its Feishu counterpart). Check state and external proof before committing |
| GET and POST `/account/sign-ins` | `listOwnSignIns`, `revokeOwnSignIn`. End a selected session or grant under the issuer's freshness and ownership rules |

### Workstation

The [standalone CLI](management-cli.md#command-migration) removes the
`remote` prefix and uses explicit profiles and the internal SDK. The
[remote commands](https://github.com/zhizhun-tech/memberid/blob/caf1944e5f49cafb9b15943fc5f0b3f563613b66/internal/managementcli/commands.go) below describe
the transitional launcher.

| Current `memberid remote` command | Current request | Destination |
| --- | --- | --- |
| `login` including `--fresh` | Printed `/oauth/authorize` URL with state and S256, GET `/memberid/callback` on IPv4 loopback, POST `/oauth/token` and `GET /api/organizations` before storing the session | `login` with nonce verification and `getCurrentAdministrator` as the probe. Require a fresh review after a challenge |
| `organization create` | POST `/api/organizations` with `displayName` | `createOrganization` |
| `member create` | POST `/api/O/members` with `displayName` | `createMember` |
| `member block`, `member unblock` | PATCH `/api/M` with `manualBlocked` true or false | `updateMember` |
| `administrator grant`, `administrator revoke` | PUT `/api/M/administrator` with `enabled` true or false | `setMemberAdministrator` |
| `request METHOD PATH` | GET, POST, PUT, PATCH or DELETE on the configured origin under `/api` or `/v1`, JSON from stdin for writes | Look up the mapped management operation above, allow only its documented method and path. No arbitrary host, browser state, SCIM or operator fallback |

[TestRemoteOrganizationCreate and TestRemoteMemberRouteUsesArgumentRoles](https://github.com/zhizhun-tech/memberid/blob/caf1944e5f49cafb9b15943fc5f0b3f563613b66/internal/managementcli/commands_test.go)
pin the six typed requests, including their verbs, paths and field values.
[Workstation tests](https://github.com/zhizhun-tech/memberid/blob/caf1944e5f49cafb9b15943fc5f0b3f563613b66/internal/managementcli/workstation/commands_test.go)
also exercise both typed and raw confirmations, isolated profiles, conflicts
and interrupted writes. The [HTTPS integration](https://github.com/zhizhun-tech/memberid/blob/caf1944e5f49cafb9b15943fc5f0b3f563613b66/internal/oidcprovider/workstation_integration_test.go)
checks actual login, authorization and attribution without the portal.

### Services and installation commands

The [current dispatcher](https://github.com/zhizhun-tech/memberid/blob/caf1944e5f49cafb9b15943fc5f0b3f563613b66/cmd/memberid/main.go) multiplexes service startup,
remote access and direct installation commands. Under #607, `serve` starts
as `memberid-identity`, `serve-management` as `memberid-management` and
`serve-console` becomes the static `memberid-admin-portal` plus
`memberid-admin-portal-bff` (#622–#623). Keep `memberid version` for the
workstation and report the coordinated version across builds (#627).

Under #608 prefix each **local** command below with `memberid-operator`
instead of `memberid`. Its complete command name is its operation identifier.
Retain local arguments and protected inputs where applicable. These commands
run with explicit installation access, report failures locally and never
substitute for a denied HTTP request. Keep operator attribution, existing
audit events and impact checks even where an administrator can obtain a
similar outcome remotely. Use #613 for normal remote administration.

| Current subcommands | Local responsibility and migration boundary |
| --- | --- |
| `config init`, `check`, `export-jwks` | Configuration and public key export |
| `database init`, `check`, `application-id-plan`, `upgrade-plan`, `upgrade`, `backup-check` | Explicit maintenance and backup validation. Never upgrade on startup |
| `database id-migration-plan` with no action or `create`, `verify`, `reconcile`, `export`, `verify-export`, `stage-config`, `verify-config`. Also `id encode`, `id decode` | Offline legacy ID mapping, manifest and handoff evidence only |
| `setup identities`, `setup reset-password`, `member set-password` | Bootstrap and recovery, protect one-time password delivery |
| `client add`, `show`, `rotate-secret`, `set-audience`, `set-backchannel-logout` | Installation registrations and protected client settings. Check drift explicitly and never rotate on startup |
| `organization create`, `member create`, `member block`, `member unblock` | Local O4, M4, M6. Preserve blocking impact and server-assigned IDs |
| `member email inspect`, `member email set`, `factor inspect`, `member bind-factor` | M10, B4, B2. Retain revision checks and the protected phone lookup |
| `administrator status`, `grant`, `revoke` | Local availability and A2–A3 recovery |
| `grant list`, `inspect`, `revoke` | Privileged inspection and targeted revocation, outside the portal metadata projection |
| `dingtalk inspect`, `configure`, `sync`, `reconcile`, `allow-system-member`, `cancel-system-member` | I1–I2 and I6–I7. Admission requires later provider verification and grants no administrator role |
| `saml sp apply`, `list`, `inspect`, `disable`, `retire`, `enable-use`, `withdraw-use` | Registration, use and retirement. Retain reviewed revision and ownership checks |
| `saml signing inspect`, `export-certificate`, `activate` | Protected signing operations |
| `saml nameid inspect`, `allocate`, `provision` | Preserve operator-specific ownership, format, uniqueness and historical access rules |

## Acceptance traces

See the [cutover acceptance record](management-cutover-acceptance.md) for the
per-operation HTTPS results, browser journeys, client comparison, directory
matrix and paired recovery rehearsal in #628.

Use an isolated PostgreSQL 18 instance and the [integration procedure](../CONTRIBUTING.md#postgresql-integration-tests).
Keep the baseline tests separate from evidence for the replacement
contracts. Repeat the indicated outcomes before cutover.

[`TestSCIMUsers`](https://github.com/zhizhun-tech/memberid/blob/caf1944e5f49cafb9b15943fc5f0b3f563613b66/internal/oidcprovider/scim_users_integration_test.go)
and [`TestSCIMGroups`](https://github.com/zhizhun-tech/memberid/blob/caf1944e5f49cafb9b15943fc5f0b3f563613b66/internal/oidcprovider/scim_groups_integration_test.go)
cover lookup restrictions, pagination, visibility changes and hidden data.
[`TestSCIMEnrolledOrganizations`](https://github.com/zhizhun-tech/memberid/blob/caf1944e5f49cafb9b15943fc5f0b3f563613b66/internal/oidcprovider/scim_enrollments_integration_test.go)
checks issuer-only clients over direct and proxied HTTPS, including schema
discovery, all three searches, denial, withdrawal and token revocation.
[`TestWorkstationDirectoryMigration`](https://github.com/zhizhun-tech/memberid/blob/caf1944e5f49cafb9b15943fc5f0b3f563613b66/internal/oidcprovider/workstation_directory_integration_test.go)
rehearses the schema 58 preflight, upgrade and administrator decisions from
the CLI without a portal.

[`TestDirectoryGrantReview` and `TestDirectoryMigrationDecisions`](https://github.com/zhizhun-tech/memberid/blob/caf1944e5f49cafb9b15943fc5f0b3f563613b66/internal/oidcprovider/directory_grant_integration_test.go)
exercise list and detail agreement, scoped replacement, stale review,
application denial, migration decisions and audit rollback over HTTPS.
[`TestDirectoryReviewConcurrentWithdrawal`](https://github.com/zhizhun-tech/memberid/blob/caf1944e5f49cafb9b15943fc5f0b3f563613b66/internal/identity/directory_grants_integration_test.go)
races a review with withdrawal. [`TestDirectoryUpgradeFrom58`](https://github.com/zhizhun-tech/memberid/blob/caf1944e5f49cafb9b15943fc5f0b3f563613b66/internal/identity/directory_migration_integration_test.go)
verifies a separate enrollment invalidates the historical preview.

| Scenario | Existing test and observation | Target evidence |
| --- | --- | --- |
| Grant review | [TestConsoleMemberGrantsAreScopedMetadata](https://github.com/zhizhun-tech/memberid/blob/caf1944e5f49cafb9b15943fc5f0b3f563613b66/internal/oidcprovider/console_member_grants_integration_test.go) checks the selected Member's grants. [TestMemberGrantScopes](https://github.com/zhizhun-tech/memberid/blob/caf1944e5f49cafb9b15943fc5f0b3f563613b66/internal/oidcprovider/grant_scope_inspection_integration_test.go) compares usable scopes and rejects another subject without changing the grant | #606 and #610 exercise list → select ID → get scopes with exact resource partitions and unchanged deadlines |
| Approval change | [TestAPIApprovalsAcrossOrganizations](https://github.com/zhizhun-tech/memberid/blob/caf1944e5f49cafb9b15943fc5f0b3f563613b66/internal/oidcprovider/api_access_integration_test.go) covers distinct approving organizations and a stale review | #611 checks authorized reads, proposed decisions, conflict and reread. #616 and #617 separately test directory grant review, revision conflict and explicit migration resolution |
| Sensitive write | [TestConsoleRecentAuthentication](https://github.com/zhizhun-tech/memberid/blob/caf1944e5f49cafb9b15943fc5f0b3f563613b66/internal/oidcprovider/console_confirmation_integration_test.go) challenges administrator removal, rejects altered state, target and replay, then accepts the reviewed write once | #609 and #624 verify bearer challenge, same Member, explicit resubmission, single audit effect and cancellation |
| Identity switch | [TestConsolePhoneIdentitySwitchPreservesIndependentAuthority and TestConsoleIdentitySwitchConsumesTheSourceSessionOnce](https://github.com/zhizhun-tech/memberid/blob/caf1944e5f49cafb9b15943fc5f0b3f563613b66/internal/oidcprovider/console_identities_integration_test.go) check independent roles, stale CSRF and single consumption | #624 checks the new code flow and both identities. Failure leaves the previous valid session usable |
| Application-only request | [TestApplicationMemberDirectory](https://github.com/zhizhun-tech/memberid/blob/caf1944e5f49cafb9b15943fc5f0b3f563613b66/internal/oidcprovider/member_directory_integration_test.go) checks a granted application's search, lookup, candidate check, isolation and withdrawal of authority | #619 and #595 run SCIM lookup, denied enumeration, downgrade and audience isolation. #610 keeps eligibility on management |
| Listener and create semantics | [TestManagementAuthenticationAndListenerSeparation and TestStandaloneCreatesAllocateIdentityIDs](https://github.com/zhizhun-tech/memberid/blob/caf1944e5f49cafb9b15943fc5f0b3f563613b66/internal/management/http_integration_test.go) exercise bearer admission and server-assigned IDs. `TestManagementProbeRequiresBearer` verifies anonymous 401 and authenticated 200 with a stub verifier | #607 and #610 check listener boundaries, canonical create response and no implicit enrollment |
