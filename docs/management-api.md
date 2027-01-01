# MemberID management API

The [independent management service](service-boundaries.md) accepts explicitly configured HTTPS origins. A restricted and a public route can reach the same API. Both enforce the bearer, authorization and audit rules below.

The [OpenAPI document](../internal/contracts/management.json) defines the supported
`/api/v1` requests, response schemas and operation IDs. The [Admin Portal BFF](portal-bff.md),
[workstation CLI](management-cli.md) and customer clients are subject to the same
checks. See the [breaking-change guide](management-cutover.md) for replacements.

## Administrator context under /api/v1

The [management service](service-boundaries.md) accepts these requests at either
configured HTTPS entrance. Use the same signed-in Member flow described below.
The exact resource stays `ISSUER/management`. Send only the Member access
token in a single Authorization header. An Origin or Cookie header on a
bearer-authenticated request is rejected. An application token cannot act
as a signed-in Member, even when assigned an administrator role.

1. Call `GET /api/v1/me`. The response contains `memberId`, `organizationId`,
   `displayName`, `platform`, `recentlyAuthenticated` and `sourceGrantId`.
   Use the optional `organizationName` to label the Member's home organization.
   Cap local deadlines by `grantExpiresAt` and the optional `grantAbsoluteExpiresAt`.
   The first can advance on renewal. The second is omitted when there is no hard upper bound.
   Neither is the expiry of the current bearer.
   A platform administrator can operate across organizations. Other
   administrators are scoped to their organization. These are display hints.
   The service rechecks authority and required freshness for each change.
   No role is added to ordinary login claims.
2. To offer identity switching, call `GET /api/v1/me/identities`. A phone
   login lists eligible administrator Members bound to that verified factor,
   including the caller. A password login returns an empty list even if a
   phone is also bound. Page through `items` using `nextAfter` as `after`
   and an optional `limit` from 1 to 100 (default 50).
3. Keep the initiating session, source grant reference and selected Member
   together. Complete a new code flow for the selection with the same client.
   Verify the callback and subject. Using **the new access token**, send
   `POST /api/v1/me/identity-switch-checks` with `Content-Type: application/json`
   and the following fields.

   ```json
   {"sourceGrantId":"11111111-1111-4111-8111-111111111111","targetMemberId":"22222222-2222-4222-8222-222222222222"}
   ```

   A 204 confirms that both grants are live for different eligible Members,
   the same client, the same phone factor and the original SSO session.
   A validly formatted but unknown or mismatched reference yields 403.
   The reference grants no access. This check creates no session and
   transfers no role. Only after success may the client atomically replace
   the unchanged initiating session. Keep its absolute limit, rotate CSRF
   and invalidate stale views. A failed switch leaves the original login intact.

### Request correlation and failures

The service returns `X-Request-ID` on these API responses. A client can
provide one canonical lowercase UUIDv4 per request. A missing, repeated or
malformed value is replaced. This value confers no authority or idempotency.
Management events retain the actor and separately record the verified bearer
client in `snapshot.callingClientId`. Versioned operations also carry the
correlation ID into event snapshots as `requestId`. Existing records stay
unchanged. Reads and switch checks write no management event.

Errors use [Problem Details](https://www.rfc-editor.org/rfc/rfc9457.html)
with `application/problem+json`, `title`, numeric `status`, stable `code` and
`requestId`. For example, a rejected bearer returns 401 with
`WWW-Authenticate: Bearer error="invalid_token"` and the following body.

```json
{"title":"Unauthorized","status":401,"code":"invalid_token","requestId":"33333333-3333-4333-8333-333333333333"}
```

| HTTP result | Client action |
| --- | --- |
| 400 or 415 | Correct the exact query or JSON object. Use unique case-sensitive fields and no nulls. Request bodies are limited to 32 KiB, except for API Resource creation (POST on the collection) and editing (PATCH on the resource), which accept up to 256 KiB. |
| 401 with a bearer challenge | Obtain a valid management access token. On `insufficient_user_authentication` with `max_age="300"`, use [fresh authentication](#recent-authentication) and explicit review. |
| 403 | Stop the denied action. A valid token can outlive an administrator assignment. |
| 409 on a conflicting change | Read current state again and review before submission. |
| 503 | The service could not verify the operation. Retain the session and retry reads after recovery. |

Never automatically replay a write after renewal, sign-in or an uncertain
result.

## Organizations and Members under /api/v1

`POST /api/v1/organizations/{organizationId}/members/{memberId}/sign-ins/revoke`
accepts an empty JSON object. Confirm the organization, Member and impact
before submitting. A successful response returns both target IDs. The
operation ends prior sign-ins and all application grants for that Member,
including offline access, and queues logout for participating applications.
It preserves credentials and other Members sharing the same sign-in.
Independent application sessions and offline JWT validation may continue.
Each submission also covers fresh logins made since an earlier request.
Do not automatically retry after an uncertain result.

Organization administrators may target their own organization. Platform
administrators may target any organization, including the system organization.
Interactive administrators need [recent authentication](#recent-authentication).
An application identity needs a current administrator assignment with the
same scope. Registration and delegated consent alone give no authority.
Ordinary Members use [My sign-ins](account-linking.md#my-sign-ins) for themselves.
The committed `member.signIns.revoke` event records the actor, target and grant count.

Use the [management contract](../internal/contracts/management.json) for the
exact request, response and error shapes. Replace superseded clients at
[cutover](management-cutover.md). Use a management bearer for the target
operations, including the application candidate check. Omit unused query
parameters. Only the explicitly documented fields are accepted.

| Workflow | Example requests and decisions |
| --- | --- |
| Organizations | `GET /api/v1/organizations?limit=10` lists the caller's scope. `GET /api/v1/organizations/{organizationId}?view=detail` also returns the login slug. Compare `expectedSlug` when replacing it. |
| Creation | `POST /api/v1/organizations` and `POST /api/v1/organizations/{organizationId}/members` accept `{"displayName":"Example"}`. Expect 201 and a server-assigned record. A timeout does not make these safe to repeat. Use `POST /api/v1/organization-enrollments` for [atomic enrollment](#atomic-organization-enrollment) with a persisted idempotency key. |
| Scoped search | `GET /api/v1/organizations/{organizationId}/members?q=Example&status=active&limit=10` returns a page of Member records. Pass `nextAfter` as `after`. The limit range is 1–100 with a default of 50. Add `view=assignments` for administrator IDs. Filtering by `administrator=yes` or `administrator=no` also requires assignment list permission. Only platform administrators can use `GET /api/v1/members`. |
| Member details | `GET /api/v1/organizations/{organizationId}/members/{memberId}` returns the record alone. Add `view=detail` for the separately authorized bindings, login names, email, lifecycle and assignments. Read `/email` before changing the address. An explicit empty address clears the assertion at the supplied revision. |
| Safe retries | `PUT /api/v1/organizations/{organizationId}/members/{memberId}/updates/{updateId}` with `{"manualBlocked":true}` returns 201 and the receipt in `Location`. GET that URL after uncertainty. An identical authorized retry returns 200 with the saved receipt. A different change under that ID returns 409. Ordinary PATCH does not carry this guarantee. |
| Access review | Use the Member's `/administrator`, `/bindings`, `/login-name`, `/password` and `/password/reset` operations. Replace the old password PATCH with login-name PUT and an explicit `expectedUsername`. Password issuance and reset require fresh platform authority. Preserve the [impact confirmation](#administrator-access-review) on protected changes. Operator recovery stays local. |
| Lifecycle | Read the Member's `/lifecycle`, POST the proposal to `/lifecycle/preview`, then PUT that same proposal with the reviewed `confirmation` to `/lifecycle`. Recheck the state on conflict. For an external authority, preview can proceed without current evidence. Confirming a rehire [verifies employment live](directory-synchronization.md#detecting-a-return) before committing. A rehire applies current assignments and preserves independent manual blocks. See the [client migration](database-upgrades.md#retiring-departure-snapshots). |
| Eligibility | `POST /api/v1/eligibility` checks a single exact binding. `POST /api/v1/organizations/{organizationId}/member-eligibility` accepts `{"memberIds":["22222222-2222-4222-8222-222222222222"]}`. It returns only eligible IDs under the caller's current Member list or full directory read permission. Keep the management audience. SCIM does not perform this check. |
| Access diagnostics | Use the Member's `/sign-in-checks`, or list `/grants` and read `/grants/{grantId}/api-scopes`. Only `checked` includes the resource partitions. Treat `unavailable` as unknown. Expired, revoked and ineligible grants also omit the partitions. A read cannot grant or extend access. |

## OIDC and SAML under /api/v1

Use the [management contract](../internal/contracts/management.json) for the
exact request, result and operation ID. The examples below use
`O = /api/v1/organizations/{organizationId}`. Use the publishing organization's
ID to manage a registration and the consuming organization's ID to manage
its use. Each request needs its own authority. Knowing the client or service
provider ID conveys none.

| Task | Request | Review |
| --- | --- | --- |
| Register an OIDC application | `POST O/oidc-applications` | Read `GET O/oidc-applications` for owned registrations, issuer and URL rules. The unscoped `/api/v1/oidc-applications` collection requires platform authority. |
| Edit or rotate a client | `PATCH O/oidc-applications/{clientId}` or `POST O/oidc-applications/{clientId}/rotate-secret` | Include `expectedRevision`. Send only `enabled` and the revision for a status edit. For a configuration edit send the name, redirect lists and refresh selection together. |
| Inspect or enroll an OIDC application | `GET O/oidc-application-uses/{clientId}` then `PUT O/oidc-applications/{clientId}/enablement` | The owner controls `/audience` and `/status`. The enrollment body is `{"enabled":true}`. A shared client does not grant the consumer access to the owner's configuration. |
| Manage OIDC policies | `GET` or `PUT O/oidc-sign-in-policy` and `O/oidc-applications/{clientId}/sign-in-policy` | The default applies to enrolled external applications. Per-use policy can inherit or block. A consumer can explicitly allow. Group visibility is a separate reviewed selection under `/group-visibility`. |
| Configure private logout | `/api/v1/oidc-private-logout-destinations` | Requires platform authority. Use a fresh Member login for writes. PUT and DELETE take `expectedRevision` in the body. |
| Read issuer metadata | `GET O/saml-identity-provider` | The service checks the configured issuer and returns only public certificate information. |
| Register SAML | `POST O/saml-service-providers` | Creation returns 201. For PUT echo the full settings, assigned ID and revision. POST to `/{serviceProviderId}/retire` with the current revision for permanent retirement. |
| Manage SAML enrollment | `GET O/saml-application-uses/{serviceProviderId}` then `PUT O/saml-service-providers/{serviceProviderId}/enablement` | An enrolled Member administrator can inspect `O/saml-application-uses/{serviceProviderId}/name-ids/{memberId}`. PUT `{}` there to allocate once. Operator-only legacy provisioning and recovery remain local. |

For example, create an enrollable OIDC registration with this body.

```json
{"displayName":"Workspace","redirectUris":["https://rp.example.test/cb"],"audience":"enrollable"}
```

Save the returned `clientSecret` securely. Only create and rotation supply a
secret. Rotation requires recent authentication. The following full SAML
example permits unsigned requests for a synthetic test service provider.

```json
{"entityId":"urn:example:saml","acsUrl":"https://rp.example.test/acs","displayName":"Partner","allowUnsignedRequests":true,"enabled":true,"enrollmentMode":"open"}
```

For either protocol, read `/authentication-policy` under the application
before replacing the complete method settings. Consumers echo the publisher
methods. Read `/member-admission` and send its `activationId` and `revision`
with the selected IDs. For example, a selected rule with two empty lists
admits nobody.

```json
{"revision":1,"activationId":"11111111-1111-4111-8111-111111111111","mode":"selected","memberIds":[],"groupIds":[]}
```

Use `GET .../member-admission/members/{memberId}` to check direct and group
matches. Withdrawal ends dependent rights. Re-enrollment requires a fresh
review, even when the numeric revision matches an earlier decision.
On HTTP 409, read the current registration or policy and review the change
again.

## Groups and history under /api/v1

Use the [group operations](#member-groups). The two sides of the roster share the same revisions. For example,
to remove a Member from one group, start at
`/api/v1/organizations/{organizationId}/groups/{groupId}`.

1. Read the group. With revision 2, send
   `{"revision":2,"remove":["MEMBER_ID"]}` to `POST …/members/preview`.
2. Review the effects and send the same request with
   `"removalReview":"REVIEW_FROM_PREVIEW"` to `PATCH …/members`.
   A change to application access can invalidate the review even when the
   group revision stays 2. On 409 reload the group and review again.
3. For a transfer across groups, preview and commit once on the
   [Member side](#transfer-a-member-between-groups). For group deletion,
   supply the displayed revision, count and any `applicationImpact`.
   After a timeout, reread the roster before deciding whether to retry.

Use `GET /api/v1/events?groupId=GROUP_ID&action=group.member` for
[group history](#group-operation-history). For retained sign-in events,
use `GET /api/v1/organizations/{organizationId}/authentication-events?limit=10`.
Append `/{eventId}` to the collection for detail. Keep the same filters and
pass `nextAfter` as `after` to continue a list. Both organization views omit
global session and factor references. Expired, absent and out-of-scope
events return 404 on detail. Only platform administrators can use
`/api/v1/authentication-events` and its detail route.

## Identity providers and employee provisioning under /api/v1

Start at `/api/v1/organizations/{organizationId}`. These operations manage
the upstream connections used by MemberID and import selected employees.
They do not grant directory read access to a downstream application.

- `GET …/providers` returns the providers and callback URLs. For example,
  `POST …/providers/feishu` accepts
  `{"displayName":"Team","tenantId":"TENANT","clientId":"APP","clientSecret":"SECRET","enabled":true}`.
  Save the returned `id` and `revision`. Credentials are write-only. For a
  settings change use `PUT …/providers/{kind}/{providerId}` with the original
  tenant and client, the reviewed settings and `expectedRevision`. Omit
  `clientSecret` to preserve the stored credential.
- To map [Member profile fields](directory-synchronization.md#primary-source-and-profile-fields), include `profileMapping` in the
  provider PUT. Pass `revision` from the listed mapping or zero for first
  setup, and `email` set to `email`, `enterpriseEmail` or `none` (local).
  Set `displayName` to `name`, `englishName` (Feishu only) or `none`.
  Select any [work profile](#member-work-profile) keys in `workFields`.
  Omit a selection to preserve it. An empty array restores local work
  profile editing. Omitting `displayName` preserves its current mapping. Member details
  include `displayNameSync` with provider ID, source field and sync status
  when a mapping applies. A local name change then returns a conflict.
  Omit the object to keep the current settings. The mapping revision is
  independent of the provider and callback revisions. Changes apply to
  existing and new Members managed by this connection.
- For a saved DingTalk or Feishu application with an HTTPS issuer, use
  `directoryCallbackUrl` from the list for [DingTalk](dingtalk.md#https-delivery)
  or [Feishu](feishu.md#directory-events) event delivery.
  To set or replace credentials, include `directoryCallback` in the provider
  PUT with `token`, `encryptionKey` and its own `expectedRevision`. Use the
  listed `callbackRevision` or zero for first setup. Supply the ordinary
  provider revision separately. Omission preserves the callback credentials.
  Replacing the pair alone leaves sign-ins and the provider revision intact.
  Both secrets are write-only. Audit records indicate replacement.
  For Feishu, use the Verification Token and Encrypt Key. Set
  `directoryEventsEnabled` on PUT to opt in or return to polling only.
  Omission retains the current setting. An absent value on GET means off.
  Only the operator selects the installation transport.
  The [Management CLI](management-cli.md) accepts the same PUT through
  `memberid request` with protected JSON on standard input.
- For a single DingTalk connection, `GET …/dingtalk-application` and
  `PUT …/dingtalk-application` retain the narrower credential workflow.
  Supply `corpId`, `clientId`, `clientSecret` and `expectedRevision` (0 on
  creation). If multiple connections exist use the provider ID instead.
- From the provider record, `POST …/check` tests the stored credentials.
  `POST …/directory-check` with `{"query":"Example"}` separately tests the
  directory. Inspect each diagnostic field even on HTTP 200.
- Before `DELETE …/providers/{kind}/{providerId}`, read its
  `/deletion-impact`. Send `revision` as `expectedRevision`, repeat
  `affectedMembers` and `losingLastSignIn`, and send `confirmation` in
  `MemberID-Confirm-Impact`. On 409 reload the preview and review the current
  effects. Matching counts alone cannot authorize a deletion. A retry of
  a confirmed deletion of that exact source is safe.

Use the [employee import](#provision-a-member-from-the-dingtalk-directory)
and [batch review](#review-and-add-up-to-50-employees) examples below. Start with `GET …/directory/sources` and keep
the same `providerId` for the whole selection. Search permission never
includes provisioning. Direct provisioning grants exclude administrator
previews and batch operations. A changed batch outcome yields HTTP 409
with `review_changed`. Refresh the affected row before confirming again.
Provider failures use the [standard error response](#request-correlation-and-failures).
When present, `operation` names the failed step and `requestReference`
identifies the provider diagnostic in local logs.

### Organization Member fields

The initial ownership model is provisional. An organization administrator
defines local text fields once and can reuse them across applications.
An application registration carries no authority to administer another
organization's fields. An unconfigured field is absent from SAML, OIDC
and SCIM. No directory source populates these values.

Use the following paths under `/api/v1/organizations/{organizationId}`.
Read arrays in the response's `items` property.

| Method and path | Request and result |
| --- | --- |
| GET `/member-fields` | Read each definition's permanent UUID `id`, technical `key`, display `label`, `revision`, populated `valueCount` and deletion `review`. |
| POST `/member-fields` | Send `{"key":"staff_code","label":"Staff code"}` to create a text field. |
| PUT `/member-fields` | Send `id`, `revision` and a replacement `label`. The ID, key and values stay intact. |
| GET `/members/{memberId}/custom-fields` | Read `fieldId`, `key`, `label`, `value` and the value's own `revision` for each active definition. |
| PUT `/members/{memberId}/custom-fields` | Send one `fieldId`, its last value `revision` and a string `value`. An empty string clears the value. |
| POST `/member-fields/delete` | After reviewing permanent loss, send `id` and `review` from the current definition. Success returns the removed ID. |

Keys are case-sensitive within the organization. Begin with an ASCII
letter and use up to 64 ASCII letters, digits or underscores. Labels
accept 1–128 characters and values up to 1024, without surrounding
whitespace or control characters. New values start empty at revision
zero. Equivalent saves preserve revisions and add no change event.
Read again after a 409 conflict. Audit events identify the field and
revision without recording private values.

For a referenced field, GET also returns `mappings` identifying each
application, its display name, shared output key, signed name and operation.
Review both join inputs and direct uses through this list. Returning from
the preview without submitting leaves the field untouched. The same
confirmed delete removes these local mappings and all values in one
transaction. Changes to the displayed impact invalidate the review.

Deletion permanently clears all the organization's Member values for the
field. Only its UUID reservation and historical audit evidence remain.
Reusing a key always creates an empty field with a new UUID. This deletion
rule is settled even if the ownership model changes.

### Directory sync review

Under `/api/v1/organizations/{organizationId}`, administrators can use
[these operations](management-operation-catalog.md) to review current
problems. The Admin Portal uses the same paths under `/bff/v1` with
its usual session, CSRF and write review checks.

- GET `/directory-sync` returns up to 50 non-departed Members with
  mapped field problems or no login username. Pass `nextAfter` as
  `after` for the next page. Each problem identifies the affected field,
  mapped source and current reason. A pending read, confirmed empty
  optional value, invalid input and unavailable value are distinct.
  Explicit permission denials and throttling have separate reasons.
  Unmapped fields stay local and have no sync problem.
- POST `/members/{memberId}/directory-sync` for a ready primary binding.
  Copy `bindingId`, `mappingRevision` and `usernameSource` from the row
  and select one `action`. A conflict requires another review. On a
  provider error, check the connection and reload the list before retrying.

| Action | Result |
| --- | --- |
| `retryProfile` | Read all mapped fields. `retried` means the read completed. Review the refreshed list for unresolved fields. Audit the administrator request as `member.profile.retry` and record changed values under the existing directory audit rules. |
| `fillUsername` | Apply the [username rule](#initial-directory-usernames) to a fresh read for a Member still missing a username. Return `assigned`, `missing`, `invalid` or `taken`. A successful assignment uses the existing login-name audit and creates no password. |

Neither operation reactivates a Member or renews employment evidence.
A later regular check can resolve a field independently of the review.

### Member work profile

Use GET and PUT on
`/api/v1/organizations/{organizationId}/members/{memberId}/work-profile`
with Member administration rights in the selected organization. GET on
an existing Member without a profile returns four empty strings and
revision zero. PUT replaces all four values using the last read revision.

```json
{
  "employeeId": "00037",
  "department": "Finance",
  "jobTitle": "Analyst",
  "employeeHireDate": "2025-01-02T09:30:00+08:00",
  "revision": 0
}
```

Send an empty string to clear a field. Supply all five keys. The first
three fields accept up to 256 characters without surrounding whitespace.
Use RFC 3339 with a time zone for the hire date. Reads use UTC with up to
microsecond precision. A stale revision returns 409. An equivalent save
preserves the revision. The `member.workProfile.update` audit event records
the actor, organization, Member, changed field names and revision transition
without copying the profile values.

GET includes a read-only `sync` entry for each mapped field, with
`providerId`, `sourceField` and the current status. Omit `sync` on PUT
and send unchanged values for mapped fields. A local change to a mapped
field returns 409. Administrators edit unmapped fields locally. Employee IDs
preserve leading zeros and may repeat. Never use them to identify or link
accounts. Department names do not assign groups. Hire dates do not
activate Members.

| Integration | Effect of saving a work profile |
| --- | --- |
| SAML | No default attribute changes. Only explicitly configured sources may be released. |
| OIDC | No new ID Token or UserInfo claims, including under `profile`. |
| SCIM | No additional User attributes. Potential mappings to enterprise `employeeNumber`, enterprise `department` and core `title` are deferred. No hire-date mapping is assumed. |
| Directory sources | [Primary connection mappings](directory-synchronization.md#work-profile-sources) can update selected fields. No outbound provisioning. |

The department field holds one primary department name.

## Signed-in Member access

Administrators on workstations can use the [remote CLI](management-cli.md) with a public CLI registration. Backend clients use the confidential client flow below.

1. In the protected deployment environment, register a confidential Member client with `memberid-operator client add --directory INSTALLATION --system --management-access --redirect https://admin-client.example.test/callback`. Deliver its generated client ID and secret to the client backend. The protected registration permits requesting management access. It assigns no management role.
2. Start the [Authorization Code flow with S256 PKCE](oidc.md). Include the registered callback, state, nonce, `scope=openid memberid.management` and `resource=ISSUER/management`. Replace `ISSUER` with the exact configured issuer. The administrator signs in as a specific Member.
3. At the discovered token endpoint, authenticate with `client_secret_basic` and exchange the code with the original callback and PKCE verifier. Send the **access token** in `Authorization: Bearer ACCESS_TOKEN` to the management origin, for example `GET /api/v1/organizations`. The resource identifier in the token names the API independently of its network address. Protect network connections with HTTPS.
4. Send JSON mutations to the management API. For instance, `POST /api/v1/organizations` accepts `{"displayName":"Example organization"}`. A platform administrator can also send the [atomic enrollment](#atomic-organization-enrollment) body to `POST /api/v1/organization-enrollments` and retrieve the original receipt with `GET /api/v1/organizations/{organizationId}/enrollment`. These routes return HTTP 200 on success. A replay checks current authority before returning the original receipt.

The management listener verifies the issuer's signature, token type, expiry, intended audience, scope and live grant. The token ID must resolve to a single server-side token record. Its source selects the application or Member verification path, which also checks the subject, client and organization against the stored assignment or grant. Each operation checks the current role or the specific application grant it requires. Ordinary application tokens, ID Tokens, a client secret by itself, and Admin Portal cookies cannot authenticate this interface. OIDC and SAML sign-in disclose no management role to registered applications.

The Admin Portal uses a separate [BFF session](portal-bff.md) to hold the Member credentials and protect browser operations.

## Recent authentication

The [protected operations](admin-portal.md#review-a-sensitive-change)
have the same five-minute requirement for Member access tokens on `/api/v1`, including `PUT /api/v1/organizations/{organizationId}/dingtalk-application`.
The server checks the authentication that issued the grant. Refresh and token
issuance times cannot satisfy this check independently.

An otherwise authorized request with stale authentication receives HTTP 401,
the error `insufficient_user_authentication` and the [RFC 9470 challenge](https://www.rfc-editor.org/rfc/rfc9470.html#section-3)
`WWW-Authenticate: Bearer error="insufficient_user_authentication", max_age="300"`.
Obtain a new authorization with `prompt=login` and `max_age=300`, verify the
issuer, signed authentication time, Member and organization, and ask the
administrator to review and submit again. Direct clients own this interaction.
The API keeps no pending mutation for Bearer clients. Never replay a failed
write automatically.

Client Credentials represent an application. They have no Member authentication
time and remain subject to their own current assignment and permission checks.
Installation operators retain the [protected recovery path](administration.md#bootstrap-and-recovery).

## Member groups

The [Admin Portal](admin-portal.md#groups-and-history) and management listener share the following operations at `/api/v1/organizations/{organizationId}/groups`. Platform administrators can manage any organization, including the system organization. Organization administrators can manage only their own ordinary organization. A [group directory grant](scim.md#group-reads) alone gives no access to these management operations. Ordinary Members cannot assign themselves.

Groups are flat, manual rosters. A Member can belong to any number of groups within the same organization. A group can be empty. Use the permanent UUIDv4 `id` to distinguish groups, even when their display names match. Changing a Member’s sign-in methods preserves membership. Groups confer no management role, bypass no eligibility check and add no claims or attributes to sign-in responses.

The table uses paths relative to the collection. All successes return HTTP 200. A group record contains `id`, `organizationId`, `displayName`, `description`, `revision` and `memberCount`.

| Request | Contract |
| --- | --- |
| GET collection | Page of group records. Optional `q` and `after`. |
| POST collection | Send `{"displayName":"On call","description":"Evening shift"}`. Returns a new group with revision 1 and zero Members. |
| GET `/{groupId}` | Group record with a `members` page of `{"id":"MEMBER_ID","displayName":"Example"}` entries and `applications` from the same snapshot. Use `after` for subsequent pages. Referenced groups include `applicationImpact`. |
| GET `/{groupId}/candidates` | Page of Members outside this group in the same organization, with the same two fields. Optional `q` and `after`. Includes blocked and unbound Members. |
| GET `/{groupId}/members` | Search the current roster with the same fields, `q` and `after` as candidates. |
| POST `/{groupId}/members/preview` | [Preview removals](#preview-membership-removals) at one group revision. |
| PATCH `/{groupId}/members` | Apply a reviewed set of additions and removals at one group revision. |
| PUT `/{groupId}` | Replace the metadata with `{"displayName":"Weekend","description":"","revision":1}`. Returns the current group record. |
| PUT or DELETE `/{groupId}/members/{memberId}` | Send `{"revision":2}` to add or remove one Member. Returns the current group record. |
| DELETE `/{groupId}` | Confirm the reviewed impact with `{"revision":3,"memberCount":1}`, adding `applicationImpact` when returned. Returns `{"deleted":true}`. |

Names require 1–128 characters and some non-whitespace text. A description accepts up to 512 characters with the same text rules or an empty string. Omitting it on create or replacement stores an empty string. Control characters are invalid. Each page has `items` in ascending ID order, up to 50 entries. Pass the optional `nextAfter` as `after` with the same filters. Search matches a literal case-insensitive substring of the name or ID. Trimmed queries allow up to 128 characters.

Read the group before changing it. Every metadata or membership change increments the same revision. At the current revision an unchanged write succeeds without an extra event or increment. Malformed input returns 400. Out-of-scope access returns 403. A missing group or Member in the selected organization returns 404, even for a platform administrator looking up an ID from another organization. An outdated revision or incorrect deletion count returns 409. Reload the group and review the new impact before confirming again.

For deletion, display the group ID, name, Member count and the detail's `applications` array of affected application IDs, display names and protocols (`oidc` or `saml`). Each application appears once. The `admission` and `visibility` flags identify which references will be removed. A visibility-only reference has no effect on sign-in. An application can also have `apiScopes` entries with `resourceId`, API `displayName`, local `scope` and `losingMembers`. This count covers group members losing their last matching path in that scope's list. Application admission is evaluated separately.

Include the returned `applicationImpact` string in DELETE whenever present. Missing or mismatched confirmation for a referenced group returns 409, including a changed scope policy or set of Members losing their last path since preview. Cancel by sending no request. Confirmation atomically removes this group, its memberships and all admission, visibility and API scope references. Each affected policy advances its revision and records an event. Direct selections and other groups remain. An empty restricted list stays closed. Creating a namesake starts with a new ID and empty roster.

The same transaction records `group.create`, `group.update`, `group.member.add`, `group.member.remove` or `group.delete` with the actor, organization and group record. Membership events identify the Member. Edits retain previous metadata and deletion retains the final name, ID and count.

### Group operation history

Use `GET /api/v1/events` with the existing operation history permissions. Platform administrators may select `organizationId` or read across organizations. Organization administrators default to their own organization and cannot select another. Both listeners accept these optional filters together.

| Parameter | Selection |
| --- | --- |
| `groupId` | Exact permanent ID of a current or retired group. |
| `memberId` | The Member recorded as the subject of the event. |
| `action` | One of `group.create`, `group.update`, `group.delete`, `group.member.add` or `group.member.remove`. Use `group.member` for both membership actions. |
| `before` | Exclusive event ID from the last row of the previous page. |

The service applies all filters before returning up to 50 `items` in descending event ID order. Keep the same filters for subsequent pages. A foreign group or Member cannot expand the selected organization. Invalid IDs, repeated filters and unsupported action values return 400.

Group events include `groupId` when the recorded group and organization can be resolved. Names in the snapshot describe the operation at that time. A rename preserves the timeline. A new group with a reused name starts a separate one. Deletion records the roster size and does not establish an individual removal for each Member. Missing identifiers are never reconstructed from a name. The existing history retention and access rules still apply.

### Preview membership removals

Send the current group revision and the IDs of 1 to 50 distinct Members to remove. A duplicate counts once. The request requires the same organization access as reading the roster and removing those Members. The Admin Portal sends its CSRF token. A preview uses one read-only snapshot and writes no membership, sign-in, grant or audit state.

```json
{"revision":3,"remove":["MEMBER_A","MEMBER_B"]}
```

The response contains an opaque `review` and an `effects` array. Each effect identifies the `memberId` and `application` by ID, display name and protocol. A Member outside this roster has no affected rules. A failed request yields no usable review.

| `kind` | Effect of losing this group |
| --- | --- |
| `admission` | The OIDC or SAML admission rule loses a qualifying path. |
| `scope` | A currently approved API permission loses a qualifying path. Identify it by `resourceId` and local `scope`. The API name is `resourceName`. |
| `visibility` | UserInfo can no longer disclose this group. Visibility alone has no effect on admission. |

For admission and scope rules, `direct` indicates a direct Member selection. The `remaining` array identifies other matching groups by ID and display name. When both are absent the Member loses the last path for that rule. Evaluate application admission separately from each scope. Existing blocks and grant requirements still apply. Applications control their own sessions and offline token checks may continue to succeed until expiry.

The Admin Portal always previews removals. API clients can omit `removalReview` to keep the existing behavior. The service still checks authority and revision, but changes to other qualifying paths can go unnoticed by that caller.

To confirm the reviewed change, copy `review` to `removalReview` in the single membership DELETE or the batch PATCH with the same revision and removal set. Other Members joining the group in this batch cannot affect those removals. The service rechecks authority, revision and the reviewed effects before writing anything. A changed path can cause a 409 even when counts match. Refresh and review again on conflict. Cancel by sending no write.

### Batch roster changes

Send the current group revision and one or both arrays of Member IDs.

```json
{"revision":3,"add":["MEMBER_A","MEMBER_B"],"remove":["MEMBER_C"]}
```

One transaction accepts 1 to 50 distinct Members. Repeated IDs in one array count once. An ID in both arrays, an empty change request or an oversized batch returns 400. The server checks each membership operation under the same permissions as individual edits. A foreign or missing Member returns 404 for an authorized caller. A stale revision returns 409. Any failure rolls back the full batch.

The response contains the updated `group` and three arrays of IDs, `added`, `removed` and `unchanged`. The group revision advances once if any membership changes. Each actual change records its own event. After a conflict or lost response, reload the roster and review any remaining differences before sending a new request.

### Groups for one Member

Use `GET /api/v1/organizations/{organizationId}/members/{memberId}/groups` for current memberships. Append `/candidates` for groups the Member can join. Both return the group collection format, accept `q` and `after`, and filter by membership before paging. The caller needs permission to read the Member and list groups in that organization. A directory grant alone gives neither. A Member outside the selected organization returns 404 to an authorized caller.

Use the group record's revision with the existing single membership PUT or DELETE. On conflict, refresh and review the current membership before submitting again.

### Transfer a Member between groups

Use the same Member path ending in `/groups`. Send a POST to `/groups/preview` relative to the Member to inspect the proposed final memberships, then PATCH `/groups` to apply them in one transaction. Each entry identifies a group and its current revision.

```json
{"add":[{"id":"WEST_ID","revision":4}],"remove":[{"id":"EAST_ID","revision":8}]}
```

Supply 1 to 50 distinct groups across both arrays. Other memberships stay unchanged. A duplicate or conflicting group returns 400. Each operation requires permission to read the Member and groups and to make every requested edit. A missing or foreign reference returns 404 for an authorized caller. A stale revision returns 409. Any failure rolls back every edit and event.

Both operations return group ID arrays `added`, `removed` and `unchanged`. The read-only preview also returns `review` and [effects](#preview-membership-removals). These include the new groups in `remaining`. A rule with `gained: true` starts matching. For UserInfo, `visibleGroupId` identifies the group whose disclosure changes. The Admin Portal sends the returned `review` alongside the original arrays on PATCH. API clients can omit it. A supplied review must still match the proposed changes and effects or the service returns 409.

The final roster preserves shared admission and scope eligibility. Losing the last qualifying path can revoke grants or end individual permissions. A separate removal followed by a later addition cannot undo that loss. New eligibility requires new authorization for the additional permissions. The next authorized UserInfo read reflects the final visible groups. Downstream sessions, including SAML sessions, remain under application control. Offline tokens may still validate until expiry.

Each changed group advances one revision and records a membership event with the actor and Member. Each event includes the same `changes.transfer` with the actual group additions and removals and their pre-change revisions. Unchanged groups produce no events.

## API authorization and application identities under /api/v1

Start with `O = /api/v1/organizations/{organizationId}`. Use the organization
acting in that step. The [live contract](../internal/contracts/management.json)
lists the request fields, response types and errors.

1. As API owner, `POST O/api-resources`. For example, register a permission
   with `{"displayName":"Reports","scopes":[{"name":"read","description":"Read totals"}]}`.
   To supply a custom HTTPS URI, first [verify the domain](#organization-domains).
   Use GET on the collection or item, then PATCH the item with
   `expectedRevision` and either `enabled` or the full name and scope list.
   Each scope takes `name`, `description`, an optional [permission mode](#permission-modes)
   and, for delegated use, [who can consent](#who-can-consent).
2. As a Member administrator of that owner, `GET O/api-resources/{resourceId}/verifiers`
   and POST to the collection to manage an introspection deployment. Use
   `{"operation":"issue","displayName":"Reports service","expectedResourceRevision":1,"organizationIds":["11111111-1111-4111-8111-111111111111"]}`
   to issue a credential for one organization. For existing policies include
   the verifier `id` and `expectedRevision`. Only issuing or staging a new
   credential returns the secret. Store it immediately.
3. Use `GET O/api-access/{clientId}/{resourceId}` and PUT the reviewed
   decisions to that path. An API owner may restrict requests. The client
   owner can declare permissions for advance review. The consumer decides
   which permissions to approve. Copy the current `review` into
   `expectedReview`. Never reuse evidence from another organization.
   A consumer can POST the same proposal to `/preview/{memberId}` below
   that path to compare effective permissions before saving. For example,
   this consumer decision restricts `read` to one Member.

```json
{
  "expectedReview": "REVIEW_FROM_GET",
  "decisions": [{
    "authority": "consumer",
    "scopes": ["read"],
    "selections": [{
      "scope": "read",
      "mode": "selected",
      "memberIds": ["22222222-2222-4222-8222-222222222222"],
      "groupIds": []
    }]
  }]
}
```

An explicit empty `scopes` list withdraws that decision. Re-read and review
after a 409. A preview never commits a decision.

To delegate a previously approved source permission, the consumer sends
`clientId`, `sourceId`, `sourceScope`, `targetId` and `targetScopes` to
`POST O/api-delegations`. Each participant reads `GET O/api-delegations/{delegationId}`
and sends `{"operation":"approve","expectedRevision":1}` with the current
revision via PUT. Only the source approval returns `actorClientId` and
`secret`. The actor requires all approvals. Withdrawal is permanent.

For a service client use `GET O/application-identities/{clientId}` to read
an existing assignment. PUT `{"enabled":true}` to `/administrator` there
as a Member administrator. The separate `/directory-provisioning` switch
takes a snapshot of existing DingTalk connections. GET or PUT
`/directory-access/{providerId}` for one connection, using for example
`{"access":"search"}`. Provider access never grants local directory read.

## Directory grants under /api/v1

The [display name lookup](scim.md#display-name-lookup) scope has no
management setting. This page's existing grants control the optional
Member and Group results. Only `enrollmentRead` reveals enrollment details.

Use `/api/v1/organizations/{organizationId}/directory-grants` for both the
organization's list and the application's detail view. Authenticate as a
Member administrator of that organization or a platform administrator acting
for it. The system organization is excluded. Application tokens cannot
inspect or approve these grants, including applications with an administrator
assignment. The [OpenAPI document](../internal/contracts/management.json)
and [Swagger UI](service-boundaries.md#optional-management-documentation)
describe the same four operations.

| Request relative to the collection | Result |
| --- | --- |
| GET collection | Configured or pending grants, including disabled clients, in client ID order. Pass an exclusive `after` from `nextAfter` and a `limit` of 1–100 (default 50). Optional filters are `clientId`, `status` (`active`, `inactive`, `pendingReview`) and configured `permission` (`lookup`, `read`, `groupDirectoryRead`, `enrollmentRead`). Full read also matches lookup. |
| GET `/{clientId}` | Current grant and review information. Start from application inventory for an eligible owned or enrolled client with no settings. It initially has all configurable grants off and revision zero. Unknown and hidden pairs return 404. |
| PUT `/{clientId}` | Replace all applicable directory settings. Administrator and provider assignments remain independent. |
| POST `/{clientId}/migration-decisions` | Resolve one pending historical record. The original evidence is retained. |

`configured` records administrator choices. `effective` reflects current
availability. Inspect `reason`, `credentialReady`, client and organization
status and `relationship` before making a change. `signInPolicy` and
`policyAllowsSignIn` describe the separate login policy. A blocked login can
coexist with directory access. An empty group selection exposes zero groups.
Use the application's `group-visibility` operation to review the selection.

For example, replace an enrolled consumer's full read with exact lookup while
leaving group read off.

```json
{"expectedRevision":4,"memberAccess":"lookup","groupDirectoryRead":false}
```

Choose `none`, `lookup` or `read` for Member access. Include the
`enrollmentRead` boolean for an owner and omit it for a consumer. When a
consumer still has revision zero, send its current `activationId` as
`expectedActivationId` to detect a withdrawal and re-enrollment before the
first grant. This check never governs continued access. When enabling group
read, echo the reviewed `groupSelectionRevision` as
`expectedGroupSelectionRevision`. Revocation advances the revision. Repeating
unchanged settings with the current revision leaves it unchanged.

For a [pending migration](database-upgrades.md#directory-grant-migration),
inspect the prior disposition and reason for each capability under `pending`.
Offer only the actions in `pending.decisions`. A new enrollment discloses the
consumer to the application owner. Review that disclosure before submitting.

| Decision | Example request | Effect |
| --- | --- | --- |
| Revoke | `{"expectedRevision":1,"decision":"revoke"}` | Discard the pending rights even for an unavailable application. Keep valid independent grants. |
| Enroll | `{"expectedRevision":1,"decision":"enroll","memberAccess":"lookup","signInPolicy":"block"}` | Create the enrollment with login blocked and approve lookup or full read for a previously approved Member reader. |
| Grant | `{"expectedRevision":2,"decision":"grant","memberAccess":"read"}` | After a separate enrollment, review again and approve lookup or full read without changing login policy. |

No decision restores an old group selection or adds a group or enrollment
read. A disabled application can only have its pending rights revoked. Changes
require [recent authentication](#recent-authentication). Each successful write
returns the committed view. The actor, calling client, request ID, target,
reason, previous settings and decision are recorded atomically with a change.
After a conflict (409) or authentication challenge, read and review again.
After an uncertain outcome reconcile the current state before resubmitting.

## Organization domains

Platform administrators and administrators of the selected organization
can manage its domains. A domain has no effect on sign-in or membership.
An organization may have any number of verified domains, including none.

1. POST `{"name":"Example.Test."}` to
   `/api/v1/organizations/{organizationId}/domains`. Use ASCII DNS labels
   (A-labels for internationalized names). Case and a final dot do not
   distinguish domains. Omit schemes, ports, IP addresses and wildcards.
2. Publish the exact returned `txtValue` as a DNS TXT record at `txtName`
   (here `_memberid.example.test`). The challenge lasts 24 hours. GET the
   collection to list `items`, including pending instructions and
   `expiresAt`. Starting the same name twice in one organization returns 409.
   A pending proof does not reserve a name against other organizations.
3. POST `{"operation":"verify"}` to
   `/api/v1/organizations/{organizationId}/domains/{domainId}` using the
   returned `id`. The management service uses its DNS resolver. Check
   `outcome` even on HTTP 200.

| Outcome | Next step |
| --- | --- |
| `verified` | Verification is complete. You can remove this TXT value. |
| `missing` | Correct the record or wait for propagation and retry. |
| `unavailable` | Retry after the resolver recovers. |
| `expired` | Discard this request, start again and publish the new value. |
| `conflict` | Resolve the existing ownership or binding before retrying. |

Use the same item endpoint with `{"operation":"discard"}` for pending
requests or `{"operation":"remove"}` for verified domains. Success returns
`removed`. An `inUse` result preserves ownership and lists blocking
`references`, including bound URIs of disabled APIs and publisher selections
identified by protocol and application ID. Clear dependencies
before a planned move. Release expires outstanding requests for that name.
The recipient must start a fresh challenge. No grants move with a domain.
DNS changes alone never revoke or transfer verification.

Only one organization can verify a given name. The most specific verified
name wins for a host, matching whole labels. For example, `example.test`
covers `api.example.test` but not `notexample.test`. If another organization
verifies `east.example.test`, it controls that subtree for new bindings.
Verification cannot displace an existing binding to another organization.
Existing bindings stay attached to the domain originally selected.

### Reviewing a disputed domain

Only a platform administrator can adjudicate a dispute. A claimant uses the
ordinary verification flow. A matching claim for an occupied domain returns
`conflict` without identifying the owner or its applications. A conflict,
missing TXT record or resolver failure never changes an existing binding.
There is no periodic recheck.

GET `/api/v1/organizations/{organizationId}/domains/{domainId}/review`
for the verified owner. Review `references` (API IDs, revisions and URIs,
or application protocols and IDs), `evidence`, `suspended` and the domain
`name`. POST to the same endpoint with the returned opaque `review`,
an `operation` below and a nonempty `reason` of up to 512 characters.
Do not include TXT values or private evidence in the reason. A changed
review or affected registration returns 409. Read the current details
before deciding again. A successful operation returns the updated review.

| Operation | Effect |
| --- | --- |
| `challenge` | Ask the verified owner for fresh proof. Its domain list shows the new TXT record and 24-hour deadline. This replaces any outstanding review challenge. |
| `check` | Check that record. Evidence changes from `pending` to `verified`, `missing`, `unavailable` or `expired`. Review the evidence independently before acting. |
| `suspend` | Reserve the names, stop accepting the affected custom URI selectors and hide the verified publisher name. The owner cannot remove a suspended domain or add bindings using it. Other verified names and the API's permanent default remain usable. |
| `dismiss` | Clear the review challenge and suspension. Remaining eligible bindings work again. Withdrawn selections stay withdrawn. |
| `release` | Confirm loss of control. Return `released: true` and the affected references. Remove those URI bindings even on disabled and deleted APIs, clear affected publisher selections and release the domain atomically. |

History records the actor, reason, references, evidence outcome and result
under `domain.review.` followed by the operation. Independent subdomain
bindings, API ownership, identifiers, grants and verifiers do not move.
An affected primary URI falls back to the permanent default. Restoration
cannot recreate lost bindings.

The former owner should give clients the default URI or a remaining
verified name and review application endpoints. The claimant must discard
any old claim, request a fresh verification after release, and register
eligible names and publisher selections separately. Both sides must
confirm the actual network destination before sending bearer tokens.
Changing an identifier does not redirect traffic or revoke signed tokens.

### Application publisher domains

The owning organization can display one of its verified domains on an
application. Each registration starts without a selection. Configure it
through either owner endpoint, using the registration's application ID.

- `/api/v1/organizations/{organizationId}/oidc-applications/{applicationId}/publisher-domain`
- `/api/v1/organizations/{organizationId}/saml-service-providers/{applicationId}/publisher-domain`

GET returns `{"domainId":"","name":""}` when unset. For PUT, use the
current `domainId` as `expectedDomainId`. For example, send
`{"operation":"set","domainId":"<verified-domain-id>","expectedDomainId":""}`
for a first selection. Send `{"operation":"clear","expectedDomainId":"<current-domain-id>"}`
to stop displaying it. The response is the new selection. A stale selection
returns 409. An unavailable registration or domain in this owner returns
404. An enrolled organization cannot change its publisher's selection.

Enrollment, directory grant and API access reviews include the selected
name in `publisherDomain` when available. API access review separately
reports `resourceDomain` for the domain that verified the displayed API
URI. Generated identifiers have no such domain. Neither field conveys
permission. A publisher selection blocks normal domain removal until
cleared or replaced. Another owner verifying the same name cannot restore
an earlier selection. Changes are audited independently of access policy.

## OAuth API resources

Follow the [two-API walkthrough](api-resource-integration.md) to check
registration, consent and a change of owner with a new registration.

In **应用接入 → API 资源**, select the owning organization and register the API. Open its name to inspect its ID, URI and copyable permission names, edit its details or change its status. The same operations are available on the management listener. Use the management access token described above or an authorized application identity. Organization administrators can act only for their own organization. Platform administrators select the organization explicitly. The Admin Portal uses its normal session and CSRF checks.

The collection is `/api/v1/organizations/{organizationId}/api-resources`. All successful operations return HTTP 200.

| Request | Contract |
| --- | --- |
| GET collection | Returns `{"items":[...]}` for this owner, including disabled resources and items in the recycle bin. |
| POST collection | Send the JSON below. Returns the enabled registration with generated `id`, `ownerOrganizationId`, `enabled` and `revision` (initially 1) alongside the input fields. |
| GET collection`/{resourceId}` | Returns the same representation. |
| PATCH collection`/{resourceId}` | Send `expectedRevision` and replace both `displayName` and the entire `scopes` list. Omitted scopes are removed. |
| PATCH collection`/{resourceId}` | For status alone, send `{"expectedRevision":1,"enabled":false}` or use `true` to enable. |
| PATCH collection`/{resourceId}` | For [custom identifiers](#changing-custom-https-identifiers), send `expectedRevision` and the complete `customUris` array. |
| POST collection`/{resourceId}/lifecycle` | Send `{"operation":"delete","expectedRevision":1}` or use `restore` or `purge` with the current revision. |

```json
{
  "displayName": "Reports",
  "resourceUri": "https://api.example.test/reports",
  "scopes": [
    {"name": "read", "description": "Read reports", "mode": "both"},
    {"name": "publish", "description": "Publish reports", "mode": "application"},
    {"name": "reserve", "description": "Reserve a copy", "mode": "delegated"}
  ]
}
```

An API has a display name of 1–128 characters and 1–64 permissions with nonblank descriptions of up to 256 characters. Use distinct local names matching `[a-z][a-z0-9._-]{0,63}`. The names `openid`, `profile`, `email`, `address`, `phone`, `offline_access`, `organization.read`, `memberid` and every `memberid.` name are reserved. See [qualified scope names](oidc.md#registered-api-identifiers).

Omit `resourceUri` to register without a domain. Empty strings and null
are invalid. Every registration, including an existing HTTPS registration,
has a permanent, server-assigned `defaultUri` of `api://{resourceId}`.
Creation, list, detail and update responses also include `customUris`,
the complete set of HTTPS identifiers, possibly empty. The `resourceUri`
field keeps the current HTTPS name while registered, otherwise selects
the first submitted HTTPS name or falls back to the default. The default
derives from the resource ID and requires no
registration rewrite. Only MemberID can allocate names under `api://`.

Give the API operator the registration's `id` and trusted issuer. This UUID
is the sole access token audience for the API. Configure local permission
names such as `read` at the verifier. See the [JWT profile and transition
procedure](oidc.md#jwt-profile-for-registered-apis).

In the Admin Portal, leave **自定义 HTTPS URI** blank to use only the
default. Copy the full scope from the permission details, for example
`api://7160a273-0f93-456d-988f-000000000005/read`. The ID in this name
belongs to the API Resource. Configure the trusted network endpoint
separately. Never send a bearer token to a location inferred from an
identifier. See [RFC 8707 section 3](https://www.rfc-editor.org/rfc/rfc8707.html#section-3).

For a custom identifier use an absolute ASCII HTTPS URI starting with `https://`, at most 2048 bytes, with a DNS host and no user information, wildcard, query or fragment. The issuer, UserInfo, current-organization, SCIM and management audiences are reserved. Comparison is exact, including case, escapes and trailing slashes. MemberID never fetches the URI.

The API owner must have a [verified domain](#organization-domains) covering the host at registration. This applies even when a platform administrator submits the request. A pending claim, an IP address or a more specific domain verified by another organization cannot satisfy the check. HTTP 409 with code `verified_domain_required` means the owner lacks coverage. Select **验证组织域名** in the registration form, complete verification in the new tab and retry, or clear the URI to use the default. API clients can omit `resourceUri` for the same result.

The registration and domain reference commit together. Removal of a referenced domain reports `inUse`, including for disabled registrations. A verified domain grants no right to an already reserved URI. Review [existing registrations during upgrade](database-upgrades.md#inventory-existing-https-identifiers) separately.

The owner, ID and default URI are permanent. A disabled API retains all
its URI reservations. Evidence audiences and API URIs exclude one another
in both directions. Existing evidence clients can continue sharing an
evidence audience. Upgrade reserves known evidence URIs from registrations
and management history.

#### Changing custom HTTPS identifiers

Read the current registration. PATCH the same item with
`expectedRevision` and the complete `customUris` array alone. Do not
include the default. Use `[]` to remove every custom name. A paused API
accepts edits. MemberID checks the owner's verified domains for each new
name. A conflict or invalid name rolls back the entire edit. The audit
record includes the previous and current names. The Resource UUID, Scope
UUIDs, approvals, consent, grants and verifier bindings stay unchanged.

For example, migrate Orders from `https://api.example.test/orders` to
`https://orders.example.test/v2` in two edits. First complete the
[UUID audience transition](oidc.md#moving-from-uri-audiences).

1. Use **添加自定义 URI** or send the following PATCH body.

   ```json
   {"expectedRevision":3,"customUris":["https://api.example.test/orders","https://orders.example.test/v2"]}
   ```

2. Switch clients to `https://orders.example.test/v2/read` and update
   any explicit `resource` parameter. Check both names and the default
   against the same UUID audience and local `read` permission.
3. Use **移除** on the old name or send the next PATCH after checking
   that revision 4 is still current.

   ```json
   {"expectedRevision":4,"customUris":["https://orders.example.test/v2"]}
   ```

Use **替换** for a single edit without overlap. Every omitted name is
released immediately on commit, with no automatic alias or cooldown.
New requests naming an unbound URI fail with `invalid_target`. If another
API registers that name, clients need authorization for that API. Old
codes, tokens and grants cannot move to it. Use the original API's
permanent name to continue accessing it.

Each successful mutation records an audit event. PATCH returns the resulting resource with an incremented revision. Invalid definitions return 400, an unauthorized organization returns 403, a resource absent from the authorized owner returns 404, and a stale revision or reserved registration returns 409. Inspect current state before retrying.

Registration creates no approvals or grants and changes no existing login or evidence grants. An edit advances the revision for stale-write detection. Saving unchanged settings, changing names or descriptions, reordering permissions and adding new names preserve existing access, sessions, pending requests and verifier deadlines. A description cannot redefine the permission. Give new authority a new name and obtain all approvals and applicable consent.

The Admin Portal asks before removing names or disabling the API. The service rechecks the edit against the locked revision and records `changedFields`, `accessImpact` and any `removedScopes`. Removing a name prunes that permission from every approval and retires delegations using it on either side. A rename removes the old permission and adds an unapproved one. Affected combined grants and pending requests stop as a unit. Restart authorization with the remaining permissions. Restoring a name requires fresh approvals. Replace affected delegations and obtain fresh consent.

### Suspending an API

PATCH the registration with `enabled: false` and the current
`expectedRevision`. The API stays registered. The service records
`accessImpact` as `suspended`. Code redemption, refresh, client credentials
and token exchange cannot issue tokens for the suspended API. Its tokens
are inactive at introspection. Other recipients remain available. A
verifier using only the signed JWT can still accept it until expiry.

Suspension preserves the owner, identifiers, offers, approvals, consent,
delegations and verifier settings. Administrators can edit custom URIs,
manage delegated permissions and revoke credentials while the API is
paused. Removal of a permission remains a
permanent change. No expiration or rotation deadline pauses.

PATCH with `enabled: true` and the latest revision to resume. The service
records `resumed` and issues no tokens. Requests must still satisfy current
eligibility, approval, consent and credential checks. A previously valid
token can become active again if it is still covered and unexpired. No
revoked grant, withdrawn permission, lost URI or consumed credential is
restored. Earlier releases that invalidated approvals or verifiers on
disablement still require replacement of those approvals or credentials.
Business roles, record ownership and access decisions remain with the API.

### Recovering a deleted API

Use the lifecycle operation for the owning organization. Its receipt
contains `id`, `operation`, the new `revision` and, on deletion, the
absolute `recoverUntil` timestamp. A stale revision, an invalid state
transition or an expired restore returns 409. A purged registration
returns 404. The owner cannot change.

- `delete` moves the registration to the recycle bin for 30 days (720 hours).
  GET shows `enabled: false`, `recoverUntil` and the prior availability in
  `restoreEnabled`. The [suspension rules](#suspending-an-api) apply.
  Registration edits and new approvals stop. Names remain reserved and block normal domain
  removal. Decisions can still be withdrawn and credentials revoked.
- `restore` works only before the deadline. It restores the previous enabled
  or disabled state under the same resource and permission IDs. Only
  remaining bindings and currently valid permissions can be used.
- `purge` permanently removes a deleted registration. The management
  service also [purges expired entries](operations.md#api-recycle-bin-cleanup).
  Neither operation is reversible. Both retire dependent grants and
  delegations, remove verifier credentials and release remaining HTTPS
  names. A grant shared with this API must be obtained again. Separate
  grants for other APIs are unaffected. Previously issued JWTs can still
  pass offline validation until expiry.

Reusing an HTTPS name requires a new eligible binding. No access follows
the name. The resource and permission IDs and default URI remain retired.
History records the actor, organization, time, resource, outcome and
revision under `oauth.resource.delete`, `oauth.resource.restore`,
`oauth.resource.purge` or `oauth.resource.expire`.

### Permission identity

Each entry in the returned `scopes` array has a permanent UUIDv4 `id`.
Omit it on creation and when adding a permission. To edit an existing
permission, send the complete list with the current `expectedRevision`.
Keep its local name and include its returned `id` to check the definition
you edited. An ID from another API, another name or an earlier generation
returns 409. Clients that omit IDs retain current definitions by name.
Reordering, editing descriptions and changing modes preserve IDs. A mode
change still removes access that no longer applies.

Removing a name permanently retires the ID. Recreating it allocates a new
ID and requires fresh approvals. Choose a new name for a new meaning since
an offline verifier still sees the names in previously signed tokens.
Use the qualified name in OAuth requests. A permission ID cannot request
a scope or prove access. The portal displays it separately as **权限 ID**.

### Permission modes

Select **访问方式** for each permission in the API editor and review the result before saving.
For direct Member access, request a permission using the default or
custom URI, for example `api://a60288d8-65cc-4bc4-a5d1-92ebf5f5c0b9/read`.
Another API's `read` is independent. A mode never appears in the scope string.

| `mode` | Member authorization, renewal and delegation | Application-only grant |
| --- | --- | --- |
| `delegated` | Subject to delegated consent | Unavailable |
| `application` | Unavailable, including exchange targets | Eligible for separate approval |
| `both` | Subject to delegated consent | Eligible for separate approval |

Changing the definition grants nothing. Member sign-in, group selection, preauthorization
and personal consent only affect Member access. Application-only approval and issuance
are tracked in #553 and #555. Each requested permission must allow the requested mode.

Upgrades and creates with no mode default to `delegated`. A full replacement
of a delegated-only definition can still omit modes. Once any permission allows
application access, include every remaining permission's mode explicitly or the
service returns 409. This protects even an entry an older editor left out.
Use the status-only PATCH to enable or disable without changing modes.

Adding a mode advances the edit revision and keeps the existing mode's approvals.
Removing one has the same effect on that mode as removing the name. The audit
event distinguishes `removedMemberScopes` and `removedApplicationScopes`.
Removing Member access ends affected pending authorizations, grants, renewals
and delegation routes across consuming organizations. Online checks reject the
old access token. A local signature check can still succeed until expiry.
Restoring the mode cannot restore prior decisions or interrupted requests.

### Who can consent

The API owner can set `consentBy` when creating a resource or replacing
its scopes. The existing permission ID survives a change. For example,
the following definition requires the consuming organization's consent
for delegated access.

```json
{"name":"export","description":"Export reports","mode":"both","consentBy":"administrator"}
```

| Value | Delegated use |
| --- | --- |
| `member` | An eligible Member can approve for themselves where organization policy allows. An administrator may approve on behalf of eligible Members. |
| `administrator` | Only an administrator of the consuming organization can provide the necessary consent. |

Omit this field for `application` mode. It never affects application-only
grants. A new delegated permission or a stored scope without the field
uses `member`. An edit that omits the field keeps the existing delegated
requirement for that name. To relax it, send `member` explicitly. Review
the current value in `scopes` and in `available` on API access decisions.

An administrator selects the permission in the consumer decision and
sets `preauthorized` to true to approve it for eligible Members. Include
`offlineConsent` only after reviewing continued access. Selection alone
cannot satisfy an administrator-only requirement. Existing enrollment,
approval and Member restrictions still apply. The API remains responsible
for its own business authorization.

Changing to administrator-only ends personal consent for that definition.
The history event records the actor, affected names in `administratorRequired`
or `memberConsentAllowed`, and the previous and current definitions.
Independent organization consent and other permissions remain usable.
Changing back permits new decisions without restoring withdrawn authority.
Pre-upgrade online codes and grants without recorded consent intervals
end as a unit if they relied on a tightened permission without organization
coverage. Start a new authorization for the remaining permissions.

## Continuing delegation policies

Use `/api/v1/organizations/{organizationId}/continuing-delegations` with
an authorized Member administrator. The Admin Portal and Management CLI
use the same API. Application principals cannot approve these policies.
Use only within one trust domain. A policy authorizes one client to
sign single JWT grants for one service path and one API, subject to
[separate personal approval](oidc.md#continuing-member-delegation).

1. The consuming organization proposes a policy with POST. Register a
   service key and enable the service path first. Select `application`
   for an Application Identity, `account` for a direct Service Account
   client or `host` for the exact approved `bindingId`. Omit that field
   for direct use. Use a resource UUID and local Member-capable names.
   `maxDays` is zero for no organization limit or 1–36500 for a limit.
2. GET returns `items` for the organization as consumer, signing-client
   controller or target API owner. Check service and host IDs, target,
   requested rights, allowed presentations, lifetime, approval organizations
   and revision before acting. Pending or paused paths are inactive.
3. PUT to `/{id}` under the collection with `operation` and
   `expectedRevision`. Each distinct organization must explicitly
   `approve` once. A signing client cannot approve itself. An administrator
   acting for multiple organizations reviews each separately.
4. Any party may `narrow` by supplying the retained `permissions` or
   `presentations`, a shorter `maxDays` or a combination. Any party may
   `withdraw` the entire policy. Stale revisions require a new review.
   Withdraw and propose a new policy for an expansion or a replaced path.
   This requires fresh approvals. An unrelated permission change leaves
   retained decisions and their original deadlines intact.

Example proposal for a directly acting application

```json
{
  "clientId":"20000000-0000-4000-8000-000000000001",
  "use":"application",
  "resourceId":"50000000-0000-4000-8000-000000000001",
  "permissions":["read","write"],
  "presentations":["browser","backend"],
  "maxDays":30
}
```

Use `{"operation":"approve","expectedRevision":1}` for the first approval.
The resulting `id` is the public `policyId` used by Members and services.
Switching entry applications does not change the path. No existing
application-only grant, hosting decision or exchange enables personal use.

The service activity endpoint includes policy, permission decision IDs,
presentation, credential, Member, client, binding, API, token ID and times.
Rotate keys on the same path without replacing consent. On compromise,
mark the affected key compromised, review dependent issuances and withdraw
affected policies. Online checks reject the compromised generation. Restore
trust with a new signing key and obtain fresh decisions for withdrawn paths.
Already issued tokens can remain usable offline until expiry.

## API delegations

In **API 委托**, a consuming organization administrator proposes a single mapping from an approved application and source API permission to one distinct target API and a set of permissions. Use local permission names in this form. Participants use the resulting ID to open the same review. The proposal grants no permission. Review the client ID, exact API URIs and owners, consuming organization and mapping before approval. The operation history includes the delegation ID.

Only Member administrators acting for a participant can review or decide. Each of the client owner, source owner, target owner and consuming organization must approve. One organization can explicitly approve all its displayed roles together. The source owner's approval returns the actor secret once. Store it only on the source service. The secret works only for [Token Exchange](oidc.md#constrained-service-delegation) after all approvals and Member consent. It cannot authorize ordinary login, renewal or introspection.

The dedicated secret above applies to proposals without a service actor.
To bind a proposal to a specific Service Principal, include
`"serviceActor":{"clientId":"<host>","use":"host","bindingId":"<binding>"}`.
Use `application` or `account` without `bindingId` for direct use. The top-level
`clientId` remains the initiating Application. Check `actorKind`, `actorName`
and `actorSubjectId` alongside the exact client and binding. All four decisions
and explicit Member consent still apply. The service authenticates with its
own credential. No separate secret is issued. Changing the acting subject or
losing the approved path requires a new proposal and consent. Rotating a key
on the same path preserves the mapping.

Use `/api/v1/organizations/{organizationId}/api-delegations` with the acting organization.

- POST a proposal as the consumer. Supply `clientId`, `sourceId`, `sourceScope`, `targetId` and `targetScopes` (an array). The source approval must already cover the input scope. The response includes the policy `id`, its `revision` and the details below.
- GET `/{id}` returns the exact mapping with `clientName`, `clientOwnerId`, `organizationId`, `source`, `target`, `approvedBy` (organization IDs), `active`, `withdrawn` and `revision`. Only the mapped permissions are shown. There is no global directory.
- PUT `/{id}` with `expectedRevision` and `operation` equal to `approve` or `withdraw`. Read again before acting after a 409 conflict. Only the source approval response includes `actorClientId` and `secret`. The database keeps a digest.

Any participating organization can permanently withdraw the route. To change the mapping or replace a credential, withdraw and propose a new policy. A change that invalidates the source permission or any mapped target permission also requires a fresh proposal and consent. The policy never adds a target to the application's direct resource selection.

## Resource verifiers

Open an owned API and choose **令牌查询凭据**. Only a signed-in Member with the resource owner's management permission can manage verifiers. Create a named verifier for each independently operated deployment. Two may cover the same organization. Start with the smallest explicit list. Selecting **所有当前及未来授权的组织** also covers future consumers, so a compromised credential has a wider impact. Each request still needs a valid token and live authorization for its exact organization, application and API.

Use GET and POST on `/api/v1/organizations/{organizationId}/api-resources/{resourceId}/verifiers` with the **owner** organization in the path. GET returns `items`. Each record has a stable `id`, `displayName`, `revision`, `allOrganizations`, `organizationIds`, `invalidOrganizationIds`, `current`, `revoked` and a `credentialId` while issued. Current indicates usable configuration, independent of client approvals. The list never enumerates consumers of a broad verifier.

Use a descriptive deployment name. Names need not be unique.

```json
{"operation":"issue","displayName":"Reports East","organizationIds":["CONSUMER_UUID"],"expectedResourceRevision":1,"expectedRevision":0}
```

- Send 1–128 characters for the name and distinct enabled organization IDs. For broad coverage explicitly send `"allOrganizations":true` with an empty list.
- For every existing verifier include its stable `id` and the latest resource and verifier revisions. Use `update` with the full name and scope to edit them without rotating. Use `issue` with no scope or name to replace the credential immediately, or `revoke` to retire the verifier permanently. A stale write returns 409. Reload and review before acting again.
- Store the one-time `secret` with the returned `credentialId` for [introspection](oidc.md#resource-server-introspection). Only a digest is retained. After an uncertain response inspect the list before issuing another credential.
- API suspension preserves verifier credentials and their deadlines. Disabling the owner organization invalidates all its verifiers. Create replacements after review in that case. A disabled consumer invalidates its individual selection even after re-enablement. Remove invalid selections before saving and review any new selection separately. Other consumers retain their own access. All-organization coverage still requires fresh grants after invalidation.

**Management API migration from 0.8.0.** Replace the singular `organizationId` in create requests with `organizationIds` and supply a name. Use GET to find the migrated record by its previous credential ID (formerly `verifierId`, now `credentialId`). Address later changes by `id`. Never select by organization alone. Existing Basic credentials and the introspection request are unchanged.

### Rotating introspection credentials

Use **分阶段轮换** for rolling deployments. Select an overlap of 1 to 1440 whole minutes (Admin Portal default 60). Allow time to roll back before the deadline. For example, POST to the verifier collection with the selected verifier's current revisions.

```json
{"operation":"stage","id":"VERIFIER_UUID","overlapMinutes":60,"expectedResourceRevision":1,"expectedRevision":1}
```

1. Save the new `credentialId` and one-time `secret` together. The original becomes `previousCredentialId`. The absolute `retireAt` timestamp uses the database clock. While `overlapping` is true the old credential has time remaining. Both generations use the same live verifier configuration. Neither can extend authorization. Another rotation conflicts while both are present.
2. Update one replica, verify its protected traffic and then update the rest. Use **刷新使用情况** or GET to inspect `lastUsedAt` and `previousLastUsedAt`. Each records the last successful credential authentication, even for an inactive token. Absence means no recorded use since issuance or upgrade. Usage leaves the revision unchanged. Check idle replicas separately before retiring the old pair.
3. Once all replicas have switched, POST `finish` to retire the old credential early or let it expire. At or after the deadline the server rejects it even without a management write. Its expired metadata can remain until the next issuance. Refresh before acting. Send only `operation`, `id` and both latest revisions for `finish` and `cancel`.
4. If the rollout fails or the new secret is lost, switch replicas back and POST `cancel` **before** the deadline. This deletes the replacement and clears the original's deadline atomically. A late or stale request returns 409. Never retry issuance blindly. After expiry use the current pair or issue a fresh one.

For a compromised credential send `revokeCredential` with its exact `credentialId`, verifier `id` and both revisions. This immediately removes only that generation. If the replacement is removed, the original still expires on schedule. Use `issue` to fill the empty primary slot without extending the old deadline. Revoking the sole credential leaves the configuration available for reissuance. Use `revoke` for an entire compromised verifier. Review the operation history by verifier and credential IDs. Never include secrets or tokens in incident reports.

## API access decisions

### Review an application's delegated consent

Use GET `/api/v1/organizations/{organizationId}/api-consents/{clientId}`
with `source=organization` or `source=personal`. The caller must be an
administrator acting in the enrolled organization. A platform administrator
chooses one organization per request. Owning the application or the API
does not authorize access to another organization's approvals.

The response identifies the organization and application by name and ID.
Leaving the application ends the organization's consent intervals. Re-enrollment
requires a fresh organization decision. Independent personal approvals remain
visible without coverage from the previous enrollment.

Each item represents a current decision for one API and permission. It
includes the permission name, resource and scope IDs, and whether consent
covers offline use. A decision alone proves neither current eligibility
nor token use. The organization view includes approvals made on behalf of
eligible Members. The personal view identifies the Member and shows the
independent `organizationCoverage` for the same scope. The values are
`none`, `online` and `offline` (includes online). When present, pass
`nextAfter` as `after` with the same source to read the next 20 approvals.

To withdraw one personal approval, review the Member, API, permission and
remaining coverage. POST to the same path with `/withdraw` appended.
Send the selected row's `consentId` and its `review` as `expectedReview`.
A successful response contains `{"saved":true}`. Reload on 409. A new
approval or a change to independent coverage requires a fresh review.
Management history records `oauth.consent.withdraw` with the administrator,
target Member, organization, application, permission and outcome.

Independent approvals remain valid. If only online consent remains, an
earlier Refresh Token cannot use it to obtain this permission. Offline
validators can still accept an issued access token until it expires.
Withdrawal does not prevent a later decision under the current policy.

### Organization consent policy

GET `/api/v1/organizations/{organizationId}/api-consent-policy` to read
`policy` and `revision`. A signed-in administrator of that organization or
a platform administrator acting in it can PUT the reviewed setting.

```json
{"expectedRevision":1,"policy":"members"}
```

| Policy | New delegated consent for registered APIs |
| --- | --- |
| `administrators` | Only an administrator can give missing consent on behalf of eligible Members. Upgrades start here immediately. This is also the provisional default for new organizations. |
| `members` | An eligible Member can approve a permission for themselves if the API allows it. No administrator selection is necessary for that permission. Administrators may still consent on behalf of eligible Members. |

A policy change records `oauth.consent.policy.update` with the previous
setting and actor. A stale revision returns 409. Reload an open access
review after a change. On each consumer review, compare `consentPolicy`,
the permission's `consentBy`, `withdrawnScopes` and Member restrictions.
An explicit withdrawal bars personal approval. Review and restore the
permission separately. An empty selected Member list admits nobody.

The setting changes who may supply new consent. Existing personal and
organization decisions retain their coverage, including any offline
limits. Tightening policy leaves valid credentials usable. Relaxing it
does not supply consent, restore withdrawals or enable an unenrolled
application. API owners can still require administrators for specific
permissions. Identity scopes, service access and application enrollment
use their existing rules.

### Find an existing API relationship

In **应用接入 → API 资源 → API 授权**, search either display name or paste
an exact application or API ID. GET `/api/v1/organizations/{organizationId}/api-access`
accepts `q` (literal, case-insensitive name fragment or full ID), `authority`
(`resource`, `client` or `consumer`) and `after`. Pass `nextAfter` unchanged
with the same filters. Pages contain up to 20 visible pairs ordered by client
then API ID. Use both IDs to distinguish duplicate names.

* API owners see their explicit per-client lists, including a deliberate
  empty list. Returning to defaults removes that basis for discovery.
* Application owners see targeted offers they can review and current declarations.
* Enrolled organizations see applicable declarations, their own approvals and
  visible withdrawals. Losing enrollment removes this view. A declaration
  or an open permission alone grants no consent.

Filtering matches any applicable role and retains all of the acting
organization's decisions on the pair. No other consumer's enrollment or
decisions contribute rows or pagination. Paused registrations and recoverable
APIs remain marked while reviewable. A reduced offer, removal or withdrawal
can leave no visible relationship. Use operation history for past changes.
Opening a row reads the [current review](#reviewing-one-api) before editing.
Listing and opening never grant or restore access. Use exact IDs for a new
pair, including a dynamic request under default offers.

### Application declarations

GET `/api/v1/organizations/{organizationId}/api-access/{clientId}` for
an active interactive application owned by or enrolled in that organization.
Each item identifies an API by `resourceId`, `displayName` and `resourceUri`.
Within that API, compare the application's `declared` names with the acting
organization's `approved` names. Match these against `scopes` for the
permission IDs, descriptions, modes and consent requirements. Check
`enabled`, `clientRestricted`, `preauthorized` and `offlineConsent` separately.
An approval can still require personal consent and Member eligibility.
The response contains up to 20 APIs. Pass `nextAfter` as `after` to continue.
It never lists another organization's approvals.

The application owner uses the same reviewed PUT below for every change.
For example, send `{"authority":"client","scopes":["read"]}` in
`decisions` to declare just `read` on this API. Existing client selections
are the declarations. They retain the same resource and permission UUIDs,
restrictions and prior withdrawals. Edits take effect without an application
version and are recorded as `oauth.access.declare`. Declaring a permission
does not authorize the application to use it. Application-only permissions
continue through their separate service approval flow.

**Migration for client administrators.** Removing a declaration now stops
advertising the permission for advance approval. It leaves existing approvals,
consent and credentials in place, including after the last declaration is
removed. Stop requesting the permission in application code. To end existing
authority, the consuming administrator must withdraw approval or the API
owner must restrict the client. A later declaration never reopens a withdrawal.

### Reviewing one API

Use **应用接入 → API 资源 → API 授权** in the acting organization. Enter the exact client and resource IDs exchanged with the other administrators. A signed-in organization administrator can act for that organization. A platform administrator can explicitly select the organization. Applications cannot approve themselves through their management identity. Only interactive Member clients outside the system registration are eligible.

| Acting organization | Decision | Scope limit |
| --- | --- | --- |
| API owner | Optional `resource` override for one client | Current delegated permissions of this API |
| Client owner | `client` selects which permissions to request | Open permissions or the explicit client list |
| Organization using the client | `consumer` accepts this recipient and data for its Members | Open permissions or the explicit client list, with active sign-in enrollment |

For [dynamic requests](oidc.md#request-a-delegated-permission-at-first-use)
use the exact application and resource IDs even when the API is absent from
the declaration list. Review the permission in `available` and its consent
requirement. A consumer decision is independent of the static list. The
application owner need not edit it first. An authorization request by
itself never changes these settings.

**Upgrade guidance.** A missing declaration no longer rejects the request.
Use the API's client policy for restrictions and the organization's policy
for consent. Clients must handle `consent_required` for eligible silent
requests. Schema 61 retains existing approval bindings and client restrictions.
Adding a first declaration leaves an existing dynamic approval in place.

Roles can coincide. Save changed decisions in the order shown, in one transaction if desired. Only the consumer can approve delegated access for eligible Members. The review exposes `offlineEligible` for confidential clients that support offline renewal. Send `preauthorized: true` for an organization decision and include `offlineConsent: true` only after approving continued access while Members are away. This flag requires both preauthorization and offline eligibility. An omitted or false value approves online use only. The portal discloses the client, API, covered permissions and continued use before confirmation. Expanding the selection clears this approval. Sign-in enrollment and the client's general sign-in preferences never supply API approvals. There is no automatic conversion of existing enrollments or grants.

GET `/api/v1/organizations/{organizationId}/api-access/{clientId}/{resourceId}` returns the client and API names, IDs, owners, exact `resourceUri`, descriptions in `available`, applicable `decisions` and an opaque `review` value. An enrolled consumer sees the delegated permissions offered to this client, including undeclared permissions, and its own decisions. The client owner sees the eligible permissions. Neither receives a list of consumers or another consumer's choices. There is no cross-organization search. A retired client or a pair with no applicable role returns 404. Review the [data shared with the client and API](oidc.md#registered-api-identifiers) before approval.

The review reports `resourceEnabled` (called `enabled` in the permission list). Both responses include `applicationPaused` when the application is paused and `resourceDeleted` when the API is in the recycle bin. Either pause allows normal edits. A deleted API permits withdrawals only.

Treat `review` as opaque. When a service update changes the review format, reload the decision before saving. An outdated `expectedReview` returns 409. New approvals and delegation proposals bind to canonical resource UUIDs and the relevant revisions. A change in how an ID is displayed does not require a new approval. Existing untagged digests are checked against their original encoding without changing approval revisions. Missing or mismatched digests confer no access.

PUT the same path with the latest review and one or more complete decisions. For example, an enrolled client owner can select and approve an open permission without an API owner decision.

```json
{
  "expectedReview": "<review from GET>",
  "decisions": [
    {"authority": "client", "scopes": ["read"]},
    {
      "authority": "consumer",
      "scopes": ["read"],
      "preauthorized": false,
      "selections": [{"scope": "read", "mode": "all"}]
    }
  ]
}
```

An empty scope array clears that role's list. For the client this only removes declarations. An omitted role receives no new approval. Invalid scope sets return 400, an unauthorized role returns 403 and a stale review returns 409. Fetch and review again after a conflict. Success returns `{"saved":true}`. Each changed decision records its actor, organization, role, recipient, client, previous and current permissions, preauthorization and revision. Operation history distinguishes approval, narrowing and withdrawal.

Extending an offer keeps existing selections and consumer approvals. Offering `publish` alongside `read` lets the application request `publish` immediately. New access requires the applicable consent and eligibility in each organization. Existing codes, access tokens, delegations and implicit renewal keep their original limits. After informed offline approval, a valid earlier Refresh Token for the same application, organization and Member may [explicitly request the newly approved permission](oidc.md#request-a-later-approved-api-permission), including from another device. The Admin Portal retains unaffected selections and clears the waiver when the consumer adds a permission. To waive individual confirmation on the expanded set, explicitly check it again.

Restricting client eligibility or withdrawing consumer approval removes the affected downstream permissions. Re-adding them requires each affected participant to approve again. A combined grant or pending request that includes a lost permission ends as a unit, even if its most recent token was narrower. Restart with the retained subset. Replace affected delegations and obtain fresh consent. Other consumers and independent permissions keep their approvals. Re-enrollment requires a fresh consumer decision. A change to the owner lifecycle requires review from the start. Changing login callbacks alone preserves API approvals. A temporary application or API pause preserves Member approvals. This rule for API access does not change ordinary OIDC or SAML enrollment.

Removing organization consent leaves independently approved personal permissions intact. A Member can withdraw personal consent in **My sign-ins**. A permission loses coverage when its last applicable source ends. A later approval cannot revive an issued token or a revoked grant. It may cover a new explicit exchange on a still-valid grant. Offline validators can still accept issued tokens until expiry. See [remembered consent](oidc.md#remembered-consent).

### Client eligibility for delegated requests

A new delegated permission defaults to `clientPolicy: "open"`. The API owner
can set `"restricted"` to require explicit permission to request it. This
field also applies to the delegated side of `both`. Omit it for application
permissions. Autonomous grants and service delegation approvals are
independent. Eligibility alone grants no access and never bypasses consent.

Existing definitions without this field stay restricted. To open one, the
API owner edits the resource and explicitly sets its `clientPolicy` to
`"open"`. Leaving out the field preserves the existing default. Tightening
it to `"restricted"` ends affected access for clients using the default.

By default no per-client record is required. The owner's GET shows
`useDefaults: true` and the currently open scopes. Omit the resource
decision when configuring other authorities. An explicit `resource`
decision, including an older one, replaces the default for that client.
Only the selected permissions can be requested, including after the API
adds more permissions. The review reports `clientRestricted: true` for
an override. A list with no entries denies all requests.

For example, to allow this client to request only `read`, include
`{"authority":"resource","scopes":["read"]}` in the PUT. To return to
the default when `read` and `create` are open, send
`{"authority":"resource","useDefaults":true,"scopes":["create","read"]}`.
The server checks the reviewed list before resetting. The reset follows
future defaults. Opening the default never clears a client's explicit
withdrawal. Restoring eligibility never recreates withdrawn approvals.

### Member selection for API scopes

**Migrating callers from 0.11.0.** Reload the review after upgrading. A
consumer that previously sent only `scopes` must now include a `selections`
entry for each permission it adds. Missing choices return 400 and roll back
the entire save, including any upstream decisions. Existing approvals keep
their effective access. Omit a retained scope's selection to keep its list,
including on a waiver-only edit. Keep sending the complete `scopes` array.
The `resource` and `client` decisions never accept `selections`. The client
registration's `--preauthorized` flag is independent of these decisions.

In **API 授权**, each newly checked consumer permission starts at
**所有符合条件的成员**. The Portal sends an explicit `all` selection for
each new permission left at this setting. The API still rejects a missing
new selection. Retained scopes keep their saved lists, including when
unchecked and checked again before saving. A withdrawn approval requires
a new decision. Its old tokens cannot regain access on reapproval.

For example, select `read`, `create` and `approve` together. Keep the
first two defaults. Use **设置范围** for `approve`, select the finance
group and a substitute Member and choose **使用此名单**. Review all three
in **成员范围变更** and confirm once. For bulk edits, check the names in
**各权限的成员范围** and choose **批量设置**. **允许全体** explicitly clears
restrictions for the selected permissions. Open each API separately,
even when two APIs both define `read`.

The default only describes which Members are eligible. It cannot grant
consent, waive confirmation, authorize offline access, enroll an application
or override admission. The receiving API enforces its own business rules.

The consumer's GET decision includes every approved scope's selection.
`selectionNames` maps referenced IDs to current display names. Use permanent
IDs for edits. Each supplied entry replaces the entire list for one local
scope. Mode `all` allows no IDs. Mode `selected` requires both arrays of
distinct IDs in this organization. For example, to restrict only `publish`
while retaining the approved `read` list, send the following consumer decision
with the current `expectedReview`.

```json
{
  "authority": "consumer",
  "scopes": ["publish", "read"],
  "preauthorized": false,
  "selections": [
    {"scope": "publish", "mode": "selected", "memberIds": ["<memberId>"], "groupIds": ["<groupId>"]}
  ]
}
```

Use **预览资格** on a Member search result, or POST the proposed PUT body
to the same URL with `/preview/{memberId}` appended. This read-only operation
requires the Admin Portal CSRF token. It checks the same review, scope ceilings and
IDs as saving. The response distinguishes a Member block (`blocked`) from
application admission (`admitted`). Arrays `before` and `after` list the approved
scopes with `scope`, `mode`, `direct`, all matching `groupIds` and `eligible`.
Eligibility here assumes successful authentication and any required consent.
An excluded Member cannot qualify through a scope list alone. Group membership
can change after preview. Issuance rechecks current eligibility and
[continuity](authorization-boundaries.md#continuity-after-a-member-loses-a-permission)
for each grant. Restoring a path cannot revive an earlier grant's lost permission.

| Change | Required behavior |
| --- | --- |
| Upgrade (D5) | Preserve existing valid approvals for all otherwise eligible Members. Keep existing restrictions, consent requirements and withdrawals in force. |
| Offer a new scope (D5) | Start unapproved. The Portal preselects all eligible Members when the administrator checks the scope for approval. The API requires the displayed choice for every new scope. |
| Edit selections | A direct selection or membership in any selected group qualifies. An empty restricted set admits nobody. Keep unchanged scopes intact. |
| Rename or delete a group | Use permanent IDs. Preview the affected scopes and last matching paths before deletion. Remove deleted references without opening a restricted set. A namesake inherits nothing. |
| Withdraw approval or end enrollment (D6) | Retain history for audit. Previous selections can serve as a starting point for review only. Revalidate enrollment, approvals and every selected Member and group and require explicit confirmation before applying the selection again. Old grants stay revoked. |

Only administrators acting for the using organization can inspect or change
its selections. A stale enrollment, approval or policy review returns 409.
Unknown or foreign direct selections return 404. Duplicate or
unapproved scopes return 400. Management history records the actor and
the previous and resulting decisions. A selection-only edit records
`oauth.access.selection`. Deleting a referenced group records
`oauth.access.groupRemoved` with affected scopes for each client.
A [departed Member](member-lifecycle.md#departure-and-return) can remain selected but cannot exercise that access.

## Service Accounts

A Service Account belongs to a single organization. Use a management bearer
token with the current platform or owning organization administrator role.
Writes require a Member administrator. Creation and status changes use the
[recent authentication check](#recent-authentication).
The portal backend uses the same operations through the management SDK.

Use `/api/v1/organizations/{organizationId}/service-accounts` as the collection.
`GET` lists up to 50 records including retired subjects. Pass the previous
`nextAfter` as `after`. Append `/{serviceAccountId}` to read one record.

Send this example body with `POST` to the collection. Generate a fresh
canonical UUID for each intentional creation.

```json
{"displayName":"Inventory","creationKey":"11111111-1111-4111-8111-111111111111"}
```

The server allocates the permanent subject ID. A retry in the same organization
with the same key and original name returns the current account, even after
rename or retirement. A different original name with that key returns 409.
No Member, sign-in method, OAuth client, directory access, role or API grant
is created. A workload cannot sign in or recover a password with its account ID.

Send `PATCH` to the individual record with `expectedRevision` and exactly one
of `displayName`, `status` or `clientAction`, for example
`{"expectedRevision":1,"status":"suspended"}`. Read the updated account in the
response. Unchanged values keep their revision. A stale revision or edit to a
retired account returns 409. Reload before deciding whether to retry.
Invalid input returns 400, an unauthorized organization returns 403 and an
unknown subject in an authorized organization returns 404.

Before a change, call `GET /api/v1/organizations/{organizationId}/service-activity/{id}`
with a local Service Account or Application Identity ID. A Member administrator
can inspect the subject, routes, controller, credential availability and the
common client and subject permissions. Check `enabled` and `credential` separately.
Permissions can remain approved on a suspended path. A controller in another
organization receives no consumer activity. The latest 20 issuance records
distinguish the acting subject and client from the optional Member, initiating
Application, source API and delegation. They contain no bearer material and
cannot establish current access. Use [introspection](oidc.md#resource-server-introspection).

Supply the activity `review` as `expectedImpact` alongside `expectedRevision`
on an account PATCH to reject concurrent changes to the reviewed paths.
Issuance alone does not invalidate this review. A service key review also
includes the affected organization count and any common permissions of a
direct client. Application controllers receive aggregate impact across consumers.

| Operation | Result | Revision behavior |
| --- | --- | --- |
| Create | `active` | `revision` and `lifecycleRevision` start at 1. |
| Rename | Same subject and status | Only the edit revision advances. |
| Suspend | `suspended` | Both advance. Earlier authority cannot be used. |
| Reactivate | `active` | Both advance. Old access stays invalid. |
| Retire | `retired` | Both advance. The ID remains reserved permanently. |

Management history retains the administrator, account ID, display name and
prior state. To replace a retired account, create a new subject with a fresh
creation key.

### Direct Service Account clients

On the same account path, send `{"expectedRevision":1,"clientAction":"register"}`
to provision the optional non-interactive OAuth client. The response includes
`clientId`, `clientStatus` and `clientRevision`. Registration creates no
Application, secret or API grant. The direct client has no login redirect,
consent page, authorization code flow, management role or verifier access.
Its intended use is authenticated Client Credentials for registered APIs.
Registration alone cannot authenticate a workload.

All client actions require a recently authenticated Member administrator.
Use the current **account** revision as `expectedRevision`. Inspect the account
after a lost response. Stale edits and invalid transitions return 409.

| `clientAction` | Required state | Effect |
| --- | --- | --- |
| `register` | Active account with no client or a retired client | Allocate a fresh client ID. |
| `disable` | Active client | Stop direct use. Preserve the subject and independent hosting relationships. |
| `enable` | Active account with a disabled client | Reuse that client's ID with a new revision. |
| `retire` | Active or disabled client | Permanently reserve the old ID. Keep the account. |

Client actions advance the account edit revision and the client revision.
The account lifecycle revision stays unchanged. Account suspension overrides
client status. Retiring the account also retires its direct client.

### Service access and hosting trust

Start at `/api/v1/organizations/{organizationId}` in the consuming organization.
Choose exactly one operation. Both support GET for review and PUT for the decision.

| Path | Whose authority the Application can use |
| --- | --- |
| `/application-identities/{clientId}/service-access` | Its own Application Identity in this organization |
| `/service-accounts/{serviceAccountId}/hosts/{clientId}` | This specific Service Account through a Trust Binding |

Use the Application's client ID for both paths. A direct Service Account
client acts for its own account without a binding. A hosting approval never
enables direct Application access. No decision creates a key, a management
role, directory access, a Member login, a delegation or an API grant.

Review the returned organization, Application, controller and (for hosting)
account names and IDs. Only a recently authenticated Member administrator
authorized for this organization can write. A workload cannot approve itself
or use its own management client to obtain approval. An external Application
must be published for use by other organizations. An active Application
must support Client Credentials. No Member sign-in enrollment is necessary.

Send `{"enabled":true,"expectedReview":"<review from GET>"}` to approve.
Send `false` with the latest review to withdraw. The response includes
`applicationIdentityId` after the first approval. Hosting decisions also
return a `bindingId`. Each pair has a separate `revision`. A stale review,
duplicate transition or attempt to enable an unavailable path returns 409.
Reload and review the current impact. The event records the administrator,
calling client, target, controller, decision and previous revision.

| Change | Effect |
| --- | --- |
| Rotate a host credential | The new credential can use existing decisions. The retired one cannot authenticate. A management application cannot replace the secret of an authorized host. |
| Withdraw one pair | Only that host loses its path to this account. A fresh approval advances the revision. No prior token regains validity. |
| Suspend a Service Account | Pause its direct client and every host. Reactivation starts a new lifecycle revision. Retirement permanently ends those paths. |
| Pause the Application | Block issuance and online use through this client. Keep its own service access, hosting trust and API approvals available for review and withdrawal. Other hosts remain independent. |
| Retire the Application or remove Client Credentials | Withdraw its service access, hosting trust and client approvals, even if already paused. |
| Withdraw publication | End external service decisions. Republishing or enabling Member sign-in cannot restore them. |
| Change controller | Create an independent registration and review it separately. The original controller cannot be replaced in place. |

For service operations select the Application itself, the directly authenticated
account or one explicit binding belonging to the authenticated Application in
the selected organization. There is no default host, subject override or
chaining. An invalid selection fails without trying another path. The
`permissions` in a trust review show what that client could exercise with
the proposed subject. Changes to the relevant grants invalidate the review.

### Application-only API grants

Use GET and PUT on `/api/v1/organizations/{organizationId}/service-grants/{id}/{resourceId}`.
Select the organization **making the decision**. Use the exact client or
subject ID and API resource ID supplied by the responsible administrators.
Only a recently authenticated Member administrator can write. A client
cannot approve itself. The API owner sees a direct client's ID without
the local account name or subject ID. Each organization sees its own paths.

| Who decides | `id` | `authority` | What the decision allows |
| --- | --- | --- | --- |
| API owner | Client | `resource` | Offer current `application` or `both` permissions. |
| Client controller | Same client | `client` | Select permissions from the offer. The account's organization controls a direct client. |
| Consumer | Same client | `consumer` | Approve the client selection for this organization with an available service path. |
| Consumer | Local Application Identity or Service Account | `subject` | Grant permissions to the named subject. New permissions must be approved on at least one available path. |

Review the recipient, resource URI, applicable decisions, scope descriptions
and local `paths`. Each path lists its client approval, subject grant and
effective intersection. Review **all** paths before expanding a subject's
grant. Adding `publish` applies to every available host or direct client
already approved for it. A host approved only for `read` still cannot publish.
A host's own Application Identity never supplements an account's permissions.

Make each decision explicitly, even when the same administrator holds all
three roles. For each step GET the current review, then PUT one replacement
set of local scope names drawn from that decision's `allowed` list.

```json
{"expectedReview":"<review from GET>","authority":"subject","scopes":["read","publish"]}
```

An empty array withdraws the decision. Reload after a conflict (409) or
uncertain response. Changed decisions record the administrator, calling
client, previous decision, recipient, affected paths and current review in
management history. Saving approvals alone cannot issue tokens. The
[authenticated client](oidc.md#autonomous-service-access) selects one path.

| Change | Surviving access |
| --- | --- |
| Narrow an offer or selection | Prune the removed scopes from downstream client approvals. Re-offering requires new approvals. Independent subject grants remain. |
| Withdraw one consumer approval | Other consumers and other clients remain independent. |
| Withdraw a subject permission | Remove it on every path to that subject. Other subjects and client approvals remain. |
| Withdraw one binding | Preserve the subject grant, direct client and other hosts. A new review can authorize use of the current grant again. |
| Suspend a subject, client or organization | Pause the affected paths. Recheck current authority on resumption. An Application pause alone leaves the service path revision unchanged. |
| Replace a retired direct client | Start with no client approvals. Its predecessor can never authenticate. Account grants and other hosts remain. |
| Remove application mode | Withdraw affected permissions across all four decisions. Restoring a mode requires fresh approvals. |
| Disable an API | Pause issuance and online use. Keep current decisions until a separate withdrawal or loss of eligibility. |

Each approved permission has independent revisions. Reapproval cannot
restore an old authorization. Member consent, eligibility, sign-in enrollment,
directory access and management assignments confer no service permission.

### Batch approval for enrolled installations

Use individual review by default. When 100 scanners in one organization
need the same additional permissions on one API, each administrator can
review a fixed list for **one** of the four decisions above. The API owner
offers permissions, the client controller selects them, then the consumer
approves the clients and separately grants the accounts. Perform each step
explicitly even when one administrator holds several roles.

Start at `/api/v1/organizations/{organizationId}/service-grant-batches/{resourceId}`.
The path names the organization making the decision. For `resource` this
is the API owner. For the other three steps use the organization that owns
the installations. Use a Member administrator throughout.

1. POST a preview with the consuming organization, authority, 1–64 local
   scope names and 1–100 distinct direct client IDs from completed
   [enrollments](#installation-enrollment). Keep the original order.

   ```json
   {
     "consumerId": "<consuming organization ID>",
     "authority": "resource",
     "scopes": ["read"],
     "clientIds": ["<first client ID>", "<second client ID>"]
   }
   ```

2. Compare each row's `grant.decisions`, local `grant.paths` and `proposed`
   permissions. Only `ready` rows have a batch `review`. Existing permissions
   survive. A request must be allowed in full. An `unchanged` row already has
   these permissions. For `unavailable`, check enrollment, organization,
   status and upstream decisions. Use individual review for `individual` rows,
   including subject grants with other trusted hosts. A foreign API owner
   does not receive local account names, subject IDs or hosting paths.
3. Generate and retain a fresh UUIDv4 batch ID. PUT the **same list and
   fields** to the path above followed by `/{id}`, using that ID. Add
   `"expectedReviews": {"<first client ID>": "<rows[0].review>"}` to approve
   just the first row. The same Member must be authorized and recently
   authenticated. Editing the roster or requested scope invalidates the
   review. A change to one recipient's decisions invalidates its row.
4. Inspect the receipt. Each row is `approved`, `excluded` (omitted from
   `expectedReviews`) or `changed` (requires a fresh preview). Eligible
   approvals, individual audit events and the receipt commit together.
   On a lost response or repeated ID (409), the submitting administrator
   can GET the same path including the batch ID. Reconcile this historical
   result with current grants before making any further changes.

For example, find a scanner's `serviceGrant.subject` event by account and
resource. Its `batchId`, added permission revisions and recorded direct path
link the decision to the `serviceGrantBatch` receipt and client. Follow the
client ID through the consumer, controller and resource events in the
respective organizations' histories. Each shows its own administrator and
calling client. Use [introspection](oidc.md#autonomous-service-access) to
check current access. An offline verifier can accept an issued JWT until
expiry even after withdrawal.

Review a later scanner, a replacement client or a second organization's
installations separately. A common software name grants no access. Key
rotation keeps the client ID. Use the individual operation to narrow or
withdraw access, including revocation of a single scanner.

### Installation enrollment

Each installation generates its own P-256 key pair locally. Use an authenticated
channel between the installation and its administrator to transfer the public
key, challenge and signed response. Compare the public key fingerprint at both
ends. Keep the private key local. Only the administrator calls the management
API. Never give the installation the administrator's bearer token.

Use the same path for GET and POST throughout the exchange. Choose a fresh
request UUID for this installation and retain it until delivery is confirmed.

```text
/api/v1/organizations/{organizationId}/service-enrollments/{id}
```

1. A recently authenticated Member administrator sends the preparation
   request below. The default is a separate Service Account. Alternatively
   replace `displayName` with `serviceAccountId` to choose an active account
   with no direct client or a retired direct client. Use [key rotation](#service-keys)
   for an existing registration. The organization controls the new direct client.
2. Check the returned organization, account, existing `permissions`, fingerprint
   and `expiresAt`. Compare the fingerprint with the installation's base64url
   SHA-256 digest of the DER public SubjectPublicKeyInfo. Give that installation
   the one-time `challenge` from this response only. No subject or credential
   has been created yet.
3. The installation checks the exact prefix
   `memberid-installation-v1.{organizationId}.{id}.{fingerprint}.` and 43-character
   base64url nonce. Sign the entire unmodified ASCII challenge using ECDSA
   with SHA-256. Return the DER signature encoded as unpadded base64url.
4. The same administrator submits the activation request with the independently
   checked fingerprint and proof. This single approval is valid for ten minutes
   from preparation and is locked after five failed proof checks. A successful
   transaction binds the account, direct client and key together. Give the
   installation the issuer, organization ID, client ID and key ID. The
   [Client Credentials flow](oidc.md#signed-client-authentication) still requires
   [separate API approval](#application-only-api-grants). A publisher receives
   no authority. A separate hosting Application needs its own [trust](#service-access-and-hosting-trust).

For example, prepare the first scanner in a museum with a fresh request ID.

```json
{"operation":"prepare","displayName":"Scanner A","publicKey":"<one PEM PUBLIC KEY>"}
```

Activate using the values verified above. Use a new request ID and key pair
for Scanner B. Retiring Scanner A has no effect on Scanner B.

```json
{"operation":"activate","expectedReview":"<review>","fingerprint":"<local fingerprint>","proof":"<signature>"}
```

GET returns the status and public receipt without the challenge. If the
activation response was lost, read it using the same request ID. For an
unused invitation send `{"operation":"cancel","expectedReview":"<review>"}`.
After a lost preparation response, changed account or grant, cancel any
pending invitation and start a fresh review. Activated, expired, locked
and cancelled invitations cannot be redeemed again. Keep challenges,
proofs and request bodies out of logs. Events identify the administrator,
organization, request and public result.

Run the [two-installation example](../internal/oidcprovider/service_enrollments_integration_test.go)
using an isolated PostgreSQL 18 instance and synthetic administrators.

```sh
MEMBERID_TEST_PATTERN='^TestInstallationEnrollment' sh scripts/test-integration.sh
```

### Service keys

A recently authenticated Member administrator of the controller organization
can register and rotate public keys. A workload cannot edit its own credentials.
Under `/api/v1/organizations/{organizationId}`, choose the credential owner.

| GET for review and POST for changes | Key applies to |
| --- | --- |
| `/oidc-applications/{clientId}/service-keys` | All uses of this Application for Client Credentials, across organizations |
| `/service-accounts/{serviceAccountId}/service-keys` | The current direct client of this account only |

Review the name, client ID, authentication method, fingerprints, direct access,
hosting and management impact counts. Foreign account names remain private.
Include the returned `review` as `expectedReview` on POST. On 409 or a lost
response reload the review and reconcile changes before proceeding.

| `operation` | Other fields | Effect |
| --- | --- | --- |
| `register` | `publicKey` | Install a fresh key when no key is usable. Switch Client Credentials to [signed authentication](oidc.md#signed-client-authentication) permanently. |
| `stage` | `publicKey`, `overlapMinutes` (1–60) | Accept the new key and schedule the old one for retirement. Only one overlap is possible. |
| `cancel` | New `keyId` | During overlap only, retire the new key and keep the previous one. |
| `retire` | `keyId` | Stop accepting the key immediately. Existing tokens retain their normal expiry and live checks. |
| `compromise` | `keyId` | Stop authentication and invalidate linked service API, management and SCIM tokens online, even after normal retirement. |

Generate a distinct P-256 key pair locally. Send only the PEM `PUBLIC KEY`
(SubjectPublicKeyInfo). Verify the returned base64url SHA-256 fingerprint
of its DER encoding and save the key ID for signing. A retired public key
cannot be recycled. Events record identifiers, impact and key metadata.
No key change creates or moves an identity, binding or grant.

## Unattended application access

1. Register an ordinary confidential OIDC application with `clientCredentials: true`, or enable **启用客户端凭据授权（Client Credentials）** in its OIDC registration. An operator can also use `memberid-operator client add --directory INSTALLATION --client-credentials --owner-organization ORG_ID --name WORKER`. A backend-only application can omit redirect URIs. An application supporting both flows retains its registered login callbacks. Use `audience: "enrollable"` to make the registration available to other organizations.
2. For full administrative access, a signed-in administrator grants the role with `PUT /api/v1/organizations/ORG_ID/application-identities/CLIENT_ID/administrator` and JSON `{"enabled":true}`. An organization administrator can grant only in their own organization. Only a platform administrator can grant in the system organization. The system organization's assignment grants platform authority. The response includes the stable application identity ID, client ID, organization ID and assignment status. Inspect the record with `GET /api/v1/organizations/ORG_ID/application-identities/CLIENT_ID`. Existing registrations and ordinary Member sign-in grant no application authority.
3. At the issuer's standard token endpoint, authenticate using `client_secret_basic` or the registered [signed method](oidc.md#signed-client-authentication) and send these form fields:

   ```text
   grant_type=client_credentials
   memberid_organization=ORG_ID
   resource=ISSUER/management
   scope=memberid.management
   ```

4. Present the returned access token to the management API in the Authorization header. Its subject is the acting organization's application identity. Each request resolves the token, current assignment, client and organization. The organization administrator role has the same routine resource permissions as a Member holding it. A platform application can perform platform operations. Assigning an application role requires a signed-in Member administrator. The assignment event identifies that Member and subsequent operations identify the application.
5. Send `{"enabled":false}` to the same assignment path to revoke authority for one organization. The role stops working immediately. A token can retain unrelated directory capabilities. Fresh tokens require at least one remaining grant in that organization. Reassigning the role preserves the identity ID and requires a fresh token. Other organizations keep their assignments and tokens.

Application management access tokens expire within ten minutes. The issuing client can introspect and revoke its own tokens at the standard endpoints.

| Registration change | Effect on application management tokens |
| --- | --- |
| Rename the application or edit login redirect URIs | Existing tokens keep their original expiry and permissions. New sign-in requests use the updated redirect URI list. |
| Disable the application or turn off `client_credentials` | All outstanding tokens for this client are immediately invalid in every organization. Re-enabling the application and grant permits fresh issuance wherever an application grant is active. |
| Rotate the client secret | All outstanding tokens for this client are immediately invalid. Only the new secret can obtain fresh tokens. |
| Change the audience to owner-only | Tokens for external organizations are immediately invalid. Republishing cannot restore external enrollments, directory grants, selections or tokens. Owner-organization tokens retain their original expiry. |

## Read directories

Use [SCIM at the issuer](scim.md) with a separate access token and the
approved directory scopes. The [directory grant](#directory-grants-under-apiv1)
and the [eligibility check](#candidate-member-eligibility) remain management
operations. Directory results alone convey no sign-in or administrator rights.

## Check application configuration

Before inviting Members, open **检查登录配置** in **注册的应用** or
**使用的应用**. Select the organization that will use the application.
The publisher has its own enrollment. An external organization needs
an active enrollment, even if the publisher accepts new customers.
Choose **重新检查** after a correction.

GET `/api/v1/organizations/{organizationId}/applications/{clientId}/configuration-check`
with the interactive OIDC client ID or SAML application ID. Each request
returns a read-only snapshot with `checkedAt`, the application, protocol,
organization and whether it owns the registration. A signed-in administrator
can inspect only the selected organization within their authority. The
response omits other organizations' settings, destinations, provider IDs
and rosters. A service-only client or unavailable enrollment returns 404.

| Evidence | What to check next |
| --- | --- |
| `blockers` | Ask the publisher about a disabled application or missing registration settings. Check organization status, sign-in policy, the admission list and authentication methods locally. |
| `admission` | A selected list is valid. An empty selection, including groups containing no Members, admits nobody. |
| `methods` | Compare local and publisher restrictions. DingTalk and Feishu require an enabled, authorized local connection allowed by both policies. |
| Protocol | Check an OIDC redirect registration or SAML entity and ACS registration. SAML distinguishes optional usernames, missing required mappings and mappings that still need a Member username. |
| `uncertain` | Use the [Member diagnostic](#check-a-members-sign-in) for eligibility, bindings and individual mappings. Test SMS delivery, provider availability, client callbacks, request signing and assertion consumption with the real participants. |

OIDC `permissions` uses the [application declarations](#application-declarations)
view. Pass `permissions.nextAfter` as `after` for another page. A disabled
organization or blocked sign-in policy hides this evidence. API access never
determines whether sign-in alone is configured. Check default offers versus
client restrictions, API availability and the local `approved` and
`withdrawnScopes` lists. Missing consent requires an administrator if
`consentPolicy` is `administrators` or the permission requires one. Otherwise
an eligible Member can consent unless the organization withdrew permission.
Review Member scope restrictions, existing consent and dynamic requests
separately. An empty list proves nothing about future requests.

An empty blocker list covers local configuration only. The check does not
contact a destination, authenticate a Member, allocate a NameID, issue a
token or assertion, or modify policy.

## Check a Member's sign-in

Open **Sign-in check** from a Member, an interactive OIDC application, a SAML registration or an enrolled use. From an application, choose one Member in the organization using it. From a Member, review the organization's applications and open any row. **Check again** reads a new snapshot.

`GET /api/v1/organizations/{organizationId}/members/{memberId}/sign-in-checks` returns up to 20 `items` in application ID order. Use `q` for a partial application name or exact ID, `applicationId` for a single application, `result` for the outcome filter and `after` with the previous `nextAfter`. Only current administrators in scope may check the Member. Publishing an application grants no visibility into another organization's roster, policies or enrollment decisions. The response omits unavailable uses and service-only clients.

| Result | Interpretation |
| --- | --- |
| `blocked` | A known requirement fails or all methods are unusable. Check `blockers` and the reasons for each method. A required employment check that is at least 72 hours old must be renewed. Expiry does not establish departure. |
| `undetermined` | No known blocker, but the only remaining paths or the lifecycle authority lack verification. |
| `clear` | At least one allowed method passes stored checks. The Member still needs to authenticate. |

Each result includes `checkedAt`, Member and application identifiers and names, protocol, owner or enrolled status, direct and group admission matches, per-binding methods and local lifecycle evidence. Optional SAML username issues are reported without blocking. The report excludes usernames, provider subjects, contact data and credentials. Use the separate management actions for corrections.

The read-only transaction uses stored evidence only. It never performs a provider lookup, allocates a NameID, updates employment, grants admission or starts an application session. Sign-in rechecks current rules and requires a working authentication service and any interactive challenge or consent. The check cannot establish availability of an external service or access inside a downstream application.

### Inspect access for one application

On the Member page, select **登录与权限检查**, search for the application and open its details. An administrator signed in as a Member can request `includeAccess=true` with a single `applicationId` on the sign-in check. OIDC details include an `access` object from the same read snapshot. SAML keeps its admission and username checks. Application principals cannot request the additional information.

- `visibleGroups` lists the Member's groups that an authorized UserInfo request with the groups scope could disclose.
- `resources.items` lists APIs with current delegated approval for this client and organization. Use `resources.nextAfter` as `resourceAfter` to read another page of up to 20 APIs. Each resource identifies its approved scopes, selection mode, direct match and all matching groups. Open the group links to inspect rosters.
- A new request needs a clear sign-in check, a matching scope selection, actual authentication and any required consent. A blocked or undetermined sign-in still permits an administrator to inspect matching paths. A failed check gives no current answer. Review existing grants separately. The application determines access to its own data.

### Inspect an existing Member grant

Select an ID from the [Member grant list](admin-portal.md#member-access). Use `GET /api/v1/organizations/{organizationId}/members/{memberId}/grants/{grantId}/api-scopes`. The caller needs Member and grant reads, group and OIDC application listing and read access to each API policy in this organization. An out-of-scope caller receives 403. An authorized lookup of a grant outside the specified organization and Member returns 404.

The read-only check evaluates the original grant against local issuance rules in one snapshot. It uses no Access or Refresh Token and changes no activity deadlines. The list continues to report stored scopes and lifecycle. It does not enumerate later approvals available through explicit API requests.

- A `checked` response groups `resources` by `resourceId` and includes the API `displayName`. Each `original` array of local scope names is partitioned into `usable`, `requiresNewAuthorization` and `ineligible`. The second set currently matches the Member but lost continuity under this grant. The last set includes permissions excluded by Member selection or API suspension. Suspension alone does not require fresh authorization. Each recipient is independent, even when scope names match.
- An empty `resources` array means the grant had no registered API scopes. An empty `usable` array for one API leaves other recipients, including UserInfo, to their own checks. Selecting a subset or a different recipient for one token does not change this view.
- Status `expired` or `revoked` describes the stored lifecycle. Status `ineligible` means the grant fails current issuance checks. Status `unavailable` means required evidence is missing. In each case `resources` is null. A failed request also provides no current result.

This is a point-in-time permission check. A particular bearer token, renewal credential, external directory entry or downstream session needs its own validation.

## Check a DingTalk directory source

A management administrator with provider credential check, provider listing and Member creation permissions in an enabled ordinary organization can POST `{"query":"Example"}` to `/api/v1/organizations/{organizationId}/providers/dingtalk/{providerId}/directory-check`. Choose an active, enabled source and supply a trimmed employee name of 1–128 UTF-8 bytes. Directory provisioning grants alone do not authorize this operation.

The response identifies the selected `sourceId` and configuration `revision`. The `applicationToken`, `employeeSearch`, `employeeDetail` and `departureRecords` observations each have a `status` of `verified`, `denied`, `inconclusive` or `unchecked`. Attempted steps include a UTC `checkedAt`. The first three cover the application, the query and a single matching employee. The independent `departureRecords` probe checks access to the departure list without returning any records. A successful search adds `match` with value `none`, `multiple` or `single`. Only `single` permits a detail request. See [check directory access](dingtalk.md#check-directory-access) for interpretation and revocation behavior.

## Initial directory usernames

On the provider create and update routes for DingTalk and Feishu, set `usernameSource` to `none` (default), `jobNumber`, `email` or `enterpriseEmail`. For email use only the local part of a valid address. Set `rejectMissingUsername` to true to reject creation on failure. Omission on edit preserves the setting. Selecting `none` clears rejection. A system connection cannot enable assignment. Provider administration, audit and revision checks apply. These settings neither enable automatic Member creation nor configure managed email.

| Rule | DingTalk internal application | Feishu self-built application |
| --- | --- | --- |
| Job number | `job_number` | `employee_no` |
| Employee email | `email` | `email` |
| Enterprise mailbox | `org_email` | `enterprise_email` |

Grant the application directory access to the employee and read permission for the chosen field. Enterprise addresses also require a provisioned mailbox. DingTalk third-party enterprise applications can omit both email fields. Check [DingTalk employee details](https://open.dingtalk.com/document/development/query-user-details) and [Feishu contacts](https://open.feishu.cn/document/server-docs/contact-v3/user/get) for field access.

First sign-in and explicit provisioning apply the rule only to a new Member. Use 1–64 ASCII letters, numbers, dots, hyphens or underscores starting with a letter or number. Store lowercase. Never use a fallback, append suffixes, update a reused Member, match accounts, issue a password or verify a mailbox. Missing, unreadable, invalid or occupied names leave the username unset by default. Strict mode rejects the entire creation. Authentication events distinguish `usernameMissing`, `usernameInvalid` and `usernameTaken` without recording source values. A later job number requires [explicit assignment](#directory-sync-review). See [SAML mapping](saml.md#username-mapping).

An administrator can POST the provider ID and selection to `/api/v1/organizations/{organizationId}/dingtalk-directory/preview`. A preview may report `reuse`, a proposed `username`, or a `usernameIssue` (`missing`, `invalid`, `taken`) with `rejectCreation` when applicable. It reserves nothing. The final request rechecks the employee and uniqueness and reports a nonfatal assignment failure in `usernameIssue`. Directory search never returns the proposed name or source address.

## Review and add up to 50 employees

In **Add from directory**, choose one ordinary organization and one connection. The Admin Portal remembers selections across searches and pages, counts repeated employee IDs once and clears them when the connection changes. Review the list, remove entries to recompute the preview, then confirm. Search-only access does not include preview. Group membership and admission remain separate.

For administrators, use `POST /api/v1/organizations/{organizationId}/{kind}-directory/` with `kind` set to `dingtalk` or `feishu` and the action below. Every request includes the same `providerId`. The Admin Portal uses at most two concurrent requests. This keeps individual provider checks within the normal HTTP timeout and keeps the combined preview under the request body limit.

| Action | Other request fields | Response |
| --- | --- | --- |
| `batch-evidence` | `selection` for one employee | Fresh verification yields opaque `evidence`. Keep failed rows separately. |
| `batch-preview` | `evidence` array of 1–50 successful checks | `items` refer back to the zero-based input `index`. Each distinct employee has a preview with optional `reuse`, `waiting`, `username`, `usernameIssue` and `rejectCreation`. Only eligible rows have an opaque `confirmation`. |
| `batch-confirm` | Original `selection` and the corresponding `confirmation` | A single independently committed creation or reuse, with the same response as individual provisioning. |

A preview reserves no username and creates no Member or binding. All new employees proposing the same normalized username receive `batchConflict`. The connection policy leaves every such username unset or skips every affected employee. Recompute the preview after removing a row. No employee wins a disputed name by running first.

An expired search selection can only identify the employee for a fresh lookup on the original connection. It never suffices to write. Confirmation verifies current authority, connection, identity, eligibility, binding and username again. A material change returns 409 `review_changed` and rolls back that row. Review the new outcome before confirming again. If identity cannot be established, reselect the employee. Retry temporary failures separately. After a lost response a fresh preview can show reuse of the already committed binding.

Closing the page can leave requests in flight. There is no stored queue. Committed results survive interruption. Authority loss stops new submissions and in-flight writes recheck permission. **View created Members** filters successful creations and links to their details. Reselect employees to resume later.

## Provision a Member from the DingTalk directory

Member and application administrators can use and delegate access to all available connections in their ordinary organization. Platform administrators have that access across ordinary organizations. Directory access alone grants no delegation, Member directory read, username previews or system organization provisioning.

Use `GET` or `PUT /api/v1/organizations/{organizationId}/application-identities/{clientId}/directory-access/{providerId}` for one direct grant. Send `{"access":"search"}` to allow only discovery, `{"access":"provision"}` to include confirmation or `{"access":"none"}` to revoke. The target must be a confidential client enabled for Client Credentials and available in the organization to receive a grant. Changing provider access requires a fresh management token for the new assignment. Existing directory generations remain independent. Roles and direct grants remain independent. Deleting a connection retires its grants permanently.

Schema 56 migrates each previous `directoryProvisioning` grant to `provision` on that organization's existing DingTalk connections only. The legacy `PUT /api/v1/organizations/{organizationId}/application-identities/{clientId}/directory-provisioning` switch applies a snapshot on the transition to `{"enabled":true}`. Switching it off clears that identity's DingTalk grants. Its boolean only describes the legacy switch. Read individual grants for current access. No future connection inherits direct grants.

`GET /api/v1/organizations/{organizationId}/directory/sources` returns the combined list with `type` and `canProvision`. Use the selected ID and provider-specific route below. For [Feishu](feishu.md#prepare-employees), replace `dingtalk-directory` with `feishu-directory` and always include `providerId`. Administrators may send the confirmation payload to `preview` first for the expected outcome. A pending Feishu result includes `waiting` set to `acceptance` or `activation`.

Use a nonblank name, including a localized name, or an exact job number or connection employee identifier where the provider supports it. Upstream availability varies. A query cannot establish a match by department, title, phone or email. MemberID counts only independently matched rows toward `offset` and requires another verified match to return `nextOffset`. Display fields are `displayName`, `employeeId` and optional `department`, `title` and `jobNumber`. An unavailable department name is omitted. The employee identifier is scoped to this connection.

1. List visible source IDs, display names and public DingTalk application client IDs (`clientId`) with `GET /api/v1/organizations/{organizationId}/dingtalk-directory/sources`. POST `{"query":"Example","offset":0}` to `/api/v1/organizations/{organizationId}/dingtalk-directory/search`. Set `providerId` to the organization's chosen DingTalk provider UUID when multiple sources exist. Use the same source when provisioning. The result contains `items` and, when available, `nextOffset`. Each item has a display name, an employee identifier, optional job number and title, and an opaque `selection` valid for five minutes from search start. Search does not import or create Members.
2. Let the caller select the intended employee. POST `{"selection":"SELECTION"}` to `/api/v1/organizations/{organizationId}/dingtalk-directory/provision`. MemberID rechecks the internal employee and both provider identifiers using the organization's credentials. A successful response contains `{"memberId":"MEMBER_ID","created":true}`. `created` is true only for the transaction that created the Member. A verified existing binding returns `created: false`. Keep the Member ID for the assignment. Repeated and concurrent requests for the same verified employee return that same ID.
3. When the employee signs in, an ordinary Member client receives that Member ID as its OIDC subject. Provisioning does not authenticate the employee or issue tokens, sessions or business roles.

Search and provisioning report upstream failures with an `error` code and an `operation` identifying the failed call: `applicationToken`, `employeeSearch`, `employeeDetail` or `membershipLookup`. Employee details are read during search and checked again during provisioning. No partial page is returned if a detail lookup fails.

A failed upstream directory call also includes an opaque `requestReference`. This field appears on a directory check report when an attempted step fails, even when the HTTP request for the report succeeds. Keep the reference with the failed attempt and share it with the operator for [log correlation](dingtalk.md#investigate-a-directory-failure). Upstream HTTP status, codes, request IDs and error messages are excluded from the public response.

| HTTP | Error | Meaning and next action |
| --- | --- | --- |
| 403 | `forbidden` | MemberID denied the operation locally. Check management authority and eligibility in the target organization. |
| 403 | `directory_permission_denied` | DingTalk explicitly denied the application's API permission for the indicated operation. Check the selected application's directory permissions. |
| 403 | `provider_authorization_revoked` | The application-token endpoint definitively denied authorization for the current source. Restore application authorization. |
| 429 | `provider_rate_limited` | DingTalk throttled this operation. Wait before retrying. |
| 503 | `provider_unavailable` | A timeout, outage or unrecognized response prevented a reliable result. Retry later. The operation is omitted if the provider could not be invoked. |

A successful search with no matches returns HTTP 200 with an empty `items` list. Missing search permission leaves the source authorization, existing bindings and otherwise eligible sign-ins intact.

A conflict or expired selection requires a new search. A departure since the search or an application revocation invalidates the selection even after recovery. Events for other employees leave it intact. If the selected employee changes during verification, MemberID discards the result and verifies once more before returning a conflict for continued changes. Disabled organizations and sources, blocked Members and the reserved system organization cannot be provisioned this way. A released identity requires a fresh selection. Callers must also respect their own user's authority to assign work. DingTalk visibility follows the configured provider application. A provider outage or inaccessible record leaves local identity state unchanged.


## Run and authenticate

Start the [independent management service](service-boundaries.md) with its
dedicated database role, public keys and `management.json`. Verify the
protected `/healthz` probe and [bearer requests](#signed-in-member-access).
Follow the [migration guide](management-cutover.md) when replacing old clients.

## Identity operations

### Organization display name migration

Schema 54 introduces a breaking management API change. On `/api/v1`, send `{"displayName":"Example Team"}` in place of `{"name":"Example Team"}`. Update organization creation, edits, atomic enrollment and saved request bodies. Sending `name`, even alongside `displayName`, returns HTTP 400. Read `displayName` on organization records in create, update, detail and list responses, including nested `usernameOrganizations[]` entries in SAML registrations. The current-organization endpoint already uses `displayName`.

Before upgrading, pause management writers and save outstanding enrollment requests. For a retry after a 53 to 54 upgrade, change only the key `name` to `displayName` in the [enrollment body](#atomic-organization-enrollment). Reuse the original `idempotencyKey`, original display name and `authenticationFactorId`, even if the organization has since been renamed. A previously accepted request returns its original receipt without changing the current name. Reusing the key with another value returns 409. When crossing earlier schema boundaries, also follow the [upgrade steps](database-upgrades.md#support-matrix) for binding and factor IDs.

Upgrade remote CLI clients with the service. The `--name` flag stays the same. Audit records retain the field names written at the time of each operation. The organization login slug, OAuth scope names and protocol claims keep their existing meanings.

### Organization and Member ID allocation

MemberID allocates the ID for each standalone create. Send `displayName` for either an organization or a Member. The Member creation path identifies the existing parent organization. An explicit `id`, including an empty or null value, returns 400 `invalid_request`. This change preserves stored IDs, references and OIDC subjects. See the [ID formats](identity-model.md#identifiers).

Callers that previously preallocated IDs must omit that field and persist the ID returned in the 201 response before creating dependent records. If the response is lost, reconcile the outcome with the operator before retrying. A repeated standalone POST can create a second identity. Display names are nonunique.

Atomic enrollment allocates both IDs and has its own [retry contract](#atomic-organization-enrollment).

### Current endpoints

| Method and path | Input or result |
| --- | --- |
| `POST /api/v1/organizations` | Required `displayName`. Returns the Organization and allocated `id` with status 201. |
| `GET /api/v1/organizations` | Paged organization identities. |
| `GET /api/v1/organizations/{organizationId}` | One Organization. |
| `PATCH /api/v1/organizations/{organizationId}` | At least one of `displayName` or `status` (`enabled` or `disabled`). |
| `POST /api/v1/organizations/{organizationId}/members` | Required `displayName`. Returns the Member and allocated `id` with status 201. |
| `GET /api/v1/organizations/{organizationId}/members` | Paged Members in exactly that organization, including blocked Members. |
| `GET /api/v1/organizations/{organizationId}/members/{memberId}` | One Member in the specified organization. |
| `PATCH /api/v1/organizations/{organizationId}/members/{memberId}` | At least one of `displayName` or boolean `manualBlocked`. |
| `PUT /api/v1/organizations/{organizationId}/members/{memberId}/updates/{updateId}` | Apply a Member update once and retain its immutable receipt. |
| `GET /api/v1/organizations/{organizationId}/members/{memberId}/updates/{updateId}` | Read that historical receipt without changing the Member. |
| `GET /api/v1/organizations/{organizationId}/members/{memberId}/bindings` | All explicit relationships for this Member, including revoked ones. |
| `POST /api/v1/organizations/{organizationId}/members/{memberId}/bindings` | `authenticationFactorId` of an existing, active, provider-verified factor. Returns the binding. |
| `POST /api/v1/organizations/{organizationId}/members/{memberId}/directory-bindings` | Verify a selected DingTalk or Feishu employee and return the new binding. |
| `DELETE /api/v1/organizations/{organizationId}/members/{memberId}/bindings/{factorId}` | Revokes an existing relationship; 204, including a repeated revocation. |
| `GET /api/v1/factors/{factorId}` | Existing factor identity and status. Contains sensitive provider subject data; restrict its disclosure. |
| `POST /api/v1/eligibility` | Checks an explicit organization, Member, factor, and factor type. |
| `POST /api/v1/organizations/{organizationId}/member-eligibility` | Returns requested Members with at least one currently eligible binding. |

Display names are nonblank text of at most 128 Unicode code points without control characters. Changing a name preserves the stable Member subject.

Fresh initialization creates the enabled system organization with a generated organization ID and the login name `system`. Disabling it returns 403. The system root password binding is permanent. Password bootstrap assigns its Member a generated ID. Standalone creation and enrollment allocate all organization and Member IDs server-side.

#### Administrator access review

See [INV-004](invariants.md#inv-004) for the distinction between managing
one's own Member and directly revoking one's own administrator assignment.
Administrators can [change their own employment authority](member-lifecycle.md#administration)
through the same preview and confirmation as for a peer in scope.

**Client migration.** Retire handling of `last_administrator`. A Member's direct attempt to remove their own assignment with `PUT /api/v1/organizations/{organizationId}/members/{memberId}/administrator` returns 403 `self_revocation` regardless of the number of other administrators. No confirmation overrides this rule. Otherwise authorized operations can leave zero available administrators.

When a role removal, manual block (including immutable updates) or binding revocation would end the caller's current management access or remove the last available administrator, the server returns HTTP 409 before committing. The same review applies to disabling a populated organization or a provider with active bindings, and to deleting a provider. The response has this shape.

```json
{
  "error": "administrator_impact_required",
  "impact": {
    "affectedMembers": 1,
    "losesOwnAccess": false,
    "losesLastAdministrator": true,
    "remainingAdministrators": 0,
    "recovery": "platform_administrator",
    "confirmation": "<opaque digest>"
  }
}
```

Show the impact to the caller. Only on explicit approval repeat the same method, path, body and any update ID with `MemberID-Confirm-Impact: <opaque digest>`. Never auto-confirm. The digest binds the actor, operation, target and affected access. It conveys no permission. The transaction rechecks current authority, required authentication freshness and impact under the manual management lock. A changed impact requires another review even if counts are unchanged. A stale resource revision or mismatched deletion count still returns 409 `conflict`. Refresh the resource and preview. Existing receipt and completed-deletion retries remain safe. A committed review is recorded in `snapshot.confirmedImpact` without the digest.

For provider deletion, obtain `confirmation` directly from `GET /api/v1/organizations/{organizationId}/providers/{kind}/{providerId}/deletion-impact`. Send it in the same header with the existing `expectedRevision`, `affectedMembers` and `losingLastSignIn` body fields. Active bindings determine affected Members even for a disabled source. Losing an active management binding can end the current session while leaving another sign-in method available.

Organization list and detail reads include `administratorStatus` with `available`, `warnings` and `recovery`. Advisory warning codes are `no_administrator`, `one_platform_administrator`, `shared_provider` (all available platform administrators rely exclusively on one external identity provider) and `no_local_password`. [Recovery](administration.md#recover-management-access) is by `platform_administrator` for an ordinary organization and `installation_operator` for the platform.

#### Member eligibility and bindings

Every Member lookup or mutation is constrained by its organization. A Member in another organization returns 404. Disabling an organization prevents its Members from passing current eligibility without deleting their identities. Manual unblock preserves an independent external-departure block. An organization's enabled status and the Member's own status are separate facts; inspect eligibility for the complete binding decision.

For an ordinary organization, an organization or platform
administrator can post `providerType` (`dingtalk` or `feishu`), `providerId`
and the opaque `selection` from that [directory search](#provision-a-member-from-the-dingtalk-directory)
to the target Member's `/directory-bindings`. Interactive administrators
need recent authentication. A directory grant alone is insufficient.
MemberID verifies employment again before creating a secondary binding.
An occupied slot or active binding returns 409. Search again after release
or a stale selection. No employee login is required. Binding does not issue
a session, lift a restriction or change employment authority.

For either directory, administrators can revoke a binding in their scope
using its factor ID and the usual [impact review](#administrator-access-review).
Move authority first. Revocation ends dependent access and releases the
identity. A subsequent verification uses fresh IDs. Repeating the old
DELETE cannot revoke a replacement. Review [automatic admission](directory-synchronization.md#choosing-a-member-on-return)
before releasing a binding.

Direct `POST /bindings` by existing active factor ID remains a platform
administrator operation. An identical active relationship is idempotent.
Phone and password revocation continue to reserve their slots. No contact
attribute can authorize a binding.

## Administrator-managed email

`GET /api/v1/organizations/{organizationId}/members/{memberId}/email` returns the current email record, including an unset record at revision zero. `PUT` at the same resource accepts required `address` and expected `revision`; empty address clears. The [managed email contract](member-email.md) defines its authority, provenance and validation rules.

Members may share addresses. Writes commit with their audit event. A stale revision or a directory-managed field returns 409 `conflict`. Same-value writes at the current revision are no-ops. Missing or cleared addresses are omitted from SAML assertions and OIDC UserInfo. Local and synchronized addresses are unverified and carry no login or linking authority. Clients cannot submit provenance or verification fields.

## SAML NameID for an enrolled organization

Use `/api/v1/organizations/{organizationId}/saml-application-uses/{serviceProviderId}/name-ids/{memberId}` with the consumer organization's permanent ID and an exact local Member ID. Both operations require a signed-in Member with current management authority in that scope and an active enrollment in an enabled SP. Application identity tokens and SP ownership alone grant no access.

- `GET` returns `displayName`, `nameIdFormat` and `value`. An empty value means there is no reservation. This lookup never allocates.
- `PUT` with the JSON object `{}` reserves a generated identifier for an eligible Member or returns the same generated identifier on retry. It returns `value` and `nameIdFormat`. Supplying an identifier or any other field is invalid.

Both return 200 on success. A foreign administrator receives 403. An unavailable application or a Member outside the addressed organization returns 404, as does allocation without an eligible binding. Legacy reservations cannot be replaced. See [NameID authorization and safe retries](saml-nameid.md#reserve-a-generated-nameid-before-first-sign-in).

## SAML service provider registration

Use `/api/v1/organizations/{organizationId}/saml-service-providers` for the organization-owned [SAML registry](saml.md). Registration is available even when protocol serving is disabled; adding a registration does not enable SAML or provision IdP signing keys.

| Method and suffix | Behavior |
| --- | --- |
| `GET` collection | Bounded directory with `after` and `limit`, including disabled and retired registrations. |
| `POST` collection | Register a new SP entity ID at revision zero, return 201 and the assigned internal ID. |
| `GET /{serviceProviderId}` | Read one registration within the route's organization; 200. |
| `PUT /{serviceProviderId}` | Replace the editable configuration using its positive current revision; 200. Set `enabled` to false to disable. |
| `POST /{serviceProviderId}/retire` | Body `{"revision": CURRENT_REVISION}`; permanently retire and disable; 200. |

POST and PUT accept optional `displayName`, `entityId`, `acsUrl`, optional `nameIdFormat`, `enrollmentMode`, `approvedOrganizationIds`, legacy `published`, `enabled`, `allowUnsignedRequests`, `signingCertificates`, `preauthorized`, `attributes`, `allowMissingUsername`, `usernameTemplates`, and `revision`. The body is a JSON object, limited to 32 KiB, with exact, unique field names. Missing booleans default to false and missing arrays to empty policy sets; PUT is a complete replacement, not a patch. The path supplies `organizationId`; a body ownership, actor, retirement, or binding override is rejected. Omit the internal `id` on POST. MemberID returns an immutable generated UUIDv4. PUT requires `id` to match the path. The returned registration also includes `organizationId` and `retired`.

Use `ownerOnly`, `selected` or `open` for `enrollmentMode`. In selected mode send the complete `approvedOrganizationIds` array of unique, existing external organization IDs. An omitted or empty array approves nobody. Other modes reject nonempty lists. Only the owner’s authorized managers and installation operators can inspect or replace the list. A share link or consumer enrollment grants no access to the owner’s registration. The [sharing rules](saml.md#sharing-a-registration) apply to all interfaces.

Directory and detail reads include read-only `usernameOrganizations` entries with `organizationId` and `displayName` for the owner and enrolled organizations. Send the complete `usernameTemplates` map keyed by those IDs on replacement. Preserve it when changing unrelated fields. Missing or empty maps clear all mappings and block sign-in under the default policy. Blank entries are removed. A nonempty rule for an unenrolled organization, duplicate key, null value or unsupported template returns 400. See [syntax and signed examples](saml.md#username-mapping). An unchanged rule for a consumer removed by the same update is dropped automatically.

The registration returns `allowMissingUsername`. Omission on POST or PUT means false. Only explicit true permits sign-in without a valid mapped username. Preserve the inspected value when editing other settings. The policy covers every enrolled organization and the owner. Changes are audited and invalidate pending sign-ins. See the [schema 51 cutover](database-upgrades.md#saml-username-cutover-schema-51).

Withdrawal advances the registration revision even if the organization later rejoins. On 409, reload the current registration before editing. Registration history records template changes. Automatic removal records the withdrawing organization in the owner’s history and the individual caller in the consumer’s history.

An explicit mode takes precedence over `published`. Legacy requests without a mode still map false or omission to owner-only and true to open. Replacing a selected registration without an explicit mode returns 409. Responses include the mode, nonempty approval lists and the legacy `published: true` flag for shared registrations. Preserve the mode and list when updating unrelated fields.

The service assigns registration IDs. Entity IDs are absolute URIs. Both remain reserved after retirement. Organization and entity ID cannot change on an existing registration. The implemented profile fixes input to HTTP-Redirect, output to one exact HTTPS HTTP-POST ACS, and NameID to `persistent` (default) or explicit `unspecified`. The format is immutable once any mapping exists; a change then returns 409 `conflict`. PUT must preserve the inspected format: omission selects the persistent default. Use the dedicated [NameID operations](saml-nameid.md) to provision mappings separately from registration. The attribute allowlist supports independent `DisplayName`, `Email`, and `OrganizationID` entries; duplicates and unknown attributes are rejected. Email comes only from the administrator-managed record and is omitted when missing or cleared. At least one RSA signing certificate is required unless `allowUnsignedRequests` explicitly permits unsigned requests. Up to four PEM public certificates are accepted; private-key material is rejected. See the protocol guide for trust and signing constraints.

Malformed policy returns 400, foreign-organization item lookup returns 404, and duplicate entity IDs, stale revisions, or changes to a retired registration return 409. An effective registration change increments the management revision. A change to the ACS or trust policy invalidates pending requests. Output spelling changes preserve them. Enrollment-only changes preserve requests for organizations that remain eligible and continuously enrolled. Retirement does not delete mappings or terminate an SP's existing application session. Inspect the latest registration after a conflict or uncertain response; do not retry writes automatically. Audit records identify the acting Member or application, preserve public before/after policy, and commit with the change.

### SAML output names

Set `outputNames` on registration POST or PUT. For example,
`{"outputNames":{"Email":"User.Email","OrganizationID":"urn:example:organization"}}`
sets two overrides. GET returns only overrides and may omit an empty map.
On PUT, omit the property to preserve the map, supply a replacement map
to change it, or send `{}` as its value to reset every field. The operator's
registration JSON has the same semantics. Use the current revision.

Keys are `DisplayName`, `Email`, `Username` and `OrganizationID`. Use a short
name starting with a letter or underscore, followed by letters, numbers,
combining marks, underscores, dots or hyphens, or an absolute URI.
Names are case-sensitive and limited to 1024 characters. Duplicate
effective names, including conflicts with defaults, and unknown sources
return 400. See [defaults and migration examples](saml.md#attribute-names).
Only registration writers can set these names. An enrollment selects
fields by source and cannot rename them.

### Additional SAML mappings

On registration POST or PUT the publisher sets `additionalOutputs`.
Use an immutable key per output and a changeable signed name, for example
`{"additionalOutputs":{"staff":"staff_no","office":"urn:example:office"}}`.
Keys follow the [custom field key syntax](#organization-member-fields).
Names follow the same format and uniqueness rules as standard attributes.
Omission retains the current map. Replacing the map removes all local
mappings for removed keys. Sending `{}` removes all extra outputs.
Reusing a removed key starts with no mappings.

GET the [application use](#local-saml-disclosure) to read
`additionalOutputs`, local `disclosure.mappings` when configured and
`disclosure.revision`. Only the using organization can set its mappings.
For example, PUT the following to the enablement endpoint, substituting
the actual local revision and current selection.

```json
{
  "enabled": true,
  "expectedRevision": 42,
  "attributes": ["DisplayName", "Email"],
  "mappings": [
    {"output":"staff","operation":"copy","source":"employeeId"},
    {"output":"office","operation":"join","source":"department","second":"jobTitle","argument":" / "}
  ]
}
```

Supply at most one rule per output. Omission retains existing rules.
Send `[]` to remove them all. An initial external enrollment can include
rules without a revision. The operator's attribute selection command
preserves mappings. Use the management API to edit local rules.

| Operation | Inputs |
| --- | --- |
| `copy`, `upper`, `lower` | One `source`, unchanged or converted to upper or lower case |
| `join` | `source`, `second` and an optional `argument` separator of up to 256 bytes |
| `emailPrefix` | `source` must be `Email`. Uses the local part of the managed address. |
| `constant` | A nonblank `argument` of up to 1024 characters, with no source |

Use the four standard keys, `employeeId`, `department`, `jobTitle`,
`employeeHireDate` (UTC), or an active local field's UUID for a source.
Changing the field label preserves the rule. Any missing or withheld input
suppresses the entire result. Username follows the publisher's existing
template. The signed attribute uses the configured output name and its
corresponding basic or URI format. Management events omit Member values
and redact constants. See [ownership and pending requests](saml.md#additional-attributes).

### Local SAML disclosure

Each active use has an independent selection. Only administrators acting
for the using organization can change it. Approval to share an SP gives
the publisher no authority over a consumer's choices.

- `POST /api/v1/organizations/{organizationId}/saml-service-providers` accepts
  `attributes` for the owner's initial use. Registration reads show that
  selection. Omit it on subsequent registration PUTs. A differing snapshot
  returns 409. An equivalent save at the current revision leaves the revision
  and audit history unchanged.
- For an external enrollment, PUT `{"enabled":true,"attributes":["DisplayName","OrganizationID"]}`
  to `/api/v1/organizations/{organizationId}/saml-service-providers/{serviceProviderId}/enablement`.
  Omission on creation or first enrollment enables all three fields.
  An explicit `[]` enables none. Repeating an enrollment never resets an
  existing choice.
- GET `/api/v1/organizations/{organizationId}/saml-application-uses/{serviceProviderId}`.
  For an enrolled organization the response includes `disclosure.attributes`
  and `disclosure.revision`. To edit, PUT the complete selection to the
  enablement endpoint with `enabled: true` and that local revision as
  `expectedRevision`. An obsolete revision returns 409. External withdrawal
  continues to use `{"enabled":false}`.

The [owner's shared ACS](saml.md#sharing-a-registration) and Username
templates are live settings. Changing them preserves local selections.
For a schema 61 upgrade, replace shared attribute edits with these local
writes. Existing uses start with their exact former disclosure.

## Retrying Member updates

Use the immutable update resource when an integration must recover from an uncertain response. Generate and durably save a fresh UUID `updateId` and the complete intended request before sending `PUT /api/v1/organizations/{organizationId}/members/{memberId}/updates/{updateId}`. The body has the same allowed fields as Member PATCH: at least one of `displayName` and `manualBlocked`. The ID is installation-wide; reuse it only for the same organization, Member, and field values. UUID casing and JSON object field order do not change operation identity.

The update and receipt commit in one database transaction. The first success returns 201 and a canonical relative `Location`; exact retries return 200 with the same receipt. Reusing an accepted ID with different input returns 409. Concurrent identical requests apply the update once, while conflicting requests cannot replace an accepted operation. Invalid or failed transactions do not consume the ID or leave a partial Member change.

The receipt contains `id`, `organizationId`, `memberId`, the resulting `member` snapshot, and `createdAt`. Read it through GET at the same resource URI after an uncertain response, or repeat the saved PUT. Replaying an old update does not undo a later rename, manual block/unblock, or provider departure event. The receipt is historical acceptance, not current eligibility: query the Member and its binding eligibility separately. This resource uses [HTTP PUT semantics](https://www.rfc-editor.org/rfc/rfc9110.html#section-9.3.4); it does not change OIDC or OAuth behavior.

Receipts persist across restarts and have no automatic expiry or deletion endpoint. Include them in database backups and capacity planning. Deleting receipts directly would destroy the safe-retry guarantee. A new intentional update uses a new ID. Ordinary PATCH remains available, but repeating PATCH after an uncertain result can overwrite an intervening update; it does not provide an immutable receipt.

Updates resolve the named caller’s current authority over the target Member before applying a change or returning a stored receipt. Startup checks the [current schema version](database-upgrades.md) and preserves existing data.

## Directory pagination

Organization, Member, and SAML registration directories return `{"items": [...], "nextAfter": "..."}`. `nextAfter` is omitted on the final page. Send that value as `after` in the next request. `limit` defaults to 50 and accepts 1 through 100. Only these two query parameters are accepted, once each; query parameters are not supported on other operations.

Results follow stable database key order. An ID conveys no creation order. Return the entire cursor unchanged, URL-encoded, to the same directory with the same scope and filters. Start again when those change. The boundary is exclusive, even for an administrator who can only see one organization. A Member ID is invalid as an organization cursor.

Each page reflects the current records in scope. A new record can sort before a cursor you already passed. To see it, open its returned ID directly or start a fresh traversal. Use explicit timestamps for time-based views, such as [authentication events](authentication-events.md). Names and contact attributes do not establish identity or permissions in consuming applications.

## Eligibility and failures

An eligibility request contains:

```json
{
  "organizationId": "ORGANIZATION_ID",
  "memberId": "MEMBER_ID",
  "authenticationFactorId": "FACTOR_ID",
  "authenticationFactorType": "phone"
}
```

Replace identifier placeholders with actual returned IDs. `authenticationFactorType` is `phone` or `dingtalk`. An active factor and binding, enabled organization, unblocked Member, eligible method and [current authority evidence](member-lifecycle.md#time-and-detection) where required produce `{"eligible": true, "bindingId": "..."}`. A missing relationship, wrong organization or factor type, revoked binding, disabled factor or organization, unavailable method, expired authority evidence or blocked Member produces `{"eligible": false}`. Malformed identifiers or unsupported factor types return 400. The lookup evaluates these facts in one database query.

Eligibility is not proof of a new authentication event and grants no business permissions. A resource server must separately validate the OIDC access token's signature, issuer, audience, lifetime, and claims, then apply its own authorization policy. The query supplies current identity facts; it cannot retract already issued JWTs from offline verifiers before their short expiry.

### Candidate Member eligibility

Trusted integrations can query `POST /api/v1/organizations/{organizationId}/member-eligibility` with `{"memberIds":["MEMBER_ID"]}`. Supply 1 through 100 distinct, valid Member IDs. Empty lists, duplicate IDs, malformed IDs, unknown fields, and query parameters are rejected with 400. The response is `{"eligibleMemberIds":["MEMBER_ID"]}` with unique identifiers in ascending order; it is an empty array when none qualify. Within an authorized request, a missing organization, missing Member, or Member belonging to another organization contributes no result. A directory grant for another organization does not authorize the request. This is a bounded candidate query, not an unrestricted directory or contact-attribute lookup.

A Member qualifies when at least one of its explicit bindings passes the same stored eligibility rules used by login selection and the specific-binding query: an active binding and factor, an enabled organization, no manual or external-departure block, and an active application with the matching provider ID for a DingTalk or Feishu factor. Multiple usable factors produce one Member ID. A revoked factor binding does not make another independent binding unusable.

The candidates and eligibility gates are evaluated in one SQL statement and therefore share one database snapshot. Separate requests or batches do not share a snapshot or reserve future eligibility. This query performs no fresh upstream provider verification and does not establish an authentication time, authenticate a token's specific factor, or grant application permissions. Resource servers must still verify the presented token and check its explicit binding through `POST /api/v1/eligibility`. Applications retain their own permission rules and coordination for subsequent changes.

Failures use [Problem Details](#request-correlation-and-failures) with a machine-readable `code` and `requestId`.

## Validation and current limits

Integration tests exercise a real HTTP server and disposable PostgreSQL: credential separation from actual issued OIDC tokens, unauthorized mutations, organization isolation, pagination, binding conflicts and revocation, independent block sources, eligibility, and independent process startup without login providers or clients. Unit tests cover strict JSON and the listen-address boundary. These tests do not establish deployed network isolation.

Grant inspection and revocation are available through the [operator CLI](operations.md#inspect-and-revoke-oidc-grants). [DingTalk application configuration](dingtalk.md) is also available. Account self-service and grant administration follow their own documented interfaces. Atomic organization enrollment is described below. This interface does not initialize or migrate a database, and introduces no deletion of organizations or Members.

## Atomic organization enrollment

A platform administrator can create an organization, its first Member and an explicit binding to an active verified phone factor with one `POST /api/v1/organization-enrollments`. Persist a fresh UUID for each logical enrollment before sending it. Supply it as `idempotencyKey` in the JSON body. Keys are unique across the installation. Supply the existing verified phone factor ID and the organization name. MemberID allocates the organization, Member and binding IDs. The server rejects a caller-supplied `bindingId`. The initial Member's display name is `Member`. Supplying `organizationId` or `memberId` returns 400.

```json
{
  "idempotencyKey": "00000000-0000-4000-8000-000000000001",
  "displayName": "Example organization",
  "authenticationFactorId": "VERIFIED_PHONE_FACTOR_ID"
}
```

First acceptance commits both identities, the binding, the key and the receipt together. The 200 receipt contains `organizationId`, `memberId`, `bindingId`, `authenticationFactorId`, and `createdAt`. If the response is lost, send the same body again, including after a restart. Concurrent submissions return the same original receipt. Idempotency key casing is normalized. Resource IDs require lowercase canonical UUIDv4 spelling. Reusing an accepted key with a different name or factor returns 409. A failed transaction leaves the key available.

`GET /api/v1/organizations/{organizationId}/enrollment` retrieves a historical receipt, including one created before the upgrade. Replaying a receipt preserves subsequent renames, blocks and binding revocations. Check current eligibility separately. Enrollment grants no downstream application roles.

### Cut over callers with pending enrollments

For the schema 52 transition, remove `bindingId` from enrollment requests. When retrying a previously accepted keyed enrollment, reuse its original key, name and factor ID. MemberID checks its stored binding against the original receipt. The following procedure applies to earlier, unkeyed enrollments.

1. Pause legacy writers, drain their in-flight submissions and retain each outstanding request and its caller-selected organization ID.
2. Fetch each receipt by its known organization ID. Match the original organization, Member, binding and factor IDs before recording success. Resolve any mismatched or ambiguous result with the operator before issuing a new request.
3. For a confirmed 404 after draining the old writers, verify the intended resources were not separately provisioned. Submit the new contract once with a persisted key. Retain both the key and the returned identity IDs. Resume writers with the new contract.
4. If recovering the source database and executable, reconcile acceptances after the backup against the restored installation before allowing either generation of caller to write.

### Receipts during the planned resource ID cutover

The [planned cutover](identity-model.md#planned-resource-id-cutover) keeps enrollment keys and Member update IDs unchanged. Save the original request, including field presence. After the switch, use the reviewed mapping for the factor in an enrollment and the organization and Member in a lookup or update path. Keep names and other business inputs exactly as submitted, even if they happen to look like IDs. Omission and an explicit `false` remain distinct. Continue to omit `bindingId` on enrollment. Do not send old resource IDs to a switched installation.

Replay requires current authority and the same target. The result has the new resource IDs and the original operation time, profile and block state. A later rename, departure or binding revocation stays in effect. If a rollback restores the source installation, use its original IDs with the same operation keys.

The upgrade stages receipts in the maintenance transaction. After verifying the manifest against the locked source, the upgrade must call `stageReceiptRekey` before replacing resource keys. Consume `rekeyed_enrollments` and `rekeyed_member_updates` in that transaction. Both temporary tables disappear at commit. Persist the mapped references together with their source UUIDs, immutable digests, versions, timestamps, original system names and saved responses. Use the source UUIDs only to verify the historical inputs and snapshot. Version 1 covers the original binding and prefixed factor for enrollment, and the original text identifiers for an update. Version 2 uses native UUID inputs. Neither digest can recover the submitted name or changed fields. Only a retry supplies those values.

## Application authentication methods

Use GET or PUT on `/api/v1/organizations/{organizationId}/oidc-applications/{clientId}/authentication-policy` or `/api/v1/organizations/{organizationId}/saml-service-providers/{serviceProviderId}/authentication-policy`. Both paths require a platform administrator or an administrator of the named organization, with an owned or enrolled application. System clients and factor-only clients are excluded.

```json
{
  "publisherMethods": ["dingtalk", "feishu"],
  "methods": ["dingtalk"],
  "dingTalkProviderIds": ["01912345-6789-7abc-89ab-0123456789ab"]
}
```

Send the complete policy. Both method lists must be nonempty and unique. Allowed values are `password`, `phone`, `dingtalk` and `feishu`. The publisher sets `publisherMethods` for all organizations. Consumers must echo the current list unchanged. Only methods present in both lists are eligible. A disjoint policy prevents sign-in. Each organization, including the owner, can limit its own enterprise methods with nonempty `dingTalkProviderIds` and `feishuProviderIds` from its provider list. Omission permits any eligible source of that type. Deleted source IDs remain ineffective until explicitly replaced or removed. An enrollment's local restrictions expire on withdrawal.

## Ordinary Member OIDC applications

One Application represents one independently controlled registration.
Create two registrations to deploy the same product with independent
credentials. Inventory, CLI commands and Admin Portal links keep the existing
client IDs. A name, shared callback or software publisher cannot select a
registration or confer control. Inspect the owning organization's collection
and address exactly one client by ID. The controller chooses the supported
interactive and Client Credentials flows for each registration independently.

Registration creates the owner's local enrollment in the same transaction.
The `oidc.application.create` audit event includes `ownerEnrolled: true`
for ordinary Member clients. The owner's `oidc-application-uses` entry keeps
the state `included`. Use the local sign-in and admission controls to block
access. Changing the external default or withdrawing publication preserves
owner use. The owner cannot withdraw through the external enrollment route.

The owner's Application Identity has a stable subject separate from its
sign-in activation. It starts without an assignment, administrator-granted
directory permissions, service access, trust, API permissions, consent or
offline access. An eligible backend may explicitly request
[known-ID name lookup](scim.md#display-name-lookup).
Credential rotation and sign-in policy changes preserve the subject.
External administrators enroll their organizations explicitly. First
login, consent and management assignments cannot enroll an organization.
Protected system registrations keep their own rules. For SAML, see
[owner and consumer disclosure](#local-saml-disclosure).

For permanent retirement, a recently authenticated Member administrator
sends `PATCH` with `{"expectedRevision":3,"retire":true}` to the existing
registration URL. Omit all other changes. The response reports
`retired: true` and `enabled: false`. Retirement disables the client,
withdraws external enrollment, ends its grants and preserves historical IDs.
Existing local JWTs can remain valid until expiry. Re-enabling or rotating
a retired registration returns 409. System registrations remain protected.
Use a new registration for a replacement. Use the reversible status change
below for a temporary outage.

Enrolling shares the organization's stable ID, current display name and consumer relationship with the application's [authorized backend](scim.md#enrolled-organization-reads), even before the first sign-in. Blocking sign-in keeps this information visible. Withdraw enrollment to end sharing.

Client changes advance the edit revision and reject conflicting saves. Reload any open approval form. Correcting a name, saving equivalent settings, updating logout endpoints or replacing the client secret preserves pending logins, codes, API approvals, delegations and grants. Use the new secret immediately. Existing management application tokens retain their separate credential cutover rules.

While the application, API or both are paused, each administrator can still manage delegated permissions under the usual rules. This includes offers, declarations, approvals, Member and group selections, preauthorization and offline consent. Preview reports no usable scopes until both registrations are enabled. Saving a decision never resumes a registration.

To pause an application across all organizations, send `{"enabled":false,"expectedRevision":3}` to the platform registration with `PATCH` or to the owner's `PUT /status` endpoint. Resume with `enabled: true` and the current revision. An unchanged status at the current revision returns success without a revision increment or audit entry. A stale revision still returns 409. Each actual transition records `oidc.application.status.update` with the actor, organization, application ID and display name, prior and new enabled flags and revisions. Secrets and unrelated registration settings stay out of this event.

While paused, the issuer rejects sign-in, code redemption, renewal and online use of Member tokens. It preserves enrollment, approvals, informed consent and otherwise valid Member grants. Each earlier or replacement Refresh Token keeps its own deadline. A successful exchange already committed before the pause may still arrive. Re-enabling rechecks authority at use, including any intervening withdrawal, eligibility loss, expiry or revocation.

The pause also blocks direct and hosted service use and token exchange through this application. Administrators can inspect and withdraw existing service decisions and service-actor delegations during maintenance. Re-enabling can make an unexpired [service API token](oidc.md#when-an-application-is-paused) usable again. It never restores decisions withdrawn by an earlier release. Application-only management and SCIM tokens issued before the pause remain invalid.

For an emergency, [revoke the affected grants](operations.md#inspect-and-revoke-oidc-grants) explicitly, replace exposed secrets and end independent sessions at the application. An offline verifier can accept an issued JWT until expiry. A pause or secret replacement alone leaves otherwise valid Member grants available on resumption.

The publisher controls login redirect URIs for every enrolled organization.
New destinations take effect immediately under the existing registration
rules. A verified domain is not required for login redirects. A change to
destinations alone preserves enrollment, API approvals, consent, sessions
and eligible grants. Earlier releases required fresh API review. An upgrade
cannot restore an approval or grant already lost under those rules.

The service checks `expectedRevision` before comparing settings. Saving
equivalent settings, including a reordered list of callbacks, returns the
current revision without another event. History records the old and new
lists on a real edit. Keep credentials and personal information out of
registered URIs. See [provisional in-flight behavior](oidc.md#changing-login-callbacks)
for pending logins and codes. Independent changes to consent, evidence or
renewal policy can still require a new sign-in.

Use `/api/v1/organizations/{organizationId}/oidc-applications/{clientId}` with a named management access token. On the owner path, `GET /audience` returns `clientId`, `ownerOrganizationId`, `audience` and `revision`. `PUT /audience` accepts `{"audience":"enrollable","expectedRevision":1}`; `ownerOnly` withdraws all external enrollments and grants. `PUT /status` accepts `enabled` and `expectedRevision` to change global registration status. A stale revision returns 409. On the consumer organization path, `PUT /enablement` accepts `{"enabled":true}` to enroll or `{"enabled":false}` to withdraw. The Admin Portal applies the same operations using its organization administrator session and CSRF checks.

Read or replace the organization's external-app default with `GET` or `PUT /api/v1/organizations/{organizationId}/oidc-sign-in-policy`. The JSON body and response contain `allowEnrolledExternal` (boolean). Use `GET` or `PUT /api/v1/organizations/{organizationId}/oidc-applications/{clientId}/sign-in-policy` for an owned or enrolled ordinary Member app. Send `{"policy":"inherit"}`, `{"policy":"block"}`, or (enrolled apps only) `{"policy":"allow"}`. The write returns the selected policy. The read also returns `signInAllowed` with the effective result including global status. An unenrolled external app returns 404. Repeated writes of the same value have no additional effect.

## OIDC email sharing

Use GET or PUT on `/api/v1/organizations/{organizationId}/oidc-applications/{clientId}/email-sharing`
for an owned or enrolled interactive Member application. The response and
PUT body have the same shape, for example `{"policy":"member"}`. A platform
administrator or administrator of the using organization can review and
change this setting. Reads require the local application list permission.
Writes require `signInPolicy.update` on that application and record the
previous and resulting policy in management history.

| Policy | Effect when the client requests `email` for UserInfo |
| --- | --- |
| `disabled` | Keep the compatibility behavior. Omit both claims and withdraw existing email sharing approvals. |
| `member` | Require informed Member consent. This is the default on new uses, including re-enrollment. |
| `organization` | Approve online release on behalf of eligible Members. Offline access still requires informed coverage. |

Changing from organization to Member consent retains independent personal
approvals. The setting does not grant sign-in, directory access or SAML
attributes. Existing uses upgrade to `disabled`. See [OIDC disclosure](oidc.md#managed-email-through-userinfo).

## OIDC group visibility

Use GET and PUT on `/api/v1/organizations/{organizationId}/oidc-applications/{clientId}/group-visibility`. A platform administrator or the using organization's administrator may manage the list for an owned or enrolled ordinary Member client, including a backend-only application. Each organization has an independent list. The publisher cannot read another organization's selections by virtue of ownership.

GET returns `revision`, `activationId` and `groups`, with an `id` and `displayName` per selected group. It also reports the separate stored grant (`groupDirectoryRead`) and whether the client and organization support enabling it now (`groupDirectoryAvailable`). Echo the revision and activation ID with the complete replacement list on PUT. The following example clears a list whose activation ID is empty.

```json
{"revision":2,"activationId":"","groupIds":[]}
```

Select up to 500 distinct permanent group IDs from the using organization. New groups require explicit selection. New uses and upgrades start with an empty list. The limit applies only to a visibility list. Withdrawal clears the consumer's selections, while temporary disablement preserves them. Invalid, oversized or duplicate lists return 400, foreign or missing groups return 404, unauthorized requests return 403 and stale edits return 409. Errors leave the list unchanged. Changes and deletion cleanup appear in management history.

The list filters [UserInfo memberships](oidc.md#group-memberships-through-userinfo) to the signed-in Member's current groups. The [group directory](scim.md#group-reads) uses the entire list when separately authorized. Saving a list grants neither permission and leaves sign-in admission unchanged.

## OIDC and SAML Member admission

An organization administrator for the using organization or a platform administrator can manage an owned or enrolled interactive Member application. Use `/api/v1/organizations/{organizationId}/oidc-applications/{applicationId}/member-admission` or `/api/v1/organizations/{organizationId}/saml-service-providers/{applicationId}/member-admission` on the management listener. The normal listener authentication, administrator permissions and Admin Portal CSRF requirements apply. Publishing an application grants no access to another organization's selections. System, factor-only and machine-only registrations have no such rule.

GET returns `mode`, `revision`, `activationId`, `members` and `groups`. Both arrays contain selected records with `id` and `displayName`. Echo the current revision and activation ID on PUT, including the empty activation ID when returned. Send the complete selection as two explicit arrays of distinct permanent IDs. For example, an owner can start with a closed list.

```json
{"mode":"selected","revision":1,"activationId":"","memberIds":[],"groupIds":[]}
```

- `all` requires empty arrays. Every otherwise eligible Member qualifies, including new Members. This is the upgrade and new-use default.
- `selected` accepts a direct Member or membership in any selected group. An empty selection admits nobody. The current group roster applies immediately. There are no exclusions.
- GET the same path with `/members/{memberId}` appended to see the saved mode, `direct` flag and matching `groups`. This explains just this rule. For OIDC, the `signInAllowed` field on the sign-in policy describes the organization-wide gate. Both gates and all [other sign-in checks](oidc.md#organization-sign-in-policy-for-member-applications) must pass. For SAML, the [registration and enrollment checks](saml.md#member-admission) still apply.

A successful PUT returns the current policy. An unchanged selection has no side effects. A changed selection records the actor, organization, client and before/after IDs in management history. Invalid or duplicate selections return 400, unauthorized scope 403, missing or foreign entries 404 and stale decisions 409. Reload and review after a conflict. Withdrawal or removal of external sharing clears the affected consumer rules. A new enrollment starts in `all` mode with a new activation and cannot reuse old authorizations.

## Member lifecycle

See [Member authority and employment](member-lifecycle.md#administration) for the read, preview and conditional update operations. An administrative Member must have authenticated within five minutes. Account self-service cannot change authority. To revoke an authoritative binding, explicitly transfer authority first. A provider deletion instead leaves the affected Member blocked under local management.

## Private logout destinations

Platform administrators can use the Admin Portal or the same management API through a [terminal session](management-cli.md#terminal-sessions). Member writes require recent authentication. Use `memberid login --fresh` if prompted. Changes are audited in the system organization. Registration administrators manage the [endpoint and session requirement](oidc.md#register-a-destination) independently.

```sh
memberid switch team || exit 1
route=/api/v1/oidc-private-logout-destinations
memberid request GET "$route"
echo '{"hostname":"rp.example.org","networks":["10.20.30.5","fd12:3456::/64"],"enabled":true,"note":"RP gateway"}' |
  memberid request POST "$route"
```

GET returns `items`. POST creates a unique host and port pair and returns the stored record with its `id` and `revision`. Supply 1–64 private IP addresses or CIDRs, an exact hostname and explicit `enabled`. The port defaults to 443. The optional note allows 256 characters. GET returns individual addresses as host prefixes.

Use PUT on `$route/$ID` with the full record's editable fields and `expectedRevision`. To disable a rule keep its host, port and networks and set `enabled` to false. DELETE takes only `{"expectedRevision":2}` with the current value. An invalid rule returns 400, an unauthorized role 403 and a duplicate pair or stale edit 409. Reload and review before retrying. [Delivery rules and diagnostics](oidc.md#private-logout-destinations) describe withdrawal and recovery.
