# Feishu authentication

MemberID supports Feishu enterprise self-built applications on the mainland Feishu platform. Each ordinary MemberID organization can configure multiple Feishu applications alongside DingTalk and phone authentication.

## Setup

1. In the [Feishu developer Admin Portal](https://open.feishu.cn/app), create, publish, and enable an enterprise self-built application. Use its availability settings to choose who can sign in. Copy the application's App ID, App Secret, and the intended Feishu tenant's Tenant Key.
2. Register the exact MemberID issuer URL with the `/auth/feishu/callback` suffix in the application's **Security Settings**, for example `https://login.example.invalid/auth/feishu/callback`. When upgrading from schema 35 or earlier, register the new redirect URL before switching MemberID and verify a fresh Feishu sign-in.
3. In the [MemberID Admin Portal](admin-portal.md#identity-providers), select the organization, open **身份源** (Identity sources), and add a Feishu application. Supply a display name, Tenant Key, App ID, and App Secret. Repeat for each application. One App ID may be registered once per installation.
4. Set `MEMBERID_FEISHU_ENABLED=true` on the OIDC process and restart it. Run the Admin Portal and OIDC process with the same installation directory and database. Enable DingTalk and phone independently as needed.

Add the Admin Portal's own OIDC redirect separately from the Feishu callback. An organization-restricted OIDC client directly displays the organization's available applications. A client serving multiple organizations, such as the Admin Portal, asks for the MemberID organization ID before listing the organization's external options.

The Feishu application needs permission to authenticate the intended users. The default UserInfo fields include `open_id` and `tenant_key`. Basic first-login authentication requests no additional user-authorized contact or offline-access scopes. Membership reconciliation also needs the application directory permissions below. See the official [authorization page](https://open.feishu.cn/document/authentication-management/access-token/obtain-oauth-code) and [user information endpoint](https://open.feishu.cn/document/server-docs/authentication-management/login-state-management/get).

## Authentication and identity

MemberID binds the upstream state to the browser, the downstream OIDC transaction, and the selected application's revisions. It sends a PKCE S256 challenge and uses the [documented v2 exchange for that authorization page](https://open.feishu.cn/document/authentication-management/access-token/get-user-access-token). [Callback state](../internal/oidcprovider/feishu.go#L37) is single-use and expires after [30 minutes by default](login-timeouts.md) or when the login ends, whichever comes first. The server fetches UserInfo over TLS, requires the exact configured `tenant_key`, and stores the verified `open_id` in the selected provider's scope. The upstream code and tokens are discarded.

An unbound identity can sign in and create an independent ordinary Member only when the selected source allows [automatic creation](admin-portal.md). Otherwise contact an administrator or explicitly link from an existing account. Subsequent logins from that application reuse the Member and its OIDC subject. Matching contacts or display names do not attach to a pre-existing Member or merge identities from different apps. Existing Members can explicitly add Feishu through [self-service account linking](account-linking.md#feishu), using `/account/link/feishu?memberId=<member-id>` and the additional exact `/account/feishu/callback` provider callback. Linking preserves the selected Member, OIDC subject, SAML NameIDs, and original session/grant deadlines. Feishu admission and linking to the system organization are unavailable. The downstream flow continues to use MemberID's own OIDC code, session, tokens and refresh policy, with `amr=feishu`.

## Application status and revocation

The Admin Portal verifies new secrets through the [Feishu self-built application token endpoint](https://open.feishu.cn/document/uAjLw4CM/ukTMukTMukTM/authentication-management/access-token/tenant_access_token) before saving them. Credentials are encrypted with the protected installation `providerKey` and bound to the provider ID, tenant, App ID, and configuration revision. The token check establishes application authorization. The expected tenant is independently verified on each fresh login.

The elected Identity worker checks enabled applications on taking ownership and before each membership reconciliation batch. When a login exchange indicates that the application is unavailable to that tenant, MemberID checks the application credentials before treating the failure as application-level revocation. Confirmed application removal, uninstallation, or disablement makes only that source ineligible for new login, code redemption, refresh, and online token verification. Other methods remain subject to the authoritative employment check. An administrator disabling the authority suspends all methods immediately. Unknown errors and per-user authorization failures leave the stored application state intact. A successful app check can restore upstream authorization for an enabled source.

Administrators can independently disable an application from the provider list. Offline JWT verifiers can continue to accept already-issued JWTs until their short expiry. Confirmed employee departure is reconciled as described below. Member blocking and explicit binding revocation remain independent local controls.

The sign-in form opens Feishu through a MemberID navigation page. If navigation stops, select **Continue to Feishu**, or return to MemberID to cancel the pending attempt and start again.

This integration is covered by simulated Feishu HTTP responses and disposable database tests. Verify actual application availability, redirect configuration, and a real Feishu login in the target tenant before deployment.

## Employee membership reconciliation

The OIDC process uses the application's [self-built tenant access token](https://open.feishu.cn/document/authentication-management/access-token/tenant_access_token) and [single-user directory lookup](https://open.feishu.cn/document/server-docs/contact-v3/user/get), with `user_id_type=open_id`. Grant the application's **Get contact basic information** (获取通讯录基本信息) permission, or a supported application directory-read permission, and **Get user employment information** (获取用户受雇信息) so the employee status fields are returned. Publish and approve the permission change, and include admitted employees in the application's directory data-access range. The lookup also needs the returned `open_id`. Missing status fields or directory visibility are incomplete evidence and require operator attention; enabling the adapter does not grant those upstream permissions.

Only already admitted Feishu bindings are visited, including explicitly linked identities. The stored provider ID determines the self-built application credential and its single tenant. Admission has already required the exact configured tenant key, and the tenant and App ID cannot be edited in place. The lookup must return the exact admitted application's open ID. No directory listing, contact matching, cross-application identity mapping or Member provisioning occurs.

For a returning employee, a different, unbound OpenID follows the
[default new hire policy](directory-synchronization.md#default-member-matching-on-return).
It cannot establish continuity with the old binding by itself.

| Directory observation | Stored effect |
| --- | --- |
| Matching open ID and explicit `is_resigned=true` | Deny this method. Apply [the Member departure restriction](member-lifecycle.md) only if this binding is the authority. |
| Matching open ID, `is_resigned=false`, `is_activated=true`, and explicit false frozen/exited/unjoined flags | Clear this binding's departure evidence after final revision checks. |
| Frozen, exited, unjoined, inactive, missing status, unknown user, unexpected subject or ambiguous provider response | Retain existing evidence; report an unknown or unavailable outcome. These states never prove departure or restoration. |
| Insufficient directory/field permissions | Retain existing evidence; report a permission or unknown-field outcome. |
| Network failure, rate limit or temporary outage | Retain existing evidence and retry later. |
| Confirmed application-level denial | Make only that authentication source unavailable; preserve all membership evidence and other factors' own policy. |

The lookup is outside the database transaction and has a 20-second deadline. The commit locks the organization and rechecks organization lifecycle, Member eligibility, application configuration/authorization revisions, factor status and binding identity/status. A concurrent block, revocation or provider change rejects the stale result. Presence and departure both advance the binding observation revision. If another check has already confirmed the same active employment, the late positive result leaves the newer evidence intact. A departure or a check that started with pending employment still requires the original observation revision. An event received during the lookup also supersedes its observation.

### Scheduling and recovery

Compare Feishu and DingTalk in the [directory synchronization feature matrix](directory-synchronization.md#feature-matrix).
See [departure detection](directory-synchronization.md#departure-detection) for the shared polling target and capacity test. See [event delivery](#directory-events) for the corresponding notification path.

One [elected worker](directory-synchronization.md#operations-and-capacity) starts on taking ownership and waits one minute after each completed batch. Each batch covers at most 100 admitted bindings across all sources. The worker selects missing attempts first, then the oldest attempts across all ready sources. It shares turns between sources once it has selected the batch. Sources in backoff come last. Failed lookups advance durable attempt ordering without renewing evidence. Restart preserves confirmed departures. The worker skips [confirmed departures](directory-synchronization.md#detecting-a-return), revoked bindings, disabled or unauthorized applications and disabled factors.

Budget `ceil(N/100)` batches for a stable, healthy set of `N` eligible bindings. Each application check has a ten-second timeout and a membership lookup has a twenty-second timeout. The [request budget](directory-synchronization.md#scheduling-and-provider-limits) covers token requests and lookups. A throttle response (HTTP 429 or HTTP 400 with code `99991400`) can extend the pause for that source through `x-ogw-ratelimit-reset`. Check [coverage and recovery](directory-synchronization.md#operations-and-capacity) after correcting a quota or permission problem. The next eligible batch resumes automatically.

The Identity service logs `Directory synchronization incomplete` with `provider=feishu`, a `stage` and a `failures` count per reason. The `application` warning counts checked applications. The separate `membership` warning counts checked, pending, present, departed, unavailable, permission-denied, unknown and conflicting outcomes. Both can occur in one pass. Successful batches and normal shutdown produce no warnings. The owner reports aggregate coverage every minute. Logs omit identities, credentials, endpoints, payloads and raw errors.

For `local_credentials`, check the configured provider key against the stored configuration. For `database`, check PostgreSQL access and health. Allow a fresh pass after `stale_state` from concurrent changes. Check network and response times for `transport` or `timeout` and request volume for `rate_limited`. Inspect application authorization for `authorization_denied` and published permissions, employee status fields and data range for `permission_denied` or `membership_unknown`. Only a definitive application check establishes revocation. A recorded revocation is a successful observation. `upstream_unavailable` gives no evidence of revocation or departure.

Fresh Feishu login and linking require positive membership evidence. Final admission rechecks the binding and eligibility under [INV-003](invariants.md#inv-003). Reconfirming the same employment during lookup or before admission preserves the sign-in. Departure followed by rehire invalidates the earlier proof. The one-minute limit on that proof still applies. A verified return can lift an authoritative departure block only under the [return policy](member-lifecycle.md#departure-and-return). Linking preserves the current authority.

The resulting binding or Member restriction is shared by SSO reuse, OIDC authorization/code redemption/refresh, online token validation/UserInfo and SAML assertion issuance. Final issuance and reconciliation use complementary organization locks. This blocks future MemberID authentication and issuance; it does not terminate downstream application sessions or immediately invalidate JWTs accepted by offline verifiers. Applications retain their own authorization and session policy.

### Directory events

**Implemented.** Existing and new sources use polling until an administrator
enables **接收飞书通讯录事件** on a saved application. Keep directory reads
and polling enabled. The installation selects one transport for both providers
through [`directoryEvents.delivery`](dingtalk.md#directory-event-streams).
The local offline supervisor starts neither transport.

1. Publish the self-built application for the intended tenant and employees.
   Verify the directory read permissions and data range above. Grant the
   corresponding contact event permissions and subscribe to v2
   [user creation](https://open.feishu.cn/document/uAjLw4CM/ukTMukTMukTM/reference/contact-v3/user/events/created),
   [update](https://open.feishu.cn/document/uAjLw4CM/ukTMukTMukTM/reference/contact-v3/user/events/updated)
   and [deletion](https://open.feishu.cn/document/uAjLw4CM/ukTMukTMukTM/reference/contact-v3/user/events/deleted).
   Use the application-scoped `open_id`. Check the published subscription
   with a synthetic employee in the authorized test range.
2. With `persistentConnection` (default), select long connection in Feishu.
   Allow outbound HTTPS to `open.feishu.cn` and WSS to `msg-frontier.feishu.cn`.
   The elected Feishu worker opens the [application socket](https://github.com/larksuite/oapi-sdk-go/tree/v3_main/ws)
   and reconnects with backoff. Check expected and connected counts.
3. With `webhook`, use [encrypted requests](https://open.feishu.cn/document/server-docs/event-subscription-guide/event-subscription-configure-/encrypt-key-encryption-configuration-case).
   Store the Verification Token and Encrypt Key together in the
   [provider editor](admin-portal.md#identity-providers) or
   [management API](management-api.md). Forward POST on
   `/directory-events/feishu/{providerId}` to any Identity replica with
   the original body and X-Lark headers. Enable events and use the exact
   directory callback URL for Feishu's encrypted challenge. Verify delivery
   in Feishu. The sign-in redirect is separate. During rotation replace both
   values and verify the new challenge. Only the current pair works.
   Keep credentials, headers, payloads and endpoint URLs out of logs.

Both paths check the application and tenant. Only a matching active binding
can change. An unknown employee is never provisioned. The receipt transaction
deduplicates v2 `event_id` per source. A clear `contact.user.deleted_v3`
commits the [employment decision](member-lifecycle.md#departure-and-return)
before success. For `contact.user.created_v3`, `contact.user.updated_v3` or
a [conflicting departure](directory-synchronization.md#conflicting-departure-evidence),
it persists a targeted check before replying. This keeps directory calls
outside [Feishu's three-second acknowledgement window](https://open.feishu.cn/document/event-subscription-guide/event-subscriptions/receive-and-handle-events).
The owner resumes pending checks after restart with the existing request
budget. A positive event alone grants no access. If a fresh check cannot
resolve a trusted departure, the departure applies within that binding's scope.

#### Cutover and recovery

Use a maintenance window. Record the previous delivery settings and protect
the credential pair needed for rollback. Validate configuration, coordinate
the [DingTalk switch](dingtalk.md#switching-rotation-and-recovery) as applicable,
change both ends, restart all Identity replicas and inspect delivery logs.
To roll back, restore both ends and repeat verification. To use polling
alone, clear the Feishu event checkbox and stop upstream subscriptions.
Committed checks remain pending until processed.

For every affected source, use protected operator access to the matching
installation and database during cutover, rollback or a suspected gap.
Keep the source and bindings stable during the scan.

```sh
memberid-operator feishu reconcile --directory .local/memberid \
  --organization "$ORGANIZATION_ID" --provider "$PROVIDER_ID"
```

This explicit operation checks application authorization and all active
bindings on that source in pages, including possible returns. Compare
`checked`, `present` and `departed` with expected coverage. Require exit zero.
A nonzero exit can mean partial coverage. Resolve pending, unavailable,
permission-denied, unknown or conflicting results and repeat the scan.
A credential check alone cannot establish coverage.

On callback failures, interrupted sockets or delayed departure warnings,
inspect Feishu delivery history. Failed transactions allow redelivery.
For exhausted retries reconcile explicitly and escalate unresolved departures
to the organization administrator. Periodic checks cover missed departures.
Reconnect and periodic checks skip confirmed departures unless a targeted
check is pending. Live verification in both modes is required before
production under [#952](https://github.com/zhizhun-tech/memberid/issues/952).

### Database and validation

Schema 28 adds `feishu_memberships` and a versioned forward migration from 27; source 26 upgrades through 27 in the same maintenance transaction. Existing identity, binding, session, grant and NameID rows are preserved. An upgrade seeds pending checks for existing Feishu bindings and never invents departure or presence evidence. Follow [database upgrades and recovery](database-upgrades.md), keeping the matching source executable, database, installation configuration and keys for recovery.

Unit and disposable-PostgreSQL/HTTP tests use synthetic upstream responses. They cover concurrent confirmations during login, departure followed by rehire, employee status and permissions, provider ID mismatches, departure before login/during provider I/O/before final issuance, stale snapshots, source isolation, manual blocks and revocations, restart, bounded retries and existing account linking. A real tenant must separately verify its directory permissions, employee statuses, data-access range and actual reconciliation delay. These tests do not establish real-provider or downstream-session termination acceptance.

## Prepare employees

Use **Add from directory** on the organization's Members page or the [shared directory API](management-api.md#provision-a-member-from-the-dingtalk-directory). Keep automatic creation at first sign-in off if only prepared employees should be admitted. For an existing Member, an administrator can [bind a freshly verified employee](admin-portal.md#member-access). Release an occupied identity before creating a new binding. Matching personal attributes grant no access.

The adapter uses the selected self-built application's tenant token, its authorized data range and `employee_id_type=open_id`. [Employee search](https://open.feishu.cn/document/uAjLw4CM/ukTMukTMukTM/directory-v1/employee/search) uses `directory:employee:search`. [Employee details](https://open.feishu.cn/document/uAjLw4CM/ukTMukTMukTM/directory-v1/employee/mget) uses `directory:employee:read` and requires the same open ID plus explicit activity and departure status. Grant `directory:employee.base.status:read` or the corresponding individual permissions. Review [field visibility](https://open.feishu.cn/document/uAjLw4CM/ukTMukTMukTM/directory-v1/field-enumeration) for localized name, department name, job title, job number, employment status and the configured username source. Only request a contact field for the configured username rule. A tenant may limit searches by job number or employee identifier.

Run **Check directory** in connection details or POST `{"query":"Example"}` to `/api/v1/organizations/{organizationId}/providers/feishu/{providerId}/directory-check`. The report separates credentials, search, detail and identity/status. A single matched sample checks only that record. Narrow ambiguous queries. Check permissions and publish changes after an explicit denial. A missing field alone is inconclusive. A throttled operation returns 429 and a temporary outage returns 503 on directory operations. Retry later. Neither the check nor an employee lookup failure revokes the connection.

| Evidence for one employee | Effect |
| --- | --- |
| `is_resigned=false` and `active_status=5` or `1` | Prepare a Member awaiting acceptance or activation respectively. Store the binding as lifecycle authority without starting the 72-hour window. |
| Active (`2`) and employed | Allow preparation or complete pending verification. Sign-in still requires authentication and admission. |
| Frozen, exited, conflicting status, invisible employee or missing required evidence | Refuse provisioning. A failed lookup cannot remove assignments. |
| Explicit resignation or confirmed cancelled entry (`staff_status=4` on a waiting employee) | Refuse provisioning. On reconciliation apply the [departure workflow](member-lifecycle.md) using current authority. A new invitation alone cannot clear departure. |

A generic invite or pending application provides no employee proof. Reconciliation revisits waiting bindings by open ID and preserves the Member and prepared access on activation. Only verified active employment establishes positive evidence. Source removal, an absent search result or a notification alone cannot prove invitation withdrawal.

### Provider verification

Coverage uses synthetic employee responses and an isolated database. Before relying on pending onboarding in a tenant, use authorized test applications and synthetic namesakes across two tenants. Check localized queries, numeric job numbers and employee identifiers separately. Compare the same application's open ID before acceptance, after activation and in the first login callback. Compare explicit cancellation and departure with loss of visibility and a transient failure. Real invite discoverability, identifier stability during onboarding and the signal emitted for a withdrawn invitation remain unverified. If no specific employee record is returned, preparation is unavailable. If cancellation or departure cannot be confirmed, use manual blocking for an urgent restriction.
