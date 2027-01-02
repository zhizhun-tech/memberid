# DingTalk authentication

An enabled MemberID organization may configure multiple DingTalk applications without SMS, Members, or OIDC clients. Use the [organization identity provider directory](admin-portal.md#identity-providers) to add another application or edit an existing one. Interactive DingTalk login and verified Member admission are implemented. Explicit application-authorization synchronization, local employment checks at token issuance, and periodic directory reconciliation are available. Stream and HTTPS delivery persist membership event receipts and apply confirmed departures before acknowledging delivery.

## Configure and inspect

Create an organization using the [operator commands](operations.md). Obtain a DingTalk corporation identifier, application client identifier, and client secret from the organization's authorized application administrator. The application must be authorized for that corporation. Review the intended corporation and permissions before saving the configuration.

**Before upgrading or adding a connection**, grant `Contact.Common.Read` (通讯录基本数据读权限) to each enterprise internal application. Use [Check directory access](#check-directory-access) to verify the [departure records API](https://open.dingtalk.com/document/development/query-the-details-of-employees-who-have-left-office). Existing sign-ins, notifications and ordinary checks can continue without this permission. Recovery of a missed departure can remain inconclusive until the grant takes effect. The next periodic check retries automatically.

Place the client secret in a protected local file outside version control. One final LF or CRLF is accepted; other leading/trailing whitespace and control characters are rejected. Do not put the secret on the command line, in query strings, or in retained logs.

```sh
memberid-operator dingtalk configure --directory .local/memberid \
  --organization '<organization-id>' --corp '<dingtalk-corp-id>' \
  --client '<dingtalk-client-id>' --secret-file '<protected-secret-file>' \
  --expected-revision 0
memberid-operator dingtalk inspect --directory .local/memberid \
  --organization '<organization-id>'
```

Use `--provider <provider-id>` with `inspect`, `configure`, `sync`, or `reconcile` to address an existing application when multiple are configured. Copy the provider ID from the console. The CLI requires `MEMBERID_DATABASE_URL` and the installation's protected configuration. It uses the same domain operation as the management API. Inspection returns organization ID, an opaque provider ID, corporation ID, client ID, revision, and creation/update timestamps. It never returns the client secret, ciphertext, or provider access token.

The management operations are:

- `GET /api/v1/organizations/{organizationId}/dingtalk-application`: inspect existing metadata, or 404 if unconfigured.
- `PUT /api/v1/organizations/{organizationId}/dingtalk-application`: submit `corpId`, `clientId`, `clientSecret`, and `expectedRevision` in a JSON body. Successful creation, rotation, and unchanged-secret updates return 200 with metadata.

These organization-only operations return 409 when multiple DingTalk applications are configured. Both require a named management token authorized for the target organization on the management listener. They are absent from the public OIDC listener. See the [management boundary](management-api.md) and [OpenAPI contract](../internal/contracts/management.json).

## Stable binding and rotation

Initial configuration requires `expectedRevision: 0`; its accepted revision is 1. MemberID generates and retains an independent provider ID for each application. A DingTalk application client ID can be registered once per installation. Different application registrations can refer to the same corporation while retaining separate MemberID identities and provider IDs.

The corporation and client identifiers cannot be replaced in place. Changing either returns 409 and does not reassign existing identity evidence. Applications can be disabled in the Admin Portal while retaining their configuration and existing bindings.

To rotate a secret, inspect the current revision, submit the same corporation and client IDs with the new secret, and set `expectedRevision` to that revision. A successful secret change advances the configuration revision. Authorization observations use a separate `authorizationRevision`. An unchanged secret is verified again. If authorization is already active, metadata remains unchanged; if it was revoked, a successful check restores authorization and advances only the authorization revision and its timestamps. Old revisions return 409. After an uncertain response, inspect current metadata before retrying; do not blindly overwrite a newer revision. Pending login attempts bind to the application configuration, the last revocation and the organization lifecycle. Disabling and re-enabling an organization cannot restore a pending attempt from its earlier lifecycle. Rotating the secret invalidates those attempts; it does not change Member identifiers or reset existing grant authentication times.

Provider validation occurs before the write transaction. MemberID rechecks the organization status and expected revision while holding the organization row lock. Disabling an organization or accepting a competing update during external I/O prevents the stale operation from applying. Invalid credentials, denied authorization, timeouts, and unknown provider failures return 503 `provider_unavailable` without changing an existing configuration or Member eligibility. This configuration operation does not infer departure or revoke existing identities from a failed candidate credential.

## Credential protection and provider protocol

MemberID stores the client secret using Go's AES-256-GCM implementation with a random nonce. Authenticated associated data binds the ciphertext to the MemberID organization, provider ID, DingTalk corporation, client, and configuration revision. Substituting another organization's ciphertext or replaying ciphertext from an older revision fails decryption. The installation `providerKey` remains in its protected secrets file, separate from PostgreSQL. Back up that key securely with the installation; replacing it does not rotate or recover existing encrypted credentials. Automated encryption-key rotation is not implemented.

Application authorization is verified using DingTalk's [documented application token endpoint](https://open-dingtalk.github.io/developerpedia/docs/develop/permission/single_to_multi/new_get_app_token/) at `https://api.dingtalk.com/v1.0/oauth2/{corpId}/token`, with the standard provider field names `client_id`, `client_secret`, and `grant_type=client_credentials`. The transport uses the fixed HTTPS provider origin, a ten-second timeout, bounded responses, no redirects, and no automatic retries. It requests a fresh token for each configuration check and discards that token. Provider response messages and credential-bearing transport errors are not exposed.

Management request logs record only the installation principal, method, route template, and response status. Protect any reverse proxy and external tracing configuration as well; MemberID cannot prevent independently configured infrastructure from capturing request bodies. These operations do not create a durable human audit history or accept a caller-supplied human identity as proof of authorization.

## Validation

Tests simulate DingTalk responses and use disposable PostgreSQL databases. They cover request encoding, error redaction, redirect rejection, response limits, encrypted storage and restart, wrong keys, ciphertext substitution, stable bindings, failed-candidate preservation, conflicting initial configuration and rotations, disabled organizations during provider I/O, and the CLI/HTTP contracts. HTTP and database tests also cover DingTalk-only OIDC login, distinct organization subjects, standard refresh, callback browser binding and replay, and cancellation or configuration changes during provider verification. These checks simulate the upstream provider; they do not establish live DingTalk credentials or actual provider consent.

The fresh-install schema is version 52. Startup refuses older schemas without resetting or migrating their data.

The system organization accepts only explicitly provisioned Members. Automatic creation cannot be enabled there. Use the [system Member bootstrap](administration.md#bootstrap-and-recovery) operator approval before the intended person's fresh DingTalk login; administrator assignment remains a separate step.

## Enable interactive login

Set `MEMBERID_DINGTALK_ENABLED=true` for the public authentication process. `MEMBERID_PHONE_ENABLED` is independent; a DingTalk-only installation needs no SMS credentials. Register at least one confidential Member client and configure a usable organization application before sending users to login. Management may configure applications while the server is running. The provider enable flag is loaded at startup. OIDC client registration changes apply as soon as they commit.

Register `<issuer>/auth/dingtalk/callback` as the exact upstream redirect URL in the DingTalk application's settings. When upgrading from schema 35 or earlier, register the new URL before switching MemberID and verify a fresh DingTalk sign-in. The issuer is the same configured HTTPS origin used for OIDC. The explicit loopback development exception uses `http://127.0.0.1` and still needs a provider-accepted callback registration. MemberID requests `openid corpid` as described in DingTalk's [browser authorization flow](https://open-dingtalk.github.io/developerpedia/docs/develop/permission/token/browser/get_user_app_token_browser/). The application also needs the user-profile and employee-directory permissions used to resolve `unionId`, find the corresponding employee, and read that employee's details.

DingTalk may return the authorization code as `authCode`, `code`, or both. When both fields are present, MemberID requires identical values before consuming the callback state.

An organization-restricted OIDC client supplies the MemberID organization context. An unrestricted client asks the user for that organization's MemberID identifier; this does not expose a public organization directory. The sign-in button navigates to the fixed DingTalk authorization origin. After successful verification, the user selects the independent Member and follows the same OIDC consent policy as phone login. The factor-only registration profile continues to require phone authentication and does not accept a DingTalk session.

MemberID stores only a hash of the random upstream state, binds it to the browser and OIDC authorization request, and [expires the attempt](../internal/oidcprovider/dingtalk.go#L54) after [30 minutes by default](login-timeouts.md) or when the login ends, whichever comes first. State is consumed before the code exchange. A replay, wrong browser, expired attempt, changed application revision, canceled request, disabled organization, blocked Member, or revoked binding cannot complete login. Lost or failed upstream responses require canceling that verification and starting a fresh authorization. No upstream access or refresh token is returned to the browser or relying party.

For self-service linking, also register `<issuer>/account/dingtalk/callback` as an exact upstream callback. The [account linking page](account-linking.md) verifies a new DingTalk identity for an existing eligible Member without provisioning another Member.

## Select an employee before first sign-in

Open the ordinary organization's Member directory and choose **从钉钉通讯录添加**. The dialog loads the available DingTalk sources immediately. A single source is selected automatically. If several are available, select one before searching for the employee. Compare the returned name, job number, title and employee identifier before confirming. The source must have permission to [search user IDs](https://open.dingtalk.com/document/development/address-book-search-user-id), read employee details in the intended directory range and verify internal membership. Confirm those capabilities with the actual organization's application before deployment. Search returns at most ten candidates per page. A consumer backend can use the [directory provisioning contract](management-api.md#provision-a-member-from-the-dingtalk-directory) without receiving any DingTalk credential.

If DingTalk denies the employee search permission, match the selected source's **Client ID** to the application in the [DingTalk developer Admin Portal](https://open-dev.dingtalk.com/). Open **权限管理**, search for **企业通讯录搜索权限** (permission code `qyapi_addresslist_search`), and enable it. Publish the application version if DingTalk requires publication for the change to take effect. Return to the Member directory and choose **重新查询**. It repeats the search with the same source and employee name. Provisioning requires selecting an employee and confirming separately.

For sequential searches the management service remembers the next upstream
position for up to one minute. Each position belongs to the same caller,
organization, provider configuration, directory revision and query. Only a
digest and pagination metadata are kept. Another replica or a direct jump
counts visible matches from the beginning. Every page checks access again,
uses one fresh application token and stops after verifying the next match.
Employee details are read live, so directory changes can shift page boundaries.

Searching and selecting an employee are read-only. Review the selected employee and choose **确认添加** to create a Member or reuse the verified binding. The dialog reports which occurred, offers the Member ID for copying and links to the Member. Concurrent confirmations resolve to the same Member. A conflicting identity requires a new lookup and verification.

### Check directory access

In an enabled ordinary organization's provider details, select an active DingTalk application, enter a specific employee name and choose **检查通讯录**. This manual check requests an application token and searches once for that name, asking for one ID. A valid empty result verifies the search call only. If there is another page, narrow the query. Only a single visible match with no further page triggers one employee detail request.

**离职记录** checks the application's access to departure records with a separate, one-row request for a recent time window. A successful empty page verifies access. If denied, check the grant above and repeat the diagnostic. This step exposes no departure records and does not change employment.

A successful detail read establishes access only for that employee at the displayed time. It cannot establish access across the directory, internal membership, sign-in eligibility or callback configuration. An explicit search or detail denial is local to that operation. Throttling, timeouts and unrecognized responses are inconclusive. Only a [definitive application denial](#synchronize-application-authorization) can revoke the source. Checks create no Members, bindings, selections or sign-in sessions. MemberID neither schedules checks nor stores a history of results.

### Investigate a directory failure

Copy **请求编号** from the failed search, provisioning attempt or directory check and give that reference to the operator. Each failed upstream request gets a fresh reference. Do not send employee details, selections, screenshots of results or application credentials.

In the MemberID management service logs, match the exact `requestReference` on the warning `DingTalk directory request failed`. Check `operation` for application token acquisition, employee search, employee detail, membership lookup or departure records. Use `reason` to distinguish an authorization denial, a permission gap, throttling, timeout or other unavailability. `httpStatus` is the upstream status when a response arrived. A legacy API can return HTTP 200 with a failing `providerCode`.

Only recognized error codes and validated provider request IDs are included. Use `providerRequestId` when available to correlate with DingTalk support. Missing or unsafe fields are omitted. Diagnose from this record without repeating the employee lookup, collecting request bodies or enabling credential logging. Local validation and authorization failures do not make a provider call.

## Member admission and identity evidence

A successful code exchange must report the configured corporation. MemberID resolves the verified `unionId`, obtains a fresh application token for that corporation, requires an internal employee (`contact_type=0`), and verifies consistent `userid` and `unionid` in the employee detail response. Missing visibility, unknown contact types, provider errors, and conflicting identifiers fail closed; they do not prove departure. See the provider's [subject mapping](https://developer.alibaba.com/docs/api.htm?apiId=52234) and [employee detail](https://jaq-doc.alibaba.com/docs/api.htm?apiId=52243) contracts.

An unbound employee can sign in and create a new ordinary Member only when the selected source allows [automatic creation](admin-portal.md). Otherwise contact an administrator for directory provisioning or link the identity from an existing account. Already bound employees can continue to sign in. Matching contacts, names, or identities in another organization never link Members. Repeated verification preserves the Member identifier. A verified change to an employee ID can retain the same `unionId` identity, but collisions with another identity are rejected. Provider profile updates do not overwrite an existing locally managed display name.

Fresh verified employment can lift this connection's departure restriction under the [return policy](member-lifecycle.md#departure-and-return). It cannot clear a manual block or revoked binding. Member admission, local SSO session creation, and the OIDC login-request update commit in one transaction. An invalidated request leaves none of those partial results. Optional department evidence is retained in MemberID, with unavailable data distinguished from a verified empty list; it is not added to authentication tokens or converted into business permissions. Upstream contact fields are not treated as verified phone or email factors.

The issued OIDC profile, token lifetimes, refresh rotation, and logout behavior are the same as for phone authentication. `amr` and authentication evidence use the provider method `dingtalk`. Refresh preserves the original authentication time; it does not exchange another DingTalk authorization code.

Current eligibility checks use stored organization, Member, factor, binding, provider ID, and application-authorization facts. Confirmed application revocation makes that DingTalk source ineligible. Phone authentication and phone-based grants remain available subject to the organization and Member eligibility rules. Disabling the login adapter stops new DingTalk authentication and SSO reuse, but does not itself revoke existing client grants. Authorization synchronization checks the application, not every employee. Stream leave events establish stored departure as described below. Unknown directory failures cannot establish employee departure; keep the binding and block the Member when access must end. [Releasing a binding](directory-synchronization.md#choosing-a-member-on-return) can allow a new Member at the next sign-in.

## Synchronize application authorization

Run an explicit fresh check against the stored application credentials:

```sh
memberid-operator dingtalk sync --directory .local/memberid --organization "$ORGANIZATION_ID"
```

The command returns metadata with `authorizationStatus` (`active` or `revoked`), `authorizationRevision`, and `authorizationVerifiedAt`. A confirmed revoked result is a successful synchronization operation with `authorizationStatus: revoked`; scripts must inspect that field. `inspect` and the management GET endpoint return the same metadata without contacting DingTalk. The synchronization command requires operator access to the protected installation and database. There is no public or browser-triggered synchronization endpoint.

A fresh application token establishes active authorization. Only the application-token endpoint's documented HTTP 400 `unauthorized.client` establishes revocation. Invalid candidate credentials, `invalid.client`, timeouts, outages, unknown errors, and missing directory visibility do not establish revocation or departure. Unknown failures leave the prior observation unchanged and return an error. Interactive login, employee search, provisioning and current directory verification also record the same definitive denial for the current stored credentials. See the provider's [application-token error contract](https://open-dingtalk.github.io/developerpedia/docs/develop/permission/single_to_multi/new_get_app_token/).

Each accepted synchronization advances the observation revision, even when the status is unchanged. A newer observation, credential change, or organization lifecycle change prevents an older in-flight result from applying. A conflict requires a fresh provider check; MemberID does not blindly retry a stale write. Under [INV-003](invariants.md#inv-003), a successful check that confirms active authorization preserves pending sign-ins and links, including verified proofs awaiting admission. Revocation invalidates these attempts even after reauthorization. A superseded verification records `attempt / stateChanged` in the [callback diagnostics](authentication-events.md).

During a rolling upgrade, an older attempt lacks the last revocation revision. It can finish if the source has never been revoked or the authorization observation still matches. If neither establishes continuity, start a new attempt.

A selection is valid for five minutes from the start of the directory search. It binds the organization lifecycle, source configuration, most recent application revocation and both employee identifiers. Routine successful authorization checks and other employees' events leave it valid. Revoking and restoring authorization invalidates earlier selections. A definitive denial from search or verification is recorded only if the stored credentials, organization lifecycle and authorization observation are still current.

At confirmation, MemberID checks the caller and verifies the selected internal employee with DingTalk. A departure accepted since the search invalidates the selection even after rehire. An add or change for the selected employee during verification discards the result and permits one fresh verification with current authority. Further changes require a new search. The final transaction checks the caller, source, selection and employee again. A new search cannot unblock a Member. A [released identity](directory-synchronization.md#choosing-a-member-on-return) can be selected again after fresh verification.

A provisioning verification reserves a shared check for at least 30 seconds. Concurrent requests share it without shortening the retention period for departures. Ordinary add and change events invalidate an in-progress provisioning read for that employee. The authentication service removes expired rows during expiry cleanup.

A fresh successful application-authorization check, whether explicit or in the background, or accepted credential configuration can restore application authorization. That check alone does not clear manual Member blocks, external-departure evidence, revoked bindings, or revoked grants. Known revocation is checked during identity selection, token issuance, refresh, UserInfo, introspection, and management eligibility queries. Previously issued JWTs can still be accepted by offline verifiers until their short expiry. Synchronization is not a logout or an authentication-time reset; existing unrevoked grants retain their original limits.

Application checks also run as part of periodic reconciliation below. Provider streams share the elected worker described below. Tests cover unknown-failure preservation, recovery, rejected candidate credentials, delayed observations, credential rotation, disable/re-enable cycles, phone grant eligibility, and CLI/management metadata. The upstream provider remains simulated in automated tests.

## Employee verification during directory changes

Sign-in and linking capture the source revision before exchanging the authorization code. If it changes, [admission](../internal/identity/dingtalk_login.go) checks the employee ID returned by DingTalk and any ID already bound to the same UnionID under the existing organization and application locks. Changes to other employees and ordinary profile updates preserve an eligible proof. If reconciliation has already confirmed the same identity more recently, admission preserves its departments and confirmation time. The callback still exchanges the code only once.

Event departures, confirmed absences during reconciliation and changes to a bound Member's lifecycle authority invalidate earlier evidence for the affected employee. PostgreSQL retains the revision for that source and employee for six minutes, including when a leave arrives before first admission. A fresh verification can confirm a return under the configured policy. If the employee ID changes, the new ID retains the earlier restriction until its original deadline. A return cannot revive an earlier proof.

The proof expires five minutes after authentication. The entire check, including the provider exchange and admission lock waits, must also finish within six minutes of starting verification. MemberID can only account for changes it has received.

**Upgrade order.** Drain older reconciliation workers, manual reconciliations and lifecycle authority updates before serving callbacks with this version. Older writers record only a source revision for polled departures and authority changes. Run those operations with the updated Identity service, Operator CLI and management service. The existing database schema supports these checks.

## Current directory verification at token issuance

Code redemption, Refresh Token use, SSO reuse and SAML assertion issuance
check [current MemberID state](directory-synchronization.md#directory-checks-at-issuance)
without calling DingTalk. The issuance transaction checks eligibility
even when the interactive sign-in adapter is disabled. A credential
rotation or repeated confirmation that preserves eligibility leaves
independent grants intact under [INV-003](invariants.md#inv-003).

| Stored state | Effect on issuance |
| --- | --- |
| Directory unavailable or an inconclusive lookup | Keep the last evidence. Enforce the [72-hour limit](member-lifecycle.md#time-and-detection) on the authoritative binding. |
| DingTalk application authorization revoked | Deny this method. Independent methods still require current employment if DingTalk is authoritative. |
| Departure from a secondary binding | Deny the affected method and dependent grants. |
| Authoritative departure or administrative suspension | Deny all methods for the Member. |

Fresh external sign-in and linking still require verified provider
responses. Refresh cannot rebind an identity, advance the employment
timestamp, reset `auth_time` or extend an absolute deadline. The
[missed-event example](directory-synchronization.md#access-after-departure)
shows when an offline token can outlive detection. Watch [worker
coverage](directory-synchronization.md#operations-and-capacity) after upgrading.

## Periodic reconciliation

Compare DingTalk and Feishu in the [directory synchronization feature matrix](directory-synchronization.md#feature-matrix).
See [departure detection](directory-synchronization.md#departure-detection) for how Stream and periodic checks work together and how to measure the delay. A [targeted check](directory-synchronization.md#conflicting-departure-evidence) resolves conflicting departure notices.

See [default Member matching on return](directory-synchronization.md#default-member-matching-on-return)
when the UnionID stays the same and the UserID changes. With automatic
reactivation off, an administrator can confirm the new UserID during rehire.
Reconciliation uses the updated mapping after confirmation.

The configured authentication process (`memberid-identity --directory`) starts a reconciliation worker. The elected worker checks enabled DingTalk applications in enabled organizations on startup, then waits 15 minutes after each completed pass. Applications configured during a pass are picked up by that or a subsequent pass. It checks stored application credentials first, including recovery of previously revoked authorization. For an active application, it visits admitted external identities that retain an active DingTalk binding without a confirmed departure, in bounded pages. Explicit operator reconciliation includes [possible returns](directory-synchronization.md#detecting-a-return). It does not enumerate arbitrary provider users, provision new Members, restore revoked bindings, or create login sessions and grants.

A matching internal employee refreshes optional department evidence and the directory verification timestamp. Automatic reactivation of an authoritative departure is opt-in. A manual block and locally managed display name remain unchanged. A definitive external-contact result establishes nonmembership. Only an authoritative connection blocks the entire Member. Unknown provider errors, missing visibility, and conflicting or changed identifiers leave the existing Member evidence unchanged; changed employee identifiers still require fresh login. In particular, a failed lookup is not proof of departure. Leave events can establish departure independently through the stream described below.

### Resolving a missing employee

For a binding with a positive employment confirmation, `60121` from the [UnionID lookup](https://open.dingtalk.com/document/development/query-a-user-by-the-union-id) triggers an on-demand check under the same application. A matching UserID with a departure clearly later than the last positive employment confirmation establishes departure. Records can survive rehire. An older record, ambiguous order, missing permission or inconclusive result leaves the previous evidence unchanged. Repeating `60121` alone cannot extend or revoke it. [#980](https://github.com/zhizhun-tech/memberid/issues/980) tracks the meaning of this code.

For a binding already marked departed, `dingtalk reconcile` checks for a return. If the UnionID lookup returns `60121` and no event awaits verification, the command counts the binding under `departed` without recording another departure. An unresolved event or a failed request still makes the pass incomplete. See [#986](https://github.com/zhizhun-tech/memberid/issues/986).

If both departure and return went undetected and the next check confirms employment, MemberID accepts the current state without replaying the intervening changes. Existing sessions can remain valid. Previously revoked access stays revoked. Delivered [trusted notices](directory-synchronization.md#conflicting-departure-evidence) follow their existing rules.

The worker performs provider I/O before write transactions. Application, organization, Member eligibility, factor, and binding facts are rechecked under row locks before applying each result. Configuration changes, block/unblock cycles or binding revocation during a lookup reject that result. If another check already confirmed the same employment, the older positive result leaves the newer evidence and departments intact. A departure still requires the original observation revisions to match. Partial failures preserve accepted results. [Per-source backoff](directory-synchronization.md#operations-and-capacity) can defer later bindings on that source while other organizations continue. No synchronization changes the authentication time or absolute deadline of existing grants.

Multiple authentication replicas share a PostgreSQL session advisory lock for background work. Coordination uses one additional database connection, separate from the ordinary query pool, with a heartbeat every five seconds and a five-second database timeout. Loss of that connection cancels the current pass; a replica retries leadership after ten seconds. Shutdown cancels provider work and releases the connection before closing the store. Use direct PostgreSQL connections or a proxy that preserves session affinity; transaction-pooling proxies cannot preserve this coordination lock. Manual operator checks can overlap background work, with revision checks rejecting stale results.

Periodic scans and event recovery share the application's [background request budget](directory-synchronization.md#scheduling-and-provider-limits). Count application token requests, UnionID resolution, employee lookups and each departure history page separately when planning capacity. Interactive sign-in and manual operator checks can consume additional quota.

Disabling interactive DingTalk login does not stop reconciliation of already configured applications. An installation with no DingTalk applications makes no provider calls. Health-only mode and the separate management process do not start this worker.

The Identity service logs `Directory synchronization incomplete` with `provider=dingtalk`, a `stage` and a `failures` count per reason. Each periodic pass aggregates application and membership failures separately across organizations. Application warnings include the number checked. Membership warnings include totals for the batch. A `membership_unknown` result can mean a missing mapping without a qualifying departure record. Check `permission_denied` separately with **检查通讯录**. No warning contains a raw error, identifier, payload, endpoint, credential or Stream ticket.

| Stage | What to check |
| --- | --- |
| `coordination` | PostgreSQL session capacity, connectivity and proxy affinity. Another active leader and normal shutdown are quiet. |
| `application_inventory`, `stream_inventory`, `stream_credentials` | Check database availability and role permissions. For `local_credentials`, verify the service has the provider key matching the stored configuration. |
| `application`, `membership` | Check application credentials and directory permissions separately. The same checks triggered by a connection or event use `stream_application` and `stream_membership`. |
| `stream_open`, `stream_session` | Check gateway subscription settings and outbound HTTPS or WebSocket connectivity. An established session can disconnect independently of application verification. |
| `stream_event` | Check event delivery and database writes. `invalid_input` means the event failed validation. |

For `transport` or `timeout`, check connectivity and latency. For `rate_limited`, review the request load and allow the worker to retry. Check the configured client for `client_rejected` and published directory scopes for `permission_denied`. A Stream rejection alone cannot revoke application authorization. A definitive application denial recorded successfully is a state change. `upstream_unavailable` is inconclusive. For `database`, check PostgreSQL health and role permissions. For `stale_state`, allow a fresh pass after concurrent changes settle.

For an immediate one-organization pass, without starting OIDC:

```sh
memberid-operator dingtalk reconcile --directory .local/memberid --organization "$ORGANIZATION_ID"
```

The command requires the protected installation and operator database access. It returns current `application` metadata and `checked`, `present`, `departed`, `unavailable`, and `conflicts` counts. It emits available summary JSON even when some work failed, then exits unsuccessfully; inspect both the exit status and summary. A confirmed application revocation stops directory work for that source and is a successful observation with `application.authorizationStatus: revoked`. It is not a claim that every Member was checked. Counts describe the current pass, not a durable audit history. No credential, token, contact value, or individual Member identifier is returned.

Automated tests cover independent manual/departure blocks, preserved identity and names, optional attribute updates, unknown/conflicting evidence, stale writes, pagination with partial failures, single-leader operation with a one-connection query pool, leadership handoff, coordination-connection loss, and provider cancellation on shutdown. Provider responses are simulated and all database tests use isolated disposable databases.

## Directory event streams

Set `directoryEvents.delivery` in the Identity installation's `memberid.json`
on every replica. Choose one transport for the installation. Omission
preserves `persistentConnection` on upgrade. Use that mode in development
and prefer `webhook` for hosted installations with public HTTPS ingress.
There is no automatic switch or source override. Both modes keep periodic
checks. The [local supervisor](local-development.md#directory-provider-isolation)
disables real provider traffic. [Feishu events](feishu.md#directory-events) use the same setting when enabled.
Complete [live acceptance](https://github.com/zhizhun-tech/memberid/issues/951) before production.

Subscribe to `user_leave_org`, `user_add_org` and `user_modify_org`
on each enterprise internal application. Grant directory read access to
the intended staff and [test the connection](#check-directory-access).
Changing transport grants no permissions. See DingTalk's [departure](https://open.dingtalk.com/document/orgapp/event-v3user-leave-org), [addition](https://open.dingtalk.com/document/orgapp/event-v3user-add-org), and [modification](https://open.dingtalk.com/document/orgapp/event-v3user-modify-org) contracts. Stream follows the framing and acknowledgement contract in the [official Stream SDK](https://github.com/open-dingtalk/dingtalk-stream-sdk-go/tree/d8d6e1f19d68b231c1514fdac973d866a2882b93); that SDK is not a runtime dependency.

### Persistent connection

Select Stream mode in DingTalk. No inbound route is needed.
Allow outbound TLS on port 443 to `api.dingtalk.com` and `wss-open-connection.dingtalk.com`, the [documented Stream origins](https://opensource.dingtalk.com/developerpedia/docs/learn/stream/faq/), in addition to the existing directory endpoints. Connection tickets come from the fixed HTTPS gateway. MemberID rejects other WebSocket origins, credentials in URLs, existing query strings, nonstandard ports, and redirects. It sends no machine hostname or local IP. Handshakes take at most ten seconds. Each message is limited to 512 KiB and must finish within three minutes of its first data frame. Tickets, secrets, raw frames, provider messages, and transport errors are not logged.

An idle connection can stay open indefinitely. After 120 seconds without a data message or a successful probe, MemberID sends one WebSocket Ping. A matching Pong or a complete incoming message within five seconds proves liveness. The reader also answers provider WebSocket Pings and echoes DingTalk `SYSTEM` ping payloads. A `SYSTEM` disconnect requests a normal rotation. MemberID acknowledges it when a message ID is present and reconnects without a failure warning.

For `stream_session`, distinguish a missing probe response (`heartbeat_timeout`), a WebSocket close frame (`peer_closed`), invalid or incomplete messages (`stream_protocol`) and network I/O failures (`transport`). Check intermediary idle timeouts and outbound connectivity for repeated timeouts or unexpected closes. Investigate message format and size for protocol failures.

Only the elected reconciliation worker opens streams. It checks application configuration and organization lifecycle every five seconds and cancels obsolete connections. Each reconnect reloads credentials and obtains a fresh ticket. Retry delays start at three seconds, double up to one minute, and are randomized up to 20% below each limit. Two minutes of continuous connection reset the delay. Routine active authorization observations do not churn a connection. Confirmed application revocation or a disabled organization stops its stream; recovery allows a new connection. Shutdown or loss of the coordination connection cancels streams before releasing leadership. A stream failure alone does not establish revoked application authorization or employee departure. Disabling interactive DingTalk login does not stop streams for already configured applications.

### HTTPS delivery

1. Set `"directoryEvents": {"delivery": "webhook"}`. Forward POST requests to
   the Identity service over trusted HTTPS. Keep proxy logs free of query
   strings, headers and bodies. Every replica can answer. No Stream opens.
2. Edit the saved DingTalk source in [身份源管理](admin-portal.md#identity-providers).
   Copy its **通讯录事件回调地址**. The issuer supplies the origin for
   `/directory-events/dingtalk/{providerId}`. Keep sign-in and linking URLs
   separate. The ID selects a source and grants no access.
3. Set the callback Token and 43-character alphanumeric AES Key as a pair.
   Store the same pair on the application in the [DingTalk developer console](https://open.dingtalk.com/document/development/configure-stream-push).
   Use the application subscription with the AppKey as envelope owner.
   Keep the login secret separate. The [management API](management-api.md#identity-providers-and-employee-provisioning-under-apiv1)
   accepts the pair before switching modes. Saving checks the format.
   Complete the encrypted URL challenge to check the actual pairing.
4. Verify a test change and its follow-up check. Check the upstream delivery
   log for failures and retries. The response window is 1.5 seconds.
   MemberID budgets 1.2 seconds locally, including at most 700 ms for
   conflicting evidence. Network time and database contention can still
   lead to redelivery.

The URL check can carry the same signature under both `signature` and
`msg_signature`. MemberID accepts either name or both with the same value.
It rejects repeated parameters of either name and conflicting values.
MemberID verifies the signed encrypted request and its application owner,
then checks the corporation on employee events. A verified `check_url`
returns encrypted `success` without recording an event. See the [provider
examples](https://github.com/open-dingtalk/DingTalk-Callback-Crypto).
For HTTP application subscriptions, use the [current event format](https://open.dingtalk.com/document/orgapp/event-v3user-modify-org)
with `eventId`, `EventType`, `CorpId` and `userId`. Prefer `EventTime`
for ordering. When it is absent or zero, accept the verified event body's
`timeStamp` as a 13-digit Unix millisecond value (string or integer).
The query timestamp and local arrival time never substitute for event time.
Stream uses `eventId`, `eventBornTime`, `eventType` and `eventCorpId`
in the headers and `userId` in the data. A Stream `messageId` identifies
a delivery. Neither a request timestamp nor a delivery ID identifies a
business event. Treat transport IDs as potentially different on cutover.

For `Directory callback failed`, check the Identity log's `reason` alongside
`status`, `timeout` and `elapsedMs`. Request and envelope failures identify
the failed check, such as `parameters`, `signature` or `application`.
`corporation` indicates a tenant mismatch. After verification, `type_`
names an unexpected JSON field type and `invalid_` lists missing or invalid
employee event fields. Logs omit field values and the HTTP response does
not disclose the reason. Verify employee delivery separately from the URL check.

### Switching, rotation and recovery

Schedule a maintenance window. Check access, back up configuration and
retain the previous keys securely. Record the start of the gap. Pause the
old receiver, change the installation and upstream subscription, restart
the replicas and verify the new connection or challenge. Rotation replaces
both credentials immediately. If a valid but mismatched pair was saved,
re-enter a matching pair using the current callback revision. To roll back,
restore the prior transport and subscription and repeat verification.
Preserve receipts. An interruption can lose events.

Compare upstream delivery records for the gap and replay failures where
available. Run [reconciliation](#periodic-reconciliation) with
`--provider "$PROVIDER_ID"` for each affected source. Investigate
`Directory callback failed`, acknowledgement failures, incomplete worker
passes and `Directory departure check inconclusive`. A timeout can leave
an upstream delivery uncertain even after a local commit. Check the
employee with the source administrator. If a gap remains unresolved,
consider a manual block until verification succeeds. A lookup alone cannot
recover every historical change.

### Processing either transport

For a supported membership event, MemberID requires the configured corporation, an event identifier, a positive provider millisecond timestamp no more than five minutes ahead of the local clock, and 1–1000 nonempty employee identifiers. Keep the installation clock synchronized. It stores a receipt keyed by provider ID and event identifier, with a SHA-256 digest of the relevant canonical fields. Reordered or repeated employee identifiers have the same meaning. Reusing an identifier with conflicting content fails; an exact replay has no further effects. Raw profile changes and contact attributes are discarded. Receipts currently remain in the database indefinitely; include their storage in capacity planning and backups. They are replay protection, not a human audit log.

A clear `user_leave_org` commits the receipt and [departure](member-lifecycle.md#departure-and-return)
before Stream `SUCCESS` or encrypted HTTP `success`. Failure to commit
returns `LATER` or an HTTP error. The current authority determines whether
access stops across the Member or only for the affected binding. Manual
blocks survive. An applicable departure interrupts in-flight admission
for that employee, including a first login. Offline tokens still have
their own expiry.

Earlier provider events cannot overwrite a later event. Departure wins a
tie. If newer employment evidence conflicts, [check the employee](directory-synchronization.md#conflicting-departure-evidence)
before applying the notice. The lookup runs outside database locks and
shares a bounded deadline across the notification. A verified match
preserves current employment. An inconclusive result leaves the trusted
departure in force.

A matching addition or change [durably requests verification](directory-synchronization.md#how-dingtalk-events-interact-with-polling).
Unsuccessful checks remain pending. A verified return follows the
[reactivation policy](member-lifecycle.md#departure-and-return). Notifications
alone cannot restore access, provision unknown employees or match people
by contact information. Unsupported event types are acknowledged and ignored.

Tests exercise actual local TLS/WebSocket framing with a simulated provider, disposable PostgreSQL receipts, concurrent delivery, conflicting replays, timestamp ordering, identity isolation, stale admissions and concurrent issuance, credential rotation, lifecycle changes, reconnect, and leader handoff. This is not live DingTalk provider acceptance. GitLab and other relying-party acceptance remain separate checks.
