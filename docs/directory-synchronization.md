# External directory synchronization

MemberID learns about changes to employment through provider events,
periodic checks and interactive requests. A **source** is one organization's
configured DingTalk or Feishu application. A **binding** connects one
upstream identity on that source to a Member.

## Feature matrix

The tables describe the current implementation unless a row identifies a
limitation or pending work. **Accepted** means agreed and awaiting
implementation. Deployment and live provider verification are separate.

### Directory checks and events

| Capability | DingTalk | Feishu |
| --- | --- | --- |
| [Startup and periodic checks](#what-starts-a-check) | Start on election. Check all enabled sources, then wait 15 minutes. | Start on election. Check applications and up to 100 bindings across sources, then wait one minute. |
| Persistent connection | [Stream](dingtalk.md#directory-event-streams) runs alongside polling. | [WebSocket](feishu.md#directory-events) when explicitly enabled. Polling continues. |
| HTTPS directory webhooks | [Application callbacks](dingtalk.md#https-delivery) on any Identity replica. | [Encrypted callbacks](feishu.md#directory-events) on any Identity replica when enabled. |
| [Connection or reconnect](#how-dingtalk-events-interact-with-polling) | Scan that source for missed departures. Keep pending event targets. | Resume pending checks and continue periodic batches. |
| Employee added or changed | Commit pending checks of matching identities before acknowledging. | Persist a targeted check before acknowledging, including possible returns. |
| Confirmed departure | Commit the event receipt and restriction before acknowledging. Polling can [check departure history](dingtalk.md#resolving-a-missing-employee) for a missing employee. | Commit the receipt and restriction before acknowledging a clear departure. Polling covers missed events. |
| [Return after confirmed departure](#detecting-a-return) | Stop polling. Check on a matching add or change, direct sign-in, administrator confirmation or explicit operator reconciliation. | Stop polling. Check on a matching add or change, direct sign-in, administrator confirmation or explicit operator reconciliation. |
| [Delayed leave notification after a return](#conflicting-departure-evidence) | Check the employee when evidence conflicts. Follow a trusted departure notice if the check is inconclusive. | Persist a targeted check and alert the operator. Apply the trusted notice if the check is inconclusive. |
| Manual check in the Operator CLI | `dingtalk sync` checks authorization. `dingtalk reconcile` also checks membership. | [`feishu reconcile`](feishu.md#cutover-and-recovery) checks authorization and membership for one source. |
| [Worker ownership and recovery](#operations-and-capacity) | One elected owner per database. Periodic checks cover missed departures. | One independently elected owner per database. Attempt times survive restart. |
| [Background request spacing](#scheduling-and-provider-limits) | 100 ms per source, shared by the worker and local event checks. | 80 ms per source. Oldest attempts across ready sources go first. |

Both workers use per-source backoff and process up to ten bindings per
turn, with up to four concurrent turns per provider. The [one-hour
departure target](#measuring-the-one-hour-target) covers 1,000 eligible
bindings per provider under healthy conditions. The [capacity results](#synthetic-recovery-results)
use synthetic directories. For periodic checks, size each provider by `eligible`.

### Returning employees

| Capability | DingTalk | Feishu |
| --- | --- | --- |
| [Default Member match](#default-member-matching-on-return) | Match the verified UnionID on the same source. Fresh sign-in can recognize a changed UserID. | Match the verified OpenID on the same source. A new, unbound OpenID follows the new hire policy. |
| Administrator rehire through the external authority | Accept a new, unoccupied UserID after a fresh check of the same source and UnionID. | Require a fresh check of the original binding. A different OpenID cannot confirm it. |
| [Administrator choice of Member](#choosing-a-member-on-return) | Start a separate Member even when the UnionID matches. | Reuse the original Member even when the OpenID changes. |

Both choices apply to both providers. [#923](https://github.com/zhizhun-tech/memberid/issues/923)
records the decision. [#936](https://github.com/zhizhun-tech/memberid/issues/936)
implements both workflows.

### Members and access

| Capability | Implemented behavior for both providers |
| --- | --- |
| [Search and provision](management-api.md#review-and-add-up-to-50-employees) | Administrators can search, preview and add up to 50 selected employees. Background checks never import an entire roster. |
| [Fresh external sign-in](#what-a-request-checks) | Verify identity and employment live. Automatic Member creation at first sign-in is optional and defaults to off. |
| [Link an account](account-linking.md#verification-and-lifetime) | Verify the external identity and employment live. Linking preserves the existing Member and lifecycle authority. |
| [Authoritative departure](member-lifecycle.md#departure-and-return) | Block all sign-in methods for the Member, retire affected access and keep assignments, including administrator roles. |
| [Secondary departure](member-lifecycle.md#outcomes) | Disable only the affected method and retire access that depends on it. |
| [Verified return](member-lifecycle.md#departure-and-return) | Check the authoritative binding [on demand](#detecting-a-return) and apply current assignments and policies. Automatic reactivation is opt-in. |
| [Inconclusive lookup without a trusted departure notice](member-lifecycle.md#time-and-detection) | Preserve the last confirmation. External authority requires positive evidence less than 72 hours old. |
| [SSO, OIDC code redemption, refresh and SAML issuance](#what-a-request-checks) | Check current local eligibility. These operations never query the directory or renew employment evidence. |
| [Concurrent checks](#concurrent-checks) | Unchanged confirmations and changes to other employees preserve eligible sign-ins and links. |
| [Issuance concurrent with departure](#transaction-lock-order) | A committed departure prevents affected issuance. If issuance commits first, departure retires the dependent access. [Offline access](#access-after-departure) can outlast the change. |

### Employee profile fields

| Capability | Status for both providers |
| --- | --- |
| [Initial login username](management-api.md#initial-directory-usernames) | Implemented. An optional rule uses a job number or the local part of an email address at creation. |
| [Managed email](member-email.md) | **Implemented.** Choose the directory email, enterprise mailbox or local management on the primary connection. |
| [Display name](#primary-source-and-profile-fields) | **Implemented.** Choose the directory name or, on Feishu, the English name. |
| [Employee ID, primary department, job title and hire date](management-api.md#member-work-profile) | **Implemented.** [Select work fields](#work-profile-sources) on the primary connection. |
| [Review sync problems and fill missing login usernames](management-api.md#directory-sync-review) | **Implemented.** Inspect the current primary source and affected fields. Retry mapped fields or separately apply the username rule to a selected Member. |

## Primary source and profile fields

**Implemented for email, display name and work profile.** Each Member has one primary source
for employment and profile data. It is the existing [employment authority](member-lifecycle.md),
either MemberID or a verified external binding. Members in the same
organization can use different primary sources. Other connections can
provide sign-in without changing the Member's profile.

Administrators choose field mappings once per connection. They apply to
all existing and new Members who use that connection as their primary
source, without per-Member overrides. MemberID manages unsupported and
unmapped fields locally. A mapped field stays under directory control
even when the employee has no value or the directory is unavailable.

Changing the primary source or a mapping can replace existing values
with data from the new source. Fields that return to local management
keep their current values.

The [work profile](management-api.md#member-work-profile) follows the same
mapping rules for employee ID, primary department name, job title and hire
date. Clear a field only when the source confirms it is empty. Keep the
last value if the field is unreadable or ambiguous. A profile change alone
leaves login usernames, employment status and group memberships unchanged.

Display names use the same reads as [email](member-email.md). Select
the directory name on [DingTalk](https://open.dingtalk.com/document/development/query-user-details)
or [Feishu](https://open.feishu.cn/document/server-docs/contact-v3/user/get).
For Feishu, the English option prefers `en_name` or the `en_us`
[localized name](https://open.feishu.cn/document/uAjLw4CM/ukTMukTMukTM/directory-v1/employee/mget)
when available. A missing translation falls back to the directory name.
With no usable name, keep the current one or use the existing creation
fallback. Names can repeat. The current Member name supplies authorized
OIDC and SAML attributes under the existing disclosure settings.

Members in one organization may share an [email address](member-email.md).
An address alone establishes neither identity nor control of a mailbox.


The [administrator review](admin-portal.md#directory-sync-review) follows
the current binding and mapping. A failed read can explain a stale value
without releasing the field for local editing. Review missing usernames
separately because fixing a profile should never rename a login.
### Work profile sources

Select any of the four fields on a saved connection. A job number is text.
The hire date is current profile data, independent of employment history.
Grant access to the selected employee fields. For a department name, grant
department read access as well.

| Member field | [DingTalk user](https://developer.alibaba.com/docs/api.htm?apiId=52243) | [Feishu contact](https://open.feishu.cn/document/server-docs/contact-v3/user/get) | [Feishu employee](https://open.feishu.cn/document/uAjLw4CM/ukTMukTMukTM/directory-v1/field-enumeration) during provisioning and activation |
| --- | --- | --- | --- |
| Employee ID | `job_number` | `employee_no` | `work_info.job_number` |
| Primary department | Sole department ID | Explicit primary in `orders` or sole department ID | Sole department with corroborating order record |
| Job title | `title` | `job_title` | `work_info.job_title.job_title_name` |
| Hire date | `hired_date` in milliseconds | `join_time` in seconds | `work_info.join_date` at midnight UTC for date-only values |

Resolve the selected ID through [DingTalk](https://developer.alibaba.com/docs/api.htm?apiId=52330)
or [Feishu](https://open.feishu.cn/document/server-docs/contact-v3/department/get)
with the same application. A partial response, conflicting membership or
missing department name leaves the prior value in place. Never use an
employee's rank within a department to select a department. A confirmed
empty membership list clears the value. Grant visibility over all relevant
departments before enabling this mapping. An application cannot detect
departments that the directory silently omits.

The lookup adds at most one HTTP request per eligible employee check,
under the existing request budget. Include this cost in capacity planning.
The synthetic recovery results below predate optional department lookups.
No department tree, group assignment or additional disclosure follows
from the mapping.

## Employment changes and access

**Accepted product decisions for DingTalk and Feishu.** Apply these rules
to the employee on the matching source, regardless of how events arrive.

1. **Treat employment changes as real.** Process a hire, departure or
   return the same way whether it was intentional or an administrative
   mistake. Even a short absence can be real. An invitation or an add
   event alone cannot establish employment or reactivate a Member.
2. **Review access on return.** MemberID guarantees neither retention nor
   removal of prior assignments across a rehire. Administrators should
   review group memberships, application access, API scope eligibility
   and administrator roles. A return never revives a revoked binding,
   session, grant or token. Choose the [simplest safe design](../AGENTS.md#design-principles).
   There is no need to reconstruct every period of employment or add
   special handling solely to preserve or remove past assignments.
3. **Resolve a conflict with a fresh check of the affected employee.**
   When a trusted departure notice conflicts with verified employment,
   follow a definitive result for that binding. If the check cannot
   establish current status, act on the departure notice. An outage alone
   provides no evidence of departure.

### Default Member matching on return

**Accepted.** Use reliable evidence of identity continuity to select the
original Member within the same organization and configured source. Apply
[INV-001](invariants.md#inv-001) and [INV-002](invariants.md#inv-002).
Never infer continuity from a name, phone number or email address.

| Evidence | Default decision |
| --- | --- |
| DingTalk confirms the same UnionID and its current UserID | Match the original Member even if the UserID changed, provided the mapping is unambiguous and does not conflict with another identity. |
| Feishu confirms the same OpenID in the same application | Match the original Member. MemberID uses the OpenID scoped to that source. |
| A verified, unbound identity has no reliable link to the original Member, for example a different Feishu OpenID | Treat the employee as a new hire. Keep the old Member separate. Creation still requires explicit provisioning or an eligible first sign-in with `autoCreateMembers` enabled. |
| Verification fails or identifiers conflict | Leave the existing identity and restrictions intact. A failed match alone cannot authorize a replacement account or binding. |
| The only matching binding was revoked | Never reactivate it. A freshly verified, unbound identity follows the new hire policy. |

Matching selects the Member. The [return policy](member-lifecycle.md#departure-and-return)
separately determines whether the Member can sign in. Reusing the Member
preserves the OIDC account identified by `(iss, sub)`. A downstream application
may therefore recognize its existing account and retain permissions it manages.
A new Member receives a distinct subject. Neither outcome restores revoked
MemberID access.

When DingTalk manages employment, [administrator confirmation](../internal/identity/lifecycle_verification.go)
can update the UserID on the original Member even with automatic reactivation
off. The Member keeps the same subject. A conflicting mapping or a new
departure during verification prevents the return. [Background checks](../internal/identity/dingtalk_reconcile.go)
still require the stored UserID.

### Choosing a Member on return

**Implemented.** Organization administrators can use the [ordinary binding
controls](admin-portal.md#member-access) to choose which Member a returning employee
will use. MemberID verifies the employee with the organization's DingTalk
or Feishu connection and checks for an active binding to another Member.
The employee need not sign in first.
Phone and password management are outside this decision.

| Intended outcome | Administrator action |
| --- | --- |
| Keep the original Member and OIDC subject after an account change | Release any binding occupying that source's slot, then bind the newly verified identity to the original Member. Change the lifecycle authority if needed. |
| Start a separate Member despite a matching external identity | Leave the original Member departed. Release the identity from its old binding and bind it to a new Member with a distinct subject. No permissions transfer. |

Administrators can manage bindings and change authority during a departure.
Move authority before revoking its binding. Neither binding nor changing
authority lifts a departure or manual block. The current authority's
[return policy](member-lifecycle.md#departure-and-return) applies.

Only active bindings reserve an identity within the same organization and
source. Revocation preserves history and ends only dependent access under
[INV-003](invariants.md#inv-003). Rebinding after fresh verification creates
a new factor and binding, even for the same Member. Revoked access stays revoked.
Reuse the usual authorization, [impact review](management-api.md#administrator-access-review)
and audit, including for administrators under [INV-004](invariants.md#inv-004).

**Automation and upgrades.** If review must come first, disable the relevant
automation in advance. To block access through an existing identity, keep
the binding and manually block the Member. Releasing the identity allows
the next eligible sign-in to create a new Member if `autoCreateMembers`
is enabled. The upgrade also releases previously revoked identities.
It creates no Member and restores no access. With `autoReactivateMembers`
enabled, a returning Member may regain access before review, including any
[retained administrator role](member-lifecycle.md#simplifying-departure-and-return).
If automation acts first, administrators can adjust the resulting state
through the same operations.

### Conflicting departure evidence

**Implemented for both providers.** A trusted
notice must come from the verified source and identify the affected
employee. Arrival order alone cannot distinguish a delayed notice from
a second departure. Request a targeted check only when the evidence
conflicts or the notice may concern an earlier period of employment.

| Evidence | Decision |
| --- | --- |
| Duplicate or demonstrably superseded notice | Ignore it. Do not repeat departure cleanup. |
| Clear departure from current employment | Apply the departure immediately, before acknowledging the event. |
| Conflicting notice and a fresh check confirms employment | Keep current assignments. If the Member is already blocked for departure, follow the [return policy](member-lifecycle.md#departure-and-return). |
| Conflicting notice and a fresh check confirms departure | Apply the departure. |
| Conflicting notice and the check fails, times out or is inconclusive | Apply the departure on the strength of the notice. The 72-hour limit provides no grace period here. |
| No applicable trusted departure notice and the lookup is inconclusive | Keep the previous evidence without extending its [72-hour limit](member-lifecycle.md#time-and-detection). |

For example, polling detects a departure at 09:15. At 10:05 the employee
returns and an administrator grants access again. At 10:30 a leave notice
arrives for the first time. If its timing is ambiguous, check that employee.
A positive result preserves the new assignments. If the check times out,
apply the [departure rules for that binding](member-lifecycle.md#outcomes),
even though the last confirmation is only 25 minutes old.

## Departure detection

**Implemented for current transports.** Keep periodic checks even when events are enabled. Events
let MemberID act promptly. Polling covers missed notifications, restarts
and sources without event delivery. A Member need not sign in again for
MemberID to detect a departure.

| Situation | Required behavior |
| --- | --- |
| A verified event unambiguously establishes departure from the current employment | Apply the departure immediately. Commit the receipt and the applicable restriction together before acknowledging success, without waiting for a scan. |
| The directory is healthy but an event is missed or delivery is disabled | Detect and commit the departure within **one hour** at the initial acceptance scale of **1,000 eligible bindings per provider** across the installation. |
| A lookup fails or is inconclusive without an applicable trusted departure notice | Preserve the last evidence. Enforce the existing [72-hour limit](member-lifecycle.md#time-and-detection) for an external lifecycle authority. Investigate unresolved cases. |
| A concurrent check confirms the same authorization or employment | Preserve eligible sign-ins, links and issuance under [INV-003](invariants.md#inv-003). Protect newer evidence against stale writes. |

Apply the [lifecycle outcome](member-lifecycle.md#outcomes) as soon as a
departure is confirmed, whichever path detects it first. Departure from
the authoritative binding blocks all methods and retires dependent access.
Current assignments remain on the Member. Departure from a secondary binding affects only its method and
dependent access. MemberID cannot end an existing downstream session or
recall a token validated offline.

For [#981](https://github.com/zhizhun-tech/memberid/issues/981), polling reconciles current employment. If both a departure and a return were missed, a positive check does not replay the gap or retroactively revoke sessions. This leaves [trusted event handling](#conflicting-departure-evidence) unchanged. The live DingTalk repeat remains part of [#951](https://github.com/zhizhun-tech/memberid/issues/951).

### Detecting a return

**Implemented.** Once a lookup or trusted notice establishes departure, stop
periodic checks of that binding, including after restart or reconnect.
Keep checking other eligible bindings, including those with expired
evidence or an inconclusive lookup. The one-hour target applies to
departure. There is no deadline for discovering a return in the background.
Former employees consume no periodic directory requests.

A direct sign-in through that provider or a matching add or change event
where supported triggers verification. A missed event can leave the
binding marked departed until someone initiates a check. An administrator
can [preview a rehire](member-lifecycle.md#administration)
without a prior positive lookup. Confirmation checks the authoritative
binding live. No prior sign-in or full scan is required when the
[identity matches](#default-member-matching-on-return).
Operators can also [reconcile a DingTalk source](dingtalk.md#resolving-a-missing-employee)
to look for returns without having to prove a known departure again.

Resume polling on positive employment evidence committed for that binding.
Only the [return policy](member-lifecycle.md#departure-and-return) can
lift the Member's departure block. If verification fails or remains
inconclusive, keep the restriction and retry on the next explicit trigger.

### Measuring the one-hour target

**Implemented and [tested with synthetic directories](#synthetic-recovery-results)** in [#516](https://github.com/zhizhun-tech/memberid/issues/516).
Count DingTalk and Feishu separately, summing eligible bindings across
organizations and sources for each provider. The target applies when
the configured directory has the permissions and visibility to return a
definitive result and is operating normally.

1. In an isolated test, let a periodic check confirm an employee. Immediately
   afterwards make the departure visible to the directory API and suppress
   its event. Let periodic checks find it without a login, manual check or
   foreground token request.
2. Start the clock when that API can first return the definitive departure.
   Stop at the commit that enforces it in MemberID. Include queueing, waits,
   lookups and database work. Record any delay between the upstream change
   and API visibility separately.
3. Exercise both authority choices across sources. Report the slowest case
   and every missed or late departure. Each tested departure must meet the
   target. A successful pass or an average below one hour cannot establish
   that result.

For example, an employee leaves at 09:00. The directory first shows the
departure at 09:05. MemberID must commit the restriction by 10:05 in
this test. Report the five minutes of upstream delay separately. Track the full
[change-to-commit delay](member-lifecycle.md#time-and-detection) when both
times are available.

The one-hour target does not change eligibility or expire a session.
The 72-hour clock runs from the last positive employment confirmation
for the same authoritative binding. At exactly 72 hours, deny access
until a fresh positive check. Failed attempts, restarts and renewal alone
cannot extend that window. Expiry alone preserves assignments.

## Directory checks at issuance

**Implemented.** [Background reconciliation](#operations-and-capacity)
passed the [synthetic detection tests](#synthetic-recovery-results) for
both providers in [#516](https://github.com/zhizhun-tech/memberid/issues/516).
SSO reuse, OIDC authorization code redemption,
Refresh Token rotation and SAML assertion issuance use current MemberID
state without routine calls to upstream directories.
Check the organization, Member, factor, binding, provider, applicable
employment evidence, permissions, session and grant as required by the
operation. Preserve revocation, one-time use, replay checks and all
existing deadlines. Fresh external sign-in and account linking still
require live verification of the selected identity and employment.

This keeps routine renewal independent of provider latency and outages.
The trade-off is that a request can succeed after an employee leaves
but before MemberID learns of the departure. Events and periodic checks
must detect the change even if the Member never returns.

### Transaction lock order

**Implemented.** These rules cover the rows shared by directory changes,
Member sign-in, issuance and account operations. A departure used to hold
the organization while waiting for a session. Issuance could hold that
session while waiting for the organization. If PostgreSQL aborted the
departure transaction, the change remained unapplied until another check.

1. **Prefer one conditional write.** When a row's own values decide the
   outcome, put the preconditions in the write and check the affected row
   count. External login completion and OIDC code publication read the
   request without a preliminary row lock. The final update requires the
   same revision, an unexpired request, no code and no consumption. A lost
   race rolls back the transaction, including any session or consent changes.
2. **Lock only the rows that must remain stable.** A request revision alone
   cannot protect employment on a different binding, a shared session or
   a revoked grant. Keep provider calls outside these transactions. Take
   the weakest sufficient mode on first acquisition and hold it through
   commit. Avoid upgrading a shared lock while another reader may do the same.
3. **Take overlapping locks in the same order.** Skip rows the operation
   does not need. In particular, never wait for the Member's organization
   while holding a session, grant or pending request.

| Operation | Acquisition order on the shared paths |
| --- | --- |
| OIDC code publication | Client → API resources in ID order → organization → browser session → conditional request update |
| Code redemption | Client → API resources in ID order → organization → session → conditional code consumption. On success check the Member's sign-in floor under a shared Member lock before creating the grant. On reuse revoke the original grant. |
| Refresh or delegated exchange | Client → API resources in ID order → organization → session → existing grant. Delegated exchange also locks its source access token. |
| Authenticated SAML response | Service provider → organization → session → request → current Member evidence. Check time limits again before signing. |
| Account linking or ending a sign-in | Organization → session(s) in ID order → link request or affected grant(s). External linking takes the organization's write lock up front because admission needs it. |
| Directory departure | Existing management coordination → organization → affected identity and employment rows → sessions → grants → pending authentication requests → account link requests |
| Bind a directory selection | After the provider call, existing management coordination → organization and source → employee evidence → factor and new binding |
| Release a directory binding | Existing management coordination → organization → binding and factor → current directory mapping → dependent sessions, grants and requests in departure order |
| Administrator rehire | Existing management coordination → organization → Member → employment evidence on commit. Release all locks before contacting the provider. |
| Retry profile sync or fill a missing username | Read the provider first. On commit take existing management coordination → Member → field outcomes and profile values or new login binding. Recheck the actor and source before writing. |

For an external return, check authorization and the submitted confirmation
before the lookup. Repeat the review in a new transaction after the lookup.
Verify that the identity, authority and employment evidence still match and
that the observation is less than one minute old. Record it in the same
transaction as the reviewed return. A concurrent change can require a new
preview. A preview alone never calls the provider.

Issuance takes `FOR SHARE` on the selected organization. Departure takes
`FOR UPDATE` on that row before retiring access. These modes exclude
each other, so departure can update employment before retiring sessions
while issuance checks employment after waiting for its session. Read
eligibility in a new statement after the wait. Factor-only OIDC grants
have no Member organization.

Code redemption, refresh and delegated exchange only read
the session, so they use `FOR SHARE`. Distinct grants on one session can
refresh concurrently. Refresh uses `FOR NO KEY UPDATE` on its own grant
because it can extend the expiry. Browser renewal and logout can change
the session and take a write lock. See PostgreSQL's [row lock conflicts](https://www.postgresql.org/docs/18/explicit-locking.html#LOCKING-ROWS)
and [conditional updates at Read Committed](https://www.postgresql.org/docs/18/transaction-iso.html#XACT-READ-COMMITTED).

If departure commits first, the affected operation fails its current
eligibility checks. If issuance commits first, departure must see and
retire the resulting access in its transaction. The [OIDC concurrency
tests](../internal/oidcprovider/directory_integration_test.go) observe the
database wait chain and check UserInfo and refresh after both commits.
The [Feishu tests](../internal/oidcprovider/feishu_membership_integration_test.go)
also cover departure before OIDC and SAML issuance. The [limits on offline
access](#access-after-departure) still apply.

### Access after departure

With a missed event, healthy polling that meets the target and an API
that verifies JWTs offline, **access can continue for nearly two hours
from directory visibility**. The first interval is the detection delay.
The second is the remaining lifetime of the last affected access token
issued before the restriction takes effect.

| Time | Example with a missed event |
| --- | --- |
| 10:00 | The authoritative directory shows a departure. MemberID misses the event. |
| 10:59 | An otherwise eligible refresh succeeds before detection. The direct Member API token expires at 11:59. |
| 11:00 | MemberID commits the departure. Further affected refreshes and issuance fail. A fresh online check rejects the affected token. |
| 11:59 | The token reaches its signed expiry. The offline API could have accepted it until then. |

The example uses the [60-minute ceiling for direct Member API access](oidc.md#lifetimes-revocation-and-logout).
Earlier deadlines still apply. Management API tokens retain their
10-minute ceiling and live grant checks. No token lifetime changes.

Three factors affect when a consumer stops accepting access.

- Upstream propagation before 10:00 adds to the time since actual departure.
  During an outage or when polling falls behind, the one-hour assumption
  may fail. The [72-hour rule](member-lifecycle.md#time-and-detection)
  limits reliance on the last positive confirmation. An offline token
  issued shortly before that evidence expires can outlive it.
- An API that needs to enforce a committed restriction on the next request
  should require a fresh, successful [introspection](oidc.md#resource-server-introspection)
  result showing active access. Introspection checks MemberID's knowledge.
  It cannot discover an unobserved departure. [Cached results](https://www.rfc-editor.org/rfc/rfc7662.html#section-4)
  can delay enforcement.
- Applications control their own sessions. Neither the JWT deadline nor
  a restriction in MemberID ends an independent application session,
  including one established through [SAML](saml.md#shared-authentication-and-eligibility).

## Current behavior

**Implemented.**
The following describes the implementation and its regression tests.
Capacity, release, deployment and live provider acceptance require
separate evidence.

### What a check establishes

| Question | Evidence and scope |
| --- | --- |
| Can MemberID use this application? | A check of the stored credentials establishes upstream application authorization for one configured connection. Administrative enablement is separate. A successful check says nothing about an individual employee. |
| Is this employee present? | A directory lookup checks the upstream identity on one [binding](identity-model.md#factors-and-explicit-relationships). A positive employment result records when that binding was confirmed. A timeout or missing directory visibility leaves the last evidence in place. |
| What does that mean for the Member? | [Member authority and employment](member-lifecycle.md#outcomes) governs the effect. Each Member has one lifecycle authority, either MemberID or one external binding. Linking another sign-in method leaves that choice intact. |
| Can the current operation finish? | The operation also checks its own deadlines, authentication method, organization, Member, binding and applicable authorization policy. A synchronization pass cannot create a sign-in session or renew a grant. |

Background checks visit existing bindings. They do not import an enterprise
roster. [Explicit provisioning](dingtalk.md#select-an-employee-before-first-sign-in)
and creation at first sign-in follow their own admission rules. The
[read-only SCIM directory](directory-access-design.md) concerns data that
MemberID discloses to clients. This document covers information MemberID
receives from upstream providers.

### What starts a check

The [Identity service](../internal/identityserver/identity.go) runs the
workers. Local offline mode skips both. Disabling interactive DingTalk
sign-in leaves its worker running. The Feishu worker runs when the Feishu
adapter is enabled.

| Trigger | DingTalk | Feishu |
| --- | --- | --- |
| Startup and periodic work | One [elected worker](../internal/identity/dingtalk_worker.go) starts a pass on taking ownership. It visits enabled sources in enabled organizations, then waits **15 minutes** after the pass finishes. | One independently elected worker starts a [batch](../internal/identity/feishu_membership.go) on taking ownership and waits **1 minute** after each batch finishes. |
| Scope of one pass or batch | For each source, [check authorization](../internal/identity/dingtalk_reconcile.go), then visit active bindings without confirmed departures if authorized. Each page covers up to ten bindings. | Check all enabled applications in enabled organizations, then visit **at most 100 bindings total** without confirmed departures across eligible sources. Within each source, untried bindings precede the oldest attempts. Attempt times persist across restarts. |
| Directory changes | [Stream or HTTPS](dingtalk.md#directory-event-streams) receives additions, changes and departures. Periodic passes continue. | [WebSocket or HTTPS](feishu.md#directory-events) after opt-in. Periodic batches continue. |
| Manual checks | The [Operator CLI](../internal/operatorcli/dingtalk.go) runs `dingtalk sync` for application authorization or `dingtalk reconcile` for authorization and membership on the selected source. | `feishu reconcile` checks authorization and membership on the selected source. |
| Sign-in or linking | Verify the DingTalk identity and corporate membership before admission. | Verify the configured tenant, application-scoped identity and employment before admission. |

The management [credential check](../internal/identity/provider_checks.go)
tests stored credentials without updating authorization or employment.
It does not run a reconciliation pass.

Only the periodic worker waits between passes or batches. If a DingTalk pass starts
at 10:00:00 and finishes at 10:00:20, its next scheduled start is 10:15:20.
Directory events and sign-ins can still arrive during that interval. With
250 eligible Feishu bindings, a single worker needs at least three batches
to visit all of them. Neither interval guarantees a detection time.

### How DingTalk events interact with polling

The elected worker runs periodic checks in either mode. In Stream mode it
also [supervises connections](../internal/identity/dingtalk_streams.go).
In [webhook mode](dingtalk.md#https-delivery) all Identity replicas receive
events. The elected worker alone drains checks requested by notifications.

1. **On Stream connection or reconnect**, check the source for missed
   departures. A disconnect alone proves neither revocation nor departure.
2. **Adding or changing an employee** marks the matching identity for a
   fresh check in the receipt transaction. A change during a lookup
   invalidates the older observation. Repeated changes coalesce in the
   database. Pending checks survive restart and ownership changes, even for
   departed employees. Stream wakes the worker locally. Webhook mode looks
   for work across replicas. The worker waits ten seconds between event
   passes. An event alone cannot create or reactivate a Member.
3. **On departure** (`user_leave_org`), MemberID commits the
   [receipt and applicable departure](../internal/identity/dingtalk_events.go)
   together before acknowledging success. A matching departure does not
   wait for the next scan. A failed commit allows redelivery.

Receipts identify events within a source. Repeated delivery of the same
event cannot apply a departure twice. For a known employee, provider
timestamps order events, with departure winning a tie. A confirmation
after the event time can indicate a [return](#conflicting-departure-evidence).
Check only the affected identity before committing. Recheck the binding and
its employment revision under the usual departure locks. A changed
observation can require redelivery. Periodic checks cover missed departures.

### What a request checks

| Operation | Current directory behavior |
| --- | --- |
| Fresh external sign-in or [account linking](account-linking.md#verification-and-lifetime) | Both providers require positive evidence for the selected identity. A previously confirmed binding alone cannot complete this operation. |
| [OIDC code redemption and refresh](oidc.md#token-validation-and-eligibility), [SAML assertion issuance](saml.md#shared-authentication-and-eligibility) | Check current eligibility in the final database transaction. No call to DingTalk or Feishu. Issuance cannot renew employment evidence. |
| SSO selection, UserInfo, introspection and management eligibility | Evaluate stored eligibility at the point of use. A committed restriction applies to the next affected check. |
| Offline JWT verification or an existing downstream session | The consuming application's checks and session policy determine when it observes a change. |

A missed event can leave a request eligible while the directory already
shows departure. The [access timeline](#access-after-departure) explains
this delay. Once MemberID commits the restriction, an earlier SSO selection
or issued code cannot override it. An outage alone leaves existing evidence
in place. At the [72-hour boundary](member-lifecycle.md#time-and-detection),
even an otherwise valid refresh cannot restore eligibility. A successful
employment check on the authoritative binding is required.

### Proof deadlines

Both [DingTalk](../internal/identity/dingtalk_login.go) and
[Feishu](../internal/identity/feishu.go) check a five-minute limit on the
authentication proof at admission. Feishu also requires
[membership evidence](feishu.md#scheduling-and-recovery) less than one
minute old. [Login and callback deadlines](login-timeouts.md) apply independently
of the [employment evidence limit](member-lifecycle.md#time-and-detection).

A Feishu employee [awaiting acceptance or activation](feishu.md#prepare-employees)
can have a binding without a positive confirmation. A pending result does
not start the 72-hour window. A confirmed cancellation of a pending entry
can establish departure. A new invitation alone cannot establish return.

### Concurrent checks

**Implemented.** A worker checks its snapshot before writing a provider
response. Login and issuance separately check whether the facts needed
for the operation still hold. Another confirmation can advance the
observation revision without changing those facts. The late writer
keeps the newer evidence intact.

| In progress | Concurrent confirmation | Effect |
| --- | --- | --- |
| DingTalk employee selection | Application remains authorized | The [selection](../internal/oidcprovider/directory_provisioning_integration_test.go) remains valid within its original deadline. |
| DingTalk sign-in or linking | Application remains authorized | [Pending callbacks](../internal/oidcprovider/dingtalk_integration_test.go) and verified proofs can finish. See [#904](https://github.com/zhizhun-tech/memberid/issues/904) and the [rolling upgrade rules](dingtalk.md#synchronize-application-authorization). |
| DingTalk sign-in or linking | Another employee leaves, or a profile changes | [Sign-in](../internal/identity/dingtalk_events_integration_test.go) and [linking](../internal/oidcprovider/account_integration_test.go) can finish with the original proof. |
| OIDC code redemption, refresh or SAML issuance | DingTalk authorization or employment remains unchanged | [OIDC](../internal/oidcprovider/directory_integration_test.go) and [SAML](../internal/oidcprovider/saml_eligibility_integration_test.go) issuance use local eligibility. See [#905](https://github.com/zhizhun-tech/memberid/issues/905). |
| Feishu sign-in with an existing binding | Another lookup confirms the same active employment | The [sign-in](../internal/oidcprovider/feishu_membership_integration_test.go) survives a check during lookup or before admission. See [#906](https://github.com/zhizhun-tech/memberid/issues/906). |

A real interruption still matters. Revoking and restoring DingTalk
authorization cannot revive an earlier login attempt. A Feishu departure
followed by rehire invalidates the earlier proof. Rechecks do not extend
proof deadlines or permit another use of a callback.

DingTalk learns the employee ID during the provider exchange. A departure
recorded by [a directory event](../internal/identity/dingtalk_events.go) or
[polling](../internal/identity/dingtalk_reconcile.go) during that exchange
or before admission invalidates that employee's earlier proof. This also
covers first sign-in and a return under a different employee ID. See
[DingTalk verification and upgrade requirements](dingtalk.md#employee-verification-during-directory-changes).

For diagnosis, compare the [callback stage and reason](authentication-events.md#troubleshooting-dingtalk-and-feishu-callbacks)
with [DingTalk](dingtalk.md#periodic-reconciliation) or
[Feishu](feishu.md#scheduling-and-recovery) worker results. Workers report
incomplete checks. A nearby synchronization time alone cannot establish
why a request failed.

## Implementation and verification plan

The Identity service and PostgreSQL coordinate the current workers.

1. [Reconciliation and recovery, #516](https://github.com/zhizhun-tech/memberid/issues/516).
   **Implemented.** See [operating limits](#operations-and-capacity) and
   [synthetic recovery results](#synthetic-recovery-results).
2. [DingTalk delivery, #513](https://github.com/zhizhun-tech/memberid/issues/513).
   **Implemented.** [Delivery configuration and recovery](dingtalk.md#directory-event-streams)
   cover both modes. Keep live provider acceptance separate from synthetic tests.
3. [Feishu delivery, #515](https://github.com/zhizhun-tech/memberid/issues/515).
   **Implemented.** Keep existing sources on polling until [explicit activation](feishu.md#directory-events).
   Use WebSocket or HTTPS according to the same installation setting.

For both providers, test [conflicting departure evidence](#conflicting-departure-evidence)
after a verified return. Cover both authority choices, each definitive
result and failed lookups with and without a trusted notice.
Verify immediate enforcement of clear departures in each event mode and
repeat the [missed-event test](#measuring-the-one-hour-target) with delivery
withheld. Keep event receipt-to-commit time, acknowledgement time and
polling delay separate.

### Operations and capacity

**Implemented.** Each provider elects one owner per database through a
dedicated PostgreSQL session. Allow up to two extra owner connections
plus transient election attempts. Use session affinity. Heartbeats run
every five seconds with a five-second timeout. A lost session cancels
the work. Contenders retry after ten seconds. A new owner starts
immediately, with fresh in-memory limits. Revision checks still apply
to every write. During a rolling upgrade, older Feishu workers do not
participate in the election. Complete the rollout before relying on it.

#### Scheduling and provider limits

**Implemented.** Both providers use the same [page scheduler](../internal/identity/directory_worker.go).
Give each source one turn of up to ten bindings, then put unfinished work at the
back. Run up to four turns concurrently per provider, one per source.
These are local limits on workers and database work. The provider
policies below separately control the wait between scans and the minimum
time between HTTP request starts for each application.

| Provider | Work before the next pause | Pause | HTTP spacing | Background budget per source |
| --- | --- | --- | --- | --- |
| DingTalk | All enabled sources, one pass | 15 min | 100 ms | 10 requests/s |
| Feishu | Application checks and up to 100 bindings across sources | 1 min | 80 ms | 750 requests/min, at most 13 in one second |

Keep the existing small-installation cadence. DingTalk resumes after an
interrupted lookup and wraps on the next pass. Feishu selects the oldest
attempts **across ready sources** before splitting the batch into pages.
Missing attempts go first, binding ID breaks ties and deferred sources
come last. If a full selection loses slots to backoff, fill those slots
once from other sources. Keep the 100-check ceiling and never retry the
throttled source in that batch. An inconclusive lookup advances attempt
ordering. Only a positive employment result renews the evidence. With
stable, healthy sources and advancing attempt timestamps, every eligible binding gets a turn in
`ceil(N/100)` batches.
Giving each source the same share of every batch used to spend 90 of
100 slots on nine small sources with 11 bindings each while a source
with 901 bindings could advance only ten at a time.

**Quota evidence and choices.** Check the applicable plan and endpoints
before sizing an installation. The values above are internal defaults.

- [DingTalk's standard internal app notice](https://open.dingtalk.com/document/orgapp/descriptions-about-adjusting-limit-and-frequency-of-api-calls)
  ([published copy](https://dingtalk.apifox.cn/doc-3537979)) describes
  20 requests/s per app. [Other frequency limits](https://open.dingtalk.com/document/development/call-frequency-limit)
  and monthly entitlements can also apply. Reserve half the app budget.
  A normal [binding check](../internal/dingtalk/login.go) requests an app
  token, resolves the union ID and fetches employee details. Ten checks
  per second could generate 30 requests/s. Periodic checks and Stream
  recovery share the same source budget.
- Feishu lists 1,000/min and 50/s for each of the
  [app token](https://open.feishu.cn/document/uAjLw4CM/ukTMukTMukTM/authentication-management/access-token/tenant_access_token),
  [contact](https://open.feishu.cn/document/server-docs/contact-v3/user/get.md)
  and [pending employee](https://open.feishu.cn/document/uAjLw4CM/ukTMukTMukTM/directory-v1/employee/mget.md)
  endpoints. A normal check requests a token and makes one lookup.
  Budget 75% of the tighter minute allowance across both requests,
  even if all traffic hits one endpoint. The 100-binding batch bounds
  local work independently of these limits.

Each application authorization check also consumes a request. Pace the
actual HTTP calls, including extra confirmation requests, without banking
unused capacity. Interactive operations, Stream connections and confirmed
departures bypass the queue. Their traffic and other consumers can still
exhaust a quota. No new credential cache or operator setting is required.

Transient failures defer the source. Delays start at three seconds and
double to one minute, with up to 20% downward jitter. A valid HTTP
`Retry-After` on a 429 or 503 sets a longer minimum when applicable.
Honor [Feishu's reset delay](https://open.feishu.cn/document/server-docs/api-call-guide/frequency-control.md)
in seconds on throttling. Use the later deadline when both headers apply.
A retry needs another trigger after the delay. Fix directory visibility,
permissions or quota, then let the next scheduled check run. For DingTalk
an operator can also [reconcile one source](dingtalk.md#periodic-reconciliation)
once quota is available. Check the next progress report for recovery.

Each owner logs `Directory synchronization progress` every minute, even
during a long pass. Inspect both providers independently.

- `lastSuccessfulCycle` is the latest complete DingTalk pass or successful
  Feishu batch under this owner. It is absent until the first success.
  Investigate missing reports or `Directory coverage unavailable`.
- `eligible` counts active bindings on available sources, excluding known
  departures. `departedBindings` counts the bindings excluded for that reason.
  `backlog` sums `overOneHour` and `neverChecked` for eligible bindings.
  `oldestCheckSeconds` measures the oldest successful check among these
  bindings. A failed attempt cannot advance it. A recent batch timestamp
  alone cannot establish coverage.
- `earliestExpirySeconds` measures time left on the shortest current
  authoritative confirmation, or null if none. Investigate
  `expiredAuthorities` and `unconfirmedAuthorities` separately. Check
  [failure reasons](feishu.md#scheduling-and-recovery) including `backoff`
  for deferred checks.
- Compare DingTalk `streamsConnected` with `streamsExpected` and inspect
  `pendingStreamSources` for sources with queued work. See
  [Stream diagnostics](dingtalk.md#directory-event-streams).

A matching employment lookup can also supply optional department data.
Even with a [shared primary source](#primary-source-and-profile-fields),
missing profile fields say nothing about employment. Updating a profile
alone cannot renew employment evidence.

### Synthetic recovery results

Run [TestDirectoryRecoveryCapacity](../internal/identity/directory_capacity_integration_test.go)
with `MEMBERID_TEST_PATTERN='^TestDirectoryRecoveryCapacity$'`,
`GOFLAGS=-v` and `MEMBERID_DIRECTORY_BINDINGS` set to each size below
using [the disposable PostgreSQL suite](../CONTRIBUTING.md#postgresql-integration-tests).
Two organizations had equal groups and one source each. After a positive
pass, the stub exposed four departures immediately, one authoritative and
one secondary per source. There were no events, added network delays or
throttles. Each recovery checked every binding once. No case was missed,
two Members were blocked, and the other two lost only the affected method.

| Provider | Bindings | Batches | Authorization checks | Work | Modeled sweep | Last restriction by | Oldest check | Max sign-in proof |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| DingTalk | 100 | 1 | 2 | 0.21 s | 15m 31s | 15m 30s | 1 s | 7.1 ms |
| Feishu | 100 | 1 | 2 | 0.18 s | 1m 17s | 1m 17s | 1 s | 9.0 ms |
| DingTalk | 1,000 | 1 | 2 | 2.06 s | 20m 03s | 20m 03s | 3 s | 8.2 ms |
| Feishu | 1,000 | 10 | 20 | 2.19 s | 12m 44s | 12m 44s | 3 s | 2.2 ms |
| DingTalk | 10,000 | 1 | 2 | 16.61 s | 65m 17s | 53m 31s | 17 s | 33.9 ms |
| Feishu | 10,000 | 100 | 200 | 71.63 s | 128m 08s | 128m 08s | 72 s | 158.5 ms |

Work, oldest evidence age and concurrent sign-in verification are wall
times from local runs. Probes included source selection and simulated
provider verification through proof creation. They excluded browser and
session creation. The test accelerated sleeps. The two modeled columns
charge all scheduled waits and all modeled HTTP spacing, even when sources
run in parallel. For `N` lookups and `A` authorization checks, charge
`(3N + A) × 100 ms` for DingTalk and `(2N + A) × 80 ms` for Feishu.
The last restriction is bounded by
the first database read observing all four commits, including the full
wait budget. Times round up. Backlog after each accelerated run was zero.

At 100 bindings both providers still wait once per sweep as before.
All eight 1,000-binding cases met the one-hour target in this simulation.
At 10,000 both modeled sweeps exceed one hour. Feishu exceeds it from
the waits alone. Measure actual network latency, population, history and
quotas separately. These figures establish no live deployment guarantee.

Run `TestDirectoryFeishuSkew` separately. One source has 901 bindings,
nine have 11 each. After the first batch confirms two employees of the
large source, the stub exposes both departures. Under the former equal
allocation, ten more batches left both unrestricted and only 209 distinct
bindings had been checked since startup. Global ordering covered all
1,000 bindings and applied both restrictions within those ten batches.
The pacing charge is 10 minutes plus 2,100 requests × 80 ms, or 12m 48s
before database and provider work. Including 4.51 seconds of local work,
the modeled time was under 12m 53s. A separate local DingTalk test with
the same distribution checked 901 large-source bindings and all 99 others
in each pass. Both departures took effect by the end of the next pass.
Including the remainder of the first pass, the 15-minute pause and all
of the next pass gave a modeled upper estimate of 24m 14s for the slower case.

Separate [recovery tests](../internal/identity/directory_worker_integration_test.go)
exercise a coordination disconnect, restart, duplicates during a blocked
lookup and an immediate departure. With a simulated 73-hour gap and three
throttled batches, the healthy source continued checking all three
bindings. The affected four recovered in one batch after the delay cleared.
When the oldest 100 belong to a source throttled on its first membership
request, the worker can still check 99 bindings from another source.
Burst tests combine 1,000 duplicate requests and
100 reconnects. Complete real delivery acceptance before production in
[#951](https://github.com/zhizhun-tech/memberid/issues/951) and
[#952](https://github.com/zhizhun-tech/memberid/issues/952).
