# External directory synchronization

MemberID learns about changes to employment through provider events,
periodic checks and interactive requests. A **source** is one organization's
configured DingTalk or Feishu application. A **binding** connects one
upstream identity on that source to a Member.

## Departure detection

**Accepted.** Keep periodic checks even when events are enabled. Events
let MemberID act promptly. Polling covers missed notifications, restarts
and sources without event delivery. A Member need not sign in again for
MemberID to detect a departure.

| Situation | Required behavior |
| --- | --- |
| A verified event unambiguously establishes departure from the current employment | Apply the departure immediately. Commit the receipt and the applicable restriction together before acknowledging success, without waiting for a scan. |
| The directory is healthy but an event is missed or delivery is disabled | Detect and commit the departure within **one hour** at the initial acceptance scale of **1,000 eligible bindings per provider** across the installation. |
| The provider is unavailable or evidence is inconclusive | Preserve the last evidence. Enforce the existing [72-hour limit](member-lifecycle.md#time-and-detection) for an external lifecycle authority. Investigate unresolved cases. |
| A concurrent check confirms the same authorization or employment | Preserve eligible sign-ins, links and issuance under [INV-003](invariants.md#inv-003). Protect newer evidence against stale writes. |

Apply the [lifecycle outcome](member-lifecycle.md#outcomes) as soon as a
departure is confirmed, whichever path detects it first. Departure from
the authoritative binding blocks all methods and triggers assignment
cleanup. Departure from a secondary binding affects only its method and
dependent access. MemberID cannot end an existing downstream session or
recall a token validated offline.

### Measuring the one-hour target

**Accepted, pending validation** in [#516](https://github.com/zhizhun-tech/memberid/issues/516).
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

**Accepted, pending implementation.** Keep the [current checks](#what-a-request-checks)
until [#516](https://github.com/zhizhun-tech/memberid/issues/516) meets its
acceptance criteria, including the [one-hour detection test](#measuring-the-one-hour-target)
for both providers. Changing issuance then requires a separate implementation.

Under the accepted design, SSO reuse, OIDC authorization code redemption,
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

### Access after departure

With a missed event, healthy polling that meets the target and an API
that verifies JWTs offline, **access can continue for nearly two hours
from directory visibility**. The first interval is the detection delay.
The second is the remaining lifetime of the last affected access token
issued before the restriction takes effect.

| Time | Example under the accepted design |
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

**Implemented** in [source revision `993d32e`](https://github.com/zhizhun-tech/memberid/tree/993d32e213ef74ef373965f93f0a355b638f92ef).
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
| Startup and periodic work | One [elected worker](../internal/identity/dingtalk_worker.go) starts a pass on taking ownership. It visits enabled sources in enabled organizations, then waits **15 minutes** after the pass finishes. | Each enabled instance starts a [batch](../internal/identity/feishu_membership.go) at startup and waits **1 minute** after each batch finishes. There is no equivalent election in this loop. |
| Scope of one pass or batch | For each source, [check authorization](../internal/identity/dingtalk_reconcile.go), then visit admitted identities with active bindings if authorized. A page of 100 is one part of the scan. | Check all enabled applications in enabled organizations, then visit **at most 100 bindings total** across eligible sources. Never-attempted bindings come first, followed by the oldest attempts. Attempt times persist across restarts. |
| Directory changes | An outbound [Stream connection](dingtalk.md#directory-event-streams) per enabled, authorized source receives additions, changes and departures. Periodic passes continue. | Polling only. The interactive sign-in callback does not receive directory events. |
| Manual checks | The [Operator CLI](../internal/operatorcli/dingtalk.go) runs `dingtalk sync` for application authorization or `dingtalk reconcile` for authorization and membership on the selected source. | The periodic worker checks authorization and membership. There is no corresponding Feishu operator command. |
| Sign-in or linking | Verify the DingTalk identity and corporate membership before admission. | Verify the configured tenant, application-scoped identity and employment before admission. |

The management [credential check](../internal/identity/provider_checks.go)
tests stored credentials without updating authorization or employment.
It does not run a reconciliation pass.

Only the periodic worker waits between passes or batches. If a DingTalk pass starts
at 10:00:00 and finishes at 10:00:20, its next scheduled start is 10:15:20.
Stream events and sign-ins can still arrive during that interval. With
250 eligible Feishu bindings, a single worker needs at least three batches
to visit all of them. Neither interval guarantees a detection time.

### How DingTalk events interact with polling

The same elected worker runs [Stream supervision](../internal/identity/dingtalk_streams.go)
alongside the periodic loop. The two paths can overlap even with a single
replica.

1. **Whenever the stream connects or reconnects**, the worker requests a
   fresh check of that source. A disconnect alone establishes neither
   application revocation nor employee departure.
2. **Adding or changing an employee** triggers a check of the whole
   source when MemberID accepts `user_add_org` or `user_modify_org`.
   One employee's change can therefore cause checks for other employees.
   Notifications coalesce in memory, with a ten-second wait after each
   event-triggered pass. The event alone cannot create or reactivate a Member.
3. **On departure** (`user_leave_org`), MemberID commits the
   [receipt and applicable departure](../internal/identity/dingtalk_events.go)
   together before acknowledging success. A matching departure does not
   wait for the next scan. A failed commit allows redelivery.

Receipts identify events within a source. Repeated delivery of the same
event cannot apply a departure twice. For a known employee, provider
timestamps order events, with departure winning a tie. They do not order
events against local lookups. A delayed first delivery can therefore
conflict with a later return. Periodic checks also cover missed
notifications and work lost on restart. An operator can review the
[return and correction options](member-lifecycle.md#departure-and-return).

### What a request checks

| Operation | Current directory behavior |
| --- | --- |
| Fresh external sign-in or [account linking](account-linking.md#verification-and-lifetime) | Both providers require positive evidence for the selected identity. A previously confirmed binding alone cannot complete this operation. |
| [OIDC code redemption and refresh](oidc.md#token-validation-and-eligibility), [SAML assertion issuance](saml.md#shared-authentication-and-eligibility) | The [shared issuance path](../internal/oidcprovider/directory.go) skips the DingTalk lookup for Feishu authentication. For other Member grants, [DingTalk observation](../internal/identity/dingtalk_directory.go) can query the active source when DingTalk authenticated the Member or the DingTalk binding is authoritative. The transaction rechecks the observation. These paths do not make a fresh Feishu membership call. |
| SSO selection, UserInfo, introspection and management eligibility | Evaluate stored eligibility at the point of use. A later issuance step can still perform its own check. |
| Offline JWT verification or an existing downstream session | The consuming application's checks and session policy determine when it observes a change. |

The request may fail while stored employment remains unchanged. For
example, during a DingTalk directory outage, a current authoritative
confirmation can still support issuance under the [issuance rules](dingtalk.md#current-directory-verification-at-token-issuance).
A secondary DingTalk method cannot use that exception to establish its
own membership. A definitive departure has different consequences.

### Proof deadlines

Both [DingTalk](../internal/identity/dingtalk_login.go) and
[Feishu](../internal/identity/feishu.go) check a five-minute limit on the
authentication proof at admission. Feishu also requires
[membership evidence](feishu.md#scheduling-and-recovery) less than one
minute old. A DingTalk observation used for issuance has its own one-minute
limit. [Login and callback deadlines](login-timeouts.md) apply independently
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
| OIDC code redemption, refresh or SAML issuance | DingTalk authorization or employment remains unchanged | [OIDC](../internal/oidcprovider/directory_integration_test.go) and [SAML](../internal/oidcprovider/saml_eligibility_integration_test.go) issuance can proceed. See [#905](https://github.com/zhizhun-tech/memberid/issues/905). |
| Feishu sign-in with an existing binding | Another lookup confirms the same active employment | The [sign-in](../internal/oidcprovider/feishu_membership_integration_test.go) survives a check during lookup or before admission. See [#906](https://github.com/zhizhun-tech/memberid/issues/906). |

A real interruption still matters. Revoking and restoring DingTalk
authorization cannot revive an earlier login attempt. A Feishu departure
followed by rehire invalidates the earlier proof. Rechecks do not extend
proof deadlines or permit another use of a callback.

For diagnosis, compare the [callback stage and reason](authentication-events.md#troubleshooting-dingtalk-and-feishu-callbacks)
with [DingTalk](dingtalk.md#periodic-reconciliation) or
[Feishu](feishu.md#scheduling-and-recovery) worker results. Workers report
incomplete checks. A nearby synchronization time alone cannot establish
why a request failed.

## Implementation and verification plan

**Accepted, pending implementation.** Reuse the Identity service and
PostgreSQL. Verify periodic recovery with the current transports first.

1. [Reconciliation and recovery, #516](https://github.com/zhizhun-tech/memberid/issues/516).
   Elect one background owner per provider, target known changes, combine
   duplicate requests and recover unknown gaps in bounded batches. Keep
   periodic coverage and preserve the current cadence for small installations.
2. [DingTalk delivery, #513](https://github.com/zhizhun-tech/memberid/issues/513).
   Provide one installation-wide choice of persistent connections or
   HTTPS webhooks. Keep Stream as the upgrade default. Persist follow-up
   checks for additions and changes before acknowledging delivery.
3. [Feishu delivery, #515](https://github.com/zhizhun-tech/memberid/issues/515).
   Keep existing sources on polling until explicitly enabled for events.
   Use WebSocket or HTTPS according to the same installation setting.
   Investigate ambiguous departures and request a fresh check.

For both providers, verify immediate enforcement in each event mode and
repeat the [missed-event test](#measuring-the-one-hour-target) with delivery
withheld. Keep event receipt-to-commit time, acknowledgement time and
polling delay separate.

### Operations and capacity

Under #516, use existing logs and monitoring to show operators when
synchronization falls behind. For each provider, report the last successful
reconciliation, backlog, failure reasons and receiver health where enabled.
Count eligible bindings whose last successful check was over one hour ago
and those never successfully checked separately. Show the shortest time
remaining before an authoritative confirmation reaches 72 hours, and flag
expired confirmations separately. Distinguish attempts from successful checks. Keep
Member details, credentials and raw payloads out of diagnostics.

Benchmark **100, 1,000 and 10,000 active bindings** per provider with
isolated synthetic data. Use 100 for comparison, 1,000 for the initial
acceptance test and 10,000 to explore capacity. Record tenant distribution,
provider latency and quotas, request counts, pass duration, detection
delay, backlog, evidence age, throttling, recovery time and interactive
sign-in latency. Include bursts, a stalled tenant and owner failover.
Use measurements to guide tuning. Report simulated results separately
from live provider checks. No production capacity guarantee follows
from these test sizes.

## Open questions

**Proposed for discussion.** How should a delayed DingTalk leave event
be distinguished from a second departure after a verified return?
Identify the evidence needed to order these changes and when an
administrator must investigate.
