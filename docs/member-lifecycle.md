# Member authority and employment

Each Member in an organization has one lifecycle authority. The MemberID management service records either `local` (MemberID) or one active external binding of that Member. The binding identifies a particular connection and upstream identity. Different Members can use different authorities. There is no ranking, matching by contact attributes, or automatic fallback.

Manual and local API creation start under local management. A new Member created by verified external login or explicit directory provisioning starts under that connection. Reuse and linking leave both the authority and creation record intact. An administrator must move authority before revoking that binding. System organization admission still requires its existing approval and verification. Neither a lifecycle change nor a rehire creates an administrator role.

**Accepted, pending implementation.** The same authority will serve as the
Member's [primary source for mapped profile fields](directory-synchronization.md#primary-source-and-profile-fields).
Changing it can therefore affect both employment and profile data.

## Outcomes

| Observation | Authority for this Member | Any other connection |
| --- | --- | --- |
| Verified employee | Refresh the binding's confirmation. A previous departure needs the return policy below. | Refresh this method only. |
| Explicit departure | Block all methods, retain assignments, retire access. | Deny that method and retire access based on it. |
| Administrator disables connection | Suspend all methods immediately, retaining assignments. Require a new positive observation after re-enabling. | Disable only this method. |
| Administrator deletes connection | Revoke bindings, retire access, change authority to local and set the manual block. An administrator must explicitly unblock. | Revoke bindings and access derived from this connection. |
| Missing visibility, timeout or ambiguous evidence | Keep existing evidence. Apply the 72-hour limit. | Preserve evidence. The method must still authenticate successfully. |
| Upstream application authorization revoked | Deny that method. Other methods require current employment evidence. | Deny that method alone. |
| Manual block | Deny all methods. Retain assignments. | No external verification can clear a manual block. |

Recreating a connection, application or group with the same name confers no rights. A locally managed Member never relies on external employment for other methods. Every method still requires its own valid binding, working provider and applicable application policy.

## Time and detection

See [directory synchronization](directory-synchronization.md#departure-detection) for the shared detection target, its measurement and the difference between a missed event and an unavailable directory.

External authority requires a successful employment check for the same binding **less than 72 hours ago**. At exactly 72 hours, or without a prior confirmation, deny access until another positive verification. A failure, process restart, login through another method or token renewal alone never advances the timestamp. Only a successful employment check can advance it. [Issuance](directory-synchronization.md#directory-checks-at-issuance) reads the stored evidence without querying the directory. The limit applies to new sign-in, SSO selection, code redemption, refresh, online token and management checks, and new SAML assertions. Expiry alone preserves assignments and requires no rehire. Confirmed departures and administrative disablement take effect at commit regardless of age.

Detection delay is the time from an upstream change to its observation and commit in MemberID. It depends on provider visibility, stream delivery, worker throughput, failures and retries. See the [DingTalk worker](dingtalk.md#periodic-reconciliation) and [Feishu batches](feishu.md#scheduling-and-recovery). The age limit bounds reliance on the last positive result. It does not guarantee notification delivery. Inspect the binding's `confirmedAt` and the employment events in management history.

For a live acceptance run use authorized, disposable employees only. For each provider, bind both identities, select the authority and issue a refresh grant while both report active. Record the provider change time, first committed departure time and first rejected refresh and online check in UTC. Use the latest rotated refresh credential on every attempt. Repeat with the departing source as secondary and verify that a grant from the active source survives. Record the provider and delivery mode, delays and observed outcomes separately from simulated timings. Keep credentials, employee identifiers and raw responses out of reports.

Offline verifiers can accept previously issued JWTs until expiry. MemberID cannot recall an issued SAML assertion or end an independent downstream session. Applications own their business permissions, sessions and any further revocation checks.

The [departure timeline](directory-synchronization.md#access-after-departure) shows how to count the time until detection and the remaining life of an issued token separately. The 72-hour evidence limit does not set a deadline for downstream sessions.

## Departure and return

Use the [default matching rules](directory-synchronization.md#default-member-matching-on-return)
to determine which Member a verified return concerns. Matching alone cannot
lift a departure block. Reusing the same Member can preserve a downstream account.

Administrators should [review access on return](directory-synchronization.md#employment-changes-and-access).
They cannot assume that previous assignments will survive or disappear.

**Accepted, pending implementation.** [Choosing a Member on return](directory-synchronization.md#choosing-a-member-on-return)
will let an organization administrator manage a departed Member's DingTalk
or Feishu bindings and change the lifecycle authority before reactivation.
Today the [management service](../internal/identity/lifecycle_management.go)
rejects an authority change while the Member is departed.

### Simplifying departure and return

**Implemented.** One verified return handles both a new period of employment
and a mistaken departure. A confirmed authoritative departure blocks the
Member and retires dependent sessions, grants and pending issuance in the
same transaction. A shared phone session can still serve another Member.
The returning Member must authenticate again. Permanent IDs, subjects
and audit history remain intact.

Each connection has two independent switches, both initially off.
`autoCreateMembers` admits new identities on verified sign-in where permitted.
`autoReactivateMembers` allows a verified return at sign-in or reconciliation
to lift the departure restriction. Otherwise an administrator must approve
the return. Neither switch lifts a manual block or restores revoked access.

The current implementation retains group memberships, direct application
admission, API scope selections and administrator assignments.

A departed administrator cannot exercise the role and does not count as an
available administrator. Other authorized administrators can remove
assignments, including that role, while the Member is away. On verified
reactivation, current assignments and policies apply. With automatic
reactivation enabled, a returning Member could therefore regain
management access without a new appointment.

Keeping assignments is the simplest choice for the current data model.
Future designs can handle assignments differently under the same rehire policy.

## Administration

In the Admin Portal, **在职状态以谁为准** is the Chinese label for the
Member's lifecycle authority. Open **在职管理** and check the current
authority separately from **创建来源** (how the Member was created).
Choose **MemberID 管理员** for local management or select a verified
connection by its display name. Preview the impact and confirm.

**Current limitation.** The management service rejects a change to the
acting administrator's own lifecycle authority. Another administrator
must make the change today.

**Accepted under [INV-004](invariants.md#inv-004).**
[#929](https://github.com/zhizhun-tech/memberid/issues/929) tracks removing
this restriction in the management service and Admin Portal. The usual
scope, recent authentication, preview and confirmation checks still apply.
If an administrator switches to local management before leaving DingTalk
or Feishu, a later departure from that connection affects only that method
and access that depends on it. The Member retains the administrator
assignment and can still use other eligible methods. See [Outcomes](#outcomes).

For a departed Member review current assignments before choosing **重新入职**.
[Periodic checks stop for a departed binding](directory-synchronization.md#detecting-a-return).
An administrator can preview the return while the external source still shows
departure. Confirmation requires a fresh positive check of the same employee
on that authority. A failure leaves the restriction intact. Local authority
needs no provider check. Disable automatic reactivation when review must come
first. See [administrator recovery](administration.md#availability-and-audit)
if no eligible administrator remains.

For the [management API](management-api.md), use `GET /api/v1/organizations/{organizationId}/members/{memberId}/lifecycle`. Send a proposed change to `POST` at that path plus `/preview`. Repeat the same body with the returned `confirmation` at `PUT` on the original path. Only a recently authenticated Member acting as a platform administrator or the applicable organization administrator can preview and commit. The confirmation is bound to actor, target, current evidence and admission preview. It grants no permission. The `admissionAfter` list shows which enabled OIDC and SAML applications the resulting roster allows, including open applications. Each entry identifies the protocol. SAML service providers keep their pairwise NameIDs and require a new request after return. Authentication policy, manual blocks and other eligibility checks remain independent. A stale review returns a conflict or fails current eligibility checks.

| Action | Request fields in addition to `action` |
| --- | --- |
| `assign` | `authority` is `local` or a current `sources[].bindingId` belonging to this Member. |
| `rehire` | None. A local restriction retained during upgrade requires explicit review. |
## Upgrading

See the [pending schema 62 upgrade](database-upgrades.md#retiring-departure-snapshots)
before upgrading clients or handling unresolved corrections.

The frozen schema 54 migration keeps known local creation local. It uses a reliable external creation record when that verified binding still exists. Without contrary evidence, exactly one verified external binding becomes the authority. Ambiguous, conflicting, revoked and unverified cases fall back to local management. Unknown provenance stays unknown. The migration preserves existing creation settings, initializes automatic reactivation to off, and preserves manual and historical departure restrictions without replaying cleanup or creating recovery rights. It requires no mapping file or separate confirmation. Review locally managed Members after upgrade because a future external departure affects only that login method.
