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
| Explicit departure | Block all methods, record and remove assignments, retire access. | Deny that method and retire access based on it. |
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
lift a departure block. Reusing the same Member can preserve a downstream
account even after MemberID has removed its own assignments.

Administrators should [review access on return](directory-synchronization.md#employment-changes-and-access).
They cannot assume that previous assignments will survive or disappear.

**Accepted, pending implementation.** [Choosing a Member on return](directory-synchronization.md#choosing-a-member-on-return)
will let an organization administrator manage a departed Member's DingTalk
or Feishu bindings and change the lifecycle authority before reactivation.
Today the [management service](../internal/identity/lifecycle_management.go#L118-L130)
rejects an authority change while the Member is departed.

### Current behavior

If a departure and return both happen between checks and MemberID observes
only continued employment, existing assignments can remain in place.

On a confirmed authoritative departure, one transaction snapshots and removes all group memberships, direct application selections and management assignments, including the last administrator. It revokes affected grants, retires sessions and prevents pending issuance. Shared phone authentication may still serve an unrelated Member. The departed Member cannot reuse that old authentication on return. Permanent Member IDs, subjects and audit history remain. Duplicate notifications cannot replace an outstanding snapshot. Follow [administrator recovery](administration.md#availability-and-audit) if needed.

Confirmed departure also removes direct [API scope selections](authorization-boundaries.md#member-eligibility-for-registered-api-scopes) and all paths through the former groups. Empty restricted selections stay closed. A temporary suspension preserves these assignments. Ordinary rehire does not restore them. A new assignment never reactivates a retired code or grant.

Each connection has two independent switches, both initially off. `autoCreateMembers` admits new verified identities at first sign-in where permitted. `autoReactivateMembers` allows a new verified return through the authoritative binding at login or reconciliation to clear its departure block. With the second switch off an administrator must approve the return. A positive notification alone is insufficient. No switch replaces a blocked Member, clears a manual block or restores a revoked binding.

- **Ordinary rehire** closes the snapshot. Current policies apply, including applications open to all eligible Members. No previous discretionary assignment or credential returns.
- **Mistaken departure** requires explicit selection by an administrator after verification. Preview the surviving groups, their current applications, direct selections and skipped counts. A deleted group, removed application or withdrawn enrollment loses its restore entry. Current policy and enrollment must still match. A changed review requires a fresh preview. Committing closes the snapshot, including unselected entries. Management roles always need a new appointment.
- A manual pause, temporary outage or disabled connection never initiates departure cleanup.

### Simplifying departure and return

**Accepted, pending implementation.** Keep existing assignments, including
administrator roles, when the authoritative source reports a departure.
This lets one return workflow handle both genuine and mistaken departures
without taking a snapshot or asking administrators to restore selections.

The departure still blocks the Member and retires dependent access. A
departed administrator cannot exercise the role and does not count as an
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

For a departed Member choose ordinary return or correction. [Periodic checks stop for a departed binding](directory-synchronization.md#detecting-a-return). With an external authority, an administrator can preview either action while the binding still shows departure. Confirmation requires a fresh positive check of the same employee on that authority. A failure leaves the departure and recovery choices intact. Local authority needs no provider check. Keep automatic reactivation off when an administrator must be able to review a potential error before return. Provider changes and lifecycle decisions appear in management history.

For the [management API](management-api.md), use `GET /api/v1/organizations/{organizationId}/members/{memberId}/lifecycle`. Send a proposed change to `POST` at that path plus `/preview`. Repeat the same body with the returned `confirmation` at `PUT` on the original path. Only a recently authenticated Member acting as a platform administrator or the applicable organization administrator can preview and commit. The confirmation is bound to actor, target, current evidence and selections. It grants no permission. The `admissionAfter` list shows which enabled OIDC and SAML applications the resulting roster allows, including open applications. Each entry identifies the protocol. Correction can restore surviving direct selections in either protocol. A SAML service provider keeps its pairwise NameID and requires a new request after correction. Authentication policy, manual blocks and other eligibility checks remain independent. A stale review returns a conflict or fails current eligibility checks.

| Action | Request fields in addition to `action` |
| --- | --- |
| `assign` | `authority` is `local` or a current `sources[].bindingId` belonging to this Member. |
| `rehire` | None. A local restriction retained during upgrade requires explicit review. |
| `correct` | Both `groupIds` and `clientIds` arrays, even when empty. Optionally add `apiScopeReviews` for direct API choices. Only entries from the current departure are allowed. |

### Correcting direct API scope selections

Choose **纠正误判，仅恢复勾选项**. Under **直接授予的 API 申请资格**, review
the client, API, recipient URI and local permission. Select each direct
assignment to restore. The list starts unchecked. Review group selections
and application admission separately. A restored group can independently
qualify the Member under current policy. An API selection cannot override
application admission, a manual block or consent.

For signed-in administrators, the lifecycle response lists surviving choices
in `apiScopes` and reports unavailable entries in `skippedApiScopes` when
nonzero. Pass only the chosen `apiScopes[].review` values in `apiScopeReviews`
on preview and confirmation. Omission restores none. After a conflict reload
the Member and review again. The server checks authority, the departure,
continuous enrollment, all three [approvals](management-api.md#api-access-decisions)
and current policies again at commit. Editing a restricted list requires a
fresh preview. Switching to all Members, withdrawing a scope or ending
enrollment cancels the affected choice. Recreating the same permission
cannot recover it.

Both ordinary rehire and correction close the snapshot. History records the
removed permissions, the restored choices and counts of skipped and unselected
items. Selected Members need fresh authorization. No prior code, grant,
token or administrator role is restored.

## Upgrading

The frozen schema 54 migration keeps known local creation local. It uses a reliable external creation record when that verified binding still exists. Without contrary evidence, exactly one verified external binding becomes the authority. Ambiguous, conflicting, revoked and unverified cases fall back to local management. Unknown provenance stays unknown. The migration preserves existing creation settings, initializes automatic reactivation to off, and preserves manual and historical departure restrictions without replaying cleanup or creating recovery rights. It requires no mapping file or separate confirmation. Review locally managed Members after upgrade because a future external departure affects only that login method.
