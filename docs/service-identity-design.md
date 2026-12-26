# Service identities and delegated API access

**Design for 0.14.0** · [Tracking issue #561](https://github.com/zhizhun-tech/memberid/issues/561)

An organization can run a job itself, use a hosted application, or entrust
its digital worker to a host. For each API call, the organization and the API
need to know who authenticated, whose authority applies and who can withdraw it.

The [identity model](identity-model.md) and [OIDC profile](oidc.md) describe
the current behavior. The [library example and acceptance results](service-identity-acceptance.md)
exercise the four decisions below against an isolated issuer. The
[Service Account lifecycle](management-api.md#service-accounts), direct client
registration, [permission modes](management-api.md#permission-modes),
[hosting trust](management-api.md#service-access-and-hosting-trust),
[signed client authentication](oidc.md#signed-client-authentication),
[application-only grants](management-api.md#application-only-api-grants)
and [installation enrollment](management-api.md#installation-enrollment)
are implemented on the development branch. The
[token verification contract](oidc.md#service-token-verification-contract)
includes signed examples. [Autonomous access](oidc.md#autonomous-service-access)
and [delegation by individual workers](oidc.md#constrained-service-delegation)
use the same service selectors with separate authorization decisions.

## 1. Identify the subject

Use the same names in management, audit history, the CLI and the Admin Portal.
The tree shows ownership and kinds of Principal. An Application Identity also
references one Application, which another organization may own.

```text
Organization
├── Principal
│   ├── Member
│   │   └── Authentication Factor (by binding)
│   └── Service Principal
│       ├── Application Identity
│       └── Service Account
│           └── Credential (optional)
├── Application
│   └── Credential
└── API Resource
    └── Permission
```

**Principal** identifies a subject in one organization. **Service Principal**
groups the two kinds of non-human subject. Each concrete subject has one
stable ID. Neither category needs another ID. The same person in two
organizations still has two independent Members.

| Object | Who controls it | When to create one |
| --- | --- | --- |
| Application | The organization that registers the software and manages its credentials | One per independently controlled registration. For OIDC its ID is the OAuth `client_id`. Two deployments of the same product can have separate Applications. |
| Application Identity | The consuming organization controls local use. The Application owner controls authentication. | At most one per **(organization, Application)**, including the owner's own use. Reuse it across permissions, sign-in policy changes, credential rotations and reinstated assignments. |
| Service Account | The organization that owns the workload | One per independently managed job, installation or digital worker. It can keep its subject when its software or hosting Application changes. |

Registration creates an Application. Enrollment records an organization's use
of it. Show that relationship on the Application Identity, with separate
controls for sign-in, directory access, management and API access. Additional
replicas can share that identity. Use separate Service Accounts when each
workload needs independent control. Software metadata conveys no authority.

An Application's accepted credentials authenticate that registration across
all its Application Identities. Consumers can disable their own use without
managing the publisher's keys. A Service Account starts without credentials,
trust or permissions. It can authenticate directly with its own Credential.
Provision its dedicated non-interactive OAuth client identifier as part of
that setup. The administrator need not register an Application or create a
Member. Private keys stay with the workload.

Keep the credential owner explicit. An Application Identity has no separate
key set. A Service Account can operate entirely through a trusted host,
entirely through direct authentication, or through both. Suspension stops use
while preserving the subject. Retirement is permanent. A replacement with
the same name starts empty with a fresh ID.

For example, a library installs the same scanner in two rooms. An administrator
authorizes each installation once. Each scanner generates its own key and
proves possession. By default each receives a distinct Service Account, client
ID and registered public key. Retiring one leaves the other working. This
installation enrollment grants no API access and requires no publisher secret.

### Who appears in history

The following examples use a single catalog Application registered by a
publisher. The two libraries approve local access independently. The operator
of each installation controls its own key.

| Action | Controller and client | Authentication | Permission source | Subject and actor recorded |
| --- | --- | --- | --- | --- |
| Index the East and West catalogs | Publisher, same catalog client | Catalog Application key | Each library's local Application Identity grant | East and West record different Application Identities with the same client. |
| Count East inventory overnight | East, job client | Job's own key | Inventory account grant | Inventory Service Account and job client, even after the configuring Member leaves. |
| Scan in East rooms 1 and 2 | East, one client per room | Each scanner's own key | Each scanner account's grant | Two Service Accounts, each with its own client. Retiring room 1 leaves room 2 unchanged. |
| Read a list in the catalog | East controls the Member, publisher controls the catalog client | Member signs in with a bound factor. The client authenticates separately. | Member authorization and current list access | Member subject and catalog client. A later delegated call also identifies the assistant and source API. |

## 2. Authorize a host to use an account

A **Trust Binding** lets one Application Identity act as one Service Account
in the **same consuming organization**. An authorized human administrator
of that organization approves each pair after reviewing the controller and
the account's effective access. Neither the publisher nor the workload can
approve itself. The account stays under local control.

| Requested use | Authentication | Subject for autonomous access | Required trust |
| --- | --- | --- | --- |
| Hosted catalog in two libraries | One Application's credential | Each library's own Application Identity | The Application is enabled for that use in the selected library. |
| Nightly inventory job | The account's own credential | Inventory Service Account | Direct authentication belongs to that account. |
| Hosted library assistant | The host Application's credential | The library's assistant Service Account | A current binding from the local Application Identity to that account. |

One host can serve several accounts and one account can trust several hosts.
Resolve exactly one subject for the requested use from authenticated, current
state. An explicit selection can identify an approved relationship. A supplied
subject ID, software name or key ID proves nothing. Reject an ambiguous,
withdrawn or foreign selection. Never retry under a different identity.

Trust follows the Application Identity across ordinary credential rotation.
A newly accepted key for that Application can use existing bindings in each
organization that trusts it. Rotation cannot establish new trust or expand
permissions. A different Application from the same publisher needs its own
approval. Treat key administration and changes of controller as sensitive
operations and show their impact. A retired key can no longer authenticate.

Withdrawing a binding closes that host's path. Direct access and other hosts
remain subject to their own checks. Re-establishing trust requires a fresh
review and revision. Old tokens and withdrawn grants stay invalid.

## 3. Grant API permissions to the subject

The API owner defines each Permission as Member-delegated, application-only,
or both. Existing permissions retain Member-delegated access by default.
Approval in one mode never authorizes the other.

For autonomous access, grant application-only permissions to an Application
Identity or Service Account. Retain the [three approval decisions](management-api.md#api-access-decisions).
The API owner offers permissions, the client controller selects the ones it
needs, and the consuming organization approves the recipient and access.
For a direct account, its organization controls the client. A single
organization can hold several of these responsibilities.

For each request, check the following together.

1. Authenticate the client, resolve one active subject and validate the
   selected binding when a host acts for an account.
2. Require one registered API audience. Check the current application-only
   permissions, all applicable approvals for this client and organization,
   and the subject's current grant.
3. Require every requested qualified scope to pass. Reject an empty request
   or the entire request if any scope fails.

A Trust Binding has no permission list. A trusted host can use the account's
full current grant within that client's approved API access. The host's own
Application Identity grants never supplement the account.

For example, an account can read the catalog. It trusts two hosts. The first
has approval for `read`, the second for both `read` and `publish`. When the
library adds `publish` to the account, only the second host gains the ability
to publish through it. Show this effect during grant review.

Withdrawing a grant affects every path that relies on it. Withdrawing trust
leaves the account's grant intact. Member consent, groups, management roles,
directory access and enrollment grant no application-only permissions.
Each API still enforces its own business roles and record-level access.

## 4. Choose whose authority applies to each operation

The same assistant can index a public catalog on its own schedule and later
prepare a private reading list for a Member. Select the mode for the task
before requesting access. A failed delegation must stop the delegated work.

| Operation | Token subject (`sub`) | What the receiving API must verify |
| --- | --- | --- |
| Member opens a reading list directly | Member | The initiating client, Member authorization and permitted operation. |
| Assistant indexes the catalog autonomously | Assistant Service Account | The authenticated client, that account's application-only access and the exact audience. Use [Client Credentials](https://www.rfc-editor.org/rfc/rfc6749.html#section-4.4). |
| Assistant prepares the Member's list | Member | The exact acting Service Principal, initiating client, authenticated exchange client, source API and approved delegation. Enforce the Member's current access and the permitted mapping. |

An Application Identity can also act for itself or for a Member. Hosting
trust answers who can operate the account. The Member separately authorizes
the actor and delegation path. Neither step substitutes for the other.
Autonomous grants cannot enlarge a Member's authority. Two assistants hosted
by the same Application for the same Member must be distinguishable to the
API and in audit history.

### When the Member is away

1. At authorization, identify the actor, source permission, destination and
   allowed mapping. Obtain explicit Member consent. For later renewal, the
   original client also requests [`offline_access`](https://openid.net/specs/openid-connect-core-1_0.html#OfflineAccess)
   and obtains separate offline consent for the registered API.
2. At execution, the original client uses a valid source API access token or
   obtains a fresh one through [standard refresh](oidc.md#standard-refresh).
   Only that client holds and rotates the Refresh Token. The Member can be
   away and the browser closed. Renewal preserves the original authentication
   time. An operation requiring a fresh sign-in must wait for the Member.
3. The source service authenticates and exchanges the **source access token**
   for one short-lived target access token. Recheck the actor, any hosting
   trust, Member eligibility, approvals, scope and deadlines. Keep the
   [one-hop limit](oidc.md#constrained-service-delegation) and five-minute
   maximum, capped by the source token, grant and absolute session deadlines.
   Exchange issues no ID Token or Refresh Token. Reject Refresh Tokens and
   exchanged tokens as inputs.
4. Stop if authorization expires, the required permission is lost, the actor
   changes, trust is withdrawn or the issuer ends that sign-in. Recover the
   missing approval or obtain fresh authorization as applicable. Never switch
   to autonomous access. Scheduling and task execution belong to the caller.

Browser expiry alone can leave offline renewal valid. Explicit issuer logout
ends the grants for that sign-in. Separately, an API checking a JWT locally
can continue accepting it until expiry. Use current-state introspection when
withdrawal must take effect immediately.

## Compatibility and delivery

### Existing Applications

Match records by organization and Application ID. Keep each existing
authorization decision and its revision independent of the subject ID.

| Existing state for the pair | Result |
| --- | --- |
| Enrollment only | Represent local use with a stable Application Identity. Preserve sign-in policy, including any block. Add no management or API grant. |
| Management identity only | Reuse the subject and assignments. Do not create a sign-in enrollment or list a new SCIM consumer. |
| Both | Reuse the existing subject and show the existing enrollment on it. A new sign-in activation never changes the subject. |
| Owner use | Schema 61 records the owning organization's local enrollment. Keep its Application Identity or allocate an unassigned one. Preserve the sign-in policy and activation, including a historical null activation. Show one owner in the [SCIM enrollment view](scim.md). |
| Protected system registration | Preserve its existing availability without creating an organization enrollment. |
| Available for enrollment only | Show availability. Infer no local assignment, grant or trust from publication. |

### Transition map

| Current surface | Implementation rule |
| --- | --- |
| [Typed keys](../internal/identity/resource_key.go) and [runtime caller](../internal/identity/principal.go) | Keep separate keys for Member, OIDC Application and Application Identity. Reserve distinct Service Account IDs. Resolve kind from stored relationships. Keep operator, signed-in account, directory and management caller construction on the server. |
| [Core tables](../internal/identity/schema.sql) | Keep `oidc_clients.client_id` and the unique `management_application_identities` pair. Reuse its ID even for a suspended assignment. Allocate a permanent subject once for a previously unrepresented pair when local identity is needed. Never copy `oidc_application_enablements.activation_id` into a subject. |
| [Application assignments](management-api.md#unattended-application-access) and [enrollment](../internal/identity/oidc_uses.go) | Keep organization and client in existing request paths. Preserve the difference between an unassigned identity, blocked sign-in and withdrawal. Reject ambiguous edits. |
| [CLI](management-cli.md) and [Admin Portal](../portal/src/applications/authority.tsx) | Keep registration and enrollment as actions. Reuse the localized Application Identity label. Show Service Accounts separately. Keep existing clients usable when new fields are absent. |
| [Management events](../internal/identity/management_events.go) and [authentication events](authentication-events.md) | Read old actor kinds with their original typed IDs. Never reconstruct history from the current host, display name or key. |

Member groups keep their existing Member-only selection semantics. A login
factor identifies a means of authentication, a verifier credential authorizes
introspection, and a delegation client authenticates an exchange. None of
these becomes a Service Account during migration.

No public route or identifier change is required by this design. If a later
change needs a breaking cutover, publish its old and new contracts, client
upgrade order and outage procedure before enabling it. Follow the
[forward upgrade and recovery procedure](database-upgrades.md) for each
persistence change. Compare the table above on a populated copy before and
after upgrade. Restore the matching backup, executable, configuration and keys
together for recovery. Never reverse a migration in place.

On reactivation, preserve the subject. Recheck the conditions of each grant.
Keep unrelated approvals and live sessions intact. Do not revive revoked
tokens, removed assignments or withdrawn consent. A key change alone leaves
existing authorization unchanged.

### Protocol and management contracts

| 0.13.0 contract | Required transition |
| --- | --- |
| [Subject and relationship IDs](identity-model.md#identifiers) | Preserve OIDC `(iss, sub)`, client IDs, SAML NameIDs, existing assignments, approvals, grant history and audit references. Keep the server-created runtime caller context distinct from the persistent Principal. |
| [Constrained delegation](oidc.md#checking-a-delegated-call) | Today `act.sub` identifies the source API, `client_id` the exchange client and `original_client_id` the initiating Application. Preserve those meanings. Add a verifiable Service Principal actor for the new path and bind it to consent through renewal and exchange. |
| [API verification](oidc.md#resource-server-checks) | Specify the signed and introspected identity and access mode together. Require verifier opt-in before new issuance. Reject unknown or contradictory combinations and protect Member-only consumers. |

Record the subject, acting service, authenticated client, organization, API
and applicable decision revisions for issuance. Keep the initiating client
and source API for delegation. Administrative history identifies the human
who approved a change separately from the affected subject. Exclude tokens,
secrets and private keys from history.

The management service owns policy and audit decisions. Expose equivalent
operations through its documented API, the internal SDK, the CLI and the
Admin Portal through its BFF. Preserve administration without a portal.

### Implementation scope

Arrows run from a prerequisite to the work it unlocks. The implementation order
is #546, #548, #547 and then #549 through #557 in numerical order. Direct client
registration needs an existing account to own it. The dashed edges lead to
independently scheduled extensions. The parent #561 tracks both groups.

```mermaid
flowchart TD
    A["#546 Principal model and transition"] --> C["#548 Service Accounts"]
    C --> B["#547 Application registrations"]
    A --> D["#549 Permission modes"]
    B --> E["#550 Hosting trust"]
    D --> F["#551 Token contract"]
    B --> G["#552 Private key JWT"]
    D --> H["#553 API grants"]
    E --> H
    E --> I["#554 Enrollment"]
    G --> I
    F --> J["#555 Issuance, delegation and revocation"]
    H --> J
    H --> K["#556 Management and Admin Portal"]
    I --> K
    J --> L["#557 Core acceptance"]
    K --> L
    J -.-> M["#558 Mutual TLS"]
    J -.-> N["#559 Federation"]
    M -.-> O["#560 SPIFFE checks"]
    N -.-> O
    H -.-> P["#562 Batch review of enrolled installations"]
    I -.-> P
```

The [implementation plan](https://github.com/zhizhun-tech/memberid/issues/561)
tracks the model, registrations, accounts, permission modes and trust in
#546–#550. [#551](https://github.com/zhizhun-tech/memberid/issues/551) defines
the wire contract. A host selects an exact `memberid_binding` and the signed
`service` claim identifies the actor and binding. Keys, grants, installation enrollment, issuance and administration
follow in #552–#556.

[#557](https://github.com/zhizhun-tech/memberid/issues/557) gates core
acceptance, including populated upgrade and recovery, independent key rotation
and revocation, and both modes for one assistant. [Batch review](management-api.md#batch-approval-for-enrolled-installations)
in #562 covers only named installations that have already enrolled. Each
approval remains independent. Future installations need fresh review.
Mutual TLS, workload federation and SPIFFE remain separate extensions.
