# Tokens and management authorization

This document records the agreed division between tokens and server-side
authorization, the timing of management authorization checks, and the effect of
revocation on operations already in progress. It complements the [MemberID management
roles](roles.md) and [management scopes and actions](management-permissions.md).
The [operation catalog](management-operation-catalog.md) maps existing entry
points to targets, required actions, role coverage, and authorization checkpoints.
The [rollout status](management-operation-catalog.md#current-enforcement) records
shared checks and separate installation/workflow contracts. The [OIDC profile](oidc.md), [Admin Portal](admin-portal.md), and
[management API](management-api.md) describe the current interfaces.

## Token and service responsibilities

JWT is a token format, not a choice between authentication and authorization.
An ID Token proves an authentication event to its intended client. An access
token authorizes access within its intended resource audience and OAuth grant;
the resource service validates it and makes the applicable authorization
decision. Access tokens can carry authorization claims: [RFC 9068](https://www.rfc-editor.org/rfc/rfc9068.html#section-2.2.3)
defines scope and optional role, group, and entitlement claims. This reference
does not claim that MemberID implements that entire JWT profile.

MemberID uses the following division:

| Concern | Authority and responsibility |
| --- | --- |
| Login identity | The OIDC provider issues an ID Token for the client. The client validates it using the [OIDC ID Token rules](https://openid.net/specs/openid-connect-core-1_0.html#IDTokenValidation). An ID Token is not an API bearer credential. |
| API credential | An API that accepts OAuth access tokens validates the intended issuer, audience, token type, signature, lifetime, and applicable OAuth authorization claims. Successful token validation alone does not grant every operation. |
| MemberID management permissions | The MemberID management service checks management role assignments, scope/action rules, and identity eligibility on the server. It authorizes each management operation using that state. |
| Consuming application permissions | The application or its chosen authorization service owns business roles, resource permissions, and decisions. A MemberID administrator does not automatically become an application administrator. |

For ordinary OIDC clients, `(iss, sub)` identifies the concrete independent
Member. A role or a set of claims describes attributes or authority of that
principal; it does not replace the principal's identity. `aud` identifies the
intended recipient, while authentication and lifetime claims describe the
token's authentication context and validity. The separately registered
[factor-subject mode](oidc.md#login-and-independent-subjects) remains an explicit
exception for authentication evidence before membership exists.

Access tokens may contain the identity and OAuth authorization information
needed by their documented audience. The OAuth/OIDC `scope` claim is distinct
from a management resource selector such as `scope.pattern`. Registered clients
receive no management roles, assignments, or expanded management permissions
through OIDC tokens, UserInfo, or SAML assertions. A token captures the state
at issuance. Changing a server-side assignment does not rewrite it.

The management authorization check can be an internal service function. This
decision does not require a network request to an external policy engine for
each operation or introduce a general application-authorization API. Consuming
applications retain their own policy even when they use MemberID's documented
eligibility queries for current identity facts. Eligibility and token
introspection do not decide whether an application business action is allowed.

## Member eligibility for registered API scopes

**Policy for 0.12.0 ([#541](https://github.com/zhizhun-tech/memberid/issues/541)).**
Existing [delegated approvals](management-api.md#api-access-decisions)
retain their reach on upgrade. The API requires a selection for every newly
approved permission. The Admin Portal starts new selections at all eligible
Members and presents them for review together. Retained restrictions stay
in force. An empty restricted list admits nobody.

The using organization can narrow each approved `{resourceId}/{localName}`
for one client through [Member selection](management-api.md#member-selection-for-api-scopes).
First require a valid sign-in, application admission, eligibility under
the API's [default or per-client policy](management-api.md#client-eligibility-for-delegated-requests),
and the consuming organization's [consent policy](management-api.md#organization-consent-policy).
An application's static declaration makes permissions visible for advance
review. A [dynamic request](oidc.md#request-a-delegated-permission-at-first-use)
can name any delegated permission the API offers this client. Filter requested
permissions by the selected Member's eligibility and applicable consent.
An API still decides which records the Member can act on. This policy discloses
no group IDs and grants no directory access or management role.

### Authorization and token decisions

**D1 and D2.** Validate the full request before filtering. The following
decisions apply to interactive and silent flows for ordinary Member clients.
They preserve the [registered API request format](oidc.md#registered-api-identifiers).

| Request or condition | Decision |
| --- | --- |
| Unknown, mismatched or unapproved resource | Reject the request with `invalid_target`. |
| Unknown, repeated or unapproved permission on an approved resource | Reject the request with `invalid_scope`. Never drop configuration errors to produce a partial success. |
| Only some approved permissions match the Member | Present only eligible permissions and their recipients for consent. Bind the authorization to the permissions actually allowed. A later addition cannot expand that set. |
| Consent check | Only an explicit consumer waiver can skip ordinary online confirmation. Honor `prompt=consent` and require separate offline consent. If `prompt=none` prevents required consent, return `consent_required`. Denying consent ends the request. |
| Registered APIs requested, but none has an eligible permission | Return `access_denied` at authorization. Do not silently convert the request to identity-only sign-in. Separate sign-in and UserInfo requests keep their own rules. |
| One API has no eligible permission, another does | Keep the eligible API. Never substitute it for the requested audience or issue an empty API token. |
| Code redemption or refresh with a usable grant and no explicit `scope` | Issue only the still-effective permissions for the single selected resource. |
| Explicit subset for a usable resource at redemption or refresh | Issue exactly that subset if every permission remains effective for the selected resource. Reject duplicates, foreign or withdrawn permissions with `invalid_scope`, even if some would succeed. |
| Selected resource has no effective permission but a different resource remains usable | Return `invalid_target` before evaluating a subset. |
| No authorized use remains | Invalidate the affected code or end the grant. Return `invalid_grant` on redemption or refresh. |
| Cannot establish eligibility | Deny the affected operation. A failed lookup is neither a confirmed loss nor permission to issue a smaller token. Preserve unrelated access. |

An invalid resource or subset selection must leave an otherwise valid, unused
code or Refresh Token available for a valid selection within its lifetime.
On success, return the actual access token `scope` for its audience. Clients
must check it before enabling a feature. [RFC 6749 §3.3](https://www.rfc-editor.org/rfc/rfc6749.html#section-3.3)
allows partial grants. [RFC 8707 §2.2](https://www.rfc-editor.org/rfc/rfc8707.html#section-2.2)
and [RFC 9700 §2.3](https://www.rfc-editor.org/rfc/rfc9700.html#section-2.3)
guide audience and privilege restriction. The eligibility rules are MemberID policy.

### Continuity after a Member loses a permission

**D3 and D4.** Record the loss of the last qualifying path for the Member,
organization, client and qualified permission when the change commits. A
remaining direct selection or matching group preserves continuity. Recheck
at code issuance, redemption and refresh against the reviewed set, current
eligibility and any intervening loss. Rejoining before the next check still
requires a new authorization for that permission. It may reuse a valid sign-in
and proceed silently if the normal interaction and consent rules allow.

Keep the original selection across rotation for implicit renewal. An
[explicit API request](oidc.md#request-a-later-approved-api-permission) can use
a later informed offline approval for that same application, organization and
Member. A recorded loss of Member eligibility still applies. Selecting a subset or switching resources narrows only that access
token. Preserve other continuously eligible permissions in the same grant,
independent grants and separately authorized UserInfo access. A loss of
application admission or loss of required delegated approval still
follows the existing rules for the whole affected grant.

Serialize the eligibility change with issuance so a withdrawal that commits
first limits the result. If issuance commits first, [online checks](oidc.md#resource-server-introspection)
after withdrawal must return `{"active":false}` for a token containing the lost
permission, even if it also carries a retained permission. A token containing
only retained permissions stays usable. A delegated call still needs its
approved source permission. An offline verifier may accept an already signed
JWT until expiry. Preserve single-use codes, atomic rotation, replay handling
and the original session and grant deadlines.

### Worked examples and joint acceptance

Two libraries share a portal. Both approve `{catalogId}/read`,
`{purchasesId}/read` and `{purchasesId}/approve`. Both allow all admitted
Members to read. North allows either of two purchasing groups or a directly
selected substitute to approve. South allows only its own finance group.

1. A North Member in both groups requests all three scopes. After consent,
   redeem the code for the catalog and receive only catalog read. Refresh for
   purchases and receive purchase read and approve. Leaving one group changes
   neither permission. The substitute qualifies without joining a group.
2. Remove the Member from the last group, then add them back before the next
   request. A separate code issued before removal and the existing grant can
   still yield either read permission. Explicitly requesting approval fails.
   The former two-scope purchases token fails online. The catalog token and
   an independent read grant remain valid. Only a fresh authorization can
   include approval again.
3. A South Member outside finance requests catalog read and purchase approval.
   Only catalog read reaches consent. Selecting purchases fails. Requesting
   approval alone fails at authorization. North's selections have no effect.

Compare the management preview with real S256 code
flows, signed tokens and introspection for these cases. Also test silent
requests, loss during rotation, replay, group deletion and recreation, stale
edits, approval withdrawal and re-enrollment. Verify existing access across a
populated upgrade, restart and [recovery](database-upgrades.md#recover-an-unusable-deployment).

## When management authorization is checked

Before a protected management operation starts executing, the server must:

1. Establish the authenticated principal through the interface's documented
   credential or session contract. For Member operations, resolve the concrete
   Member and applicable current identity and session eligibility.
2. Resolve the operation's actual target or destination collection and its
   ownership. Caller-provided paths cannot move a resource into another scope.
3. Evaluate the applicable current server-side authority against the scope,
   action, and operation-specific authorization constraints. For example,
   creating a role assignment checks the recipient and intended authority as
   well as access to the assignment collection.

An update can require several actions on the same target. For example, modifying
ordinary organization properties and its status requires both `update` and
`status.update`. Resolve all required pairs from the request before executing
the bounded operation; reject it in full if any required pair is denied.

This decision is the operation's authorization point. UI capability checks,
client-side permission lists, and an earlier request's successful decision do
not reserve permission for later operations. An optional request-entry check
can reject obvious failures early, but cannot substitute for the authorization
decision at the actual operation boundary. The design does not require two
identical checks for every request.

Once a short, bounded operation has been authorized, its internal steps may
finish under that decision. Authorization need not be repeated before each
database statement, and permissions need not remain unchanged until commit. The
decision covers only the work that was authorized; discovering an additional
target or action requires authorization for that additional work before it
executes. Initial permission checks cannot authorize an open-ended sequence of
future operations.

Each new independent request that performs a protected operation needs a new
server-side decision. Do not carry an allow result across requests through a
JWT, UI state, or session permission snapshot. Repeating a request does not
bypass authorization; any supported idempotency or receipt mechanism retains
its own documented behavior. Adding permission caching would require an
explicit freshness and revocation contract rather than silently weakening this
rule.

## Revocation and operations in progress

The default is to let an already authorized short operation complete. Removing
its actor's authority does not automatically cancel, roll back, or compensate
that operation. Subsequent authorization checks use the updated server-side
state and reject operations whose required authority has been removed.

For example, assume another eligible administrator remains:

1. Member A's request to update a Member profile passes its authoritative
   management authorization check.
2. Another administrator revokes Member A's administrator assignment.
3. The already authorized profile update may finish and commit its associated
   audit event.
4. Member A's next profile-update request is denied because the required
   assignment is absent.

If revocation is recorded before the operation's authorization check reads the
relevant state, that check must account for the revocation. Merely arriving at
the HTTP server before revocation does not establish permission. If the check
and revocation overlap, this design does not require a global ordering between
every management operation and every revocation. It intentionally permits a
write authorized earlier to commit after the revocation has completed.

The operation boundary matters:

| Work | Authorization and revocation rule |
| --- | --- |
| Internal steps of one bounded API operation | Authorize the operation before execution; it may finish after a concurrent revocation. |
| Several independent API requests in a client workflow | Authorize each operation separately. A later request may fail even when earlier requests succeeded. |
| Queued work, long-running bulk jobs, or workflows | Define submission and execution authority, any stage checks, and cancellation semantics explicitly before adding the feature. Do not assume that submission grants indefinite authority. |

Revoking a management role and revoking an OAuth grant are different operations.
Removing an administrator assignment removes management authority; it does not
itself delete the Member, log them out of every application, or remove their
independent business permissions. Conversely, a still-valid token does not
preserve a removed management assignment. The current [token revocation and
logout behavior](oidc.md#lifetimes-revocation-and-logout) continues to apply.
An offline token verifier cannot learn a server-side revocation merely by
checking the same token's signature. Online checks can observe current state at
their check boundary; they do not undo effects already produced.

## Transactions and business constraints

Database transactions keep related changes consistent, such as a Member update
and its successful audit event. A transaction alone does not define when
authorization must be valid or guarantee that revocation cancels work in
progress. An implementation may check authorization inside a transaction, but
this design does not require all writes to serialize with role revocation or
introduce a global permission lock.

Operation-specific data constraints still need appropriate concurrency control.
For example, concurrent administrator removals must serialize and recheck
[access impact and confirmation](administration.md#availability-and-audit).
Resource ownership, uniqueness, and lifecycle constraints must also remain
valid when changes are applied. Permission to finish an admitted operation is
not a guarantee of success if those constraints fail. Existing transactions and
locks remain in place; this document neither removes them nor weakens their
invariants.

## Current implementation and validation

- OIDC ID Tokens and access tokens remain JWTs under the current profile;
  Refresh Tokens remain opaque credentials. A protected Member client can request the management API audience and scope. Management roles remain server-side.
- Admin Portal handlers use `identity.ManagementService`, which exposes authorized
  Member operations without embedding the identity store or exposing raw SQL,
  unguarded reads, installation operations, or provider credentials. The Admin Portal
  constructor wires the dependencies; handlers keep only this service and the
  bounded login/session methods in `consolestate.Store`. The management listener uses the same operation handlers and management service for Member requests.
- The Admin Portal authenticates through OIDC and gives the browser an opaque
  server-side session cookie. Request entry resolves the cookie to Member/grant
  references and the local session hash. Resource services check the same live
  local session and read current administrator assignments, identity
  eligibility, and grant/session validity at the operation boundary, before read
  response queries or inside mutation transactions. They do not repeat that read
  at request entry or cache it across requests. Provider configuration retains
  both its early admission check and its authoritative save check after upstream
  verification. The session view also checks current authority. Admin Portal logout
  requires a valid local session, the configured Origin, and the session's CSRF
  token. It deletes only the session identified by the cookie, even after the
  Member loses administrator access.
- The management listener authenticates management requests with management access tokens issued to Members or organization-specific application identities. Protected local operator commands retain their deployment authority. Historical installation-manager records keep their original attribution.
- The scope/action evaluator enforces organization/Member writes, administrator
  assignments, provider configuration, management reads, and self-service binding.
  An account principal references the selected Member, SSO session, factor and
  source binding. Its current stored evidence is checked without requiring or
  inheriting an administrator assignment. The account controller still checks
  cookie possession, five-minute authentication freshness at commit, request and
  client context, and fresh target proof. This is not a new credential or JWT claim.
- Platform administrators can perform atomic organization enrollment and retrieve its receipt. Legacy integration reads, Member update receipts, eligibility queries, system
  admission and provider synchronization keep the explicit contracts recorded in
  the catalog. No job system, cancellation protocol, or external decision API is added.

Organization-update tests cover a decision made before revocation, completion of
that admitted update, and denial of the next decision. Provider tests revoke the
assignment during upstream verification and confirm rejection at the later save
boundary. Account tests cover current source evidence, proof freshness, replay,
cancellation and rollback. These are specific observed boundaries, not a claim
that every possible concurrent workflow interleaving has been tested.
