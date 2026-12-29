# MemberID read-only directory design

The read-only [SCIM service](scim.md) and [directory authorization](management-api.md#directory-grants-under-apiv1)
implement this design. See the [cutover guide](management-cutover.md) for
existing readers and operators.

An application that already knows a submitter's permanent Member ID can
display their name. An application with a separately approved picker can
search the whole organization. A publisher can discover its own customers
without gaining access to those customers' Members.

## Known-ID display names

**Implemented** for [#930](https://github.com/zhizhun-tech/memberid/issues/930).
Audit readers often have IDs from several kinds of resource. One
[DisplayNameLookup](scim.md#display-name-lookup) request resolves them
without requiring search or a route to management. The permanent registry
keeps IDs distinct. The operation reads the original records and omits
unavailable names. Retain the original IDs and any historical snapshots.

The application must request `memberid.names.lookup` explicitly. Its owner
enrollment supplies the subject even when there are no administrator grants.
This scope gives access to organization names across organizations without
revealing enrollment details. Application labels use current enrollment
in the token organization. Local service subjects use the caller's owner
instead, so a publisher serving another organization cannot read that
customer's service identities. Member and Group labels still require the
corresponding grants and scopes in the token organization.

Keep the two organization IDs in the same live read snapshot. Optional
grants can end while the name scope remains valid. End directory tokens
on withdrawal of the caller's enrollment and include unassigned owners
in client invalidation. Re-enrollment or reactivation cannot restore
invalidated tokens. Existing tokens gain no scope. See the
[HTTPS tests](../internal/oidcprovider/scim_names_integration_test.go).

## Approval model

Use the existing organization and client identifiers. Each organization
either owns the application or explicitly enrolls it. A backend without
interactive redirects can enroll with sign-in blocked. Apart from the
explicit name scope above, directory capabilities require the following
administrator grants. Enrollment, sign-in and group selection alone grant
none of them.

| Management setting | Granting administrator | Requested OAuth scope | Maximum disclosure |
| --- | --- | --- | --- |
| `memberAccess: none` | Organization being read | None | None |
| `memberAccess: lookup` | Organization being read | `memberid.members.lookup` | Known Member IDs and names without search |
| `memberAccess: read` | Organization being read | `memberid.members.read` or the narrower lookup scope | Lookup, search and enumerate all existing Members in that organization |
| `groupDirectoryRead` | Organization being read | `memberid.groups.read` | IDs and names of currently selected groups, including empty groups |
| `enrollmentRead` | Application owner only | `memberid.enrollments.read` | The owner and current explicit consumers of this client, with ID, name and relationship |

A platform administrator may act for an expressly selected organization.
Exclude the system organization from these grants. For all three types,
require an ordinary confidential Member registration with Client Credentials
enabled. Inspect historical registrations outside this profile during upgrade.
Applications cannot approve their own access. Keep permissions per client
and organization even if a future software catalog groups registrations
under one product. No inherited access across installations. Preserve separate
administrator, provider provisioning and direct provider assignments. This
work does not require the service account changes in [#561](https://github.com/zhizhun-tech/memberid/issues/561).

Member visibility follows [#427](https://github.com/zhizhun-tech/memberid/issues/427).
It includes Members who have never signed in or are ineligible to sign in.
Defer per-Member directory selection. Preserve the existing
[#484](https://github.com/zhizhun-tech/memberid/issues/484) group visibility list.
An empty list reveals zero groups. Selecting a group later makes it readable
under an existing group grant, so preview that effect when editing the list.
The owner's [#575](https://github.com/zhizhun-tech/memberid/issues/575) grant
shows current enrollments even when a consumer grants no directory access.
It cannot read any consumer's Member or group directory.

## Token and authorization

Use the issuer's existing token endpoint and client authentication. The
following fields are shown decoded for a lookup-only integration.

```text
grant_type=client_credentials
memberid_organization=11111111-1111-4111-8111-111111111111
resource=https://id.example.test/scim/v2
scope=memberid.members.lookup
```

Bind the token to one organization, application subject, client, issuer and
exact SCIM audience. Require an explicit nonempty set of approved scopes.
Reject excess scopes and a second resource. Issue no ID Token or Refresh
Token. Cap lifetime at ten minutes. Store the grant generation for each
administrator-granted capability with the issued token. Support client introspection and
revocation. A management bearer token never works at SCIM or vice versa.

For every request verify the token and current client, organization,
credential validity and relationship. Intersect the issued capabilities
with currently valid grant generations before reading data. Use one
consistent database snapshot for visibility, filtering, counts and rows.
Support explicit loss of one permission without dropping unrelated authority.
An outage fails closed. Do not rely on an offline JWT check or the source IP.

| Event | Result for subsequent calls |
| --- | --- |
| Save unchanged settings | Preserve tokens, grants and deadlines |
| Expand lookup to full read | Existing lookup tokens stay narrow. A new token is required to enumerate |
| Reduce full read to lookup | Preserve the continuous lookup right. Invalidate the enumeration capability immediately |
| Restore full read after reduction | Issued tokens that lost enumeration cannot regain it |
| Revoke one grant | End only that capability. An otherwise valid multi-scope token retains unrelated rights |
| Disable Member sign-in | Keep authorized backend reads and enrollment visibility |
| Withdraw enrollment or switch to owner-only distribution | End affected external directory grants and group selections. Remove consumers from owner results |
| Re-enroll or republish | No prior grants or selections revive |
| Disable a client or organization | Deny affected access and preserve historical state. Never revive revoked tokens or grants |

Use a continuous lookup generation and a separate enumeration generation
behind the single three-level Member choice. Full read implies both. On
reduction retire only the latter. Keep other independent grants separate,
as in [the current per-grant checks](../internal/identity/application_identities.go).
Serialize withdrawals, enrollment and grant changes with token issuance.
Do not bind directory access to the [sign-in activation ID](../internal/identity/oidc_sign_in_policy.go),
which also changes when interactive sign-in is blocked.

## SCIM wire profile

Mount `/scim/v2` at the configured issuer. Each token selects the tenant.
There is no caller-defined organization override on a resource request.
Use [RFC 7643](https://www.rfc-editor.org/rfc/rfc7643.html) schemas,
[RFC 7644](https://www.rfc-editor.org/rfc/rfc7644.html) operations and
`application/scim+json`. Publish the exact supported subset, including
read-only attributes and protocol metadata. Do not claim general provisioning
support.

| Resource | GET by ID | GET collection and POST `/.search` on that collection | Projection |
| --- | --- | --- | --- |
| `/Users` | Lookup or full read | Full read | Standard User. Both `id` and `userName` are the same permanent canonical Member UUID. `displayName` is the current name |
| `/Groups` | Group read | Group read | Standard Group with permanent `id` and `displayName` |
| `/EnrolledOrganizations` | Owner enrollment read | Owner enrollment read | MemberID resource type with permanent organization `id`, `displayName` and `relationship` of `owner` or `consumer` |

The last row is a product extension. Use the stable, installation-independent
schema identifier `https://github.com/zhizhun-tech/memberid#EnrolledOrganization-2.0`.
Register it with `/ResourceTypes` and `/Schemas`. Serve these and
`/ServiceProviderConfig` to authorized clients without tenant records.
Include the matching `schemas` and safe resource metadata in responses.

An authorized lookup returns a projected User such as the following.

```json
{
  "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
  "id": "22222222-2222-4222-8222-222222222222",
  "userName": "22222222-2222-4222-8222-222222222222",
  "displayName": "Alex Chen",
  "meta": {
    "resourceType": "User",
    "location": "https://id.example.test/scim/v2/Users/22222222-2222-4222-8222-222222222222"
  }
}
```

- Omit email, phone, login names, credentials, sign-in state, management
  roles, `User.groups`, `Group.members` and membership counts. An absent
  roster means undisclosed. Never fabricate an empty roster. Projection,
  filters, errors and metadata cannot reveal hidden fields.
- Allow collection search only under the collection permission. This
  includes an exact filter, `count=0`, POST search and any requested projection.
  Exclude root cross-resource queries and bulk operations from this profile.
  Do not enable create, update, patch, delete or password operations.
- Support `eq` on exposed identifiers and `eq`, `co`, `sw` on display names.
  Support ID disjunctions for up to 100 distinct group IDs to replace batch
  lookup. Parse SCIM expressions under documented size and complexity limits.
  Reject unsupported filters with `400 invalidFilter`. Prefer POST search for
  names to keep them out of URLs. Never log query strings or raw bodies.
- Begin with standard index pagination for interoperability. Use one-based
  `startIndex`, default 50 and maximum 100 items per page, stable order by
  permanent ID. Follow RFC 7644 for zero and negative counts. Apply scope,
  visibility and filter before computing `totalResults`, `startIndex`,
  `itemsPerPage` and `Resources`. A group result count counts matching visible
  groups. Independent pages can change. Defer [RFC 9865 cursors](https://www.rfc-editor.org/rfc/rfc9865.html)
  until large-directory measurements justify another pagination mode.
- Use SCIM Error bodies and bearer challenges. Return 401 for invalid,
  expired or fully revoked tokens, 403 for insufficient permission on a
  valid token, and the same 404 for absent, hidden and foreign resources
  under an authorized lookup. Empty authorized collections return 200.
  Bound requests per organization and client, separate lookup and enumeration
  budgets, and return 429 with `Retry-After` on throttling. Record outcome,
  operation, organization, client, request ID and time without bearer
  credentials, names or returned rosters. Use `Cache-Control: no-store`.

Preserve the application candidate check at
`POST /api/v1/organizations/{organizationId}/member-eligibility` under the
management audience and existing authorized caller rules. Full Member read
retains this separate operation. When relying on that permission, bind the
management token's eligibility authority to the same enumeration generation.
Recheck it live so a subsequent downgrade cuts off this path too. Preserve
independently authorized management callers. Lookup alone cannot call it. Resolve names
through SCIM and check eligibility when assigning a role. A failed eligibility
request leaves the decision unknown. Never infer eligibility from a name.

## Administration

Both the Admin Portal application detail and the organization's authorization
list read and change one record via the same management API. The list includes
pending migrations and disabled registrations. A publisher sees only its own
grants unless independently authorized for another organization.

Use the prefix `/api/v1/organizations/{organizationId}/directory-grants`.

| Method and suffix | Operation | Rules |
| --- | --- | --- |
| GET collection | `listDirectoryGrants` | Page authorized rows by client, status and permission. Include application, owner and organization IDs and display names |
| GET `/{clientId}` | `getDirectoryGrant` | Show relationship, login policy, credential readiness, configured and effective rights, group selection summary, pending reason and revision |
| PUT `/{clientId}` | `replaceDirectoryGrant` | Replace only directory settings after checking the revision, ownership or enrollment, and each required administrator permission |
| POST `/{clientId}/migration-decisions` | `resolveDirectoryGrantMigration` | Resolve a pending record under the transaction rules below |

Use the existing application inventory for clients with no grant. A known,
manageable pair without prior settings returns an all-off initial view at
revision zero. Never return the initial view for a hidden or invalid pair.
Preserve a monotonic revision after revocation. Check changed enrollment
and visible selection revisions when relevant to the reviewed decision.

For example, a consumer can replace its current rights with lookup-only access.
The owner-only field is omitted for consumers. Reject attempts to set it.

```json
{
  "expectedRevision": 4,
  "memberAccess": "lookup",
  "groupDirectoryRead": false
}
```

Authorize a signed-in Member against the current assignment and organization.
Reuse the existing grant review, grant and revoke checks. Require the existing
enrollment and sign-in policy permissions for changes to those settings.
Allow revocation even when the application is unusable. Return the committed
view, require re-review on 409 and write the actor, calling client, target,
old and new rights, action, reason and request ID atomically with the change.
Neither view grants the app an administrator assignment.

For a pending external application, a reviewed decision to enroll with
narrower rights can use this body on the migration decision endpoint.

```json
{
  "expectedRevision": 7,
  "decision": "enroll",
  "memberAccess": "lookup",
  "signInPolicy": "block"
}
```

For `decision: enroll`, accept only a permitted level and the explicit block.
For `decision: revoke`, accept the revision and decision alone. If a separate
administrator has already established the relationship, invalidate this
preview. A newly reviewed `decision: grant` on that existing relationship
may include the level and must leave the login policy unchanged. No decision
can silently reapply a group selection or add another permission.

In the UI use a three-way choice for Member access and independent switches
for groups and owner enrollment reads. Show the selected group count to the
authorized administrator with a link to the current selection. Separate
configured rights from blockers such as a disabled client. Show a material
warning before allowing enumeration, revealing a new consumer relationship
or withdrawing an enrollment. Preserve selection, input and focus on conflicts.

## Upgrade and recovery

[Release 0.12.0](https://github.com/zhizhun-tech/memberid/releases/tag/0.12.0)
contains schema 58. Treat that step as frozen even where an older guide still
describes it as pending. Check the latest released and pending steps again
before assigning a migration number. Apply the [forward migration policy](database-upgrades.md#schema-version-policy).

Today a published application can receive [Member read without enrollment](../internal/oidcprovider/member_directory_integration_test.go).
The [current withdrawal code](../internal/identity/oidc_sharing.go) clears
group access without clearing that Member grant. Automatically enrolling a
consumer could disclose its identity to the publisher, override an earlier
withdrawal and [inherit an allow policy](../internal/identity/migrations/0052_resource_constraints.sql).
Blocking sign-in alone resolves only one of these effects.

1. **Preflight without writes.** Inventory every stored grant including
   disabled clients, unpublished applications, disabled organizations and
   withdrawals. Join current ownership and explicit enrollment independently
   of sign-in permission. Report affected pairs and reasons to authorized
   operators without Member data or credentials. Check existing API and
   evidence audience reservations for the proposed SCIM URI. An actual
   collision requires a reviewed resolution before enabling that audience.
   Never reassign it or reinterpret previously issued tokens.
2. **Recheck under the migration lock.** Stop writers, capture the recovery
   set and recompute from committed state. Preserve permanent identities,
   independent grants, timestamps and valid unrelated token authority.
   Record each source disposition exactly once. Reconcile preflight totals
   with the final snapshot and report drift.
3. **Translate only proven authority.** Use the table below. Preserve
   unrelated administrator and provider token checks when changing the
   old shared identity revision model. A migration must never grant an old
   management token the new SCIM audience. Publish the change of endpoint,
   resource and scope even for integrations whose grants can be carried over.
4. **Verify before serving.** Compare all rows, access outcomes, historical
   references and counters with the approved plan. A pending relationship
   affects only its own grant. An inconsistent migration or unresolved
   audience collision cannot be ignored. On failure keep traffic stopped
   and follow [same-version recovery](database-upgrades.md#recover-an-unusable-deployment).

| Source state | Migration outcome |
| --- | --- |
| Owner or explicitly enrolled consumer with existing Member read | Preserve full read including the candidate check. Retain the current login policy |
| Existing group grant with a valid relationship | Preserve the grant and exact selection. Leave an empty selection empty |
| Existing owner enrollment read | Preserve its existing owner-only scope |
| No current relationship, including a previous withdrawal with residual read | Keep a historical snapshot in `pendingReview`. Remove that authority from effective checks and token issuance immediately |
| Client or organization disabled with otherwise valid relationship | Preserve the existing restrictions and configured choices. Never issue or accept access while disabled |
| Missing, expired or revoked authority | Leave absent or inactive. Never reconstruct grants from history |
| Invalid combinations or uncertain provenance | Isolate affected rights for review. Do not copy questionable privileges to a new principal |

Apply the rows per capability. Missing relationships take precedence over a
temporary disablement. A pending snapshot is evidence only. Re-enabling,
republishing or merely enrolling cannot reactivate it. A later grant requires
a new decision, a new capability generation and a fresh token.

**Resolution.** Show an authorized administrator the application owner,
previous access, current relationship, possible owner disclosure and resulting
sign-in policy. Offer revoke, enroll with lookup only, or enroll with the
previously approved read level. Check current revisions, permissions, client
availability and eligibility again. For a new relationship create enrollment,
explicitly block sign-in, apply only the approved rights, consume the pending
record and audit in one transaction. Never briefly inherit the organization
default. Preserve a separately established enrollment's current login policy
after a fresh review. If the application is unavailable permit revocation only.
CLI and portal use the identical operation. Never let a migration tool or the
application select an administrator's decision.

## Acceptance examples

| Scenario | Expected observation |
| --- | --- |
| Known ID, lookup only | Exact GET succeeds. GET collection, `id eq` query, POST search and count-only query all fail |
| Identical display names in two organizations | Each token can read only its organization. Foreign and unknown IDs look identical |
| One empty group visible, one populated group hidden | One matching group, zero roster fields, no way to filter on hidden membership |
| Application owner lists enrolled organizations | Owner appears once. A blocked yet enrolled consumer appears. An unjoined or withdrawn consumer does not |
| Concurrent withdrawal and token request | No token can read after withdrawal commits and the next authorization check begins |
| Full read → lookup → full read | A previously issued token cannot enumerate again. A new approved token can |
| Disable sign-in with live group and Member grants | Backend reads continue. Interactive login fails |
| Upgrade with a pending consumer and unrelated provisioning rights | No automatic enrollment, no extra owner disclosure, no directory access, unaffected provisioning still works |
| Administrator confirms while another administrator withdraws | Conflict or denied, no partial enrollment, no unexpected login or restored access |
| Same request through two permitted network paths | Identical policy decision, fields, audit attribution and revocation behavior |

Exercise the profile with a separate SCIM reader over HTTPS and synthetic
organizations. Include malformed filters, hidden attributes, token audience
swaps, interrupted upgrades and restored data. Outbound provisioning
[#485](https://github.com/zhizhun-tech/memberid/issues/485) and
[#486](https://github.com/zhizhun-tech/memberid/issues/486) remain independent.
Neither is an acceptance condition for this work.
