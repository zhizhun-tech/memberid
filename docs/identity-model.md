# Identity records

For planned changes to organization principals and registered API access in
0.14.0, see the [service identity design](service-identity-design.md).

An organization owns its Members. Each Member has a stable identifier that is independent of display names, contact attributes, and authentication-factor changes. A person who participates in two organizations has two Members. There is no global User record.

[Administrator-managed email](member-email.md) is a separate, revisioned attribute. It is not a verified authentication factor or account-binding key. Matching addresses never merge Members; equal addresses in different organizations remain separate identities.

## Identifiers

Treat each ID as an opaque, case-sensitive string. Store, compare, and return the complete value. Schema 53 uses the same lowercase hyphenated UUIDv4 for a resource on the wire and in PostgreSQL. A spelling alone conveys no type, access or timing information. Ordinary OIDC clients identify an account by (issuer, subject). Existing integrations must follow the [outage and account mapping procedure](database-upgrades.md#apply-the-upgrade) before accepting the new IDs.

The schema 53 registry reserves a UUID once across all permanent resource types. A kind-checked foreign key ties each resource to its reservation. A successful insert and its registration commit together. An unprovisioned root ID and an application ID without a registration remain unavailable. Deletion, provider removal, binding revocation, SAML retirement and delegation withdrawal permanently retire the ID. Temporary disablement, Member blocking and changes to an application identity assignment preserve the same registration. Schema 55 reserves separate UUIDv4 identities for a verifier policy and each of its credentials. A policy belongs to one API and can cover multiple consuming organizations. Credential retirement never frees its ID. Protocol handles and state revisions remain outside the registry. Authorization still requires the original resource, its current state and the relevant access checks.

MemberID generates new resource IDs in Go with one cryptographic UUIDv4 allocator, including provider, binding and API delegation IDs. Live creation uses the typed Go allocator `newResourceKey[T]` and binds the key directly to the insert. Ordinary creation never takes a requested resource ID. Migration manifests and pre-UUID tables still require the historical text encoding. The string generator is confined to test fixtures. Installation bootstrap and database migrations preserve reserved identities. Idempotency keys, credentials, session identifiers and revisions have separate lifecycles.

Go store lookups, binding operations and authenticated principals use distinct UUID key types. Parse incoming IDs for the expected resource kind. Invalid keys cannot be bound as PostgreSQL UUID parameters. Relational queries bind and scan UUIDs, including arrays and optional cursor values. Only an omitted optional key maps to SQL NULL. Typed fields and registered ownership establish the meaning of a UUID.

Each installation generates its own system organization and bootstrap Member IDs. The permanent organization login name `system` resolves to the enabled system organization. The permanent password username `root` in that organization belongs exclusively to its bootstrap Member. Schema-only initialization reserves the name without provisioning a Member. Other organizations may use the same username. Management authority requires an explicit assignment. Use `memberid-operator setup identities` to read the generated IDs. See [first-time setup](administration.md#first-time-setup) and the [legacy identity cutover](database-upgrades.md#system-organization-and-root-cutover).

MemberID allocates organization and Member IDs for both standalone create endpoints. Atomic enrollment also allocates both IDs and returns them in an immutable receipt. See [management creation and enrollment](management-api.md#organization-and-member-id-allocation).

Provider credential associated data and new enrollment and Member update digests use versioned JSON arrays. Resource identities use lowercase hyphenated UUIDs independent of the API spelling. Credentials bind the provider type, organization, provider, upstream tenant, client and configuration revision. Enrollment binds the normalized request key, name and factor. Member updates bind the organization, Member and requested changes, preserving the difference between an omitted field and an explicit false value.

## Planned resource ID cutover

The upgrade from release 0.6.0 replaces the schema 52 prefixed identifiers and UUIDv7 resource keys in one maintenance transaction. The [offline converter](administration.md) decodes a historical ID to its old storage UUID. Only the reviewed manifest supplies its replacement.

Give each long-lived resource one permanent UUID. Generate UUIDv4 with cryptographic randomness by default, following the [allocation policy](../AGENTS.md#uuid-allocation). Use lowercase hyphenated UUIDs without prefixes on the wire. Keep distinct Go types and PostgreSQL `uuid` references. Use timestamps and revisions for ordering. Determine the expected kind from the field or endpoint and verify it against the registration. Check authorization separately.

Share a value only when it names the same entity for the same lifetime.

| Resource | Use of its permanent ID |
| --- | --- |
| Organization | Organization references and the `org_id` claim when released. |
| Member | Public `sub` for Member sign-in and Member access tokens, including delegated access. |
| Authentication factor | Public `sub` only in the factor subject mode. A factor and a Member it authenticates remain distinct. |
| Management application identity | `sub` of its management access tokens. An application acting in two organizations has two identities. |
| OIDC application | OAuth `client_id`, including the protected console, and `original_client_id` when it initiated a delegated call. |
| API delegation | Actor `client_id` for that proposal. A new proposal gets a new ID. |
| API resource | Resource references, default URI, sole registered API access token audience and the source API's `act.sub` in a delegated token. The [JWT permission names](oidc.md#jwt-profile-for-registered-apis) are local to the recipient. |
| SAML service provider | Internal registration ID. Preserve its protocol entity ID and the independent, permanent NameID for each service provider and Member pair. |
| Authentication provider or binding | Each provider and each binding has its own ID, independent of upstream identifiers and participant IDs. |

Issue a fresh random UUIDv4 for each verifier credential and keep the verifier policy and API resource IDs stable across rotations. Keep transient protocol handles and state revisions outside the permanent resource registry. Never grant access on the strength of a reserved ID.

An API's HTTPS names can change independently of its owner and permission
identities. See [changing names and owners](api-resource-integration.md#change-a-name-or-change-the-owner)
for the difference between renaming an API and moving clients to a new one.

Reserve each permanent UUID for one resource and kind across the installation. Enforce uniqueness and kind-correct references in the database. Retain retired IDs, including reservations without a live registration. Never recycle an ID or reassign an issuer's subject to another identity.

When supplied, the client on an authentication or account link request must reference an OIDC registration. An Admin Portal account switch must reference a Member. Grants retain their OIDC client reference through its permanent reservation even after registration removal. Issuance still requires a valid registration and current authorization.

During the one-time cutover, use a reviewed, installation-bound mapping keyed by kind and original identity. Retain valid UUIDv4 identities and assign replacements once for resources that need them, including legacy bindings. Preserve old reservations and original audit evidence. Coordinate changes to all references, configuration and relying parties while traffic is stopped. Migrate downstream `(iss, sub)` account links by the reviewed mapping alone. Never match by email, phone number or name. Retire outstanding authentication state and account for offline token validity before reopening. Reject old spellings on live interfaces after the switch. Historical decoding remains available for frozen upgrades, offline tools and evidence.

The upgrade must recheck the [reviewed manifest](administration.md#uuid-reassignment-manifest) before changing source IDs. In that same transaction, authenticate each DingTalk and Feishu secret with the original organization and provider UUIDs and reseal it with both assigned UUIDs. Keep the installation key, upstream tenant and client, revisions, enablement and revocation state unchanged. A failed check requires rollback. A deleted provider retains its reservation without credentials.

After cutover, repeat any pending DingTalk directory search. The client-held selection authenticates the old UUIDs and cannot be transferred. Rotate outstanding verification IDs while retaining departure revisions and expiry times. Normal startup and manifest commands never run this transformation.

## Factors and explicit relationships

A password username is unique within its organization. A phone factor identifies a normalized E.164 number across the installation. A DingTalk or Feishu subject is unique within its provider. Each provider has its own UUIDv4 and belongs to one organization. Deleting its configuration removes its credentials and retains the provider ID for revoked bindings. Recording verified factor evidence does not create a Member or a binding.

MemberID allocates UUIDv4 for new bindings. The upgrade retains existing UUIDv4 binding IDs and maps other bindings to fresh UUIDv4 values. A binding explicitly joins a factor to a Member in an organization. Database constraints enforce matching organization ownership and factor type. A Member can bind one phone factor, one DingTalk factor, and one Feishu factor per configured Feishu application. A factor can bind to at most one Member per organization. A phone factor can explicitly bind to different Members in different organizations. An external factor is restricted to its provider’s organization. Keys are local to an application even when two applications represent the same upstream tenant.

Today revocation retains the relationship and its uniqueness constraints. Repeating an active binding is idempotent. A revoked slot cannot be silently replaced or reactivated. Factor management that changes these relationships requires a separately authorized operation and fresh verification when authentication is involved.

**Accepted, pending implementation.** The [DingTalk and Feishu binding decision](directory-synchronization.md#choosing-a-member-on-return)
will release identities on revocation, including past revocations on upgrade.
The history stays intact. A new binding has its own identity.

MemberID supports phone, [DingTalk](dingtalk.md), and [Feishu](feishu.md) authentication. DingTalk admission requires current verified corporation membership and may create an independent Member without SMS in ordinary organizations. In the system organization, admission additionally requires an existing explicit binding or the operator's one-use approval for an existing Member. Provisioning a record or calling a storage operation is not a successful login.

## Relationship keys

Give a relationship its own ID when callers or other records must name that particular instance, or when the same participants can have several independent instances. Keep any business uniqueness constraint as well. Otherwise use the smallest stable set of participant keys. An audit event can record who changed a relationship and when without giving the current row a separate ID.

| Relationship | Key and uniqueness | Revocation and reuse |
| --- | --- | --- |
| Member and factor binding | Binding ID. One Member per organization and factor, subject to the Member limits above. Grants and enrollment receipts reference the binding. | An active retry returns the same ID. Revocation retains it. Deleting a provider retires its bindings. A replacement provider gets new bindings. |
| API delegation | Delegation ID per proposal. The same consumer, client and API pair may have multiple proposals. Tokens and audit events identify the proposal. | Approval advances its revision. Withdrawal is final. A new proposal gets a new ID and its own approvals. |
| Management application identity | Identity ID for token and actor references, unique by organization and OIDC client. | Removing and restoring assignments preserves the identity. A change advances the revision so old tokens stay invalid. |
| Member administrator assignment | Member ID. A composite foreign key verifies that the assignment belongs to the Member’s organization. | Removal deletes the assignment. Reassignment uses the same Member key and records a new event. |
| [Member group membership](management-api.md#member-groups) | Organization, group and Member IDs. Composite foreign keys require both participants to belong to that organization. A group owns a permanent UUIDv4 independent of its name. | Removal deletes one relationship. Deleting the group retires its ID and clears its roster. Other memberships, bindings and administrator assignments remain intact. |
| SAML sharing approval and OIDC or SAML application enablement | Application and organization in each respective table. Approval and enablement are independent decisions. | Removing and recreating an enablement uses the same pair and a fresh activation ID. OIDC policy can also invalidate an activation in place. |
| API access decision | API resource, client, organization and authority. One current decision per tuple. | Explicit edits receive fresh decision revisions. An uninterrupted approval keeps its original binding. Each newly granted permission records the first decision version allowed to use it. A withdrawal cannot be undone by restoring a name. |
| Persistent SAML NameID | Service provider and Member. The protocol value is also unique within that service provider. | Preserve the mapping and reserve its value permanently, including across disablement and re-enablement. |

Use the [UUID allocation policy](../AGENTS.md#uuid-allocation) for new independent IDs. An activation or revision identifies a state of a relationship. An idempotency key identifies an operation. A credential authenticates its holder and can rotate independently.

Schema 52 preserves historical binding UUIDs, including caller-assigned values. Any [planned reassignment](#planned-resource-id-cutover) must account for receipts, grants and external references. Grants reference delegations through the `oidc_grants.delegation_id` foreign key. The `oauth_api_delegations.approved_by` array holds organization IDs without individual foreign keys, so a migration must also verify and map those entries.

### API approvals during reassignment

The internal conversion runs against the original schema 52 rows and a [verified manifest](administration.md#uuid-reassignment-manifest) in one maintenance transaction. It is not yet connected to an upgrade command. The coordinated upgrade must allow the foreign key changes, run the conversion before replacing the parent IDs, then restore and validate the references before commit.

Only [current decisions](management-api.md#api-access-decisions) get replacement review digests. The conversion checks the original digest format, owner lifecycles, registration revisions, enrollment activation and each permission subset from the API owner through the client owner to each consumer. It preserves decision revisions, withdrawals and the consumer's preauthorization choice. Each delegation also needs the original consumer revision, an approved source permission and a matching target review. Approving organizations map individually, including participants acting in more than one role. A pending proposal stays pending and withdrawal remains final.

A stale or unverifiable review gets an empty digest that cannot authorize access. The protected result identifies the original resource, client, organization and authority for renewed approval, or the delegation requiring a new proposal. Withdrawals require no action. Ambiguous approvers, inconsistent credential state or missing assignments abort conversion. Keep the report with the protected manifest. This operation leaves historical management events and expiring grants untouched. The coordinated cutover must retire outstanding protocol state separately.

## OIDC authorization request and grant IDs

An OIDC authorization request produces **zero or one** grant. Each new grant gets a fresh UUIDv4 independent of the request ID. The [allocation policy](../AGENTS.md#uuid-allocation) covers both handles. Neither is a credential. See the [protocol checks](oidc.md#token-validation-and-eligibility).

- **Request.** The sealed browser entry can exist before a database row. The request document keeps its own `id` throughout login and code exchange. Abandonment and expiry before redemption create no grant.
- **Redemption.** In `createCodeTokens`, the conditional update that consumes the code also sets `authentication_requests.grant_id`. Its unique foreign key is checked at commit. The grant insert, token writes and consumption commit or roll back together. Both grant and token documents carry the issued grant ID. Each token row also has its own key.
- **Replay.** A validated duplicate that finds a consumed request uses the recorded link to revoke only that grant. Other grants for the same Member, application and browser remain independent. A missing request or an expired unconsumed code gives no evidence of reuse. Audit events report the actual grant ID when available. The audit field `requestId` identifies the HTTP operation.
- **Cleanup.** Requests remain long enough to prevent reuse of a sealed login entry. Request cleanup leaves the grant intact. Refresh, online checks, delegation and historical console sessions use the grant ID directly. Logout locates grants by session. If the grant is deleted first, the link clears and the request stays consumed.

Older grants retain their IDs, which may equal their original request IDs. The [schema 52 upgrade](database-upgrades.md#resource-ids-and-authentication-providers-schema-52) links surviving pairs. Runtime code never infers a grant ID from a request ID.

## Eligibility evidence

Manual blocking and departure from the [Member's authority](member-lifecycle.md) are independent Member block sources. A secondary connection can affect only its own method and dependent access. Clearing one does not clear the other. Organization and factor status remain separate from Member state. Protocol issuance evaluates the complete current eligibility context; a stored binding alone grants no login or application permission.

Confirmed DingTalk or Feishu application revocation makes that source ineligible. Other bindings, including phone, continue to use their own eligibility rules. Unknown provider failures preserve the last observation. Authorization recovery does not remove independent Member blocks or binding revocations. See [application authorization synchronization](dingtalk.md#synchronize-application-authorization).

## Persistence and initialization

MemberID uses a dedicated PostgreSQL database. Schema initialization is an explicit transaction, serialized against concurrent initialization. It refuses a database containing existing user relations. Normal store startup checks the schema version and never applies DDL.

Fresh installations and explicit forward upgrades from schema 26 are supported. [Upgrade and recovery acceptance](database-upgrades.md) verifies populated installations; reverse migration and earlier demo schemas are unsupported. Tests create uniquely named databases on a separately configured disposable PostgreSQL server and remove only the databases they created.
