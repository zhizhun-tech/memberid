# Identity records

An organization owns its Members. Each Member has a stable identifier that is independent of display names, contact attributes, and authentication-factor changes. A person who participates in two organizations has two Members. There is no global User record.

[Administrator-managed email](member-email.md) is a separate, revisioned attribute. It is not a verified authentication factor or account-binding key. Matching addresses never merge Members; equal addresses in different organizations remain separate identities.

## Identifiers

Treat each ID as an opaque, case-sensitive string. Store, compare, and return the complete value. The formats below describe the current wire representation. Ordinary OIDC clients identify an account by `(iss, sub)`, where `sub` is the Member ID. See [OIDC account identification](oidc.md#login-and-independent-subjects).

| Record | ID format |
| --- | --- |
| Organization | `org_` + 27 characters |
| Member | `mbr_` + 27 characters |
| Authentication factor | `af_` + 27 characters |
| OIDC client or SAML service provider | `app_` + 27 characters |
| Management application identity | `aid_` + 27 characters |
| OAuth API resource | `api_` + 27 characters |

Each suffix encodes a UUIDv7 using the alphabet `0123456789bcdfghjkmnpqrstvwxz`. PostgreSQL stores the underlying UUID in resource keys, reservations and foreign keys. The database checks both the version and variant. Protocol documents and historical event fields preserve their string representation. OIDC clients and SAML applications share an allocation table, including retired IDs.

MemberID generates new resource IDs in Go with one UUIDv7 allocator, including provider, binding and API delegation IDs. Live creation uses the typed Go allocator `newResourceKey[T]` and binds the key directly to the insert. Ordinary creation never takes a requested resource ID. Migration manifests and pre-UUID tables still require the historical text encoding. The string generator is confined to test fixtures. Installation bootstrap and database migrations preserve reserved identities. Idempotency keys, credentials, session identifiers and revisions have separate lifecycles.

Go store lookups, binding operations and authenticated principals use distinct UUID key types. Parse incoming IDs for the expected resource kind. Invalid keys cannot be bound as PostgreSQL UUID parameters. Relational queries bind and scan UUIDs, including arrays and optional cursor values. Only an omitted optional key maps to SQL NULL. API records and protocol documents retain the strings shown above.

Each installation generates its own system organization and bootstrap Member IDs. The permanent organization login name `system` resolves to the enabled system organization. The permanent password username `root` in that organization belongs exclusively to its bootstrap Member. Schema-only initialization reserves the name without provisioning a Member. Other organizations may use the same username. Management authority requires an explicit assignment. Use `memberid setup identities` to read the generated IDs. See [first-time setup](administration.md#first-time-setup) and the [legacy identity cutover](database-upgrades.md#system-organization-and-root-cutover).

MemberID allocates organization and Member IDs for both standalone create endpoints. Atomic enrollment also allocates both IDs and returns them in an immutable receipt. See [management creation and enrollment](management-api.md#organization-and-member-id-allocation).

Provider credential associated data and new enrollment and Member update digests use versioned JSON arrays. Resource identities use lowercase hyphenated UUIDs independent of the API spelling. Credentials bind the provider type, organization, provider, upstream tenant, client and configuration revision. Enrollment binds the normalized request key, name and factor. Member updates bind the organization, Member and requested changes, preserving the difference between an omitted field and an explicit false value.

## Factors and explicit relationships

A password username is unique within its organization. A phone factor identifies a normalized E.164 number across the installation. A DingTalk or Feishu subject is unique within its provider. Each provider has its own UUIDv7 and belongs to one organization. Deleting its configuration removes its credentials and retains the provider ID for revoked bindings. Recording verified factor evidence does not create a Member or a binding.

MemberID allocates UUIDv7 for new bindings. Existing binding IDs remain valid. A binding explicitly joins a factor to a Member in an organization. Database constraints enforce matching organization ownership and factor type. A Member can bind one phone factor, one DingTalk factor, and one Feishu factor per configured Feishu application. A factor can bind to at most one Member per organization. A phone factor can explicitly bind to different Members in different organizations. An external factor is restricted to its provider’s organization. Keys are local to an application even when two applications represent the same upstream tenant.

Revocation retains the relationship and its uniqueness constraints. Repeating an active binding is idempotent. A revoked slot cannot be silently replaced or reactivated. Factor management that changes these relationships requires a separately authorized operation and fresh verification when authentication is involved.

MemberID supports phone, [DingTalk](dingtalk.md), and [Feishu](feishu.md) authentication. DingTalk admission requires current verified corporation membership and may create an independent Member without SMS in ordinary organizations. In the system organization, admission additionally requires an existing explicit binding or the operator's one-use approval for an existing Member. Provisioning a record or calling a storage operation is not a successful login.

## Relationship keys

Give a relationship its own ID when callers or other records must name that particular instance, or when the same participants can have several independent instances. Keep any business uniqueness constraint as well. Otherwise use the smallest stable set of participant keys. An audit event can record who changed a relationship and when without giving the current row a separate ID.

| Relationship | Key and uniqueness | Revocation and reuse |
| --- | --- | --- |
| Member and factor binding | Binding ID. One Member per organization and factor, subject to the Member limits above. Grants and enrollment receipts reference the binding. | An active retry returns the same ID. Revocation retains it. Deleting a provider retires its bindings. A replacement provider gets new bindings. |
| API delegation | Delegation ID per proposal. The same consumer, client and API pair may have multiple proposals. Tokens and audit events identify the proposal. | Approval advances its revision. Withdrawal is final. A new proposal gets a new ID and its own approvals. |
| Management application identity | Identity ID for token and actor references, unique by organization and OIDC client. | Removing and restoring assignments preserves the identity. A change advances the revision so old tokens stay invalid. |
| Member administrator assignment | Member ID. A composite foreign key verifies that the assignment belongs to the Member’s organization. | Removal deletes the assignment. Reassignment uses the same Member key and records a new event. |
| SAML sharing approval and OIDC or SAML application enablement | Application and organization in each respective table. Approval and enablement are independent decisions. | Removing and recreating an enablement uses the same pair and a fresh activation ID. OIDC policy can also invalidate an activation in place. |
| API access decision | API resource, client, organization and authority. One current decision per tuple. | Withdrawal and reapproval update the same row with a fresh decision revision. |
| Persistent SAML NameID | Service provider and Member. The protocol value is also unique within that service provider. | Preserve the mapping and reserve its value permanently, including across disablement and re-enablement. |

Use the [UUID allocation policy](../AGENTS.md#uuid-allocation) for new independent IDs. An activation or revision identifies a state of a relationship. An idempotency key identifies an operation. A credential authenticates its holder and can rotate independently.

Two storage details matter for future migrations. Historical binding UUIDs can predate UUIDv7. Replacing them would break receipts, grants and external references. Keep them stable. Delegation approvals currently store organization IDs in an array, and grant withdrawal reads the delegation ID from JSON. Unlike the binding references, these lack individual foreign keys. Normalizing them would require backfilling and validating each approval and grant, preserving issued token evidence, and changing withdrawal and issuance together. Those references can use the existing delegation ID.

## OIDC authorization request and grant IDs

An OIDC authorization request produces **zero or one** grant. Each new grant gets a fresh UUIDv4 independent of the request ID. The [allocation policy](../AGENTS.md#uuid-allocation) covers both handles. Neither is a credential. See the [protocol checks](oidc.md#token-validation-and-eligibility).

- **Request.** The sealed browser entry can exist before a database row. The request document keeps its own `id` throughout login and code exchange. Abandonment and expiry before redemption create no grant.
- **Redemption.** In `createCodeTokens`, the conditional update that consumes the code also sets `authentication_requests.grant_id`. Its unique foreign key is checked at commit. The grant insert, token writes and consumption commit or roll back together. Both grant and token documents carry the issued grant ID. Each token row also has its own key.
- **Replay.** A validated duplicate that finds a consumed request uses the recorded link to revoke only that grant. Other grants for the same Member, application and browser remain independent. A missing request or an expired unconsumed code gives no evidence of reuse. Audit events report the actual grant ID when available. The audit field `requestId` identifies the HTTP operation.
- **Cleanup.** Requests remain long enough to prevent reuse of a sealed login entry. Request cleanup leaves the grant intact. Refresh, online checks, delegation and console sessions use the grant ID directly. Logout locates grants by session. If the grant is deleted first, the link clears and the request stays consumed.

Older grants retain their IDs, which may equal their original request IDs. The [schema 52 upgrade](database-upgrades.md#resource-ids-and-authentication-providers-schema-52) links surviving pairs. Runtime code never infers a grant ID from a request ID.

## Eligibility evidence

Manual blocking and external departure are independent Member block sources. Clearing one does not clear the other. Organization and factor status remain separate from Member state. Protocol issuance evaluates the complete current eligibility context; a stored binding alone grants no login or application permission.

Confirmed DingTalk or Feishu application revocation makes that source ineligible. Other bindings, including phone, continue to use their own eligibility rules. Unknown provider failures preserve the last observation. Authorization recovery does not remove independent Member blocks or binding revocations. See [application authorization synchronization](dingtalk.md#synchronize-application-authorization).

## Persistence and initialization

MemberID uses a dedicated PostgreSQL database. Schema initialization is an explicit transaction, serialized against concurrent initialization. It refuses a database containing existing user relations. Normal store startup checks the schema version and never applies DDL.

Fresh installations and explicit forward upgrades from schema 26 are supported. [Upgrade and recovery acceptance](database-upgrades.md) verifies populated installations; reverse migration and earlier demo schemas are unsupported. Tests create uniquely named databases on a separately configured disposable PostgreSQL server and remove only the databases they created.
