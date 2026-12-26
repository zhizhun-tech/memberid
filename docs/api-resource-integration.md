# Connect two APIs and change their identifiers

This walkthrough covers the [current core schema](database-upgrades.md#support-matrix). Check the
installed version before using its management endpoints. Use an isolated
installation and synthetic organizations for rehearsal.

## Share the guide

In the Admin Portal open **API 资源**, select **管理** for the registered
API and choose **复制接入信息**. Share the JSON with the developer together
with the actual HTTPS endpoint. If the browser denies clipboard access,
focus the text box and copy manually. Use the audience for JWT checks,
one matching resource and qualified scope set for client requests, and
the local names for API permission checks. The list describes defined
permissions. It grants none.

Operators can publish the distribution's `docs/` tree on a documentation
host reachable by the intended developers. Preserve relative links. Use
a separate immutable URL per release or build. Check anonymous access
from the developer network before setting the optional top-level
`serviceDocumentation` in the Identity installation's `memberid.json`,
for example `https://docs.example.test/0.16.0/api-resource-integration.md`.
Use HTTPS without credentials, query or fragment. Restart Identity and
compare discovery's `service_documentation` with the **API 接入指南** link
after refreshing the resource list. MemberID never fetches the guide.
Keep the previous tree available for earlier installations and rollback.
Remove the setting before withdrawing a link.

For an offline installation distribute the matching docs tree and build
label with the JSON. Leave the setting unset when no suitable host exists.
Discovery then omits the field. The portal also omits the link if it cannot
read discovery and directs developers to the packaged guide instead.

## Register and approve

Use an enrolled confidential application that supports offline access.
In [API resources](management-api.md#oauth-api-resources), create Orders
and Inventory. Define a delegated permission named `read` with a clear
description in each. Leave Inventory's custom URI blank. For Orders,
verify `orders.example.test` in the owning organization and register
`https://orders.example.test/v1`. Copy the complete names from the portal.
The following IDs illustrate one installation.

| API | Copied scope | Expected sole JWT audience |
| --- | --- | --- |
| Orders | `https://orders.example.test/v1/read` | `7160a273-0f93-456d-988f-000000000005` |
| Inventory | `api://7160a273-0f93-456d-988f-000000000006/read` | `7160a273-0f93-456d-988f-000000000006` |

The API operator provides its Resource ID, trusted issuer and service
endpoint separately. Keep these settings together per environment. A test
installation can expose exactly the same HTTPS name and permission with
its own issuer, signing keys and resource identity.

1. Declare Orders in the application and request Inventory dynamically.
   Neither configuration nor enrollment supplies consent. Check the API
   owner's client restrictions on both registrations.
2. In [API access](management-api.md#reviewing-one-api), review the client
   and each recipient in the consuming organization. New and upgraded
   organizations require administrator consent by default. Choose eligible
   Members, approve on their behalf and explicitly include continued use
   if needed. The default **all** selection alone grants nothing.
3. In a separate organization with Member consent enabled, an eligible
   Member can approve an open, Member-consentable permission at first use.
   Refuse Inventory and confirm existing Orders access still works.
   Administrator-only permissions always require an administrator. A
   change to administrators only preserves existing valid consent.

## Request one token per API

Use the [authorization code flow](oidc.md) with the registered callback,
a fresh S256 PKCE challenge, state and nonce. The examples below show the
decoded API parameters only. Use standard form encoding on the wire.

- Send `scope=openid https://orders.example.test/v1/read` to select Orders.
  Adding `resource=https://orders.example.test/v1` selects the same API.
  Replacing that target with Inventory's default URI produces
  `invalid_target`.
- For both APIs send `scope=openid offline_access https://orders.example.test/v1/read api://7160a273-0f93-456d-988f-000000000006/read`.
  Obtain offline consent. Omit the resource indicators at authorization.
  Redeem the code once at `POST /oauth/token` using client authentication,
  the matching redirect URI and verifier, and
  `resource=https://orders.example.test/v1`. Omitting the selector when
  both destinations remain ambiguous returns `invalid_target`.
- Use the resulting refresh token with `grant_type=refresh_token` and
  `resource=api://7160a273-0f93-456d-988f-000000000006` to obtain Inventory
  access. Use the actual granted scope returned with each response.

| Check | Orders token | Inventory token |
| --- | --- | --- |
| Token response and issuing client's active introspection `scope` | `https://orders.example.test/v1/read` | `api://7160a273-0f93-456d-988f-000000000006/read` |
| Signed `scope` and recipient's active introspection `scope` | `read` | `read` |
| Signed and active introspection `aud` | Orders UUID only | Inventory UUID only |

Follow the [registered API JWT checks](oidc.md#jwt-profile-for-registered-apis),
including signature, issuer, type, lifetime, audience and local permission.
Apply the API's own organization and business rules. Reject an Orders
token at Inventory and in the test installation. For live checks send the
access token as `token` to `POST /oauth/introspect` using the issuer's
[verifier credentials](oidc.md#resource-server-introspection) for the API
and consuming organization. Repeat with the issuing client's credentials
to compare the two views. A valid verifier from the wrong API receives
only `{"active":false}`. Never send the ID token to the API.

Before sending a bearer token, compare the actual request's HTTPS origin
and route with the independently configured service endpoint. Verify the
server certificate for that hostname. Prevent automatic forwarding of
authorization headers to a new destination. After a domain handoff, stop
traffic until the API operator confirms the destination and recipient
again. A new domain holder can also obtain a valid certificate.

## Verify an API request

For an Orders read, configure the issuer, Orders UUID, accepted clients,
organizations and actor profiles independently of the request. The
following pseudocode shows where time checks fit in the
[resource server checks](oidc.md#resource-server-checks).

```text
claims = verifySignedAccessJWT(bearer, trustedIssuerKeys, RS256, accessTokenTypes)
require claims.iss == trustedIssuer and soleAudience(claims) == ordersId
require integerSeconds(claims.iat, claims.exp) and 0 < claims.iat <= now < claims.exp
if present(claims.nbf):
    require integerSeconds(claims.nbf) and claims.nbf <= now
require expectedIdentityAndActor(claims, ordersPolicy)
require "read" in localPermissions(claims.scope)
if ordersPolicy.requiresLiveCheck:
    status = introspectWithOrdersVerifier(bearer)
    require status.active == true and matchesThisRequest(status, claims)
    require currentTime() < status.exp
require currentTime() < claims.exp and canReadOrder(claims, order)
```

Reject errors and missing evidence. Match the organization, subject, client,
token use and any [service or delegation bindings](oidc.md#service-token-verification-contract).
For an introspection-only API, MemberID checks the JWT window. Check
`active`, `exp` and the [returned evidence](oidc.md#resource-server-introspection)
for this exact token on each request. An active response can omit `iat`
and `nbf`. Never fall back to offline checks on failure.

To avoid coupling either mode to issuance policy, avoid `exp - iat`
ceilings, copied maximum ages and lookups of the issuer's current limits.
An independent business rule can still require a recent confirmation or
[recent authentication](oidc.md#recent-authentication-at-a-resource-api).
A newly issued token alone proves neither.

### Integration and upgrade checklist

- Before enabling longer issuance, inventory clients, gateways, installed
  agents and API replicas. Check JWT library age settings, duration tests,
  token response parsing and any connection deadlines derived from tokens.
  Upgrade affected consumers first. Keep older tokens on their original deadlines.
- With one unchanged verifier, accept valid service tokens lasting 600 and
  3,600 seconds and exchanged tokens lasting 120 and 300 seconds. Include
  shorter tokens capped by the source grant. Clients should use the actual
  remaining `expires_in` and stop reuse by expiry.
- Reject future issuance, future `nbf`, invalid time ordering and requests
  at expiry. Reject a wrong signature, issuer, audience, missing permission,
  unexpected actor or wrong original client.
- Withdraw access and verify immediate denial when live checks are required.
  Test an unavailable verifier too. Offline checks alone can miss withdrawal
  for up to an hour for direct access or five minutes for delegation.
  Assess that exposure before rollout. Before reverting to older validators,
  stop longer issuance and drain incompatible tokens through their actual expiry.

## Upgrade before reusing identifiers

Inventory each installation separately on a restored copy. Repeat after
stopping writers. Keep token values and secrets out of the report.

| Inspect | Action |
| --- | --- |
| Client settings, examples, portal, generated SDK and BFF clients | Regenerate from matching contracts. Replace legacy `{resourceId}/read` requests with copied names. Legacy input still needs an explicit target. Parse URI-qualified responses even for legacy input. |
| Resource lists, API owner offers, declarations, consumer and service approvals, group restrictions and delegation mappings | Compare owner, Resource ID, permission and decision before and after upgrade. Verify [existing HTTPS names](database-upgrades.md#inventory-existing-https-identifiers). Retained names establish no domain ownership. |
| Scope IDs and consent | The upgrade binds current definitions and references within each resource. Existing preauthorization covers online use only. Check personal and organization consent independently. A withdrawn or recreated permission needs a new decision. Never reconstruct approval from a historical name. |
| Pending codes, active grants and refresh families | Apply the [renewal preflight](database-upgrades.md#preparing-the-oidc-renewal-cutover). Preserve unaffected online records and deadlines. Restart affected requests and obtain fresh offline consent for old renewal grants. |
| Signed tokens, gateways, offline verifiers and online introspection | Record the last URI-audience issuance, maximum expiry, clock tolerance, trusted issuer and expected Resource UUID. Test UUID audience and local permissions for every recipient. |

Follow the [coordinated cutover](oidc.md#moving-from-uri-audiences).
Keep the original reservations while stopping old issuers and draining
outstanding JWTs, including clock tolerance. Use the last actual expiry
for each profile issued by the previous installation. A signature and URI audience
can still match an old verifier during this interval. Do not mix issuing
versions or release names until all validators have switched and the
old tokens have expired. Reapply runtime grants during upgrade. Check
that an unexpired synthetic URI-audience token fails at the new verifier
and that a newly issued token works only for its intended API.

For recovery restore the [matching backup and binaries](database-upgrades.md#recover-an-unusable-deployment)
in isolation. Reconcile later withdrawals, consumed credentials, domain
changes, reservations and validator configurations before restoring
traffic. Repeat the drain for any profile still in circulation. Restoring
a database cannot recall a signed token.

## Change a name or change the owner

- **Staged change.** With the same owner, submit both HTTPS names in
  [customUris](management-api.md#changing-custom-https-identifiers).
  Compare both and the permanent URI against the same Resource and Scope
  IDs. Move clients, then submit only the new HTTPS name.
- **Direct change.** Submit only the replacement immediately. No implicit
  alias remains. Test the detached name in both `scope` and `resource`
  before reuse. Check that the new and permanent names work. The issuing
  client's introspection still reports the original spelling.
- **Different owner.** Register a second API with new Resource and Scope
  IDs. Even a platform administrator cannot transfer the first one.
  Approve the new recipient separately and migrate clients using its
  permanent URI. Release the old HTTPS name, clear other domain references
  and remove the old domain claim. The new owner must prove control with
  a fresh challenge. After cutover and verification an eligible owner can
  bind the released URI immediately. Check the endpoint again.
- **Authority check.** Old tokens and codes remain tied to the original
  recipient. An omitted refresh selector cannot redirect a grant to the
  new API. An explicit request can use an independent, current offline
  approval for the same application, Member and organization. Verify
  denial before that approval and success afterwards.
- **Retirement.** Suspend to pause issuance. [Delete and restore](management-api.md#recovering-a-deleted-api)
  within 30 days to retain IDs and surviving bindings. Verify withdrawals,
  credential expiry and domain dispute decisions still apply. Purge only
  after migration. It retires the IDs permanently, ends dependent grants
  including shared grants and releases remaining HTTPS names. Offline
  acceptance can continue until expiry.

## Rehearse locally

Use the [native integration setup](local-development.md) with PostgreSQL 18.
Run from the repository root in a POSIX shell.

```sh
MEMBERID_TEST_PATTERN='^Test(APIResourceTransition|QualifiedAPISelectors|RegisteredAPIJWT|Schema60OrganizationConsent|Schema60RenewalPreflight|OrganizationDomains|APIResourceSuspension|APIResourceRecycleBin|DomainReviewAPI|DynamicDelegatedPermissions|OrganizationAPIConsentPolicy|APIScopeSelectionAndIssuance|APIVerifierIntrospection)$' sh scripts/test-integration.sh
```

These fixtures use isolated issuers and databases, simulated DNS and
signed examples of the old wire profile. Check the deployed validator
inventory and actual network endpoints separately.
