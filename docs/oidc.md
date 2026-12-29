# OpenID Connect web-client profile

MemberID implements confidential web-client login using the maintained `github.com/zitadel/oidc/v3` provider. Register each application separately, use an exact redirect URI, and keep its secret on the application's backend. The [management CLI](management-cli.md) uses a separate operator-registered public native client. Its loopback callback follows [RFC 8252 section 7.3](https://www.rfc-editor.org/rfc/rfc8252.html#section-7.3). Browser-only public clients are not enabled in this profile.

For a same-origin application backend, see the [web session contract](web-sessions.md)
and its [acceptance matrix](web-sessions.md#acceptance-matrix). For an HTTPS
issuer and a local HTTP web app, see [local HTTP login redirects](operations.md#local-http-login-redirects).

If the callback sends the browser to another origin, follow the guide for a [separate web frontend](browser-authorization-redirects.md#from-an-api-callback-to-a-separate-web-frontend) or a [desktop loopback listener](browser-authorization-redirects.md#from-a-registered-https-callback-to-a-desktop-application).

## Changing login callbacks

The publisher controls the registered destinations for all organizations
using this client. Add the new address first. Use it for new requests and
redeem each code with its original `redirect_uri`. Remove the old address
once outstanding sign-ins have completed. See [RFC 9700 §2.1](https://www.rfc-editor.org/rfc/rfc9700.html#section-2.1)
for exact matching and the native loopback port exception.

The following in-flight behavior is provisional and may change. A
destination-only edit preserves existing sessions, API approvals, consent
and eligible refresh tokens. Pending requests and unredeemed codes continue
only for addresses that remain registered throughout. Removing an address
ends its pending work, even if the publisher adds it again. Restart those
sign-ins with a current address. MemberID never substitutes another callback.
Existing proof, client authentication, single-use and expiry checks apply.

## Endpoints and capabilities

Discover configuration at `ISSUER/.well-known/openid-configuration`.

| Purpose | Path |
| --- | --- |
| Authorization | `/oauth/authorize` |
| Token exchange | `/oauth/token` |
| Public signing keys | `/.well-known/jwks.json` |
| UserInfo | `/oauth/userinfo` |
| Current Member's organization (MemberID API) | `/api/me/organization` |
| Token introspection | `/oauth/introspect` |
| Token revocation | `/oauth/revoke` |
| RP-initiated logout | `/oauth/logout` |

Authorization uses `response_type=code`, mandatory PKCE `S256`, and the `openid` scope. Token exchange, introspection, and revocation require form-encoded POST bodies. Confidential clients default to `client_secret_basic`. Client Credentials also supports [signed client authentication](#signed-client-authentication). The protected management CLI exchanges its code with `client_id`, the original loopback callback and the PKCE verifier. Discovery advertises `none` for token endpoint authentication when an enabled CLI registration exists. Introspection also accepts [dedicated API verifier credentials](#resource-server-introspection). Revocation requires confidential client authentication. Query-string credentials, body client secrets, and combined client-authentication methods are rejected. ID Tokens and JWT access tokens use RS256 and a public-key-derived `kid`. Discovery advertises only the enabled profile, including the `org_id` claim and the evidence scopes of enabled clients.

Authorization responses support `query` (the default) and `fragment`, as advertised in Discovery. `form_post` and other response modes are not enabled and receive `invalid_request` before login. Clients must select one of the advertised modes; successful responses and interaction errors use that selected mode.

Only interactive confidential clients acting for a Member can opt into [offline renewal](#standard-refresh). Discovery advertises `refresh_token` and `offline_access` together when an enabled client can request renewal. The issuer requires client authentication on both code exchange for a Refresh Token and every refresh. A public CLI starts a new Authorization Code flow with PKCE when its access token expires. Client Credentials never issues a Refresh Token. See [constrained service delegation](#constrained-service-delegation) for Token Exchange. Implicit flow, password grants, dynamic registration, request objects, device flow, and iframe session checks are not enabled.

Malformed requests at the token, introspection, and revocation endpoints return HTTP 400 with the OAuth `invalid_request` JSON error, including repeated parameters, invalid form encoding, and requests exceeding the configured size limit. These responses retain the endpoint's no-store cache policy.

Client authentication failures at the token, introspection, and revocation endpoints return HTTP 401 with `WWW-Authenticate: Basic realm="MemberID"`. Token and revocation responses include the OAuth `invalid_client` JSON error. Successful requests and other protocol errors do not carry that authentication challenge.

Authorization requests using `request_uri` receive `request_uri_not_supported`, matching Discovery's `request_uri_parameter_supported=false`. The error is returned only to a callback registered for the identified client; unknown clients and unregistered callbacks receive a local error. An empty `request_uri` is treated as absent.

## Login and independent subjects

MemberID validates the application's authorization request and redirects the browser to a short-lived internal login URL. Its authenticated, encrypted context is bound to the issuer and the HttpOnly browser cookie. Form submissions also require the exact issuer Origin and a transaction-specific CSRF value. Logs at the issuer and reverse proxy should omit login query strings.

An application opening a specific workspace can add the optional MemberID authorization parameter `memberid_organization={organizationID}` to its normal `/oauth/authorize` request. Use the permanent organization ID. Keep the usual client ID, redirect URI, state, nonce and S256 PKCE. The server binds the selected organization to the validated authorization transaction before displaying login. An unavailable organization or one outside the client's admission policy cannot complete that launch. Omit the parameter on the application's generic homepage. Both Member tokens identify the selected Member's organization.

Opening the login page and selecting an organization create no authorization request row. A Member client with a registered organization goes directly to `/login/{organizationID}`. At the common `/login` entry, submit a password together with `username@slug` or `username@<full-organization-ID>` to sign in to one eligible organization in a single submission. With only a short username, or to use SMS, DingTalk or Feishu, enter the organization's login name or permanent ID in the organization form first. The same account shares a password attempt limit across entry points and suffix spellings. The selected page carries the permanent organization ID. Two selections from the same initial page share one interaction. Starting password, SMS, DingTalk, or Feishu authentication fixes the organization in PostgreSQL for the remainder of that interaction.

At the common entry, choose an eligible signed-in account or open **Add account**. For a new sign-in, choose a recent organization or **Use another organization**. With no recent organizations the login name or ID field appears first. **Use full username** opens password sign-in with a qualified name. **Choose an organization** and **Choose an account** return to their respective lists. A fixed organization skips the organization chooser. Adding another account explicitly requests credentials even when another Member of that organization is signed in.

**Choose an organization** goes directly to recent organizations or, when the list is empty, to the organization field. Before authentication starts, a choice made from a common OIDC entry can return to the original browser-bound request with its original deadline. This works without a referrer. Organization-bound requests and fresh personal verification stay scoped.

Successful interactive Member sign-ins remember recent organizations in an encrypted, HTTP-only cookie for the configured browser SSO lifetime. The cookie contains organization IDs only. Each organization appears once, with its current display name and slug or ID. The oldest shortcuts roll off as the ID list reaches its 2 KiB cookie payload budget. This does not limit signed-in accounts. Choosing a shortcut runs the same organization and application checks as entering its ID. Signing out leaves shortcuts in place. Use × to remove one shortcut or **Clear all** to immediately remove this browser's recent organizations. Clearing shortcuts leaves all accounts signed in. On a shared device, also use **Sign out of all accounts** before leaving. Later interactive sign-ins can add shortcuts again.

Without JavaScript the applicable forms are available together and submit normally. With JavaScript, a short username entered on the full username screen can follow the next organization choice in the same tab using temporary session storage. Password and SMS choices appear within the selected organization. Same-origin form submissions keep the phone and code inputs in place. The resend timer indicates when to request another code. A new code replaces the previous one and cannot extend the [original sign-in deadline](login-timeouts.md). If the request expires, restart from the initiating application or terminal. Personal sign-in can start again at `/login`.

With reusable SSO, displaying the Member and consent choices also leaves the request in the browser. Confirmation rechecks the displayed session and current eligibility, then records the completed interaction before the OIDC callback issues a code. Silent authorization follows the same completion path when policy permits. Concurrent confirmations and callbacks can issue at most one code per interaction. The original [browser deadline](login-timeouts.md) still applies after organization selection. After code expiry, cleanup retains the request ID long enough to cover any outstanding login link.

Login URLs, organization selection and qualified password usernames distinguish case-sensitive organization IDs from case-insensitive slugs. UUID-shaped slugs are reserved. A bare UUID is not currently an organization ID. An unknown ID never falls back to a slug lookup.

An organization’s current `/login/{slug}` is a bookmarkable GET alias. It resolves the enabled organization and redirects to the same issuer’s permanent `/login/{organizationID}` path, forwarding only the `request` parameter. The ID path checks the browser transaction and the client’s registered organization before presenting authentication methods. See [slug assignment](operations.md#provision-identities).

Organization login URLs return HTTP 404 for unknown or disabled organizations. If the organization lookup fails because of a database error, the login URL and organization selection form return HTTP 503.

Password, phone, DingTalk, or Feishu verification then establishes a server-side SSO session. A password identifies one bound Member in the selected or client-restricted organization. On the organization page, enter a short username or its full form, such as `casey@north`. When the username field loses focus or the form is submitted, a short name takes the current organization suffix in the visible username field so password managers can distinguish accounts at the same issuer. An organization without a slug uses its full permanent organization ID as the suffix. An explicitly ID-qualified username continues to work after slug assignment. A suffix for a different organization is rejected. Other methods may require the user to select from multiple eligible Members, but only within the selected organization.

Opening `/login` or `/login/{organizationID}` without an application transaction starts a direct Member account login. Its completion opens `/account?memberId=…` for the authenticated Member and does not create an OIDC grant or enter the management console. These URLs can be bookmarked for interactive use. Direct continuation reuses SSO only while the session satisfies the [Member account freshness policy](account-linking.md); an older session requires fresh authentication instead of offering a continuation that the account page would reject. Applications must still use the standard authorization endpoint rather than treating the organization login page as an API.

Opening a direct login page can consolidate legacy or parallel browser credentials. Neither loading the page nor choosing an organization starts a verification. Selection redirects to the stable organization URL. With a fresh SSO session, a Member can continue to the account page repeatedly. Each continuation checks the current session and eligibility in the selected organization, and the account page checks access on every visit.

Submitting a password, requesting an SMS code, or starting DingTalk or Feishu authentication creates a direct login transaction bound to the organization and browser. The [form](../internal/oidcprovider/direct_login.go#L58) and the [transaction](../internal/oidcprovider/direct_login.go#L166-L170) each use the [browser timeout](login-timeouts.md), 30 minutes by default. Each form can start one transaction. Separate organization pages can be open in parallel. Canceling a pending verification keeps its transaction in the same organization. Each provider process admits up to 12 authentication starts per browser cookie and 600 across all browsers per fixed one-minute window. At either limit a start returns HTTP 429 with `Retry-After: 60`. Entry pages, SSO continuation and existing transactions remain available. The counters reset on process restart. Expiry cleanup removes completed and abandoned transactions.

The confirmation page shared by OIDC, SAML and direct sign-in identifies the destination, the selected organization and the verified account, including when reusing SSO. SMS shows a masked phone number. Password shows the username qualified by its own organization's current login suffix. For DingTalk and Feishu, MemberID retains the name returned during verification in the login transaction and session when available. Without a usable name, including in older sessions, the page shows only the verified method. These display labels do not add claims or SAML attributes.

### Sign-ins in this browser

The personal account center groups verified methods by Member and puts the active account first. **Account details** shows permanent identifiers for equal names. On longer lists, search all the available rows or reveal the next group. Without scripting all rows remain accessible. **Manage sign-in methods** opens settings for the current Member. After the fresh authentication window closes, **Verify again** binds the new check to that Member. Selecting another account in a different tab invalidates the old verification form. An application sign-in offers only its own eligible choices and does not change a separate client session.

Open `/login` without an application request to see current sign-ins, their verified methods, account labels and verification times. **Add account** starts a separate verification. If no Member is eligible after verification, use **Use another account**. There is no account-count limit. Password, SMS and login-start rate limits still apply. Adding or choosing an account leaves previous expiry times and existing application sessions unchanged. The first login can establish the active personal account. Adding an account preserves that selection. Use **Switch account** to change it or **Use this method** to select another verified method for the same Member. Reauthentication for the active Member may refresh that Member’s evidence. An unavailable selection requires a new choice.

The browser normally carries one opaque HttpOnly inventory cookie and an encrypted selection cookie. Initial sign-in, personal reauthentication and account switching use the same selection format. The selection alone cannot authenticate. A legacy session secret remains readable and becomes a selection when its sign-in is imported into an inventory or renewed. The pre-login browser identifier cannot open a sign-in. Each verification issues a new inventory containing the live sign-ins presented with that request and the new verification. The database stores the inventory digest and an independent deadline for each association. An older cookie cannot see later additions. A lost response leaves the previous inventory usable. Concurrent responses have distinct names, so neither replaces the other's additions. The next login page combines them. Legacy per-verification cookies are imported the same way. Listing or combining sign-ins never renews them. Expired entries are removed by the regular Identity cleanup.

For OIDC and SAML, MemberID groups eligible choices by Member within the issuer and shows the latest eligible verification for each distinct authentication factor. Earlier verifications still back their own grants and pending interactions. An enrolled method alone never appears as verified. The chooser checks the application's organization, active bindings, allowed methods and identity sources. Shared applications can offer separate Members explicitly bound to the same phone. Organization-specific requests show only the requested organization. Phone-only factor clients do not require a Member.

Selecting a method binds that interaction to its sign-in and Member. With one eligible option in a selected organization the confirmation page shows it directly. Selection and confirmation recheck eligibility. Independent authorization transactions may establish different relying-party sessions. A personal account switch cannot retarget those transactions. Each OIDC grant remains tied to its originating sign-in. Ambiguous silent requests require interaction, including when multiple methods represent one Member.

The stable account key is `(iss, sub)`, where ordinary clients receive the independent Member identifier as `sub`. Two Members using the same verified phone remain two subjects. Display names and contact attributes must not be used for account matching. A managed address can change or be reassigned. Never use email alone for account linking, access decisions or recovery.

Use a distinct issuer for a separate installation with a fresh database. Always store the issuer alongside the subject, including for the installation administrator. Follow the [schema 38 cutover](database-upgrades.md#system-organization-and-root-cutover) for pre-existing root accounts.

Use **Decline access** to reject the pending authorization or **Cancel sign-in** to stop before approval. MemberID returns `access_denied` to the validated application callback and retires that request. A separate **Add account** action returns to authentication within the interaction. Neither declining nor choosing a different account withdraws existing approvals.

### Identity information covered by consent

The client requests [scopes](https://openid.net/specs/openid-connect-core-1_0.html#ScopeClaims).
Consent or applicable preauthorization covers the information described
below for that client and recipient. A claim also requires a supported
flow and an available value. The same descriptions apply when requesting
UserInfo alongside an API. Use the UserInfo access token for UserInfo.
An API token cannot retrieve the profile.

| Scope | MemberID disclosure |
| --- | --- |
| `openid` | Sign in with a stable Member ID as `sub` and the Member's organization ID as `org_id` in the ID Token. UserInfo identifies the same subject. A factor registration identifies the sign-in method instead and has no Member profile. |
| `profile` | UserInfo returns the Member's display name as `name` and, when assigned, the current organization login name as [`preferred_username`](#member-usernames-through-userinfo). No avatar, birth date or additional directory fields are covered. |
| `phone` | Only a phone sign-in supplies `phone_number` and `phone_number_verified=true`. Signing in by another method does not share a stored or upstream phone number. |
| `email` | UserInfo can return the [managed organizational address](#managed-email-through-userinfo) as `email` with `email_verified=false`. |
| [`groups`](#group-memberships-through-userinfo) | UserInfo returns only IDs of current memberships visible to this application. |
| `offline_access` | Requests renewal while the Member is away. It adds no identity fields. |

Changing a display name or a verified number within this disclosure does
not require another approval. Authentication and eligibility checks still
apply. Request missing scopes through [incremental consent](#remembered-consent),
including the new disclosure for `email`. Declining a new scope
leaves earlier approvals intact.

Expanding a disclosure requires new authority. Previous `email` approvals
cannot authorize future email release. A stored value or a mapping such
as [administrator-managed SAML email](member-email.md) cannot extend OIDC
consent or establish mailbox ownership. Applications requiring email-based
provisioning must use an explicit account-linking or provisioning process.

After verification, interactive sign-in preselects the Member when exactly one identity is eligible. Interactive consent is required for permissions without [applicable approval](#remembered-consent). `prompt=consent` still requires confirmation. `prompt=login` and `max_age` require appropriate fresh authentication. `prompt=none` returns a standard interaction error when authentication, consent, or an unambiguous eligible Member is unavailable. An existing session does not silently select one of several organization identities.

Use an `id_token_hint` issued to the requesting client by this issuer. MemberID validates the signature, issuer, authorized party, audience and ID Token profile. The hint must include a subject of the client's registered kind, an access token hash and a session identifier. An unrelated client's token or an access token is invalid. Completing authentication as a different Member or factor returns `login_required` to the registered callback. This also applies to silent authorization.

For ordinary Member clients, a `login_hint` containing a complete valid Member ID
narrows selection to that Member among the current authentication factor's
eligible bindings and registered client organization policy. It supplies no
authentication or membership evidence and cannot override `id_token_hint`.
Unrecognized hint formats are ignored. With `prompt=none`, an unavailable hinted
Member returns `interaction_required`; missing or expired authentication returns
`login_required`. A preauthorized client can reuse valid SSO to select that one
Member without another SMS challenge. The [Admin Portal identity switch](admin-portal.md#personal-identity)
uses this standard authorization flow and separately checks management access.

A separately registered `subjectKind=factor` client may receive a verified phone-factor subject before membership exists. This policy requires an operator-selected evidence scope and fixed audience. It does not create a Member or grant access to an organization. Ordinary clients cannot request this subject mode themselves.

During online verification, the token record must be unambiguous. Its client, Member, organization, authentication factor and session must agree with the grant and the verified sign-in. A Member grant identifies the same Member across allowed authentication methods. A factor grant has no Member or organization. An application using client credentials has its own [management identity](management-api.md) in each organization.

## Remembered consent

The consent page can show a [publisher domain](management-api.md#application-publisher-domains)
selected by the application's owner. Verification demonstrates control of
that DNS name. It does not certify the application or its operator's legal
identity. The name is display information only. Changing it neither grants
access nor withdraws existing consent. Tokens carry no publisher domain.

MemberID checks the selected organization and Member, registered client, recipient and each permission. Sign-in admission, enabled status, group selection, resource policy and organization eligibility still apply. An approved set covers the same or narrower request on another device after authentication. Declining an expansion preserves earlier decisions. Use `prompt=consent` for explicit review or `prompt=none` for a silent attempt. Missing consent in an otherwise eligible silent attempt returns `consent_required`.

An informed decision for an eligible confidential client includes continued use while the Member is away, even if the request asks for online access only. This prior authorization supplies the conditions for reuse under [OpenID Connect Core §11](https://openid.net/specs/openid-connect-core-1_0.html#OfflineAccess). An offline grant still requires `offline_access`. Old online approvals, public clients and ordinary registration alone cannot supply this authority. For registered APIs the [consuming organization](management-api.md#api-access-decisions) may independently approve continued use for eligible Members. A delegated actor and target require approval of their specific mapping.

In **Account center → Access → Application permissions**, review or withdraw an individual approval after recent authentication. Ending a grant, revoking all sign-ins or signing out leaves approvals intact. Withdrawing one source retains permissions continuously covered by another applicable source. A gap permanently removes the permission from existing codes, issued access tokens and implicit renewal. A fresh approval can support a [new, explicit request](#request-a-later-approved-api-permission) using an otherwise valid Refresh Token. A token signed for a lost permission fails online validation, while offline verification may still accept it until expiry. Renewal can retain independently covered API scopes. Withdrawing a required identity permission or delegation ends dependent grants. The issuer records the Member, client, permission, recipient and withdrawal outcome.

## Member usernames through UserInfo

With `profile`, UserInfo reads the Member's [canonical login name](administration.md#organization-scoped-passwords)
on each request. A Member who signs in by phone can have a username even
without a password. If no active login name is assigned, UserInfo omits
`preferred_username`. It never derives a fallback from another sign-in method,
an email address or `sub`. ID Tokens and access tokens omit this claim.

**Upgrade impact.** Earlier versions returned the Member ID in this field.
Existing `profile` approvals now cover the actual username without another
prompt, including names [assigned from directory data](management-api.md#initial-directory-usernames).
Existing tokens and sessions remain valid. Assignment and rename take effect
on the next UserInfo request, including with an already issued access token.

Before upgrading, move any account lookup, permission check or revocation
that relies on this field to the validated [issuer and subject](https://openid.net/specs/openid-connect-core-1_0.html#ClaimStability).
Verify that UserInfo `sub` matches the ID Token. Treat `preferred_username`
as optional display data. Two organizations can use the same name, and
another Member can take a released name immediately. Keep these checks
and account links if rolling back to a version that returns the UUID.
The [Grafana configuration](#grafana-generic-oauth-acceptance) continues
to use `sub` for login.

## Managed email through UserInfo

Request `openid email` for an ordinary Member. If specifying resources,
include the exact UserInfo endpoint and request an access token for that
recipient. The ID Token, access tokens, factor subjects and application
credentials carry no email attributes. Check that the UserInfo `sub`
matches the validated ID Token before using any profile information.

```json
{"sub":"2d741074-198d-4625-92db-57ab58927651","email":"alice@example.test","email_verified":false}
```

The [consuming organization](management-api.md#oidc-email-sharing) controls
each use. Disabled uses accept the compatibility scope without sharing
either field. Member consent requires an informed approval. Organization
preauthorization covers eligible Members online. Other scopes can still
require confirmation. A generic client waiver cannot approve the new
disclosure. Explicit prompts, silent requests and offline use follow the
[normal consent rules](#remembered-consent). Declining a request preserves
earlier approvals. A request started before sharing was enabled and its
codes, access tokens and refresh grants cannot acquire the new disclosure.
Start a new authorization to request it.

UserInfo reads the current [managed address](member-email.md) on each
call. A first assignment or edit takes effect within continuous approval.
Clearing the value, dropping the scope or losing coverage omits both fields
and preserves other independently authorized information. Reapproval after
a gap cannot restore disclosure on an old grant. Previously returned data
and downstream sessions remain under the recipient's control.

When both the Member and the organization approve email sharing, withdrawing
personal approval leaves the organization's online approval in effect.
**Account center → Access → Application permissions** shows that remaining approval.

The address is the Member's preferred organizational contact. Administration
alone provides no evidence of mailbox control. See [OIDC Core §5.1](https://openid.net/specs/openid-connect-core-1_0.html#StandardClaims).
Clients requiring an address for provisioning or sign-in must handle absence,
conflicts and reassignment while preserving the stable issuer and subject.

### Grafana Generic OAuth acceptance

[Generic OAuth](https://grafana.com/docs/grafana/latest/setup-grafana/configure-access/configure-authentication/generic-oauth/)
requires an address even for repeat login. Configure a single trusted issuer,
`scopes = openid profile email`, `login_attribute_path = sub`, `use_pkce = true`,
`auth_style = InHeader`, `validate_id_token = true` and the discovered
authorization, token, UserInfo and JWKS endpoints. Leave
`oauth_allow_insecure_email_lookup` disabled. Check existing account
associations before enabling sharing or reassigning an address.

To enable the `grafana` integration test tag, set `MEMBERID_TEST_GRAFANA`
to the absolute path of the installed Grafana executable under its
distribution's `bin` directory. Run
`MEMBERID_TEST_PATTERN='^TestGrafanaManagedEmail$' sh scripts/test-integration.sh`
with the [native integration prerequisites](../CONTRIBUTING.md#postgresql-integration-tests).
The optional check starts an unmodified server with an isolated SQLite
database and automatic sign-up. It uses loopback HTTP and synthetic Members
in two organizations. Use HTTPS for deployments.

Grafana OSS 13.4.1 on Windows completed the callback with an unverified
managed address. Its authenticated `/api/user` returned the same account
ID on first login, repeat login and an address change. A different Member
with the same address obtained no session while the address was occupied.
After the original account synchronized its new address, the other Member
received a distinct account. Declining disclosure, clearing the address
and disabling sharing each left a fresh browser session unauthenticated.
These checks used HTTP cookie jars. They do not test interactive browser
rendering or revocation of existing Grafana sessions.

## Group memberships through UserInfo

Every ordinary interactive Member client can request `scope=openid groups`. Existing registrations need no new option. Discovery lists `groups` as both a scope and a claim. Normal consent applies, including `prompt=consent` for preauthorized applications. The consent screen describes group membership without naming groups. The using organization controls its [visibility list](management-api.md#oidc-group-visibility) independently of sign-in admission and directory permissions.

An application that needs names or groups outside the current Member's memberships can use the separately authorized [SCIM group directory](scim.md#group-reads). It shares the visibility list and requires an organization-specific application token. The `groups` scope alone grants no directory access.

Use the access token at the discovered UserInfo endpoint. An authorized response can contain the following fields.

```json
{"sub":"2d741074-198d-4625-92db-57ab58927651","groups":["08ebc57a-1588-4bea-9783-54ffad5d0ecf"]}
```

- An omitted `groups` claim means no group disclosure. This includes missing scope, an access token narrowed on refresh and factor-only subjects.
- An empty array means the lookup succeeded and the Member has no visible memberships. A nonempty array contains every matching permanent group UUID. Treat it as a set. Names, rosters and MemberID management roles are private.
- A lookup failure returns HTTP 503. Retry later and withhold access that requires a verified membership. Invalid or revoked access tokens return HTTP 401.

MemberID reads the current intersection on every request. Membership changes and visibility changes in either direction apply to an existing valid grant on its next lookup, without renewed consent. A visibility change cannot grant a missing scope. Group renames preserve IDs. Deleting and recreating a group produces a new ID. Applications decide their own permissions, session limits and cache lifetimes.

The membership array is absent from ID Tokens and access tokens. The access token's scope string can contain `groups`. With explicit resources, include the exact UserInfo endpoint in the authorization and select it for the UserInfo token. A separate token for a registered API cannot read UserInfo. Request custom authentication evidence separately. Old evidence authorizations require a [new authorization after upgrade](database-upgrades.md#reserved-groups-scope).

## Member organization in ID and access tokens

Request `openid` to sign in a Member. The signed ID token and access token each carry `org_id`, the immutable organization ID of the Member identified by `sub`. Both values come from the grant, including when a shared application belongs to another organization. Two Members of one organization share its `org_id` and have distinct subjects. A person using separate Members of different organizations receives distinct subjects and organization IDs. A valid refresh retains the same organization even after optional scopes are dropped or the organization is renamed. Factor-only tokens omit `org_id`. UserInfo continues to return the requested profile claims.

**Client migration.** Remove `memberid.organization` from authorization and refresh requests and read `org_id` in newly issued tokens. Authorization ignores the retired scope if an older client still requests it alongside `openid`. A refresh can omit `scope` to retain the remaining scopes of an existing grant. Remove `--allow-organization-scope` from registration scripts and `allowOrganizationScope` from management requests. During a rollout, clients that accept older, still-valid tokens can temporarily read the former `organizationId` claim when present after validation. The management API retains its existing `organizationId` field.

The following Go callback uses the same verification path as the MemberID console. Configure `party` with the exact expected issuer and client ID, issuer discovery and JWKS, and a nonce verifier bound to the stored authorization transaction. Check the returned state and retrieve the original PKCE verifier before exchanging the code.

```go
tokens, err := rp.CodeExchange[*oidc.IDTokenClaims](ctx, code, party, rp.WithCodeVerifier(pkceVerifier))
if err != nil {
    return err
}
claims := tokens.IDTokenClaims // Verified signature, issuer, audience, expiry and nonce.
organizationID, ok := claims.Claims["org_id"].(string)
if !ok || organizationID == "" {
    return errors.New("missing Member organization in ID token")
}
return openWorkspace(claims.Issuer, claims.Subject, organizationID)
```

The relying party maps the verified organization to its workspace and checks the Member's permissions there.

### Read the organization's display name

A Member application can request `scope=openid organization.read` and use the granted access token to read the current Member's organization on demand.

```http
GET /api/me/organization HTTP/1.1
Host: auth.example.test
Authorization: Bearer <access-token>
```

```json
{"organizationId":"7160a273-0f93-456d-988f-000000000001","displayName":"Example Team"}
```

The endpoint takes no parameters. The Member bound to the grant determines the organization, including for a shared application owned by another organization. A new request after a rename returns the current display name with the same organization ID. Use the verified issuer and organization ID to identify a workspace. The display name is returned only by this API.

Discovery advertises `organization.read` for Member clients. When the client omits `resource`, the access token includes the issuer's UserInfo and current-organization endpoints as audiences. Add `profile` to read the Member's display name from UserInfo. Dropping `organization.read` on refresh removes the organization endpoint from subsequent tokens in that family. To authorize a separate evidence API at the same time, request the two resources explicitly.

Send a bearer access token issued for this endpoint. Invalid, revoked or wrong-audience credentials receive HTTP 401. A valid credential for this audience without a Member's `organization.read` permission receives HTTP 403. The permission covers only this Member's organization ID and display name.

Protected Member clients registered with `--system --management-access` can request `memberid.management` for the exact resource `ISSUER/management`. The [management API guide](management-api.md#signed-in-member-access) describes registration and credential use. Management role assignments remain private to MemberID.

Confidential registrations with explicit `clientCredentials` opt-in can request a [management access token for an organization-specific application identity](management-api.md#unattended-application-access). This grant requires an explicit assignment and issues no ID Token or Refresh Token.

## Signed client authentication

For `grant_type=client_credentials` at `POST /oauth/token`, an Application
can opt into `private_key_jwt` by [registering a public key](management-api.md#service-keys).
Direct Service Account clients always require a key. Authentication alone
grants no access. Management and SCIM require an authorized Application.
Use the same method for service-bound Token Exchange, introspection and
revocation. Member code exchange and renewal retain their existing methods.
Discovery lists `private_key_jwt` with ES256 when an eligible key exists.

Use the [JWT client authentication profile](https://www.rfc-editor.org/rfc/rfc7523.html#section-3.2)
with the [updated audience requirement](https://www.rfc-editor.org/rfc/rfc10070.html#section-4)
and [asymmetric authentication guidance](https://www.rfc-editor.org/rfc/rfc9700.html#section-2.5).
Send the following form fields alongside the grant, organization, resource
and scopes over HTTPS. Omit Basic authentication and any secret.

```text
client_id=<registered client ID>
client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer
client_assertion=<compact signed JWT>
```

Sign using ES256 with the registered `kid`. Use `typ=client-authentication+jwt`.
Omitted type or `JWT` is accepted for interoperability. No additional headers
or key locations are accepted. Set both `iss` and `sub` to the client ID.
Set `aud` to the exact discovered issuer as the only audience. Supply current
`iat` and future `exp` in integer epoch seconds, at most 120 seconds apart,
optional `nbf` no later than now and a fresh random `jti` (1–128 bytes).
Send only these claims. Keep clocks synchronized. All replicas share the
client's used ID digests across key rotations until expiry. Generate a new
assertion for each attempt, including after a denied grant. Keep private keys
local and exclude credentials, assertions and token bodies from logs.

## Autonomous service access

Approve the [service path](management-api.md#service-access-and-hosting-trust)
and [API permissions](management-api.md#application-only-api-grants). Send a
form-encoded HTTPS POST to `/oauth/token` authenticated by that client.
Applications without registered service keys use HTTP Basic. A scheduled
job using its own registered key sends these fields alongside the signed
client authentication fields (shown before form encoding).

```text
grant_type=client_credentials
memberid_organization=<consuming organization ID>
memberid_service=account
resource=https://catalog.example.test
scope=https://catalog.example.test/read
```

| Acting subject | `memberid_service` | `memberid_binding` | Authenticated client |
| --- | --- | --- | --- |
| Local Application Identity | `application` | Omit | Application |
| Hosted Service Account | `host` | Exact approved Trust Binding ID | Hosting Application |
| Independent Service Account | `account` | Omit | Account's direct client |

Choose one path explicitly. Use space-separated, fully qualified permissions
from one API. The optional `resource` must select the same API. The issuer rejects malformed
selectors (`invalid_request`), a mismatched audience (`invalid_target`),
unapproved paths or permissions (`invalid_scope`) and invalid credentials
(`invalid_client`). No partial success or fallback is available. The response
contains a Bearer access token valid for up to one hour, scope and remaining lifetime. It creates no
Member session, personal consent, ID Token or Refresh Token.

For either new profile the issuing client can POST `token` to
`/oauth/introspect` or `/oauth/revoke` using its current service credentials.
Use a fresh assertion each time. Revocation covers that token. An unrelated
token gives an inactive result or a successful no-op revocation. A scoped
[API verifier](#resource-server-introspection) can check current authorization.
Ordinary key rotation preserves issued access. Compromise blocks linked
tokens online. Reapproval cannot restore withdrawn access. Offline validation
can still succeed until expiry. See the [verification contract](#service-token-verification-contract).

## Directory application access tokens

The issuer reserves its exact `/scim/v2` resource for the
[read-only SCIM directory](scim.md). Token issuance, introspection, revocation,
SCIM discovery, [display name lookup](scim.md#display-name-lookup), Users,
Groups and [EnrolledOrganizations](scim.md#enrolled-organization-reads)
support this audience.
The token grants no management or UserInfo access.

Use an ordinary confidential Member application with Client Credentials
enabled. The organization must own or explicitly enroll the application.
Blocking interactive sign-in leaves an enrolled backend eligible.

For known IDs, request `scope=memberid.names.lookup` explicitly using the
calling application's owner as `memberid_organization`. Its existing
Application Identity can get this scope without an assignment. No other
scope is implied. For mixed reads, select the owner or an enrolled customer
and add the approved Member or Group scopes, for example
`scope=memberid.names.lookup memberid.members.lookup`. Each additional
permission requires its existing administrator grant. Earlier tokens keep
their original scopes. Revoke a Member or Group grant independently of
name lookup. Withdrawing the caller's enrollment ends its directory tokens
for that customer, including after re-enrollment.

Authenticate with `client_secret_basic` or the registered [signed method](#signed-client-authentication) at `POST /oauth/token`. Send a
form-encoded body. This example shows decoded values for one known-ID lookup.

```text
grant_type=client_credentials
memberid_organization=11111111-1111-4111-8111-111111111111
resource=https://id.example.test/scim/v2
scope=memberid.members.lookup
```

Use exactly one organization, one [resource indicator](https://www.rfc-editor.org/rfc/rfc8707.html)
and one nonempty, space-separated set of approved scopes. An extra resource
or unapproved scope rejects the whole request.

| Scope | Authorized directory operation |
| --- | --- |
| `memberid.names.lookup` | Resolve current names for known IDs within the [visibility rules](scim.md#display-name-lookup) |
| `memberid.members.lookup` | Read a Member by permanent ID |
| `memberid.members.read` | Look up, search and enumerate Members |
| `memberid.groups.read` | Read selected groups without rosters |
| `memberid.enrollments.read` | Read this application's current organization enrollments from its owner organization |

The [Client Credentials response](https://www.rfc-editor.org/rfc/rfc6749.html#section-4.4.3)
contains a Bearer access token valid for at most 600 seconds. It contains
neither an ID Token nor a Refresh Token. The subject identifies the application
in the selected organization. The signed `scope` claim records issuance.
Every directory read must check current authority in the same database
snapshot as the returned data.

Only the issuing client can [introspect](https://www.rfc-editor.org/rfc/rfc7662.html)
or [revoke](https://www.rfc-editor.org/rfc/rfc7009.html) this token. Submit it as
`token` to `POST /oauth/introspect` or `POST /oauth/revoke` with the same
client authentication. Active introspection reports the remaining scopes.
For example, reducing Member read to lookup leaves lookup and any independent
group grant intact. Restoring full read requires a new token to enumerate.
When no permission survives, introspection reports `active: false`. Withdrawal,
client credential rotation and client or organization disablement invalidate
affected tokens. Re-enabling a client or organization cannot restore them.

## Registered API identifiers

The [integration walkthrough](api-resource-integration.md) compares token
responses, signed claims and introspection for two APIs exposing `read`.

Every API has a permanent `api://{resourceId}` identifier even when its
owner also registers one or more HTTPS URIs. Copy the qualified scope from the
API Resource, including the final local name. Use the resource UUID in
the default URI and keep the separate permission UUID out of OAuth.
Configure the API endpoint independently of these identifiers. During
[a URI migration](management-api.md#changing-custom-https-identifiers),
switch to the new qualified name before the owner releases the old one.
Existing signed tokens retain their UUID audience. The issuing client's
introspection result retains the names returned at issuance.

MemberID validates the entire request against the registered resources and
approvals before applying [Member eligibility for registered API
scopes](authorization-boundaries.md#member-eligibility-for-registered-api-scopes).
Only eligible permissions and their recipients reach consent. If no requested
API permission is eligible, authorization returns `access_denied`, even when
UserInfo was also requested. The same rules apply to `prompt=none`. Silent
authorization still requires a valid sign-in and the applicable consent.

The [consuming organization's policy](management-api.md#organization-consent-policy)
controls who may approve new delegated permissions. With Member consent
enabled, an eligible Member can authorize a permitted scope without
waiting for an administrator to select it first. Switching to administrators
only preserves existing valid consent. A silent request can reuse that
consent. Neither silent authorization nor refresh can create consent.
An explicit withdrawal or Member restriction still applies.

An [administrator-only permission](management-api.md#who-can-consent)
requires approval on behalf of eligible Members in the selected organization.
If an otherwise eligible request lacks that approval, both interactive and
silent authorization can return `consent_required`. Ask the organization's
administrator to approve the permission, including continued access if the
client requests `offline_access`, or start again with fewer scopes. Forcing
the consent prompt cannot replace this decision. Code redemption and
implicit renewal retain only continuously covered permissions. A separate
[explicit request](#request-a-later-approved-api-permission) can use a
later approval for offline access. Online validation rejects a token if
any permission it carries loses coverage. Offline validation can continue
until expiry.

Send the published `{resourceUri}/{localName}` as a scope. For example,
`scope=openid https://api.example.test/orders/read` selects Orders without
a separate resource indicator. A client can also specify the target using
[RFC 8707](https://www.rfc-editor.org/rfc/rfc8707.html#section-2).
The scope prefix and `resource` may differ when both currently identify
the same API. Use matching names in new configurations.

By default an application can request a newly published delegated
permission without a separate API owner decision. An explicit
[client restriction](management-api.md#client-eligibility-for-delegated-requests)
can deny it even after consent. Existing APIs retain their earlier
restrictions. An open permission still requires an eligible application,
organization and Member, with applicable consent.

[Static declarations](management-api.md#application-declarations) let
administrators review an application's intended permissions before sign-in.
Request the actual permissions by their qualified names in the authorization
request. Removing a declaration does not revoke already approved access.
Stop requesting unused permissions and arrange withdrawal with the
consuming organization when access should end.

### Request a delegated permission at first use

The static list is optional for delegated API permissions. For example,
request `openid https://api.example.test/invoices/read` at sign-in. When
the Member chooses Export, start a new authorization request with
`openid https://api.example.test/invoices/export`. The client may also
include `https://api.example.test/invoices/read` if it needs both scopes
on the new token. A normal request reuses current consent and records
only missing decisions. Refusal leaves earlier read access unchanged.
Use `prompt=consent` for explicit confirmation. Include `offline_access`
when approval must cover offline use.

The request leaves application settings and organization restrictions
unchanged. An eligible signed-in Member gets `consent_required` on a
silent request without sufficient approval. If an administrator must act,
provide the application ID, resource ID and requested names for
[review](management-api.md#reviewing-one-api) and start again after consent.
An unknown or application-only permission is an invalid scope. A client
with no permitted scopes for the API has an invalid target. An explicit
withdrawal remains binding. A refresh request cannot supply missing consent.

After [approval](management-api.md#api-access-decisions), an interactive
Member client can include these decoded fields with its normal Authorization
Code and PKCE parameters. Omit `offline_access` for access without renewal.

```text
resource=https://api.example.test/reports
scope=openid offline_access https://api.example.test/reports/read https://api.example.test/reports/publish
```

The same fields in a query or form body use standard form encoding.

```text
resource=https%3A%2F%2Fapi.example.test%2Freports&scope=openid+offline_access+https%3A%2F%2Fapi.example.test%2Freports%2Fread+https%3A%2F%2Fapi.example.test%2Freports%2Fpublish
```

Match the decoded permission up to its last slash exactly. For example,
the URI `https://api.example.test/v%2F1/` gives the permission
`https://api.example.test/v%2F1//read`. Encode its literal percent sign
as `%25` in the form. Changing a slash, case or escape changes the
identifier. MemberID never follows the URI.

- Multiple APIs can share one authorization. Omit `resource` to infer
  targets from qualified permissions or send one value per target. Include
  UserInfo explicitly when combining it with APIs. Select one API per token
  using a qualified subset or one `resource`. Unknown, repeated,
  conflicting or ambiguous targets return `invalid_target`.
- Use only approved permissions on the selected API. A bare name such
  as `read` cannot select an API. Duplicate permissions, including two
  spellings of the same permission, and permissions outside the allowed
  set fail with `invalid_scope`. Scope UUIDs cannot replace names.
- Existing clients can still request `{resourceId}/{localName}` with an
  explicit target. Use one naming form per request. Update parsers to
  expect URI-qualified response names even for these older requests.

Every successful API token response includes the actual `scope` set.
For each permission, MemberID retains its requested URI prefix, then
prefers an explicit `resource` if no prefix was supplied. With neither,
MemberID uses the original authorization's prefix if still bound, or
the original resource's permanent URI. An explicit stale selector fails.
Neither a URI nor its reassignment transfers an approval. Issued access
tokens keep their original response names independently of later edits.

When a shared client omits `memberid_organization`, the provider checks the consumer decision when the Member selects an organization. Each authorization displays the client, recipients, identifiers to be shared and requested permissions with descriptions. [Remembered consent](#remembered-consent) applies to each permission.

Redeem the code once for the indicated API. Its access token carries the Member subject, `org_id` and only the authorized API scopes. The ID Token authenticates the Member to the client. A refresh request can select a subset of the API scopes without changing the original approval. A registered API token does not grant UserInfo access.

A grant keeps a UUID reference to each directly approved API and a separate optional reference to its delegation. Resource, approval, client and delegation changes use those links for revocation. Selecting an audience or narrowing a token during refresh leaves the original grant links intact. The saved protocol snapshot retains the permissions and revisions reviewed at issuance.

MemberID checks uninterrupted approval for the requested permissions at interaction, code redemption, renewal and online token validation. Expanding an offer or selection leaves existing grants and limits unchanged. Losing a required permission or disabling a registration stops affected pending authorizations, invalidates their codes and prevents renewal of the affected grants. Reapproval cannot revive them. Members can identify and revoke an individual grant in **My sign-ins**. That ends renewal and online acceptance for that grant. A subsequent authorization checks current eligibility and remembered decisions. An API checking only an offline signature and claims may accept an already issued token until expiry. Its own business authorization rules still apply.

### When a Member loses one permission

The using organization can restrict an approved permission to selected
Members and groups. Losing the last matching path ends that permission for
pending requests, codes and grants. Rejoining requires a new authorization
to regain it. Other continuously eligible permissions survive. If none
remain and there is no separate UserInfo audience, redemption and renewal
return `invalid_grant`. A withdrawal of application admission or a required
approval still ends the entire affected grant.

On redemption or rotation, request one resource. Omit `scope` to receive
all still-effective permissions for that resource. Check the returned
`scope` before using the token. If only other recipients remain usable,
selecting the lost resource returns `invalid_target`. An explicit subset
must contain only distinct, effective permissions for the chosen resource.
After `invalid_target` or `invalid_scope`, retry a valid selection with
the same unused code or a valid Refresh Token. A successful exchange
preserves the original default selection and any hard deadline. Earlier Refresh
Tokens keep their own expiries.

Issuance and withdrawal serialize on the client. A committed withdrawal
limits subsequent issuance. [Introspection](#resource-server-introspection)
rejects an entire token containing a lost permission and delegated tokens
that depend on it. A token containing only retained permissions stays
usable. An offline API can still accept an already signed token until
its expiry. It checks the audience and local scopes and enforces its
own record-level rules without receiving group identifiers, polling or
querying a directory.

## Combine UserInfo and registered APIs

Use the exact `userinfo_endpoint` from discovery as a [resource indicator](https://www.rfc-editor.org/rfc/rfc8707.html#section-2.1) to select UserInfo. With explicit resources, `openid` still requests an ID Token. It does not implicitly add a UserInfo audience. Include the UserInfo resource to request `profile`, `phone`, `email` or [`groups`](#group-memberships-through-userinfo) under the [identity release rules](#login-and-independent-subjects). The normal identity consent policy also applies. The following decoded fields request UserInfo and two APIs in one authorization.

```text
scope=openid profile offline_access https://api.example.test/reports/read https://api.example.test/reports/publish https://api.example.test/archive/read
resource=https://auth.example.test/oauth/userinfo
resource=https://api.example.test/reports
resource=https://api.example.test/archive
```

The following token requests use one approved `resource` each. Authenticate the client normally and make each request in sequence. The order of the audiences in the authorization request sets no priority.

| Request | Resource | Result |
| --- | --- | --- |
| Redeem the code once with its redirect URI and verifier | `https://auth.example.test/oauth/userinfo` | ID Token, access token with `openid profile` and a refresh token if approved |
| Exchange that refresh token with `scope=https://api.example.test/reports/read` | `https://api.example.test/reports` | Read-only access token and a replacement refresh token |
| Exchange the latest refresh token | `https://api.example.test/archive` | Access token with local permission `read` and another replacement refresh token |

Any approved API may come first. Omit `scope` at the token endpoint for the selected resource's approved scopes, or provide a subset for that audience. Only UserInfo can return the requested profile. Only the selected audience receives a usable bearer token. No login evidence, management or current-organization API permissions are part of this combination.

Save the latest refresh token when switching audiences. Concurrent exchanges may return different credentials for the same grant. Selecting a subset preserves the original permissions, Member, organization, authentication time and absolute grant deadline. Withdrawal of any required decision invalidates the combined grant, including online checks for its other tokens.

All requested targets must be approved together. If the Member declines, a permission is missing or an optional API is unavailable, stop that flow. Offer a fresh authorization with a smaller set, or sign in with `openid profile` alone and omit all `resource` parameters. Request new permissions through an interactive authorization. Without renewal approval a code obtains only one access token. Start another authorization for another audience.

## Request access tokens for separate APIs

The original resource-indicator flow supports the issuer's current-organization endpoint with `organization.read`, and the client's exact registered evidence audience with its configured evidence scope. Include the matching scope for each requested API. Use the existing OIDC flow without resource indicators for identity-only sign-in and UserInfo.

For example, a client with refresh enabled and `member.evidence` configured for its business API adds the following fields to its usual Authorization Code + PKCE request. The examples below show decoded form fields. URL-encode each value when sending the request.

```text
scope=openid offline_access organization.read member.evidence
resource=https://auth.example.test/api/me/organization
resource=https://business.example.test/api
```

The consent page identifies both APIs. The resulting authorization binds both resources to one client, subject and login. Send the usual authenticated form POST to `/oauth/token` to redeem the code once:

```text
grant_type=authorization_code
code=<authorization-code>
redirect_uri=<registered-redirect-uri>
code_verifier=<original-verifier>
resource=https://auth.example.test/api/me/organization
```

The access token has the organization endpoint as its only audience and `organization.read` as its effective scope. The token response also includes the ID Token and a refresh token for the full grant. When the application needs to call the business API, send a second authenticated POST to the same token endpoint:

```text
grant_type=refresh_token
refresh_token=<latest-refresh-token>
resource=https://business.example.test/api
```

The new access token has only the business audience and its evidence scope. Only this token carries the configured authentication evidence. Either API can be selected first. Cache access tokens per resource and replace the shared refresh token after each successful exchange. Serialize refresh requests to avoid unnecessary exchanges and stale writes.

With multiple approved resources, select exactly one on each token request. With one approved resource, selection is optional. Unknown, empty, repeated or unapproved targets, and ambiguous token requests, receive `invalid_target`. An explicit refresh `scope` must be within the original grant and include the selected API's permission. The token response reports the actual access-token scope. Refresh rotation preserves the original resource and scope approvals. Existing grants created without resource indicators continue to use their original audience and refresh rules.

Upgrade all serving instances before clients opt in. Before routing traffic back to an older version, allow pending explicit authorizations and codes to expire and revoke any live explicit-resource grants.

## JWT profile for registered APIs

Access tokens issued for a [registered API](#registered-api-identifiers) use the [RFC 9068 profile](https://www.rfc-editor.org/rfc/rfc9068.html#section-2). Both code redemption and refresh issue a signed compact JWT with a protected `typ` of `at+jwt`, `alg` of `RS256` and the signing key's `kid`. The OAuth response still uses `token_type=Bearer`. ID Tokens, UserInfo, current-organization, management and evidence tokens retain their existing formats.

For every registered API, the sole audience is its API Resource UUID.
This applies to Member access, service credentials and both types of
delegation. The JWT `scope` contains space-separated local permission
names such as `read write`. The API verifier receives the same audience
and permissions through introspection. The client's token response keeps
the qualified names. Permission UUIDs stay internal.

[RFC 8707 §2](https://www.rfc-editor.org/rfc/rfc8707.html#section-2)
allows mapping the requested resource to an abstract identifier.
[RFC 9068 §3](https://www.rfc-editor.org/rfc/rfc9068.html#section-3)
recommends echoing the requested URI as the audience. MemberID uses one
stable ID so that the API needs one audience check for all its identifiers.
The verifier must learn that ID separately. Copy `id` from the owner's
[API registration](management-api.md#oauth-api-resources) and provision it
with the issuer. Clients must independently check the destination URL
before sending a bearer token. [Entra v2](https://learn.microsoft.com/en-us/entra/identity-platform/access-token-claims-reference)
similarly identifies the recipient by the API application's client ID.
MemberID registers APIs separately and uses the API Resource ID.

This synthetic payload illustrates Member access to Reports. A client
requesting `https://api.example.test/reports/read` and one requesting
`api://7160a273-0f93-456d-988f-000000000005/read` reach the same API.

```json
{
  "iss": "https://auth.example.test",
  "sub": "7160a273-0f93-456d-988f-000000000002",
  "org_id": "7160a273-0f93-456d-988f-000000000003",
  "aud": ["7160a273-0f93-456d-988f-000000000005"],
  "client_id": "7160a273-0f93-456d-988f-000000000004",
  "iat": 1800000000,
  "nbf": 1800000000,
  "exp": 1800003600,
  "jti": "00000000-0000-4000-8000-000000000001",
  "scope": "read",
  "tokenUse": "access"
}
```

### Resource server checks

1. Configure the exact trusted HTTPS issuer, API Resource ID and accepted permissions. Fetch `/.well-known/openid-configuration` from that issuer and verify `issuer` exactly before trusting `jwks_uri`. An [authenticated offline key distribution](operations.md#export-public-verification-keys) also works. Ignore token-supplied key locations.
2. Use a maintained JOSE library with an RS256-only allowlist. Require a signed compact token with protected `typ` equal to `at+jwt` or `application/at+jwt`. Select one trusted RSA signing key by `kid` and verify the signature. On an unfamiliar key ID, refresh the trusted JWKS with rate limiting. Reject unknown or ambiguous keys. [Retain previous keys during rollover](operations.md#signing-key-material) until all tokens they signed have expired.
3. Enforce [issuer and audience validation](https://www.rfc-editor.org/rfc/rfc9068.html#section-4). Require exactly one audience matching the configured Resource UUID. Reject a URI, caller ID, organization ID or verifier ID in its place. For direct Member access require nonempty `client_id`, a stable Member `sub`, its `org_id`, a unique token identifier `jti` and `tokenUse=access`. Use `(iss, sub)` as the identity and verify that the organization and client may perform this operation.
4. Require integer Unix seconds with `0 < iat <= now < exp`. If present, require an integer [`nbf`](https://www.rfc-editor.org/rfc/rfc7519.html#section-4.1.5) no later than now. Synchronize clocks. [RFC 9068 §4](https://www.rfc-editor.org/rfc/rfc9068.html#section-4) requires expiry validation and allows limited clock skew. MemberID uses no tolerance and also rejects future issuance.
5. After matching the audience, parse `scope` as exact local names for this API. Require the operation's permissions. A `read` permission issued for another API has no standing here. Check business permissions separately. Profile, login evidence and management roles are absent.

MemberID enforces its [issuance limits](#lifetimes-revocation-and-logout) when
[signing and verifying](../internal/oidcprovider/api_jwt.go). These durations
are issuer policy. To reduce coupling, avoid copying them into online or
offline API checks, configuration or runtime lookups. Apply independent
business deadlines where appropriate. See the [example and rollout checklist](api-resource-integration.md#verify-an-api-request).

Offline verification can accept withdrawn access until signed expiry.
For immediate withdrawal use [live verification](#resource-server-introspection)
with a dedicated verifier credential. Never distribute the issuing client's secret.

### Moving from URI audiences

Inventory API gateways, offline verifiers and clients using introspection.
Record each issuer and Resource UUID from the trusted registration. Check
that a token for a second API with the same permission fails. Schedule a
coordinated cutover for services still issuing or accepting URI audiences.

Stop old issuance and let outstanding URI-audience JWTs expire under their
original checks before switching online validation and token exchange.
Allow for clock tolerance and the largest lifetime issued by the retiring
version. Check the last actual expiry for every profile. Keep the original URI reservations throughout. Switch
all validators to the UUID and local names before enabling new issuance.
Do not mix issuers running different profiles. If cutover happens early,
clients with URI-audience tokens must obtain fresh tokens. Existing
eligible grants can still be used subject to the [upgrade rules](database-upgrades.md#preparing-the-oidc-renewal-cutover).
On recovery, isolate the restored deployment and reconcile the original
reservations and validators before permitting old issuance or URI reuse.

### Temporary API suspension

MemberID stops issuing access tokens for a [suspended API](management-api.md#suspending-an-api).
Online introspection returns `active: false` for its tokens. An otherwise
valid verifier credential can still authenticate. Offline checks cannot
observe the pause. A client with a grant for multiple resources can select
another authorized API explicitly. A failed exchange during suspension
does not extend the lifetime of the code, refresh token or grant. After
resumption, only unused and still eligible credentials can be exchanged.

The same restrictions apply while an [API is in the recycle bin](management-api.md#recovering-a-deleted-api).
Permanent deletion ends dependent grants. Do not accept the audience of a
retired registration when another API takes its HTTPS name. Follow the
[URI audience cutover](#moving-from-uri-audiences) before releasing names.

During a [domain dispute](management-api.md#reviewing-a-disputed-domain)
an administrator can pause individual HTTPS names. Explicit requests
using those names fail. Choose the API's permanent default or another
active name and verify the actual network destination independently.
The API UUID, issued token audiences and consent remain unchanged.

### Service token verification contract

The [MemberID profile checks](../internal/oidcprovider/api_profile.go) and
[signed test fixtures](../internal/oidcprovider/api_profile_test.go) define
the additional profiles. The existing Member
and [constrained delegation](#constrained-service-delegation) profiles
continue to use `tokenUse=access`. An API must explicitly opt in before
accepting either additional profile.

| Signed `tokenUse` | `sub` | `client_id` | `service` | `act.sub` and `original_client_id` |
| --- | --- | --- | --- | --- |
| `access` | Member | Initiating Application | Absent | Absent |
| `access` with existing exchange | Member | Existing exchange client | Absent | Source API and initiating Application |
| `service` | Service Principal | Authenticated Application or direct account client | Required, with the same subject | Absent |
| `delegated` | Member | Authenticated service client | Required, naming the exact actor | Source API and initiating Application |

A hosted Service Account appears as the following signed field.

```json
{
  "service": {
    "kind": "serviceAccount",
    "sub": "10000000-0000-4000-8000-000000000004",
    "binding_id": "10000000-0000-4000-8000-000000000005"
  }
}
```

For a direct Service Account omit `binding_id`. An Application Identity uses
`kind=applicationIdentity` and has no binding. An authenticated Application
can host multiple accounts in one organization. Select one current binding
explicitly. A direct operation selects the Application itself or the account
registered to the authenticated client. The server resolves the subject and
rejects an invalid or ambiguous selection. A subject supplied by a caller is
never authority. See [hosting trust](management-api.md#service-access-and-hosting-trust).

**Rollout**. First inventory every consumer of the audience, including
offline middleware. Enforce `typ`, `tokenUse`, audience and explicit actor
checks before enabling either service profile. Use a new API registration
and URI if any consumer still assumes every UUID is a Member. Keep the
current Member verifier for a Member-only API. Require an explicit owner
approval for application access or a service delegation to this audience.
Only after that approval enable the corresponding clients and grants.
During rollback stop new issuance and allow existing tokens to expire or
require an online decision before reverting a verifier.

**Operation checks**. Start with the pinned issuer, public signing keys,
single configured audience and signed time window above. Use the signed mode
to validate the complete combination in the table. Reject an unknown kind,
conflicting fields, nested actors, missing provenance, duplicate scopes and
unexpected fields. Require exact `org_id`, client, subject, service path and
local permission against API policy. Verify each scope allows the
[requested mode](management-api.md#permission-modes). A shared client ID,
a matching UUID or a matching scope alone is insufficient. Verify the
Member's record access separately for both forms of exchange.

Autonomous tokens contain no Member profile, session, authentication time,
groups or management roles. Their maximum lifetime is one hour. For
delegated tokens require `act.iss` equal to the trusted issuer, the expected
source API and the initiating client. The actor is bound to the reviewed
mapping and explicit Member consent. Preserve the same actor during renewal
and exchange. Exchange is one hop and expires within five minutes and all
applicable source deadlines. Never exchange a Refresh Token.

**Live checks and audit**. An active API verifier response for the new
profiles includes the same `tokenUse`, `service` and applicable provenance.
An older active response can omit `tokenUse` only for the existing Member
profiles without `service`. Require an authenticated response for this
exact token. Reject an inactive, unavailable or inconsistent result.
The issuer must verify the live grant, path revision, client, organization,
delegation and verifier coverage. Withdrawal ends online access. Offline
signature validation alone can still succeed until expiry. Record the
service kind, service subject, client, organization, binding and applicable
Member, source API and initiating client separately. Never record the token.
The [evidence test](../internal/oidcprovider/api_profile_integration_test.go)
links two signed actor fixtures to different trust decisions for one host.

**Recent authentication**. `offline_access` authorizes renewal while the
Member is away. Renewal and exchange preserve the original Member
authentication time. Neither operation proves that the Member is present.
For sensitive operations require a current online result with an acceptable
`auth_time`. Missing or stale evidence requires interactive reauthorization.
Never use `iat` or autonomous service access to satisfy that requirement.

This profile follows [RFC 9068](https://www.rfc-editor.org/rfc/rfc9068.html#section-2.2),
[RFC 9700 §4.15](https://www.rfc-editor.org/rfc/rfc9700.html#section-4.15)
and [RFC 8693 §4.1](https://www.rfc-editor.org/rfc/rfc8693.html#section-4.1).
`tokenUse`, `service` and the binding reference are MemberID conventions.

### OAuth client registrations

The server resolves the presented client ID against the installation's registered IDs, then authenticates the credential for the requested operation. Treat each public ID as opaque and use its complete issued spelling. Schema 53 uses canonical UUIDv4 client IDs. Update all registrations and stored issuer and subject pairs during the [coordinated outage](database-upgrades.md#apply-the-upgrade). The old client prefixes are invalid, including those for delegation actors and verifier generations.

| Registration | Client identity | Permitted use |
| --- | --- | --- |
| OIDC application | Application ID | Grants allowed by its registration. Confidential clients can introspect and revoke their own tokens. |
| Direct Service Account client | Registered account client ID | Service grants, exchange for an approved mapping and control of its own service tokens. |
| Dedicated delegation actor | The delegation ID returned as `actorClientId` | Token exchange for that approved proposal only. |
| API verifier | The issued `credentialId` for one credential generation | Introspection for the registered API and covered consuming organizations only. |

A wrong credential class cannot fall back to a different authentication method. Registration alone confers no access. The server checks current policies and credentials separately. The public management CLI retains its authorization code and PKCE flow.

### Resource server introspection

For a current decision, send an [RFC 7662](https://www.rfc-editor.org/rfc/rfc7662.html#section-2) request to the discovered `introspection_endpoint` over authenticated TLS. Use HTTP Basic with a [credential ID and secret](management-api.md#resource-verifiers) and a form body containing `token`. The optional `token_type_hint` grants no authority. Keep headers, bodies and raw tokens out of logs, traces and diagnostics. Do not send credentials in the URL or from a browser.

The authenticated credential determines which scope names the caller receives. Both examples below use the same active Orders token.

| Caller | `aud` | `scope` |
| --- | --- | --- |
| Verifier covering Orders and the token's organization | `["<orders-uuid>"]` | `read write` |
| Client that obtained the token | `["<orders-uuid>"]` | `https://api.example.test/orders/read https://api.example.test/orders/write` |

Verifiers can use the same local permission checks as for a signed JWT. Clients see the complete names from the token response, including the original prefix of each permission. Renewing with another prefix, reassigning a URI or approving more permissions cannot change an earlier token's names or audience. The same rules apply to service and delegated access tokens. A form parameter cannot select a different view. [RFC 7662 §2.2](https://www.rfc-editor.org/rfc/rfc7662.html#section-2.2) allows disclosure to vary by caller. MemberID chooses these formats.

When upgrading a client that uses service credentials or token exchange, compare introspected scopes with the names in the token response. Earlier versions returned local names to these clients. For tokens issued before URI-qualified responses, the original names use the resource UUID prefix. Verifier integrations need no change.

During [staged rotation](management-api.md#rotating-introspection-credentials) each replica sends one matching ID and secret pair. Both pairs inherit edits to the same verifier immediately. The old pair stops authenticating at the deadline or earlier retirement. Keep the stable management ID out of Basic authentication.

A valid verifier receives `{"active":false}` for any unknown, expired, revoked or unrelated token, including an ID Token, Refresh Token, UserInfo token or a token for another API or an organization outside the verifier's scope. MemberID derives the organization from the verified token and checks current coverage and grant bindings on every request. Bad verifier credentials return HTTP 401. By default, a positive response for an ordinary API token includes only `active`, `iss`, `sub`, `org_id`, `client_id`, `aud` (a single-element array), `scope` (space separated) and `exp` (Unix seconds). Check all bindings and required scopes for the operation. Apply local business authorization to the Member.

MemberID verifies the signed API token, live access record, session, grant, identity eligibility and current organization and client approvals. A verifier never grants the right to obtain or revoke tokens. The online profile has a **zero-second cache window**. Require a fresh positive response for every protected request. Deny access on timeouts, an unavailable endpoint, authentication failure, malformed responses or any other uncertainty. Do not silently fall back to offline validation.

For both issuing clients and resource verifiers, a failed database lookup during verification returns HTTP 500 `server_error`. HTTP 401 challenges the caller's credentials. Neither result decides whether the presented token is active. See [handling changes in access](web-sessions.md#changes-in-access) for enforcement and recovery.

### Recent authentication at a resource API

When an operation requires recent authentication, the intended API can include the MemberID form parameter `memberid_auth_time=true` in the same introspection request. Omit it otherwise. Other values and requests for this field using an application's credentials return HTTP 400. A successful check adds only [`auth_time` (RFC 9470 §6.2)](https://www.rfc-editor.org/rfc/rfc9470.html#section-6.2), the original user authentication time in Unix seconds. SSO reuse, rotation and token exchange preserve that time. The registered API JWT stays unchanged. An inactive response contains no evidence.

Use the result only for the token just checked. Match the configured issuer, exact API audience, expected client, organization and subject, expiry and required scopes. For [delegated access](#constrained-service-delegation), also require the permitted actor and initiating application. Reject missing, malformed or future authentication times. Never substitute token issuance time or accept an ID Token supplied by the caller.

For example, for an operation requiring authentication **less than five minutes ago**, an otherwise authorized token with `now - auth_time >= 300` requires a [step-up challenge](https://www.rfc-editor.org/rfc/rfc9470.html#section-3) before any write.

```http
HTTP/1.1 401 Unauthorized
WWW-Authenticate: Bearer error="insufficient_user_authentication", max_age="300"
Cache-Control: no-store
```

The client starts a new code flow with S256 PKCE, a new state and nonce, the same resource and required scopes, and [`max_age`](https://openid.net/specs/openid-connect-core-1_0.html#AuthRequest) in seconds. Use `prompt=login` or `max_age=0` to force fresh authentication, including at the exact age boundary. Validate the returned ID Token and its signed `auth_time`. Follow the [pending action rules](web-sessions.md#local-session-rules) before submitting with the new API access token. The API checks that token online and applies the age limit and its current permissions at the operation itself.

### Migration from generic JWTs

Before switching issuers to this format, prepare registered API verifiers for the new profile. For a strict cutover, pause issuance for the affected recipients and let outstanding generic access tokens expire. Switch all serving instances and verifiers together, then obtain fresh tokens with the normal grant. Reject generic `JWT` headers at those APIs after cutover, even when `tokenUse` matches. A client passing a bearer credential through unchanged needs no new request parameter. A client validating `at_hash` uses the final serialized access token.

## Continuing Member delegation

See [Choosing a delegation profile](delegation-profiles.md) for the decision between a continuing grant and a source-token exchange, including the application responsibilities for a browser call.

A registered service can request a short-lived API token for a Member after
the Member has signed out. This requires its own
[approved policy](management-api.md#continuing-delegation-policies) and a
personal decision for every requested permission and use. Sign-in, offline
access, autonomous grants and [source-token exchange](#constrained-service-delegation)
confer no such authority. Use this bearer profile only inside one trust
domain where independent proof of the redeemer or sender is unnecessary.

### Obtain personal approval

In **Application permissions → Continuing delegation**, check the service, signing client,
hosting agreement and API. Allow each permission separately for interactive
browser use or unattended backend use. Leave the stop date blank for access
until withdrawal, subject to the organization limit. A date ends access at
00:00 UTC that day. An organization day means 24 hours from the original
approval. The earliest applicable deadline wins. Using a token, editing
other permissions and rotating a key never extend this time.

For on-demand review, open
`/account/permissions?memberId=MEMBER_ID&policyId=POLICY_ID#continuing` on
the issuer. Use a top-level window and the current Member's recent sign-in.
If prompted, verify that account and reopen the link. Omitting `policyId`
lists the available policies for advance consent. A link, browser result or
policy ID cannot authorize a request. Leaving without approving an increase
preserves existing permissions. Withdraw one use independently on this page.
Signing out or revoking sign-ins leaves these delegations in place.

### Request one audience

The service keeps its signing capability and a trusted job or application
record containing the organization, Member, policy and target. Never accept
the represented Member from an untrusted browser parameter. The service
needs no per-Member credential or session, including after restart.

Send exactly these four form fields over HTTPS. The example shows decoded
values. Percent-encode each value using the standard form encoder.

```http
POST /oauth/token HTTP/1.1
Host: id.example.test
Content-Type: application/x-www-form-urlencoded

grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer
assertion=<compact signed JWT>
resource=https://calendar.example.test/api
scope=https://calendar.example.test/api/read
```

Use [RFC 7523 §2.1](https://www.rfc-editor.org/rfc/rfc7523.html#section-2.1)
with a **single grant assertion**. Omit HTTP Authorization, client
authentication fields, source tokens and service selectors. Discovery
advertises the grant when an approved path is available. Existing
`private_key_jwt` client authentication retains its separate validation rules.

Sign this protected header and payload with the registered P-256 service
key. A managed signer can hold the private key. Replace the sample IDs
and historical timestamps for each request.

```json
{"alg":"ES256","kid":"10000000-0000-4000-8000-000000000001","typ":"memberid-delegation+jwt"}
```

```json
{
  "iss":"20000000-0000-4000-8000-000000000001",
  "sub":"40000000-0000-4000-8000-000000000001",
  "aud":"https://id.example.test",
  "iat":1767225600,"nbf":1767225600,"exp":1767225660,
  "jti":"90000000-0000-4000-8000-000000000002",
  "policyId":"30000000-0000-4000-8000-000000000001",
  "resource":"https://calendar.example.test/api",
  "scope":"https://calendar.example.test/api/read",
  "presentation":"backend"
}
```

Use the signing client ID as `iss`, the Member ID as `sub` and the exact
issuer identifier as the sole string `aud`. Use integer seconds with
`iat ≤ nbf ≤ now < exp` and at most 60 seconds from `iat` to `exp`.
Use a fresh random `jti`. Only the listed fields are supported. The signed
and submitted resource URI must match exactly. Both scope strings must
contain the same unique set of case-sensitive URI-qualified permissions
for that API. Choose one approved `presentation`, `browser` or `backend`.
Each target needs a separate signed request.

The issuer reserves the verified assertion ID per client across replicas
and key rotations before authorization. Retry only with a fresh assertion.
After withdrawal and replacement, issue the assertion in a later second
than withdrawal. Never log assertions or tokens.

| Error | Meaning |
| --- | --- |
| `invalid_request` | Malformed form, mixed credentials or extra parameters |
| `invalid_grant` | Invalid, expired, replayed or unauthorized assertion. This does not identify a missing Member or consent. |
| `invalid_target` | Resource mismatch |
| `invalid_scope` | Invalid scope set or permissions outside the policy |
| `server_error` | A required check or storage operation could not complete |

Never retry a refusal through a different presentation, exchange or
application-only grant. A successful no-store response contains only
`access_token`, `token_type=Bearer`, `expires_in` and qualified `scope`.
Both browser and backend tokens last at most five minutes, subject to
earlier consent and eligibility deadlines. The assertion has its own
redemption window. No login, ID Token or Refresh Token is created.

### Verify a continuing token

Validate the issuer's RS256 `at+jwt` with its trusted JWKS, issuer, times,
token ID, one-element `aud` array containing the expected API UUID and
local permission names in `scope`. Require all of the following together.

- `tokenUse=continuingDelegation` and the expected `presentation`.
- The represented Member in `sub` and their organization in `org_id`.
- The expected signing client in `client_id`, including the host for a
  hosted Service Account.
- `act.iss=iss` and `act.sub=service.sub` identifying the actual service.
  Check `service.kind` (`applicationIdentity` or `serviceAccount`) and
  require the exact `service.binding_id` only for a hosted Service Account.
  Reject nested actors, `original_client_id` and onward exchange.

Authenticated API introspection returns the same actor, presentation
and local permissions, without a login time. The signing client uses its
existing authenticated introspection and revocation endpoints. It sees
the original qualified scopes. Revoking one token preserves the grant.
For immediate withdrawal require a live, successful introspection check.
Local verification alone can accept the bearer through expiry.

Keep backend tokens, signing material and assertions on the backend.
After any required action confirmation, a confidential service may release
a minimal `browser` token to its own browser component in memory. Send it
directly to the intended API with `Authorization: Bearer`. Restrict allowed
origins, methods and headers. Use Authorization Code with S256 PKCE for
interactive login. CORS and the presentation value provide no sender
proof. A copied token can be reused and a stolen assertion can be redeemed
first. Keep credentials out of model context. Isolate signing authority
because one compromised client could affect all Members who approved it.

The API checks current business and record access. A write capability may
also cover a submission's original receipt without granting read access to
records. A request ID selects a record. It conveys no authority. A token
cannot attest to a click, request body or one-time business operation.
Keep confirmation and idempotency in the client and API.

## Constrained service delegation

When a Member uses an application to export a report, the reporting API may need a limited read from a separate details API. A [delegation policy](management-api.md#api-delegations) authorizes that path. The app cannot request a details token with the report authorization. An independently approved direct grant remains separate.

1. Complete [API access approval](management-api.md#api-access-decisions) for the application, reporting API and consuming organization. Obtain a delegation ID for one approved input permission and a set of target permissions. For a dedicated actor, give only the reporting service the actor client ID and secret. For a service-bound mapping use the registered client below.
2. Start a normal code flow with PKCE. Send `memberid_delegation=<policy-id>`, the consuming `memberid_organization` (or a fixed organization registration), the reporting API's `resource` and its qualified input permission alongside `openid`. Request one policy per authorization. The Member must approve the displayed source, destination and mapping even if direct online access is preauthorized. Silent login requires a matching informed decision. Omitting the policy creates no delegation authority, even after a later approval.
3. Obtain an ordinary access token for the reporting API. The service validates the caller as usual. When it needs the details API, it authenticates separately to the discovered `token_endpoint` using the approved client. A dedicated actor uses its own `client_secret_basic` credential. Use a form-encoded HTTPS POST. The following fields are shown decoded.

| Field | Required value |
| --- | --- |
| `grant_type` | `urn:ietf:params:oauth:grant-type:token-exchange` |
| `subject_token` | The current signed Member access token for the reporting API, with the mapped input scope and original consent |
| `subject_token_type` | `urn:ietf:params:oauth:token-type:access_token` |
| `resource` | One target registration URI. Optional when URI-qualified permissions select that target. |
| `scope` | Nonempty space-separated subset of the approved target's qualified permissions |
| `requested_token_type` | Optional, only `urn:ietf:params:oauth:token-type:access_token` |

For a mapping with `serviceActor`, authenticate the approved Application or
direct account client with its current service method. Include the same
`memberid_organization` and [service selectors](#autonomous-service-access)
as for autonomous access and `memberid_delegation=<policy-id>`. The Member
consents to that specific actor. A mapping grants no autonomous permissions.
When the Member is away, only the initiating Application can use its separately
approved [offline renewal](#standard-refresh) to obtain the source access token.
Send only that access token to the source API. Loss of consent, source access,
the exact actor or its trust path ends the exchange.

This [RFC 8693 profile](https://www.rfc-editor.org/rfc/rfc8693.html#section-2) binds the actor through client authentication. It rejects `actor_token`, `audience`, other token types, multiple targets and extra fields. Discovery includes the exchange grant when a fully approved route with enabled registrations is configured. Discovery conveys no current authority. Every exchange checks the authenticated route, current policies, subject token and source grant. Invalid actor credentials return `invalid_client`, unacceptable subject tokens or parameters return `invalid_request`, and target and scope mismatches return `invalid_target` and `invalid_scope`.

Success returns `access_token`, `issued_token_type` equal to the access-token URN, `token_type=Bearer`, `expires_in` and `scope`. The signed API JWT lasts at most five minutes, capped by the source token, grant and absolute session deadlines. The service receives no ID Token or Refresh Token. A valid input can support several calls, each with a fresh identifier. Delegation depth is one. An exchanged token cannot serve as input. A refreshed source token missing the required permission is ineligible.

### Checking a delegated call

Apply the [API verification steps](#resource-server-checks) first. Reject delegated calls unless the receiving operation allows this exact actor and mapping. For example, after signature and time validation, check all of the following against trusted configuration.

```text
aud == [details_uri] and org_id == expected_organization
client_id == configured_actor_client_id
original_client_id == approved_application
act.iss == trusted_issuer and act.sub == reporting_resource_id
act has no nested act
scope contains the required qualified read permission and no unapproved permission
```

For a service-bound mapping also require `tokenUse=delegated` and the
[exact service and binding](#service-token-verification-contract). The
dedicated actor profile retains `tokenUse=access`.

`sub` remains the Member. `client_id` identifies the authenticated exchange client. `original_client_id` references the initiating application. The [current actor](https://www.rfc-editor.org/rfc/rfc8693.html#section-4.1) identifies the source API. Historical actors confer no permission. The details API enforces the Member's access to individual rows. Never forward the original token to that API. The target's own [online verifier](#resource-server-introspection) can check this access and receives `act` and `original_client_id` in addition to the ordinary fields. The original client cannot introspect an exchanged credential as its own.

Revoking the original grant or session invalidates delegated access online. Withdrawal invalidates pending use and renewal of the affected grant. Changes to required approvals, registrations or organization eligibility also prevent further use. Offline verification can continue until expiry. Use the delegated `jti` to [correlate issuance](authentication-events.md) without retaining credentials.

## Token validation and eligibility

Relying parties must verify the exact issuer, RS256 signature against the issuer's JWKS, client audience, expiry, applicable nonce, and `azp` when present. The provider library includes both the resource audience and client ID in the ID Token audience and identifies the client in `azp`; OIDC permits multiple audiences. Do not assume `aud` is a scalar or accept a token intended only for another client. Follow [OIDC Core's ID Token validation rules](https://openid.net/specs/openid-connect-core-1_0.html#IDTokenValidation).

ID Tokens authenticate the user to a client. They do not work as UserInfo or application API bearer credentials. Access-token consumers must separately require the expected issuer, resource audience, valid lifetime and signature, `tokenUse=access`, and their own permissions. Token type and permissions cannot be inferred merely from a valid signature or matching subject.

With only `openid`, the access token audience is the issuer’s `/oauth/userinfo` endpoint. An API must require its own audience even when a token contains `org_id`. When the registered evidence scope is granted, its configured resource audience receives an access token that includes `authentication` facts (`factorId`, `factorType`, `method`, `authenticatedAt`, `expiresAt`), plus `memberId` and `bindingId` when a Member is selected. This is an optional identity-claim extension to the standard access token, not another credential or authorization protocol. No business roles, administrative privileges, or resource grants are issued by MemberID.

ID Tokens, access tokens, and UserInfo omit [MemberID management roles](roles.md).
An OIDC client or resource server cannot tell from these responses whether the
Member is a platform or organization administrator. Applications authorize their
own business operations. The MemberID management service checks management
authority [on the server](authorization-boundaries.md).

Current organization, Member, factor, and binding eligibility is checked during code issuance/redemption, refresh, and online UserInfo/introspection. Code redemption and refresh check [stored directory eligibility](directory-synchronization.md#what-a-request-checks) in the issuance transaction. Neither contacts DingTalk or Feishu or renews employment evidence. An authorization code is bound to its client, redirect URI, PKCE verifier, and browser transaction. It expires at the earlier of the browser deadline and the [code deadline](../internal/oidcprovider/storage.go#L241-L243) (ten minutes after issuance by default). It may be redeemed once. A detected valid code replay revokes the resulting grant, including concurrent duplicate redemption. A failed client or PKCE check does not consume another client's legitimate code.

## Lifetimes, revocation, and logout

See [access after departure](directory-synchronization.md#access-after-departure)
for how detection delay and the remaining lifetime of an offline JWT can
add up. A committed restriction applies to the next affected online check.
Renewal retains the original authentication time. Code publication,
redemption, refresh and delegated exchange follow the same
[transaction lock order](directory-synchronization.md#transaction-lock-order)
when they share rows with departure processing.

[Authorization transactions](../internal/oidcprovider/storage.go#L144) expire after 30 minutes by default. See [login timeouts](login-timeouts.md) for per-installation settings and the optional `memberid_cli_login_timeout_minutes` discovery field. The issuer applies the following ceilings to newly issued tokens. The recipient and access path determine the limit. There are no client, organization or scope overrides.

| Recipient or use | Maximum lifetime | Verification |
| --- | --- | --- |
| Ordinary Member UserInfo and current organization | 60 minutes | Verify the audience and current authorization at the issuer. |
| Registered API, direct Member access | 60 minutes | Validate the API JWT profile and use introspection for live status. |
| Management API, including the public CLI and Admin Portal | 10 minutes | Check the management audience and live grant. The public CLI obtains no RT. |
| Factor or authentication evidence | 10 minutes | Check the registered recipient and evidence contract. |
| Application credentials for management or SCIM | 10 minutes | Check current management or directory authority. |
| Registered API, autonomous Application Identity or Service Account | 60 minutes | Check the service path and any hosting binding. |
| Token Exchange, dedicated or service-bound actor | 5 minutes | Validate the actor, original client and source authority. |
| Continuing delegation, browser or backend | 5 minutes | Check the actor, presentation and consent. |
| ID Token for the OIDC client | 60 minutes | Verify the issuer, signature, audience, expiry and applicable nonce. Use the original `auth_time` for freshness. |

Earlier deadlines take precedence. The issuer truncates timestamps to whole seconds and reports the remaining access lifetime in `expires_in`. The ID Token has its own ceiling. Renewing it cannot satisfy a five-minute recent-authentication requirement. Issuing an access token alone does not move the browser or grant deadline.

### Rolling browser sign-in

A new persistent browser sign-in starts a 90-day inactivity window after successful password, phone, DingTalk or Feishu verification. Successful interactive or silent OIDC authorization with that sign-in moves its expiry to 90 days after use. The change commits with the authorization code. A successful SAML assertion uses the same rule. Only the selected sign-in is renewed in the presented inventory. The default cookie is refreshed only when it represents that sign-in. For example, successful use on day 80 moves that sign-in's deadline to day 170.

A sign-in has no default absolute age limit. Reuse preserves the original authentication time and does not satisfy a request for fresh verification. The issuer still checks `max_age`, forced authentication, Member cutoffs, revocation and eligibility. A missing cookie, failed or abandoned request, chooser, status check, token cache hit, code or Refresh Token exchange, API request or introspection cannot extend browser SSO. Applications must not poll for the purpose of keeping the sign-in alive.

PostgreSQL stores the rolling deadline in `authentication_sessions.expires_at` and uses its native unbounded timestamp `infinity` for the absent maximum. Rows with a finite maximum keep both their original deadlines. The [cutover](database-upgrades.md#preparing-the-oidc-renewal-cutover) preserves unaffected grant deadlines. Store and restore the issuer database and keys together.

A new offline grant can renew while an eligible Refresh Token remains. Each new credential lasts up to 90 days from issuance. The grant has no independent inactivity timer or default fixed maximum age. See [renewal deadlines](#renewal-deadlines).

Session credentials, authorization-code values, and random Refresh Token credentials are retained only as hashes. Authorization, session, grant, and token records persist in PostgreSQL, and expired records are cleaned periodically. A server restart does not require a new login when its configuration, keys, database, and browser cookies are retained. Protect the database, private keys, provider credentials, client secrets, and backups.

Revocation affects the authenticated client's grant. The endpoint requires a nonempty `token`, ignores `token_type_hint` when finding supported token types, and treats unknown or differently owned credentials as successful no-ops. A bare token identifier is not a revocable credential. The provider uses the maintained library's authenticated AES-256-GCM implementation without its legacy unauthenticated opaque-token decoder. See [RFC 7009](https://www.rfc-editor.org/rfc/rfc7009.html#section-2.1).

Clients can introspect only their own access tokens. Dedicated resource verifiers can check only tokens for their API and covered organizations. Neither path introspects Refresh Tokens. Refresh Token revocation invalidates its entire grant, including its access tokens at online verifiers. RP-initiated logout accepts GET and form-encoded POST requests. A valid `id_token_hint` permits direct logout only when this browser holds the live sign-in and the client, subject and `sid` match the recorded grant or back-channel logout association. After cleanup removes a grant with no separate association, the hint alone cannot select the sign-in. Without a matching hint, MemberID asks whether to end the current account sign-in when one is selected. Cancellation preserves it. With no selected sign-in, MemberID proceeds directly to the validated post-logout destination and leaves any other accounts alone. The [browser sign-in review](account-linking.md#sign-out-of-one-browser-sign-in) identifies the affected Member choices and grants. Ending the current account sign-in leaves the other sign-ins available in the chooser without assigning a new default. A `client_id` can identify the registration for an exact `post_logout_redirect_uri` when no hint is supplied. Invalid hints and unregistered destinations are rejected. POST requests first redirect to a local GET so SameSite cookies can identify the session after a cross-site RP submission.

Logout confirmation is protected by an expiring, encrypted request bound to the browser and current session, plus an exact Origin check. A confirmation opened before a new login cannot log out that new session. Successful logout expires the selected browser session, clears its cookie and revokes dependent grants. Pending authorizations cannot reuse that sign-in. Other devices remain independent. Approved offline grants survive, even when a later token requested narrower scopes. Use **My sign-ins** to revoke a grant or explicitly end the sign-in and all its grants. Repeating logout without an active session is harmless. An application can receive a [back-channel logout notification](#back-channel-logout) and remains responsible for ending its own local session. Already issued JWTs accepted only through offline signature validation remain usable until expiry; use online introspection where immediate revocation is required.

Production cookies use `Secure`, `HttpOnly`, `SameSite=Lax`, and the `__Host-` prefix. Production requires an HTTPS issuer. The explicit `127.0.0.1` development exception uses non-Secure local cookies. Serve authentication through a trusted TLS endpoint, preserve the configured issuer origin, and avoid logging authorization headers, token responses, cookies, codes, or login form bodies.

Authentication pages use `Referrer-Policy: same-origin`: same-origin form submissions retain their `Origin`, while cross-origin navigations send no `Referer`. Keep this policy at reverse proxies. `no-referrer` causes browsers to send `Origin: null` on ordinary form POSTs and breaks the strict origin check; see the [Fetch origin-header algorithm](https://fetch.spec.whatwg.org/#append-a-request-origin-header). Login submissions still require the exact issuer origin, a valid transaction cookie, and the transaction's CSRF value. Missing, opaque (`null`), and foreign origins are rejected.

Initial grant establishment and confirmed authorization code reuse produce
[best-effort authentication events](authentication-events.md). A replay observation
and its actual grant revocation are separate events; audit failure never replaces
or gates the protocol transaction. Issuance success means committed grant/token
records, not confirmation that the client received the response. Explicit client
revocation, browser logout, and operator grant revocation use the same independent
event writer. A shared-session logout records platform session context and each
actually revoked organization grant; an idempotent no-op adds no state-change event.

### Renewal deadlines

The issuer checks the submitted Refresh Token and grant under lock. A new credential receives its own deadline, capped by any real hard limit. An input token with one minute left can receive another 90 days. With a hard cutoff at 18:00 a successful refresh at 17:59 gives at most one minute for all returned credentials. At 18:00 it fails. Signed expiry is rounded down to whole seconds and the exchange requires a positive representable lifetime.

PostgreSQL stores each credential's expiry in `oidc_refresh_tokens.expires_at` and the renewal horizon in `oidc_grants.expires_at`. The latest eligible RT expiry determines this horizon, subject to hard limits. Only successful issuance can advance it. For example, RTs issued on days 0, 30 and 60 expire on days 90, 120 and 150. On day 90 only the latter two still work. With no further exchanges the grant cannot renew on day 150, even before cleanup. An access-only grant stays available for the lifetime of its Access Token. The issuer retains the underlying authentication evidence while a grant needs it, without extending browser access or changing `auth_time`. A missing maximum uses PostgreSQL `infinity` internally. Operator inspection and the management API omit the optional absolute date.

Applications enforce [local deadlines](web-sessions.md#local-session-rules). The common policy replaces both client lifetime settings. Follow the [upgrade procedure](database-upgrades.md#preparing-the-oidc-renewal-cutover) for pending codes and sessions. Online verification checks revocations. Offline signature verification can continue to accept an issued JWT until its signed expiry.

### Manual Member blocks

Manually blocking a Member revokes that Member's OIDC grants in the same transaction. Unblocking restores eligibility for fresh authentication. A sign-in established before or during the block cannot authorize that Member again. Pending codes, old refresh tokens and silent authorization cannot restore access. Other Members can keep using their own grants and the same shared sign-in. Repeating an unchanged block setting has no additional effect.

Use online validation for immediate enforcement. A relying party that only verifies a signed access token locally may continue accepting it until expiry. A manual block does not send a logout notification.

## Back-channel logout

[OpenID Connect Back-Channel Logout 1.0](https://openid.net/specs/openid-connect-backchannel-1_0.html) lets an issuer ask a web relying party (RP) to end a local session over HTTPS. Discovery publishes `backchannel_logout_supported: true` and `backchannel_logout_session_supported: true`. Registration is optional. A local sign-out at an RP clears that application's session. To end the issuer session as well, use the RP-initiated logout flow above.

### Register a destination

An administrator can set **后通道登出地址** and the session requirement on an editable OIDC client in the console. The existing registration POST and PATCH routes accept `backchannelLogoutUri` and `backchannelLogoutSessionRequired`. Omit both on PATCH to preserve them. Clear the URI and set the flag to false to opt out. Editing a registration grants no network exception.

An installation operator can add `--backchannel-logout-uri https://rp.example.org/logout` and optionally `--backchannel-logout-session-required` to `memberid-operator client add`. These correspond to `backchannel_logout_uri` and `backchannel_logout_session_required` (default false). For an existing editable client, use its current revision from the client registry.

```sh
memberid-operator client set-backchannel-logout --directory ./installation \
  --id "$CLIENT_ID" --expected-revision 3 \
  --backchannel-logout-uri https://rp.example.org/logout \
  --backchannel-logout-session-required
```

Replace both logout flags with `--disable` to opt out. The command returns the revised registration, including `backchannelLogoutUri` and `backchannelLogoutSessionRequired` when set. Protected system registrations cannot be edited. For a new protected management web client, [register the endpoint at creation](operations.md) with `memberid-operator client register --profile web`. The public management CLI client and clients without a login callback cannot participate. Only register an endpoint controlled by the RP. Browser redirects and post-logout redirects do not authorize a server request.

Use an HTTPS DNS name with a trusted certificate. A port, path and non-secret form-encoded query are allowed. Keep credentials and personal information out of the URI, which appears in the registration and its audit history. IP literals, localhost names, user information, wildcards, fragments and a query parameter named `logout_token` are rejected. The sender checks each resolved socket address before connecting, blocks special-use addresses and denies private connections by default, and uses no proxy or redirects. Restrict outbound access at the network boundary as well. Browser loopback exceptions do not apply.

### Private logout destinations

For split-horizon DNS, keep the same HTTPS URI and certificate for the public and private gateway. Platform administrators manage **后通道登出私网规则** from OIDC applications. The installation starts with no entries, including after upgrade. No service restart or deployment setting is needed. A rule applies to every eligible client in this installation, including clients registered by other organizations. Only enable hosts whose paths can safely receive signed logout requests from those registrations. Prefer single gateway addresses.

A rule must match the exact DNS hostname (case insensitive), effective HTTPS port and the actual socket address together. Use individual addresses or aligned CIDRs wholly within RFC 1918 IPv4 or IPv6 unique-local ranges. Loopback, link-local, metadata endpoints including the [EC2 IPv6 metadata address](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/instancedata-data-retrieval.html), and reserved targets stay blocked. Public HTTPS connections still work independently. This policy applies only to back-channel logout.

For each connection, including queued retries, the sending replica rechecks the committed policy against the resolved socket and verifies TLS for the original hostname. Disable or remove a rule to block subsequent private connections. This cannot recall a request already sent. To stop all delivery to that endpoint, also clear the client setting. Check operator warnings for `policyDenied` (check the host, port, resolved IP and enabled status), `policyUnavailable` (check database access) or `transport` (check DNS, reachability and TLS). Delivery failure does not block issuer logout. See [policy management and CLI](management-api.md#private-logout-destinations).

### Match and invalidate a session

On a successful authorization code grant for a participating RP, MemberID assigns an opaque `sid` for the issuer session, client, subject and registered destination. Reauthorization and refresh preserve the association. Record the validated ID Token's issuer, client ID, subject and `sid` with every local session. An existing grant issued before opt-in keeps its original identifier. Begin a new authorization to participate.

Confirmed browser logout (including a matching ID Token hint) and **End this sign-in** enqueue notifications for the selected issuer session in the transaction ending browser access. Ordinary sign-out retains independent offline grants. **End this sign-in** also revokes those grants. A shared sign-in can cover several Members. Each RP receives only the exact subjects and sessions it authenticated. Other sign-ins, including a different device for the same Member, remain active. Cancelling, revoking one grant, passive expiry and eligibility changes do not enqueue logout. An RP association survives individual grant revocation or expiry until the issuer session is removed.

MemberID sends a form-encoded HTTPS POST with one `logout_token`. The signed JWT has protected type `logout+jwt`, algorithm `RS256`, the current signing `kid`, and a single client audience. Both `sub` and `sid` are present even when the RP leaves the session requirement false. A subject-only notification would request logout of all sessions for that subject at the recipient. MemberID never sends one.

Example receiver logic for this profile follows. Use a maintained JOSE verifier and keys from the configured issuer's discovered JWKS URI. Refresh the trusted key set on an unknown key ID with rate limiting. Never follow key locations from the token.

```text
require exactly one logout_token in the POST form body
verify signature with an issuer signing key matching kid, requiring RS256 and typ logout+jwt
require iss == configured issuer and aud contains only this client ID
require numeric iat <= now < exp <= iat + 120 seconds
require nonempty strings jti, sub and sid
require events["http://schemas.openid.net/event/backchannel-logout"] is an object
require nonce is absent, including a null nonce
begin transaction
  if insert_unique_receipt(iss, client_id, jti, expires_at=exp):
    invalidate_local_sessions(issuer=iss, client=client_id, subject=sub, session=sid)
commit
return 200 with Cache-Control: no-store
```

Return 400 on validation failure before touching local state. A duplicate or an already ended session succeeds. Keep the receipt at least through expiry including any accepted clock skew. Coordinate creation and invalidation of local sessions so a delayed login response cannot recreate a terminated session. A delayed notice must never invalidate a newer `sid`. See the [executable verifier example](../internal/oidcprovider/backchannel_test.go) and [isolated RP tests](../internal/oidcprovider/backchannel_integration_test.go).

### Delivery and recovery

The authentication service polls committed work every second with up to four concurrent deliveries per process. Each attempt has a five-second timeout. HTTP 200 and 204 acknowledge delivery. Transport failures, 408, 429 and server errors allow up to three retries after 5, 15 and 45 seconds. A worker interruption leaves a 15-second lease. Retries reuse `jti` and the original two-minute validity window across restarts and key rotation. Work with insufficient time for another attempt expires. A disabled registration or a changed destination at claim time suppresses delivery to that endpoint. Changing a registration cannot recall an in-flight request.

Monitor `Back-channel logout delivery failed` warnings by client ID, reason, HTTP status, attempt and retry decision. Queue and acknowledgement failures have separate warnings. MemberID stores association and retry metadata and signs each request in memory. It does not persist signed Logout Tokens or log recipient bodies. Exclude request bodies from RP and proxy logs. After final failure, check reachability, certificate trust, clock alignment and RP key refresh. Reconcile local session state at the RP and require sign-in again if necessary. Delivery is best effort. Already issued access tokens can still be accepted by offline APIs until expiry.

### When an application is paused

An application-wide pause blocks new sign-ins, code redemption, renewal and online acceptance. A disabled client can receive HTTP 401 with `invalid_client` during refresh. That error can have other causes. Stop automatic attempts and check registration status and credentials with the administrator. The issuer retains both earlier and replacement Refresh Tokens without extending their deadlines. After confirmed resumption, a backend that still holds a valid credential may use it on demand. If the library discarded the credential, or it expired or was revoked, start a new authorization. Do not retry business operations automatically.

An application pause also blocks client authentication for service issuance, introspection and service-actor exchange. An independent API verifier sees affected service tokens as inactive. Other hosts of the same Service Account can continue operating. On resumption, online verification rechecks the organization, client, subject, binding, permissions, key status and original expiry. An unexpired service API token can pass again. Resumption issues no token and extends no lifetime. Earlier application-only management and SCIM tokens remain invalid.

Local sessions and access tokens validated offline may continue during the pause. Re-enabling leaves explicit revocations, Member eligibility losses and consent withdrawals in force. A local organization sign-in block ends the affected organization's grants even after unblocking. See [operator guidance](operations.md#inspect-and-revoke-oidc-grants) for permanent revocation.

## Standard refresh

[Register](operations.md#register-confidential-clients) a confidential Member web client with `refresh=true` to allow a request for offline use. The default is off. Follow [OpenID Connect Core sections 11 and 12](https://openid.net/specs/openid-connect-core-1_0.html#OfflineAccess).

| Permission | Authorization Code with S256 PKCE | Result |
| --- | --- | --- |
| Either setting | Omit `offline_access` | Access without renewal |
| Disabled | Request `offline_access` | Invalid scope |
| Enabled | Request `offline_access` | Issue an RT only after [informed consent](#remembered-consent) and current eligibility checks |

An online preauthorization cannot approve offline use. Keep the requested scope explicit even when the previous decision covers it. Authenticate the backend with `client_secret_basic` at the standard token endpoint. No confirmation, browser navigation, iframe, SSO cookie or shared origin is needed for a valid rotation.

```sh
curl --request POST "$ISSUER/oauth/token" \
  --user "$CLIENT_ID:$CLIENT_SECRET" \
  --data-urlencode grant_type=refresh_token \
  --data-urlencode "refresh_token=$REFRESH_TOKEN"
```

Keep the client secret and Refresh Token on the backend, outside browser storage, URLs and logs. Serialize refresh for the same grant across tabs and replicas. Persist the replacement securely before releasing the lock. Discard the previous credential after saving its replacement. A successful exchange does not consume the submitted token. After a lost response or a failed save, the authenticated client can present its last saved credential again while it remains valid. It may receive a different response. Never replay a business operation automatically.

Every earlier credential remains sensitive until its own expiry or revocation. A repeated exchange alone does not trigger a replay alarm or revoke the grant. Use `/oauth/revoke` with a valid credential to revoke the entire grant, including concurrent replacements. Authorization codes remain single-use. Public clients receive no Refresh Tokens.

For grants created without resource indicators, a refresh may retain or narrow its scope and its replacement and descendants retain that restriction. For [explicit resource grants](#request-access-tokens-for-separate-apis), rotation preserves the full approval and each access token receives the selected API's scope. Both flows retain the original subject, authentication time, client binding and absolute deadline. MemberID rechecks current identity eligibility and registered client policy before issuing tokens. Omitting `scope` retains only continuously approved original permissions. A separate application-level decision can authorize an explicit API request as described below. Issuance and revocation serialize on the same grant across replicas.

Refresh never extends browser SSO. It also leaves each earlier credential's expiry unchanged. Ordinary issuer logout leaves approved offline grants active. A participating RP should end the matching local sessions and revoke any grants used solely for those sessions when it verifies the Logout Token. On local logout, end the RP session, revoke its interactive grant at `/oauth/revoke` and discard the credentials. An approved offline grant can remain usable after browser expiry. A shortened response does not imply a new authentication.

### Request a later approved API permission

A Member approves an application within one organization. Suppose a backend received a Refresh Token for Orders. During a separate sign-in on another device the Member approves reading Invoices, including continued access while away. The authenticated backend can now send the following form to `POST /oauth/token` with that earlier credential.

```text
grant_type=refresh_token
refresh_token=<valid credential>
scope=https://api.example.test/invoices/read
```

This is a MemberID extension to the original-scope subset rule in [RFC 6749 §6](https://www.rfc-editor.org/rfc/rfc6749.html#section-6). Clients should not assume other issuers support it. MemberID binds each exchange to the application's effective delegated authorization for exactly one Member and organization. To enforce the consent and resource boundaries described in [RFC 9700 §4.14.2](https://www.rfc-editor.org/rfc/rfc9700.html#section-4.14.2), the issuer authenticates the confidential client, checks the presented credential and grant, verifies current resource, client and consumer decisions and Member eligibility, and requires informed offline coverage for every requested permission. Personal approval and eligible organization approval are independent sources. A refusal, online-only approval or loss of the last qualifying source cannot supply coverage.

The new access token records the selected Resource and Scope UUIDs, consent boundary and issued names. The issuer retains approval and withdrawal intervals. A URI change preserves the underlying permission. Reassigning the URI or deleting and recreating a permission with the same name cannot transfer an approval. A fresh decision can cover the new definition. Issued access tokens, the original authentication time and the default selection of the replacement Refresh Token stay unchanged. Expired and revoked credentials stay invalid. A credential from another sign-in can benefit from a later decision, so revoke all affected sign-ins if a credential may have been exposed.

| Token request | Result for URI-qualified permissions |
| --- | --- |
| Explicit permissions for one API | Return exactly those names with the supplied prefixes. An optional resource must identify that API. |
| Only a resource | Select still-effective original permissions and use the supplied URI. |
| Neither selector | Require a single original target. Retain the original prefix while it still identifies the API. Otherwise use `api://{resourceId}`. |
| Stale, conflicting or ambiguous selector | Reject the request. Never repair an explicit selector. |

New permissions require an explicit request. This extension does not expand authorization codes, UserInfo, reserved audiences, actor delegations or Client Credentials. The issuer still checks the original grant on each exchange. Revoking that grant ends its earlier and replacement credentials together. Other grants remain independent.

If the issuer cannot read the refresh credential, it returns `server_error` and issues no tokens. Keep the existing credential for a later retry after recovery.

An application can refresh automatically when foreground activity needs an almost-expired Access Token. Avoid refreshing from background polling. MemberID cannot determine whether an arbitrary RP's refresh originated from human foreground activity; that scheduling policy belongs to the client. On `invalid_grant`, discard local token state and start a new standard authorization flow instead of repeatedly retrying an expired or revoked token. Follow [OAuth security guidance on refresh protection](https://www.rfc-editor.org/rfc/rfc9700.html#name-refresh-token-protection).

## Running the provider

Follow [operator setup](operations.md) to initialize a new dedicated database and installation directory, register a client, and configure at least one of the optional [phone](phone-authentication.md), [DingTalk](dingtalk.md), and [Feishu](feishu.md) adapters. Then run:

```sh
memberid-identity --directory .local/memberid --listen 127.0.0.1:8080
```

Member clients can authenticate with an [organization-scoped password](administration.md#organization-scoped-passwords) and receive `amr=["pwd"]`. The [Member's username](#member-usernames-through-userinfo) is independent of password issuance. The password form is part of the browser authorization flow. Token requests continue to use the documented Authorization Code and Refresh Token grants.

Phone, DingTalk, and Feishu can be enabled independently of password login. Omitting `--directory` starts health-only mode. Local signing and installation configuration is loaded at startup. Client policy and organization provider credentials use the current database registrations. The current schema is version 52. Startup refuses older schemas and preserves existing database contents.

For the first Member, create its organization and Member through the operator CLI, then let the person verify their phone in an application login. Verification creates only the factor. An authorized operator can inspect that existing factor and explicitly bind it:

```sh
memberid-operator factor inspect --phone PHONE_NUMBER
memberid-operator member bind-factor --organization ORGANIZATION_ID --member MEMBER_ID --factor FACTOR_ID
```

Confirm the intended organization and person through the administrator's enrollment process before binding. Start a new authorization request after enrollment; the retained SSO session can satisfy authentication. The lookup command never creates unverified factor evidence, and binding by an arbitrary phone number is not supported.

## Validation status

Automated HTTP tests use the actual provider, RSA tokens, browser cookie jars, and disposable PostgreSQL databases. They exercise login, discovery, client/PKCE/redirect checks, CSRF and browser binding, consent, distinct organization subjects, factor-only subjects, concurrent code replay, current eligibility, introspection, revocation, logout, authentication age, persisted SSO/JWKS behavior across a signing-key rollover restart, refresh rotation and scope narrowing, concurrent replacement and revocation, independent provider instances, and transactional rollback on issuance failure. SMS delivery and upstream DingTalk and Feishu responses are simulated. A browser rendering check of the actual login template at 320-pixel width confirmed stable control positions across initial, pending, verified, and failed states, with no horizontal overflow; this is synthetic UI validation, not live provider acceptance. The [packaged GitLab fixture](gitlab.md) has established an actual GitLab account session through its unmodified OIDC client; independent interactive browser acceptance and live upstream-provider acceptance remain pending. This is not a claim of OpenID certification.

The login page permits form navigation to its own origin, the current registered OIDC callback origin, and the fixed DingTalk and Feishu login origins for the enabled methods. Redirect-URI validation remains exact at protocol boundaries. Script execution and framing remain disabled.

## Organization sign-in policy for Member applications

An ordinary Member application admits its owner unless that organization blocks local use. Other organizations must first enroll an enrollable application. An enrolled app inherits the organization's external-app default (initially allow), unless an administrator explicitly allows or blocks it. A global registration disable takes precedence over every local allowance.

MemberID checks admission during login, authorization code exchange, refresh and UserInfo. Blocking a previously allowed app invalidates pending authorizations bound to that organization and revokes its grants for that app. Restoring eligibility requires fresh authorization. Other organizations keep their existing grants. APIs validating an issued JWT offline can continue accepting it until expiry. Relying applications manage their own sessions and permissions.

Each organization using an ordinary Member client can also [restrict sign-in to selected Members and groups](management-api.md#oidc-and-saml-member-admission). This local restriction is independent of what the publisher allows. Both interactive choices and silent authorization enforce the rule. MemberID checks again at code issuance, exchange, refresh and UserInfo. A direct selection or any selected group suffices. A remaining path preserves the authorization. Losing the final path invalidates in-flight requests and codes for that Member and revokes the affected grants, even if eligibility is restored before the next request. Start a new authorization after restoration. MemberID SSO, other clients and other organizations are unaffected.

The restriction discloses no group IDs, membership lists or management roles to clients. It grants no directory access or application permissions. Factor-only clients and protected system registrations retain their own rules.

## Authentication method restrictions

Ordinary Member clients also enforce the [application authentication policy](management-api.md#application-authentication-methods). Existing clients allow every method by default. Only the factor actually used to authenticate can satisfy a restriction. A disallowed browser session requires a new eligible sign-in. Silent authorization cannot switch methods. Code issuance, redemption, refresh and online grant checks re-evaluate the current policy. Other applications keep their own policies. Previously issued tokens validated offline remain subject to their normal expiry.
