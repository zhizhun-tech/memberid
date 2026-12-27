# Native SAML identity provider

MemberID implements a restricted, SP-initiated SAML 2.0 Web Browser SSO profile in the normal `memberid-identity` executable. SAML is disabled by default. It shares the existing phone, password, DingTalk, Feishu, Member selection, consent, and browser session flows with OIDC. It does not create an internal OIDC client or exchange an intermediate login proof.

## Enable signing and register an SP

Use schema 52, initialized in a fresh database or [explicitly upgraded from schema 26–51](database-upgrades.md). Earlier demo schemas are unsupported; no automatic migration or data reset is performed. Follow [operator setup](operations.md) to create the installation, organization, Member, and authentication source.

Provision a dedicated RSA private key of at least 2048 bits and its matching X.509 signing certificate in the protected installation directory. The certificate must be currently valid and permit digital signatures if it declares key usage. Use separate key material from TLS and OIDC. MemberID rejects an OIDC key found in its retained public key set. The SAML certificate is an explicitly distributed signing trust anchor; a publicly trusted TLS certificate is not required.

Add to `memberid.json`:

```json
"saml": {
  "enabled": true,
  "signingKeyFile": "saml-key.pem",
  "certificateFile": "saml-certificate.pem"
}
```

Paths must be local to the installation directory. Private-file protections match the existing signing-key loader. Missing, mismatched, expired, or not-yet-valid material prevents startup. Live metadata and issuance also check certificate usability. Configuration is loaded at startup; restart after changes. [SAML signing operations](saml-signing.md) provide expiry inspection, public certificate export, guarded manual activation, rollback, and a consistent backup/restore procedure. Certificate issuance, automatic renewal, and overlapping IdP-key publication are not implemented; SP trust updates and process restarts remain explicit operator responsibilities.

Register one organization-scoped SP using a JSON file:

```json
{
  "displayName": "Example application",
  "entityId": "https://sp.example.test/metadata",
  "organizationId": "7160a273-0f93-456d-988f-000000000001",
  "acsUrl": "https://sp.example.test/saml/acs",
  "nameIdFormat": "persistent",
  "enabled": true,
  "allowUnsignedRequests": false,
  "signingCertificates": ["REPLACE_WITH_PEM_ENCODED_SP_SIGNING_CERTIFICATE"],
  "preauthorized": false,
  "allowMissingUsername": false,
  "usernameTemplates": { "7160a273-0f93-456d-988f-000000000001": "{username}" },
  "attributes": [],
  "revision": 0
}
```

```sh
memberid-operator saml sp apply --directory ./installation --file ./sp.json
memberid-operator saml sp list --directory ./installation
memberid-operator saml sp inspect --directory ./installation --id "$SP_ID"
memberid-operator saml signing inspect --directory ./installation
memberid-operator saml sp disable --directory ./installation --id "$SP_ID" --revision 1
```

Commands use `MEMBERID_DATABASE_URL` and the local operator authority. Registrations can also be managed through the [Admin Portal](admin-portal.md#manage-applications) and [management API](management-api.md#saml-service-provider-registration). Platform administrators can manage any organization; organization administrators can manage only their own organization's registrations. Ordinary Members and account self-service sessions have no registration authority. The management API checks the acting Member or application identity against the target organization.

Use the returned `id` as `SP_ID` for subsequent commands. All writes are audited and require the inspected current revision; zero creates a registration. Organization, registration ID, and entity ID are immutable. Display names are optional, nonblank text of at most 128 Unicode code points; an omitted name is displayed as the registration ID. `saml sp retire` permanently disables the registration; its entity ID and subject mappings remain reserved and cannot be reassigned. Update the inspected JSON and apply it for other policy changes. Use disable for a reversible interruption. A stale revision or retired registration returns a conflict; reload and inspect before making a new intentional change. After an uncertain response, inspect the current registration rather than automatically retrying a write.

Each registration has exactly one HTTPS POST ACS. No metadata fetching, wildcards, dynamic ACS selection, or indexed ACS is supported. The operator CLI's explicit loopback-development configuration permits `http://127.0.0.1` only; both HTTP management interfaces require HTTPS recipients. Redirect requests must be signed using RSA-SHA256 against one of up to four pinned SP certificates. SP certificates establish key trust rather than Web PKI trust; their dates are not used for request admission. `allowUnsignedRequests: true` is an explicit per-SP exception. A present but invalid signature is always rejected, including under that exception. Enveloped XML signatures are outside this Redirect-only input profile.

An enabled SAML installation can start without OIDC clients if it has at least one active SP. It still uses the standard installation secrets and OIDC key files. Disabled SAML exposes neither endpoint. Unknown or disabled SPs cannot start authentication.

## Sharing a registration

One registration can serve multiple organizations with the same entity ID, exact ACS and signing trust. Set `enrollmentMode` in the Admin Portal, the [management API](management-api.md#saml-service-provider-registration) or the registration file for `memberid-operator saml sp apply`. The owner is always included while the application is enabled.

| Mode | Who can enroll | Effect on existing external enrollments |
| --- | --- | --- |
| `ownerOnly` (default) | Nobody | Remove all enrollments and clear approvals. |
| `selected` | Organizations in `approvedOrganizationIds` | Retain only listed enrollments. An empty list admits no external organization. |
| `open` | Any organization | Retain current enrollments and clear approvals. |

Use permanent organization IDs. Inspect the current revision with `memberid-operator saml sp inspect`. To restrict sharing, set `"enrollmentMode": "selected"` and supply the complete list, for example `"approvedOrganizationIds": ["<permanent organization ID>"]`. To leave selected mode, omit the list or send an empty array. Review the list before saving. Operation history records the actor and the previous and new policy.

The share link identifies the application. Only an eligible consumer administrator can preview and enable it for their organization. Owner approval alone never enrolls anyone. Operators use `memberid-operator saml sp enable-use` or `withdraw-use` with `--directory`, `--id` and `--organization`. Withdrawal retains approval. Losing eligibility removes enrollment. Reapproval or reopening always requires a fresh enrollment for a removed organization.

At the common SSO endpoint a shared SP asks for the login organization before interactive authentication. Passive authentication requires a sole eligible Member from a preauthorized session. The signed `OrganizationID` attribute, when enabled, identifies the authenticated Member's organization. Withdrawal or revocation blocks new assertions, including pending and passive attempts. Re-enrollment cannot resume a revoked attempt. Other eligible organizations keep their pending sign-ins. Pairwise NameIDs remain reserved. See [NameID preallocation and inspection](saml-nameid.md#reserve-a-generated-nameid-before-first-sign-in) for applications that require a mapping before first login. Global disable suspends all sign-ins. The SP controls its existing sessions and application permissions.

A SaaS issuing distinct entity IDs and trust configurations per customer uses separate registrations. A shared entity ID has one ACS and one trust policy across its workspaces.

The owner can change the exact ACS for all organizations in one registration
edit. The new destination takes effect immediately without a domain claim
or another organization approval. Requests bound to the removed destination
must restart. Neither destination receives those assertions. Sign-ins that
already established an SP session remain under the SP's control. A display
name correction preserves pending requests. Editing a Username template
affects pending requests in the corresponding organization only.
Changing only the PEM formatting of an SP signing certificate preserves
pending sign-ins. Replacing the certificate requires a fresh request.

### Local disclosure

The owner receives its local use at registration. In the Admin Portal choose
**本组织向应用提供的属性** during registration or enrollment. Later, open the
organization's SAML application under **应用接入** to change the selection.
Display name, managed email and organization ID start selected on new uses.
An empty selection suppresses all three. Username mapping and pairwise
NameID remain separate. Existing uses keep their previous selection on
upgrade. See the [management contract](management-api.md#local-saml-disclosure).

Operators can inspect or replace the selection while HTTP services are
stopped. Use the local revision returned by the first command.

```sh
memberid-operator saml sp inspect-use --directory "$INSTALLATION" --id "$SP_ID" --organization "$ORG_ID"
memberid-operator saml sp configure-use --directory "$INSTALLATION" --id "$SP_ID" --organization "$ORG_ID" --revision "$REVISION" --attributes DisplayName,OrganizationID
```

Use `--attributes=` to opt out of all optional fields. The same flag on
`enable-use` sets the initial selection for a new external organization.
An omitted flag preserves an existing selection.

### Attribute names

The SP owner edits **所有接入组织共用的输出属性名称** on the registration.
Use the placeholders for the defaults. Clear an override to restore its
default. The publisher chooses one spelling for every organization using
that SP. A name edit applies when the assertion is issued and preserves
pending logins, existing SP sessions, NameIDs and local disclosure choices.

| Source key | Default signed Name | Value when released |
| --- | --- | --- |
| `DisplayName` | `name` | Member display name |
| `Email` | `email` | Current managed email, omitted when unavailable |
| `Username` | `username` | Result of the organization's template |
| `OrganizationID` | `org_id` | Stable organization ID |

MemberID emits each available selected value once. A short name such
as `User.Email` uses `urn:oasis:names:tc:SAML:2.0:attrname-format:basic`.
An absolute URI such as `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress`
uses `urn:oasis:names:tc:SAML:2.0:attrname-format:uri`. Match the exact
`Attribute/@Name` and format. No FriendlyName lookup is required.

**Breaking transition.** Existing registrations without overrides also
switch to these defaults. Before resuming sign-in, update the consumer's
mapping, or set the following member in the inspected registration and
apply it using the upgraded operator or [management API](management-api.md#saml-output-names)
to retain the previous wire names. Coordinate the corresponding consumer
settings on recovery. Local selections continue to use the source keys.

```json
{"outputNames":{"DisplayName":"DisplayName","Email":"Email","Username":"Username","OrganizationID":"OrganizationID"}}
```

For example, in [GitLab's SAML provider arguments](https://docs.gitlab.com/integration/saml/),
map the login name with `attribute_statements: { nickname: ['username'] }`.
Configure a Username template for each participating organization and
release managed email where required for provisioning. Keep the stable
pairwise NameID as the account identifier even if a login name changes.

## Additional attributes

The publisher can define an additional output such as `staff_no`. The
same short-name and URI format rules apply. Each using organization
chooses the source and transformation independently. The owner's own
enrollment uses those same controls. An output without a local mapping
emits nothing. See [the management contract](management-api.md#additional-saml-mappings).

MemberID reads the current values while signing. Work profile fields
and custom text fields require an explicit local mapping. A derived
attribute respects the release of every input, including a managed email
used only for its prefix. Missing inputs omit the whole result. Turning
off a source retains the rule but prevents release. Constant values are
configuration for the receiving SP and must contain no secrets.

The interactive prompt identifies additional Member data sources under
the current organization. Adding or changing a rule requires a fresh
request for that organization. Removing a rule takes effect on pending
requests. A label or wire name edit keeps the source and the pending
sign-in. No rule alters the NameID, login eligibility, existing application
sessions, OIDC claims or SCIM views.

### Ownership review

The shared naming and local field ownership choices are provisional.
In the signed two-organization test, one enrollment used a custom field
for `staff_no` and another used the built-in employee ID. A second SP
joined the same custom field with the job title. The administrator
could change either local mapping independently. Removing the field
removed only the dependent mappings and preserved identifiers and
unrelated output. These cases required no workaround. Retain the split
for now and revisit it with integration experience.

## Member admission

Each organization using an SP controls its own [Member admission policy](management-api.md#oidc-and-saml-member-admission). Existing and newly enrolled uses allow all otherwise eligible Members by default. A restricted list accepts a direct selection or membership in any selected group. An empty list blocks everyone. Registration, enrollment, employment, username and authentication requirements still apply. Disabling an SP preserves its rules. Withdrawal or removal of publisher approval clears only the affected enrollment’s rule.

MemberID checks interactive and passive choices and rechecks under the registration lock before signing. Losing the last qualifying path invalidates pending requests for that Member and SP. After access returns, start a new AuthnRequest. Other organizations and applications, MemberID SSO and pairwise NameIDs survive an admission change. An [authoritative departure](member-lifecycle.md) additionally revokes direct selections and group memberships. Ordinary rehire leaves them removed. Only explicit correction can restore surviving selections.

Assertions omit groups and MemberID management roles. The SP controls its existing sessions, business roles and resource permissions.

## Username mapping

Use **用户名映射（Username）** on the owning registration or add `usernameTemplates` to its inspected JSON before applying a replacement. Substitute the permanent organization IDs. Only the owner and currently enrolled organizations can have rules. Approval alone is insufficient. New registrations start with no rules. Upgrades keep existing rules.

**Breaking change in schema 51.** Every application requires a valid `Username` by default, including upgraded registrations. Configure a rule for each participating organization and check its Members’ login names before resuming sign-ins. See the [cutover inventory](database-upgrades.md#saml-username-cutover-schema-51). To allow an application to accept missing usernames, clear **登录时必须提供有效用户名（Username）** or set `"allowMissingUsername": true` in the CLI or management API. Preserve this value and the complete map on replacement.

```json
{
  "usernameTemplates": {
    "7160a273-0f93-456d-988f-000000000002": "{username}",
    "7160a273-0f93-456d-988f-000000000003": "partner-{username}"
  }
}
```

| Authenticated organization | Local username | Signed `username` by default |
| --- | --- | --- |
| Owner | `alex` | `alex` |
| Enrolled partner | `alex` | `partner-alex` |
| Enrolled partner | None | Sign-in denied by default |
| Another enrolled organization without a rule | `alex` | Sign-in denied by default |

Each nonempty template contains exactly one literal `{username}`. Prefix and suffix together may contain up to 63 ASCII letters, digits, periods, underscores or hyphens. A prefix must start with a letter or digit. Literal case is preserved. No other placeholders, expressions or escaping are supported. An empty value removes that rule. The `attributes` array does not accept `Username`.

At issuance MemberID reads the authenticated Member’s current organization-local login name regardless of sign-in method or password issuance. By default it emits one basic-format `username` attribute with one `xs:string` value. An absent rule, missing or invalid login name, or invalid result (including more than 64 characters) blocks issuance before NameID allocation, even with an existing session or NameID. The interactive page directs the Member to an administrator. A passive request reaching this check receives a signed `Responder / RequestDenied` response without an assertion. With the opt-out enabled these cases omit the attribute and otherwise allow sign-in. MemberID never truncates the value, assigns a name or substitutes an email, display name or upstream identifier.

Names may change, be reused or collide across organizations, including when both rules are `{username}`. Identify the account by the verified issuer and pairwise NameID. Changing the username, rule or organization display name preserves that NameID. Never select, link or transfer an account by username. The SP owns provisioning, uniqueness, renaming and authorization. An SP requiring a username should reject the login or provisioning step when it is absent or conflicts with another account and direct the user to an administrator.

Withdrawal, loss of eligibility through a sharing change or retirement clears the affected rules. Re-enrollment requires fresh configuration. Disabling an application preserves its settings. Changes to the requirement or active templates invalidate pending requests so an earlier consent cannot release a newly configured name.

## Launching from a tenant workspace

For a SaaS with a per-tenant IdP setting, give the tenant its metadata URL `{issuer}/saml/organizations/{organizationID}/metadata`. It advertises HTTP-Redirect SSO at `{issuer}/saml/organizations/{organizationID}/sso`. Use the permanent organization ID. The SP sends its ordinary AuthnRequest to this URL and sets its exact `Destination` to the same URL. The IdP entity ID remains `{issuer}/saml/metadata`, with the same signing certificate. The SP entity ID, ACS, request signing policy and NameIDs also stay the same. Organization metadata describes the endpoint and does not establish that the tenant has enabled the application.

A SaaS with one IdP setting continues to use the common metadata and SSO URL. A Member can select an eligible organization by its login name or permanent ID on the common sign-in page. Both launches return the response to the registered ACS. When enabled, the signed `OrganizationID` attribute tells the application which organization the authenticated Member belongs to. RelayState is opaque. A bare `/login/{organizationID}` bookmark opens the Member account flow.

## Protocol contract

| Surface | Implemented behavior |
| --- | --- |
| Entity ID and metadata | `{issuer}/saml/metadata`; GET/HEAD; independent signing certificate; persistent and unspecified NameID formats |
| SSO input | GET `{issuer}/saml/sso`; HTTP-Redirect AuthnRequest |
| SSO output | HTTP-POST Response and Assertion, both RSA-SHA256 signed; nonce-protected automatic form submission with a manual continue button |
| Request binding | Exact issuer, IdP destination, SP/ACS, signature policy, browser, CSRF, and callback continuation |
| Time limits | Request at most five minutes old or one minute in the future; interaction expires after ten minutes; assertion valid for at most two minutes, capped by the original session expiry |
| Replay | Durable `(SP, request ID)` reservation; issuance and transaction consumption commit atomically; only one concurrent completion emits a response |
| Subject | Stable pairwise `(SP, Member)` mapping; random persistent by default, or explicit unspecified with optional operator-provisioned legacy value. See [NameID mappings](saml-nameid.md). |
| Claims | Required by default [`Username` mapping](#username-mapping) and independently enabled `OrganizationID`, `DisplayName` and administrator-managed `Email`; missing email is omitted. No mailbox-verification claim, phone, or business permissions. See [managed email](member-email.md). |
| Authentication context | `urn:oasis:names:tc:SAML:2.0:ac:classes:unspecified`; original authentication time and session limit retained |

The assertion omits [MemberID management roles](roles.md). A service provider cannot tell from the assertion whether the Member is a platform or organization administrator.

The local `OrganizationID` choice releases the authenticated Member's stable organization ID. By default the signed assertion contains one attribute with Name `org_id`, NameFormat `urn:oasis:names:tc:SAML:2.0:attrname-format:basic`, and one `xs:string` value. New uses include it by default. Renaming the organization preserves the value. An SP can map this ID to its own workspace after verifying the assertion and use the pairwise NameID to identify the Member.

The query is limited to 32 KiB, inflated XML to 256 KiB, nesting to 32 levels, XML elements to 2,048, request IDs to 256 bytes, and RelayState to 80 decoded bytes. A nonempty request ID is required. RelayState is returned as opaque text, never used as a redirect target. DTDs, directives, duplicate parameters/elements, ambiguous XML, unsupported extensions, and unsupported algorithms are rejected. No external XML resources are resolved.

After validating the Redirect request, MemberID atomically reserves the SP and AuthnRequest ID for ten minutes. Concurrent arrivals admit one request. The reservation has an internal key, expiry, revision and consumption marker. Its login payload stays empty, including after verification and issuance. The encrypted continuation carries the validated request fields, opaque RelayState and login progress. It is bound to the issuer and the initiating browser cookie. Older revisions cannot resume a canceled or superseded attempt. While visiting DingTalk or Feishu, the browser holds the continuation in a short-lived HttpOnly cookie specific to that upstream attempt. Verification challenges and authenticated sessions retain their own lifetimes. Pending requests created by an earlier version can finish using their original stored state.

The same reservation covers successful responses and signed protocol errors. MemberID commits consumption before returning either response. If delivery is interrupted after commit, the SP starts again with a new AuthnRequest ID.

Consent is required unless the operator preauthorizes the SP. `IsPassive` succeeds only with a usable shared session, exactly one eligible Member among the organizations admitted by the registration, and preauthorization; otherwise it returns `NoPassive` without an interactive page. `ForceAuthn=true` returns `RequestUnsupported`, because upstream provider login cannot currently prove fresh credentials. Requested authentication context returns `NoAuthnContext`. Unsupported NameID policy, including a first-time mapping with `AllowCreate=false`, returns `InvalidNameIDPolicy`. Unknown SPs, unsafe destinations, invalid signatures, malformed/expired requests, and replay are local HTTP errors. Trusted supported error delivery is a signed SAML status response without an assertion.

Immediately before issuance, a database transaction rechecks the session, request revision, SP login revision, organization activation, Member, factor, binding, and provider eligibility. Changes to the destination or signing trust invalidate the continuation. A local opt-out takes effect at issuance. Adding information requires a fresh request in the affected organization. Approval changes affect only organizations that lose eligibility. The transaction reads current employment evidence under the organization lock. After acquiring the locks, issuance samples the current time again and rejects an expired interaction, idle session, or absolute session. Time spent waiting on a database lock cannot extend those deadlines. No response is emitted before commit. Logout/revocation prevents future issuance but does not revoke an already issued assertion or end a downstream SP session. SAML Single Logout is not implemented.

The assertion's `Conditions.NotBefore` permits one minute of clock skew; its `NotOnOrAfter` and bearer `SubjectConfirmationData.NotOnOrAfter` share the same two-minute/session cap. The response `Destination` and confirmation `Recipient` are the registered ACS, both `InResponseTo` values identify the reserved request, and the audience is the registered SP entity ID. Consumers must validate these constraints and maintain their own request/assertion replay protection. Atomic IdP transaction consumption does not stop someone reposting an already emitted assertion at the SP.

The browser submits the signed response and RelayState to the registered ACS automatically. If scripting is disabled, use **Continue to application** on the same form. Declining an interactive request consumes it and returns a signed `RequestDenied` response without an assertion. The application receives no Member details from the denial.

## Shared authentication and eligibility

SSO reuse and assertion issuance check [stored directory eligibility](directory-synchronization.md#directory-checks-at-issuance) without contacting DingTalk or Feishu. An SP controls the lifetime of its own session independently of MemberID's departure detection target.

Authenticated completion follows the [transaction lock order](directory-synchronization.md#transaction-lock-order)
shared with OIDC and directory departure processing.

Phone verification, passwords, DingTalk, and Feishu use the same verified-factor and explicit-binding rules as OIDC. Explicitly binding these factors to one Member preserves that Member's NameID for a given SP. Matching contact details or provider profile fields does not create a binding. SAML request IDs and replay state remain separate from OIDC codes and grants.

The [browser sign-in chooser](oidc.md#sign-ins-in-this-browser) groups eligible methods by Member. Passive requests with multiple eligible sign-ins return `NoPassive`. An interactive selection fixes the Member and sign-in for the pending response.

A usable shared browser session can move between SAML and OIDC without another credential check. Its original authentication time is retained in SAML `AuthnInstant` and OIDC `auth_time`; token refresh and subsequent assertion issuance do not establish fresh authentication or extend the absolute session limit. Session reuse emits no new `authentication.verify` success. `ForceAuthn` remains explicitly unsupported.

New assertions require an enabled organization, an eligible Member, a working method and [current employment eligibility](member-lifecycle.md). A secondary departure denies that method. An authoritative departure, administrative suspension or expired authoritative confirmation prevents issuance through every method. An assertion already accepted by the SP remains subject to its own session policy.

Upstream callbacks recheck current organization, Member, binding, factor, and provider configuration after external I/O, before committing authentication evidence. Changing provider credentials during login invalidates that callback. Assertion issuance rechecks current eligibility and SP registration in its own transaction. These controls stop new issuance; they do not terminate sessions that an SP has already established. The SP owns its application-session lifetime and revocation policy.

## Initial profile acceptance

The initial profile in [issue #99](https://github.com/zhizhun-tech/memberid/issues/99) is supported by the following implementation and acceptance evidence. The [independent consumer guide](saml-interop.md#observed-acceptance-and-limits) records the tested package versions, executable hashes, environment, and observed results.

| Acceptance criterion | Evidence |
| --- | --- |
| Metadata and complete SP-initiated login through the ordinary package | [Packaged HTTPS acceptance](../internal/interop/saml/acceptance.test.mjs) starts the normal executable, reads metadata, sends a signed Redirect request, posts the response to the independent SP, and confirms its authenticated application session. Linux build CI runs this fixture after packaging. |
| Issuer, subject, authentication statement, correlation, and validity | [Protocol tests](../internal/samlprovider/provider_test.go) verify response/assertion signatures and contents; [shared identity tests](../internal/oidcprovider/saml_eligibility_integration_test.go) check stable NameID and original authentication time. The independent consumer rejects correctly signed responses with invalid issuer, audience, recipient, destination, correlation, or validity constraints. |
| Explicit failure without unsafe redirects or successful assertions | [HTTP admission and transaction tests](../internal/oidcprovider/saml_integration_test.go) cover invalid destinations, unknown SPs, expiry, browser binding, unsupported requests, replay, and concurrent completion. Protocol tests require error responses to contain no assertion. Packaged acceptance returns URL-shaped RelayState unchanged while posting only to the registered ACS. |
| Configuration, bindings, sessions, and limitations documented | This guide defines the protocol contract; [registration management](management-api.md#saml-service-provider-registration) and [signing operations](saml-signing.md) document administrative authority and lifecycle procedures. |
| Focused success/error tests with explicit validation limits | Protocol/configuration tests, disposable PostgreSQL integration tests with the race detector, and independent packaged consumer acceptance cover the initial profile. The consumer guide distinguishes automated HTTP acceptance from browser inspection, real-provider validation, GitLab SAML compatibility, and certification. |

The [dependency inventory](third-party-components.md#saml-idp-and-xml-signatures) records the pinned upstream SAML implementation, XML dependencies, reviewed licenses, retained notices, and advisory reachability limits. [Startup tests](../internal/identityserver/saml_integration_test.go) and HTTP admission tests cover configuration gating. Shared SAML/OIDC tests retain separate protocol transactions and the existing OIDC identity/session contract.

[NameID mappings](saml-nameid.md) extend the initial persistent allocation with an explicit unspecified format and operator-provisioned legacy values. [Explicit forward upgrades and recovery](database-upgrades.md) start at schema 26. [Administrator-managed email](member-email.md) is an optional extension with its own authority and release rules.

## Boundaries and validation

This profile does not implement IdP-initiated SSO, Artifact/SOAP bindings, encrypted assertions, SLO, SCIM, mailbox verification, bulk legacy import, old-IdP persistent qualifier migration, or automatic signing-key rotation. These remain separate work. Shared authentication tables are protocol-neutral; OIDC grants, codes, and token endpoints remain OIDC-only.

Run `go test ./internal/samlprovider ./internal/config` for parsing, signing, metadata, and key configuration. Run the [disposable PostgreSQL tests](../CONTRIBUTING.md#postgresql-integration-tests) for registry authority, revisions, persistent NameID allocation, HTTP login through each synthetic provider, concurrent completion, policy invalidation, shared OIDC SSO, and protocol separation. Real DingTalk/Feishu/SMS calls are not made by these tests. Actual GitLab SAML compatibility and complete SAML conformance are not established by a simulated SP or by the existing GitLab OIDC acceptance check.

The [independent SAML consumer acceptance](saml-interop.md) runs a packaged MemberID executable against Node-SAML 5.2.0 over real HTTPS, establishes an SP application session, and checks response constraints and SP-side replay rejection. It also verifies correctly signed negative fixtures so a broken signature cannot mask a missing constraint check. Blocking a Member during a pending login must prevent the next assertion while leaving the already established SP session intact. The Linux build CI job runs this acceptance after packaging. Database regressions cover wrong-browser submission, cross-organization selection, session/request expiry before submission and during row-lock waits, concurrent completion, and SP policy changes. Additional tests bind all four authentication methods to one Member, check NameID and original authentication time across SAML/OIDC/refresh, invalidate identity and source state before issuance and during upstream I/O, and verify independent-source behavior. `ForceAuthn` tests retain an existing SSO session and require an assertion-free `RequestUnsupported` response.

Authentication events include `saml.request`, `saml.request.reuse`, and `saml.assertion.issue`, with the existing bounded asynchronous persistence/retention model. They contain internal correlation identifiers, established authentication method/provider context, and safe result codes, never request XML, assertions, RelayState, or private keys. Issuance distinguishes eligibility denials from provider/backend failures and unconfirmed commits; success follows the committed transaction. Audit delivery failure cannot change the authentication result. See [authentication events](authentication-events.md) for recording boundaries. Registration changes use the transactional management audit, including the authenticated actor, organization and application display-name snapshots, and previous/resulting public trust configuration. A failed audit write rolls back the registration change. Certificate input accepts public certificates only; private keys are never registration data.

## Authentication method restrictions

The [authentication policy](management-api.md#application-authentication-methods) applies to the owner and each enrolled organization. An eligible binding alone cannot satisfy it. MemberID filters interactive sign-in methods, checks reusable sessions and verifies the policy again under the service provider lock before signing. Passive requests that require a new sign-in receive NoPassive. Changing the allowed method preserves the Member and pairwise NameID.
