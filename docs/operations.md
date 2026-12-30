# Operator commands

Build `memberid-operator` from the repository root with the [Go toolchain](../CONTRIBUTING.md) and PostgreSQL 18 tools available locally.

```sh
go build -o .local/ ./cmd/memberid-operator
.local/memberid-operator --help
.local/memberid-operator database --help
```

Run the binary from a protected installation account. Supply the connection
to the dedicated core database through `MEMBERID_DATABASE_URL` in the
protected environment. Keep the schema owner separate from [runtime logins](service-boundaries.md).
Never put passwords on a command line or in the repository. No HTTP service,
OIDC sign-in or portal assets are required for bootstrap or recovery.

Use [`memberid-operator bff`](portal-storage.md) for the optional Admin Portal
database. These commands use only `MEMBERID_BFF_DATABASE_URL` and the BFF's own
protected directory. Keep both separate from the core installation.

Use the [remote CLI](management-cli.md) for normal
administration. Never use installation credentials to retry a denied request.

## Initialize an empty database

```sh
memberid-operator database init --initial-root-password-file /path/to/protected/initial-root-password
```

This is an explicit installation operation. It refuses existing user relations and never resets, replaces, or migrates an existing database. Normal startup does not initialize schema.

The `database.initialize` event records the schema version read from the newly created database in the same transaction.

This command installs the current schema and provisions `system/root` with a generated password. The password output file must be new and in a protected directory. Running `database init` without the file option initializes only the schema and the reserved system organization. Existing installations use [explicit forward upgrade and recovery](database-upgrades.md).

Use `memberid-operator setup identities` and `memberid-operator administrator status` to check access. If the root account exists, `memberid-operator setup reset-password` prints the new password once to protected standard output. It does not remove a block or restore a revoked administrator assignment. Follow the [administrator recovery procedure](administration.md) if the account is unavailable.

## Check an existing database

```sh
memberid-operator database check
```

The command uses `MEMBERID_DATABASE_URL` to connect and check the schema-version
marker through the same path as normal startup. Success returns
`{"compatible":true}`. Missing or incompatible schema, connection failures and
insufficient read permissions return a nonzero exit status. The command never
initializes, migrates or writes to the database; it also works with read-only
transactions. No installation directory, signing key, authentication-provider
configuration or provider network request is needed.

Use this check before deploying an executable against an existing database.
It checks connectivity and the declared schema version, not every table,
application write permission, provider readiness or a completed login. Preserve
an incompatible database and choose a separately prepared installation; retrying
`database init` is not a repair or upgrade operation.

Before moving directory readers to SCIM, run the [read-only directory
preflight](database-upgrades.md#directory-preflight) against the source
database and its matching installation directory. The report identifies
residual grants and exact audience conflicts without changing access.

## Provision identities

```sh
memberid-operator organization create --name "Example organization"
memberid-operator member create --organization ORGANIZATION_ID --name "Example member"
memberid-operator member block --organization ORGANIZATION_ID --member MEMBER_ID
memberid-operator member unblock --organization ORGANIZATION_ID --member MEMBER_ID
```

Commands return JSON containing the affected identity. Use the identifiers returned by creation in subsequent commands. Names do not establish identity or verified contact ownership.

An ordinary organization can start without a login slug. A platform administrator can assign its first slug without joining the organization. Its own organization administrator can also assign the first slug. Only a platform administrator may rename an assigned slug.

Open **组织资料**, enter the **组织登录名** and choose **设置登录名**. Verify the organization name, permanent ID and proposed slug before confirming. If another administrator assigned a slug first, refresh and review the current value. The first assignment cannot overwrite it. The operation history records the acting administrator and target organization. Assigning a slug preserves Member identities and SAML NameIDs.

Each slug is 1–63 ASCII letters or digits, optionally separated by single internal hyphens. Input is case-insensitive and stored in lowercase. The standard hyphenated UUID shape (8-4-4-4-12 hexadecimal digits, any version) is reserved for IDs. The built-in slug `system` is permanent. Display-name changes and disablement preserve the mapping. A rename immediately releases the old slug for another organization. Old bookmarks and saved password-manager usernames with that suffix stop reaching the original organization. Update them or use its permanent ID. At `/login`, a Member can enter the assigned login name or the permanent organization ID. Both open the same organization and authentication methods. An organization without a login name can use its ID in the form or bookmark `/login/{organizationID}`.

These commands use the operator's explicit database access. They do not create an end-user password, bypass an authentication provider, or grant permissions in another application. Manual unblocking preserves any external-departure block.

Administrators can maintain [Member email](member-email.md) through the Admin Portal, management API, or `memberid-operator member email inspect|set`. These attributes do not change authentication factors or stable subjects. Include `member_emails` and its atomic management audit records in normal database backups.

Follow the [independent service setup](service-boundaries.md) to start Identity and the [management service](management-api.md) with restricted database roles. Identity serves the [OIDC web-client profile](oidc.md) and optional [native SAML IdP](saml.md). See [login timeouts](login-timeouts.md) for per-installation defaults, configuration and recovery. Optional phone-provider configuration is documented in [phone authentication](phone-authentication.md).

## Create protected installation configuration

Create a parent directory that only the operator can access, then initialize a new child:

```sh
mkdir -p .local
memberid-operator config init --directory .local/memberid --issuer https://auth.example.invalid
memberid-operator config check --directory .local/memberid
```

Initialization refuses an existing destination directory. It generates a 3072-bit RSA signing key, a public-key bundle, independent 256-bit protocol/phone/provider keys, and an empty client registry. It never prints key material. If creation fails after the directory is created, inspect the incomplete installation and choose a new empty destination; initialization does not delete or repair existing files.

On POSIX systems, the new directory uses mode `0700` and files use `0600`. On Windows, establish a restrictive directory ACL before running these commands; Go's mode argument does not configure Windows access-control lists. Protect installation backups as credentials. Supply database credentials separately through `MEMBERID_DATABASE_URL`.

For local development only, use `--issuer http://127.0.0.1:8080 --allow-loopback-http-issuer`. This exception permits HTTP only for the explicit loopback address. Production issuers must be exact HTTPS origins, without paths, query strings, fragments, or user information. Choose a stable issuer before registering relying parties. Use separate HTTPS origins for [Identity, management and the Admin Portal](admin-portal.md).

Start `memberid-identity --directory DIR` with the Identity database role after registering a client.

For existing installations, follow the [management credential cutover](management-cutover.md) before replacing the management service.

### Installation footer

To display a notice or links for every organization, add a top-level `footer`
object to the installation's `memberid.json`. Merge this fragment into the
existing file and keep its other settings.

```json
{
  "footer": {
    "items": [
      { "text": "© Example Corporation" },
      { "text": "Privacy policy", "url": "https://example.invalid/privacy" },
      { "text": "Support", "url": "https://example.invalid/support" }
    ]
  }
}
```

Each item requires nonblank plain text. Omit `url` for a notice. Links require
an absolute HTTPS URL without embedded credentials, even when loopback HTTP
is enabled for development. Labels display literally. Custom HTML, scripts
and styles are unsupported. Both text and URLs are public before sign-in.
Keep credentials and private information out of them.

Run `memberid-operator config check --directory .local/memberid` with your installation
path. Restart `memberid-identity`. Sign-in, account and sign-out pages show the items
in list order. Redirects, automatic form submissions and protocol responses
are unchanged. To remove the footer, omit `footer` or set `items` to `[]`.

## Register clients by stable reference

Use the protected Operator CLI after core database initialization. The
installation selects the issuer. The operator supplies a stable reference
unique to this core database. Use a separate reference per client and keep
it in deployment configuration. Display names can repeat.

```sh
memberid-operator client register --directory DIR --reference admin-portal \
  --profile web --name "Admin Portal" --resource https://id.example.test/management \
  --portal-origin https://admin.example.test --refresh \
  --secret-file /protected/portal-secret

memberid-operator client register --directory DIR --reference customer-web \
  --profile web --name "Customer backend" --resource https://id.example.test/management \
  --redirect https://customer.example.test/callback --refresh \
  --secret-file /protected/customer-secret

memberid-operator client register --directory DIR --reference workstation \
  --profile native --name "Management CLI" --resource https://id.example.test/management

memberid-operator client register --directory DIR --reference reader \
  --profile application --name "Directory reader" --owner-organization ORGANIZATION_ID \
  --client-credentials --secret-file /protected/reader-secret
```

| Profile | Registration policy |
| --- | --- |
| `web` | Confidential, system-protected Member client. Repeat `--redirect` for additional exact HTTPS callbacks. Explicit `--refresh` permits requests for `offline_access`. `--preauthorized` covers online confirmation only. |
| `native` | Public, system-protected Member client. Uses `http://127.0.0.1/memberid/callback` with only the runtime port variable. No secret, refresh or consent waiver. |
| `application` | Ordinary confidential client owned by the selected organization. Requires explicit Client Credentials opt-in. No redirects, interactive access, renewal or implicit organization grants. |

Both interactive profiles use the exact resource `ISSUER/management`,
independent of the API address. Use Authorization Code with S256 PKCE and
`openid memberid.management`. Registration alone grants no administrator role. Approved application
identities require their own [assignments](management-api.md).

For the Admin Portal, `--portal-origin` sets the exact `/auth/callback`
and `/auth/backchannel-logout` URLs on a normal web client and requires a
session ID for logout. Supply `--refresh` and an HTTPS origin without a
trailing slash. Omit separate callback flags. To opt out explicitly use
`--portal-backchannel-logout=false` and set `backchannelLogout` to false
on every BFF replica. Use the same options on repeat. A registration check
only compares issuer settings. [Check the receiver and gateway](portal-bff.md#back-channel-logout)
separately. Never infer portal policy from a display name or reference.

For a new web client, `--backchannel-logout-uri https://admin.example.test/auth/backchannel-logout`
opts into [session-specific logout](oidc.md#back-channel-logout). The
destination must belong to that client. Use the same flag on subsequent
checks. Omission, a different URI or a different session requirement
reports `backchannelLogout` drift. Registration and console adoption
cannot replace a protected client's logout destination. Use a new
reference for a replacement and plan a fresh login for users of that client.

On success the command returns `clientId`, `revision` and `status`.
`created` indicates a new client. On repeat, `unchanged` confirms the
requested policy still matches. Neither a repeat nor service startup
reissues a credential. The reference stays bound to its original client
after rotation. A mismatch returns `drift` with field names in
`differences` and a failing exit status. Inspect the assigned client and
correct the input or review a specific change. Use a new reference for a
replacement. A reference never selects a different client by display name.

### Credential delivery and rotation

For a new confidential registration, supply an unused `--secret-file` in
a protected directory. Hand the file contents to the intended client only.
The issuer stores a verifier. No secret is printed. A repeat can omit this
option and will never overwrite a file. To rotate explicitly, review the
revision from `client show`, then use a **new** file.

```sh
memberid-operator client rotate-secret --directory DIR --id CLIENT_ID \
  --expected-revision REVISION --secret-file /protected/new-secret
```

File creation is exclusive. A failed write aborts the database transaction.
The filesystem and PostgreSQL cannot commit together. After interruption or a
commit error, treat the file as unconfirmed. Check the reference without a
secret file, inspect the revision and, if necessary, rotate explicitly to
another new file. Never infer a successful registration from a file alone.
Preconfigure directory ACLs on Windows. Retain the core database and matching
installation and client settings for [recovery](database-upgrades.md).

### Review an existing console client

```sh
memberid-operator client inspect-console --directory DIR
memberid-operator client register --directory DIR --profile web --reference admin-portal \
  --name "MemberID Console" --resource https://id.example.test/management \
  --redirect https://admin.example.test/auth/callback --preauthorized --refresh \
  --adopt-console CLIENT_ID --expected-revision REVISION
```

Inspect the configured `console.json`, owner, exact redirect, current policy,
revision and `secretMatches` before deciding. The second command illustrates
an existing preauthorized registration. Supply its actual name and consent policy. Adoption requires the configured ID, current revision,
matching local secret and an enabled protected all-organization Member client
with only the configured HTTPS callback. It cannot change recipients,
ownership or consent. If ineligible, register a replacement as a new web
client with its own secret, then switch configuration deliberately.

`adopted` enables management requests without rotating the existing secret.
Opting into offline access changes the policy bound to pending sign-ins
for that client. Restart those requests to avoid issuing refresh credentials
under the previous terms. An old cookie or profile-only grant cannot be
used for management. Start a new code flow and reuse eligible issuer SSO.
No other system registration is promoted.

## Register confidential clients

```sh
memberid-operator client add --directory .local/memberid --name Example \
  --redirect https://app.example.invalid/callback \
  --post-logout-redirect https://app.example.invalid/signed-out \
  --refresh
memberid-operator client rotate-secret --directory .local/memberid --id "$CLIENT_ID"
```

Run these commands after database initialization with `MEMBERID_DATABASE_URL` set. Each successful add or rotation writes the client identifier and newly generated secret to standard output once. Capture it directly into protected application configuration; do not publish it, retain it in ordinary logs, or commit it. The registry stores only a SHA-256 verifier of the random 256-bit secret. Use the returned `client_id` as `CLIENT_ID`. Registrations with the same display name receive distinct IDs. Rotation preserves client policy and replaces only the verifier.

The [MemberID account linking page](account-linking.md) uses `--account-return` destinations independently of OIDC callbacks and logout. Callback, post-logout, and account-management return destinations are separately registered exact URLs; no wildcards, fragments, or URL user information are allowed. Repeat `--redirect`, `--post-logout-redirect`, or `--account-return` for additional destinations.

The installation operator can set `--owner-organization ORGANIZATION_ID` on `client add`. It defaults to the generated system organization ID and is fixed at registration. Protected system clients require that owner. The owning organization manages its ordinary Member registrations and chooses their audience.

MemberID uses [common renewal deadlines](oidc.md#renewal-deadlines). Enforce application inactivity and session limits locally. Remove client lifetime options from provisioning commands before the [schema 61 cutover](database-upgrades.md#preparing-the-oidc-renewal-cutover).

### Pause an application and handle suspected compromise

For maintenance affecting every organization, use the [OIDC registration status](management-api.md#ordinary-member-oidc-applications). Check `oidc.application.status.update` in management history. A pause keeps service approvals and hosting trust. Re-enabling can restore access through still-valid Member credentials and unexpired service API tokens. No deadline stops during maintenance. After upgrading, review any procedure that used a pause to revoke service access. Previously withdrawn decisions stay withdrawn.

For suspected compromise, take these steps.

1. Pause the application. End application sessions separately. Offline verifiers may still accept an issued token until expiry.
2. While paused, [revoke affected Member grants](#inspect-and-revoke-oidc-grants). Review the application in each consuming organization. Withdraw affected [service access or hosting trust](management-api.md#service-access-and-hosting-trust), API permissions or delegations. Removing a host binding leaves the account's other hosts intact.
3. Have an authorized administrator rotate exposed shared secrets while paused. Rotation alone leaves existing service API tokens usable after resumption. For an exposed [signing key](management-api.md#service-keys), use `compromise` to block linked tokens online. Ordinary `retire` is also available while paused and preserves issued access.
4. Verify withdrawals and remaining credentials before re-enabling. The key operations `register`, `stage` and `cancel` require an available application. Register a replacement after re-enabling if no primary key remains. Obtain fresh management and SCIM tokens.

For an organization-specific sign-in block, select the application under **本组织使用** and save **阻止使用**. The app stays enrolled and MemberID revokes only that organization's grants for it. The `client set-audience` CLI command changes which organizations can enroll the registration. To automate a local suspension or change the default for enrolled external apps, use the [private sign-in policy endpoints](management-api.md#ordinary-member-oidc-applications).

Clients default to independent Member subjects. Ordinary Member registrations default to `--audience ownerOnly`. Use `--audience enrollable` to allow explicit external enrollment. To change this later, run `memberid-operator client set-audience --directory DIR --id CLIENT_ID --expected-revision REVISION --audience ownerOnly`. Read the current revision from the application details or the private audience endpoint. Returning to owner-only removes external enrollments and revokes their grants. An explicit `--subject factor` policy represents a verified authentication factor without asserting organization membership; it requires both `--evidence-scope` and `--evidence-audience` and cannot select an organization. Ordinary Member clients cannot accidentally become factor clients.

An evidence policy uses a custom scope and a fixed resource URL audience. Configure both together with the CLI flags or, for Member clients, in the [Admin Portal](admin-portal.md#manage-applications). Clients cannot set their own audience or claim policy through authorization-request parameters. Standard scopes cannot be repurposed as evidence scopes. Evidence contains identity facts, not application roles or resource permissions. `--preauthorized` records an operator's explicit consent decision for the registered scope policy; omit it when interactive consent is required.

Custom evidence scope names such as `member.evidence` and `member:evidence` are distinct, literal permissions. The built-in `organization.read` and the retired `memberid.organization` are reserved.

The management API and Identity use the same registry. The workstation CLI and [Admin Portal](admin-portal.md#manage-applications) access registrations through the management API. Registration changes are available without a restart. Approved discovery metadata is computed from currently enabled clients. Registration is available to installation operators and platform administrators, and to organization administrators for their own Member clients, with Authorization Code flow, PKCE S256, and `client_secret_basic`.

Set `--refresh` to allow a confidential Member web client to request [offline access](oidc.md#standard-refresh). Omit it to disable renewal. Public CLI, factor-only and machine-only clients cannot opt in. A public client starts a new authorization with PKCE when access expires.

Use [web client registration and secret rotation](#register-clients-by-stable-reference) for the Admin Portal. Update its protected client-secret file and restart the BFF during coordinated maintenance.

### Local HTTP login redirects

To sign in through an HTTPS issuer and return to a web app running on the developer's computer, pass `--allow-loopback-http-redirect-registration` to `config init`. On an existing installation, use these fields in `memberid.json` and restart the processes that read the installation configuration:

```json
{
  "issuerValidation": { "allowLoopbackHttp": false },
  "oidc": { "loginRedirectUris": { "allowLoopbackHttpRegistration": true } }
}
```

Both settings default to false. The registration setting allows a new HTTP login redirect for a particular client at a dotted IPv4 loopback literal in `127.0.0.0/8`, `[::1]`, `localhost`, or a concrete name under `.localhost`. Register each full URI, for example `http://app.localhost:8080/auth/callback`. Authorization matches the registered string exactly, including the port, path and query. Wildcards, LAN addresses and arbitrary names that resolve to loopback are ineligible.

Allowing an HTTP authorization response for a confidential web client deliberately departs from [RFC 9700 §2.6](https://www.rfc-editor.org/rfc/rfc9700.html#section-2.6), whose HTTP loopback exception covers native clients. MemberID offers this opt-in so a local web app can receive a code without provisioning a local TLS certificate. The HTTP callback has no TLS protection. Use HTTPS for deployed web clients. Code exchange still requires the client credential and the original S256 PKCE verifier.

Turning registration off blocks additions, including a change of port or path, and allows existing sessions, fresh sign-ins and edits retaining the exact URI. To stop a URI from receiving new authorization responses, remove it from that client's registration. Adding it again requires enabling registration.

**Upgrade from the single switch.** Existing installations can keep their old top-level `allowLoopbackHttp` until edited. False maps to both new settings being false. True maps to both being true, so that installation can register the additional loopback hosts on upgrade. Existing URI records stay as registered. To choose independently, remove the old field and write the two new settings together. For new installations, replace the former CLI option `--allow-loopback-http` with the appropriate new flag or both flags.

The issuer setting retains the other development exceptions from the old switch. It permits an HTTP issuer only at literal `127.0.0.1` and controls the OIDC provider's insecure-issuer initialization. Post-logout redirects, account-link return URLs, evidence audiences and operator-configured SAML ACS URLs keep their original `127.0.0.1` validation. The Admin Portal requires HTTPS. Schema 26–28 client imports validate source URLs under the original rules. The management CLI keeps its dedicated native loopback callback and variable port.

## Signing-key material

This section covers OIDC signing keys. For SAML certificate inspection, public export, manual activation and recovery, see [SAML signing operations](saml-signing.md).

Private keys may be PKCS#8 or PKCS#1 PEM, with RSA keys of at least 2048 bits. Newly generated keys use 3072 bits. The public bundle contains one or more PKIX `PUBLIC KEY` PEM blocks, including the active signing key. Key identifiers are derived from the public key, so changing a filename does not change its identity. Validation rejects missing, malformed, duplicate, or mismatched keys.

Retain old public keys when preparing a rollover, and retain old private material only in protected backups if operationally required. Do not remove verification keys while issued tokens can still be accepted. The configured public bundle is published through JWKS. Coordinate private-key replacement, retained public keys, and server restarts; deployed rollover acceptance remains pending.

## Export public verification keys

```sh
memberid-operator config export-jwks --directory .local/memberid > public-jwks.json
```

This read-only command validates the installation and writes one standard JSON Web Key Set to standard output. It includes the active and retained public keys with the same `kid`, `alg`, and `use` values as the OIDC JWKS endpoint, sorted by key identifier for stable output. It does not write configuration, rotate keys, read a database, contact a provider, or start a listener. Private signing parameters, installation secrets, management credentials, and client credentials are never included. Incomplete or invalid installations fail without a partial key set.

Use this export when an offline verifier needs an operator-distributed trust file before startup. OIDC clients should normally use Discovery and its `jwks_uri`. A JWKS is public material, not proof of its own origin or issuer: deliver it through a trusted configuration channel and configure the verifier's exact issuer and intended token audience separately. Do not accept a key set supplied by the party presenting a token.

The export is a snapshot of the selected installation on disk, not a check of what running replicas have loaded. Re-export after an intentional key change and coordinate verifier updates and server restarts. Preserve retained keys until issued tokens can no longer be accepted; exporting alone does not perform rollover or change an existing verifier's cache.

## Inspect and revoke OIDC grants

For maintenance on one API, [suspend the API](management-api.md#suspending-an-api)
and verify that new issuance and online checks stop. If offline JWTs
must stop working immediately, also pause requests at the API. For a
compromised credential, revoke it separately before resuming the API.
During a pause administrators can change URI bindings and delegated
permissions. Check current approvals, URI bindings, verifier deadlines
and audit history before resuming.
Re-enabling preserves prior withdrawals, including those made by older
installations. Never reconstruct grants from history.

These commands use the operator's direct `MEMBERID_DATABASE_URL` access. They do not need an OIDC login or provider configuration:

```sh
memberid-operator grant list --client example --limit 50
memberid-operator grant list --subject MEMBER_ID --after GRANT_ID --limit 50
memberid-operator grant list --subject-kind factor --subject FACTOR_ID
memberid-operator grant inspect --id GRANT_ID
memberid-operator grant revoke --id GRANT_ID
```

Listing returns `items` and an optional `nextAfter` cursor. Use `--client` and `--subject` for exact identifiers. The optional `--subject-kind` filters by `member` or `factor`, with or without `--subject`. When you omit the kind, a subject must resolve to a single stored identity. An unknown well-formed ID returns an empty page. An ambiguous ID requires an explicit kind. A factor filter only matches grants issued to the factor itself. A Member who used that factor to sign in still has a Member grant. A mismatched kind and ID return an error. Page sizes range from 1 through 100. Use `nextAfter` as `--after` for the next page. Pages are ordered by the opaque grant identifier and reflect current stored records, not a snapshot. Periodic cleanup removes expired records; these commands are not a historical audit archive.

Grant metadata includes the client, `subjectKind`, subject, organization when applicable, factor, session identifier, original authentication time, original scopes, audience, current horizon (`expiresAt`), optional hard deadline, and grant/session revocation timestamps. It contains no access tokens, Refresh Tokens, browser credentials, or credential verifiers. Treat the identity metadata as private operator data. `originalScopes` describes the initial grant: an individual refresh chain may have narrowed its scopes afterward and cannot regain removed scopes by using this metadata.

`state` is `active`, `expired`, or `revoked`. It describes the persisted grant/session lifecycle only. An active record does not guarantee that its client is still registered or that its Member, organization, factor, and binding remain eligible. Actual token use rechecks those policies. Offline grants may survive browser SSO expiry and ordinary sign-out.

Revocation targets exactly one grant and serializes with refresh rotation on that grant's database row. It invalidates the grant's Refresh Token family and its access tokens at online verifiers. Repeating the command preserves the first revocation timestamp. It does not revoke another grant, end the parent browser SSO session, remove an application's local session, or erase identity records. A new authorization flow may create a new grant if login and consent policy permit it. Already issued JWTs remain usable at offline verifiers until their short expiry. Use RP-initiated logout to end the browser sign-in. Use **End this sign-in** in **My sign-ins** for explicit revocation of the sign-in and its grants.

Missing grants fail explicitly. There is no bulk revoke, expiry-extension, restore, or credential-export command. Keep database access limited to trusted operators; knowing a grant identifier is not authorization to administer it.

## API recycle bin cleanup

The management service checks up to 100 [deleted APIs](management-api.md#recovering-a-deleted-api)
on startup and every minute. The database clock determines the restore
deadline even during downtime. Expired names remain reserved until cleanup
commits. A successful cleanup records `oauth.resource.expire` with actor
`memberid-management`. Multiple instances can run the same check.

If the service logs `Could not purge expired API resources`, check database
availability and [runtime grants](../scripts/runtime-grants.sql). Failed
transactions retain their reservations and are retried automatically.
Check history and the owning organization's recycle bin after recovery.

## Configure an optional DingTalk application

The [directory delivery setting](dingtalk.md#directory-event-streams) in
`memberid.json` applies to all Identity replicas. Use a maintenance window
to switch transport or replace the HTTP credentials. For an enabled Feishu
application run [a full selected-source check](feishu.md#cutover-and-recovery)
with `memberid-operator feishu reconcile` after cutover and rollback.

Use `memberid-operator dingtalk configure`, `memberid-operator dingtalk inspect`, `memberid-operator dingtalk sync`, and `memberid-operator dingtalk reconcile` to manage an organization application with protected secret files and explicit configuration revisions. Configuration and metadata inspection are also available through the separate management API; explicit authorization synchronization and one-organization reconciliation are operator commands. The authentication process also runs periodic reconciliation across configured enabled organizations, coordinated through one additional PostgreSQL session per active leader. See [DingTalk authentication](dingtalk.md) for authorization checks, encryption, rotation, and the current login limitations.
