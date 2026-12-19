# Administrator identities and operator setup

A fresh installation creates an enabled system organization with a generated ID, the display name `System organization`, and the permanent login name `system`. It must remain enabled. There is no organization-kind field, default customer organization, organization-less Member, or global User.

An administrator is an explicitly assigned Member with at least one currently eligible authentication binding. Membership in the system organization alone grants no privileges. The [MemberID management roles](roles.md) apply only to the MemberID management service. A platform administrator can manage all organizations. An organization administrator manages their own organization. The identity store rechecks a Member administrator's current grant, SSO session, assignment, and eligibility when authorizing mutations.

Administrators can use the [administration console](console.md) or the remote CLI with their individual Member identity. Both use the same management API operations.

## Offline ID conversion

Run either command without installation files, credentials or a database connection.

```sh
memberid id decode mbr_00jsckx0jw4bb31md670kvqht64
memberid id encode --kind member 019535d9-3df7-79fb-b466-fa907fa17f9b
```

Both print the same mapping.

```json
{"kind":"member","id":"mbr_00jsckx0jw4bb31md670kvqht64","uuid":"019535d9-3df7-79fb-b466-fa907fa17f9b"}
```

Use `organization`, `member`, `authenticationFactor`, `application`, `applicationIdentity` or `apiResource`. OIDC and SAML registrations share the application kind. Encoding requires an explicit kind and a lowercase, hyphenated UUIDv7. Invalid inputs return a nonzero exit status without a mapping. The commands cannot establish resource existence, ownership or access. They leave service inputs and protocol identifiers unchanged.

## Resource ID migration inventory

Run the read-only report against the original schema 52 source using `MEMBERID_DATABASE_URL`. Allow for scans of the resource and protocol tables and memory proportional to the mapping count. Keep the JSON report private. It links public identities across formats.

```sh
memberid database id-migration-plan --directory ./installation
```

The command reads `console.json` once and checks the configured client ID and callback against an enabled, protected, unrestricted Member client. It never opens the secret file. Omit `--directory` to inspect only the database. The report then sets `review.consoleConfigurationUnchecked`. An explicitly requested missing or unreadable file stops the command.

The database queries use one read-only repeatable-read snapshot. The default report contains three sections.

- `mappings` lists the six resource kinds in UUID order, including disabled records. Applications identify the protocol when known and distinguish registered, retired and reserved IDs. Registered applications can be disabled. The report never exports credentials, token values, profile fields or raw documents.
- `blockers` counts UUID conflicts, invalid resource UUIDs, UUID-shaped login names, missing application reservations, inconsistent active references and console mismatches. A collision marks each affected entry and counts the UUID once. Invalid UUIDs cannot form mappings. A nonempty blocker set produces JSON and a nonzero exit status. A command failure without a complete report requires a new run.
- `review` counts clients, NameIDs, API dependencies, historical receipts, audit evidence, persisted protocol documents and outstanding state. Counts overlap. Outstanding counts use expiry, consumption or revocation markers and include pending logout delivery. They do not establish that a token can still be used.

Reference checks cover client and SAML service provider fields, Member, organization and factor references, API access keys and logout subjects. This is a planning snapshot. It cannot inspect every nested claim, encrypted payload, downstream account, cached token or external configuration. Review OIDC `client_id`, audiences, `(iss, sub)`, organization claims, API scopes, SAML identifiers, console settings and saved idempotent responses with their owners. Decide how to handle active sessions, grants and pending logouts before a cutover. Repeat the inventory after writes stop.

An empty blocker set does not establish external compatibility. This command never applies a migration, changes a subject or invalidates a session. The older `database application-id-plan` command handles a separate historical schema upgrade.

### Extended schema 52 inventory

Use the extended report to check every resource before planning a UUID reassignment. Omit `--extended` to keep the original six-kind output and checks.

```sh
memberid database id-migration-plan --extended --directory ./installation
```

Each mapping keeps its original `kind`, `id` and `uuid`. The `encoding` is `prefixed` for the six original kinds and `uuid` for native IDs, where `id` equals `uuid`. The report includes `protocol` where applicable and `sourceType` for providers, factors and bindings. Entries sort by UUID, kind and protocol.

| Additional kind | Recorded state |
| --- | --- |
| `provider` | `registered` or `deleted` in the provider registry, including sources whose credentials have been removed |
| `binding` | `active`, `revoked` or `sourceDeleted` for a binding revoked with its provider |
| `apiDelegation` | `registered` or `withdrawn`, independent of approval and credential status |

The original kinds include organization and API enablement, Member blocking, factor status, application identity assignment and the original application registration states. These values describe the source records. They do not establish access.

- `uuidVersion` is the stored UUID version or `null` when PostgreSQL cannot identify one. Historical caller-assigned bindings can have any UUID, including the all-zero value. `review.legacyBindingUUIDs` counts bindings outside versions 4 and 7. The version alone cannot identify who assigned the ID.
- `action` is `retain` for an existing UUIDv4 binding or a standalone application reservation. Other resources, including deleted providers and retired SAML registrations, have `rekey`. This describes the intended treatment only. The command never generates replacement IDs or releases old reservations.
- An application and its client ID share one entry, as do a delegation and its actor client ID. The check includes every non-null verifier ID, even for inactive credentials. `review.verifierIdentifiers` counts these values without exporting them. Malformed, noncanonical or non-v4 verifier IDs increment `blockers.invalidVerifierIDs`. A UUID shared across identities increments `blockers.uuidCollisions` once and marks each affected mapping with `collision: true`. A single marked mapping can conflict with a verifier.

### UUID reassignment manifest

Use the planning build with the database and installation directory that serve the same issuer. The source must be **schema 52**. For schemas 26–51, first follow the [forward upgrade and recovery procedure](database-upgrades.md) with MemberID 0.6.0, including its separate historical application ID step where needed. Verify the upgraded installation before planning. These commands never run an upgrade. The offline commands read schema 52 independently of the service version check. Keep using the matching 0.6.0 executable for normal service on that source. This build requires schema 54 for service and rejects schema 52 public spellings.

The manifest links identities across systems. Create a private directory outside the installation, restricted to the operator, including its Windows ACL. Keep the manifest, reports and backups encrypted at rest and in transit. Do not publish them, put them in logs or send the complete file to a relying party. Outputs use exclusive creation and mode `0600` where supported. The manifest is authenticated JSON in plaintext. Allow memory proportional to the inventory and file sizes.

```sh
memberid database id-migration-plan create --directory ./installation \
  --output-file ./private/plan.json
memberid database id-migration-plan verify --directory ./installation \
  --manifest ./private/plan.json --report-file ./private/changes.json
```

- Run `create` **once**. Each independent creation chooses new random assignments. Save the reviewed file and its printed `manifestSha256` separately. Compare that digest to the result of each successful verification. A different, valid plan for the same installation can have different targets.
- Use `verify` before staging changes and again after stopping writers. A stale source returns a nonzero exit status. The summary counts added, missing and changed sources and indicates verifier changes. Optional `--report-file` identifies affected resources by kind, original spelling and UUID without printing IDs to the terminal. The initial creation counts all sources as added.
- If the inventory grew or a lifecycle, ownership, revision or verifier change needs review, inspect the differences. Run `reconcile` explicitly to write a new file, then review its digest and all downstream changes again. Existing assignments stay fixed. A missing source, incompatible identity or occupied target stops reconciliation. Investigate the source and the installation pairing before proceeding. Never drop a reservation to force a match.

```sh
memberid database id-migration-plan reconcile --directory ./installation \
  --manifest ./private/plan.json --output-file ./private/revised.json
memberid database id-migration-plan verify --directory ./installation \
  --manifest ./private/revised.json
```

Each command uses a read-only, repeatable-read snapshot and the extended inventory checks. If present, `console.json` must identify a matching console registration. Resolve blockers with the extended report. The planner also includes an unprovisioned root reservation as a `member` with state `reservedRoot`. This reservation does not create an account or grant access.

Version 1 binds the schema, issuer, system organization, root Member reservation and assignments with a purpose-specific HMAC-SHA256 using the installation protocol key. Use the matching installation secrets and preserve the exact file bytes. The database cannot establish which installation directory the operator intended at creation. A restored copy with the same keys, issuer, reservations and source state represents the same installation.

Each mapping binds `kind`, original `id`, original `uuid`, inventory metadata and `targetUuid`. Existing UUIDv4 bindings and standalone application reservations retain their UUID. All other mappings get independent UUIDv4 targets, including historical zero and nonstandard binding sources. No target may reuse another source, reservation, verifier UUID or destination. The manifest records lifecycle states, fingerprints of relevant ownership, participant references and revisions, and a digest of occupied verifier UUIDs. It excludes profile data, credentials, token state and raw documents.

Verification covers this identity inventory. It cannot certify downstream accounts, configuration changes or outstanding sessions. A later cutover must recheck the reviewed file against the source in its own maintenance transaction. This command has no apply mode.

### Per-consumer mappings and paired settings

Work from the [reviewed schema 52 manifest](#uuid-reassignment-manifest) with the same database and installation. Set `PLAN_SHA256` to the digest saved at review. All four commands require that digest and verify the authenticated manifest and current inventory in a single read-only snapshot. They do not activate IDs or contact downstream systems.

#### Export existing links

Ask each consumer for its existing subjects under this exact issuer. Check the request against its own account records and registration before running it with operator privileges. A client ID or knowledge of a subject is insufficient proof that a consumer holds an account. MemberID can check the selected relationships, but cannot establish which accounts an external database contains. Never allow consumers to run these operator commands or submit unchecked requests.

Store a separate private JSON request for each client, organization and API relationship. Replace the placeholders with original, case-sensitive wire values. Use `occupiedSubjects` for subjects already taken under this issuer in the destination account store. A collision requires investigation.

```json
{
  "issuer": "https://id.example.test",
  "clientId": "OLD_CLIENT_ID",
  "organizationId": "OLD_ORGANIZATION_ID",
  "subjectKind": "member",
  "subjects": ["FIRST_OLD_SUB", "SECOND_OLD_SUB"],
  "occupiedSubjects": []
}
```

- Use only `issuer` and `clientId` for a configuration-only client mapping. For a SAML registration supply its internal application ID. Only the registration ID changes. Keep entity IDs, ACS URLs, certificates and permanent NameIDs. Do not reassign SAML accounts.
- For `member`, select an allowed organization. Supply only the subjects already linked by this consumer. Empty lists export no accounts. Shared clients need separate requests per organization. For `factor`, supply phone-factor subjects and omit `organizationId`.
- For `applicationIdentity`, supply exactly one subject for the specified organization and client. The inventory marks a subject `assigned` if it has an administrator or directory provisioning grant. Export also requires an enabled organization, an enabled client with client credentials, and either ownership by that organization or publication to other organizations. A directory grant alone confers no administrator role. If an earlier plan marked a directory-only identity `unassigned`, review the change and use `reconcile` to keep its existing target UUID.
- For a direct API, add `resourceId` and `scopes` such as `["read"]` to the Member request. Only current approved local names are accepted. For a delegated API, also supply the active proposal's `delegationId` and select the source or target resource with its corresponding scopes. Keep the registered audience URI. The output maps qualified scope names, the initiating `client_id` (also `original_client_id`), the actor's `client_id` and `act.sub` where applicable.
- Requests are limited to 1 MiB. For larger sets, split the reviewed lists into disjoint files, check totals across all files and check destination uniqueness across the whole issuer. Omitted accounts are never discovered or added automatically.

```sh
memberid database id-migration-plan export --directory ./installation \
  --manifest ./private/plan.json --manifest-sha256 "$PLAN_SHA256" \
  --request ./private/request.json --mapping-file ./private/consumer.json
memberid database id-migration-plan verify-export --directory ./installation \
  --manifest ./private/plan.json --manifest-sha256 "$PLAN_SHA256" \
  --request ./private/request.json --mapping-file ./private/consumer.json
```

`export` creates a new protected file. `verify-export` regenerates the expected bytes from the request and fails on a partial, edited or stale result. Keep the request and reviewed hashes protected separately. Transfer only the individual mapping to its intended owner through an authenticated encrypted channel. Confirm `mappingSha256` independently and reconcile the returned account count. These files are plaintext and reveal identity links. Remove them according to the recovery retention policy.

The version 1 document separates `configuration` from `accounts`. Update settings, audiences that use a client ID and `org_id` references using the relevant `from` and `to` values in `configuration`. For each account change, look up exactly one existing link by `(issuer, from)` and update that same account to `(issuer, to)`. Require a unique, unoccupied target inside the downstream transaction. Stop on missing, ambiguous or repeated links. Never create an account, transfer privileges or match by phone, email, username or other profile fields. A mapping grants no access.

#### Stage the installation pair

```sh
memberid database id-migration-plan stage-config --directory ./installation \
  --manifest ./private/plan.json --manifest-sha256 "$PLAN_SHA256" \
  --stage-directory ./private/paired
memberid database id-migration-plan verify-config --directory ./installation \
  --manifest ./private/plan.json --manifest-sha256 "$PLAN_SHA256" \
  --stage-directory ./private/paired
```

For installations running the console, stage into a new directory outside the active installation. The command validates the operator settings and signing material, the protected Member client, its exact `/auth/callback` and secret, and any configured issuer CA file. It writes only normalized `memberid.json` and `console.json` with the mapped console client ID. Keep their referenced key, certificate and credential files in the matching protected installation. No secrets are copied. `verify-config` repeats the checks and compares both files byte for byte. Discard incomplete staging directories and use a new path after correcting any error. Headless installations can export mappings without staging a console.

#### Coordinate the outage

1. Rehearse against isolated copies. Freeze writes and account provisioning across systems. Drain logout delivery, retire downstream sessions, cached authorizations and CLI sessions, and account for offline token expiry. Stop issuance and acceptance of old credentials before reopening.
2. Back up MemberID and each downstream account store and configuration at the same boundary. With writers stopped, run `verify` and compare the manifest digest with the reviewed value. Recheck each consumer's existing accounts and occupied destinations against its frozen data.
3. Run `verify-export` for **every** request and mapping file, including each batch. Check the reviewed mapping digests and counts. Run `verify-config` for the staged console settings if present. A sign-in policy can change which subjects may be exported while the manifest still verifies. On any discrepancy, keep traffic stopped, resolve the change on the source and repeat verification. Reconcile the manifest only if the inventory changed. Regenerate and review affected files before distributing replacements.
4. Keep traffic stopped until the coordinated upgrade, paired settings and downstream changes are complete. Run the [reviewed upgrade](database-upgrades.md#apply-the-upgrade) before replacing the staged settings. Verify fresh sign-in to the same accounts and rejection of old credentials before reopening.
5. On failure, keep traffic stopped. Restore the [matching MemberID recovery set](database-upgrades.md#recover-an-unusable-deployment) and downstream backups together, including old settings and executables. Reconcile intervening writes and revocations, clear sessions and verify account separation before resuming service. Never mix epochs or reverse a mapping by matching profile attributes.

## Remote management CLI

The [standalone workstation CLI](management-cli.md) uses the versioned API.
The following instructions apply to the transitional launcher. See the
[command migration table](management-cli.md#command-migration) to move a workflow.

An installation operator runs this once in the protected deployment environment. Give administrators the returned public client ID, the issuer URL and the private management API origin.

```sh
memberid client add --directory INSTALLATION --management-cli --name 'Administrator workstations'
```

From a workstation with network access to both origins, choose a **new file in a directory accessible only to your OS account**. On Windows, restrict the directory ACL to your user. The session file contains a bearer token. Use a separate file for each installation or signed-in identity.

```sh
memberid remote login --issuer https://id.example.test --api https://management.example.test \
  --client-id APP_ID --session SESSION_FILE
memberid remote --session SESSION_FILE request GET /api/organizations
memberid remote --session SESSION_FILE member create --organization ORGANIZATION_ID --name 'New member'
memberid remote --session SESSION_FILE administrator grant --organization ORGANIZATION_ID --member MEMBER_ID
```

Open the printed URL in a browser **on the same workstation** and sign in as the intended Member. The CLI starts a temporary listener on a random IPv4 loopback port and uses Authorization Code with S256 PKCE. The protected public registration accepts the exact callback path on that loopback address. Only the port varies. The CLI sends no client secret and stores the access token only after the management API accepts it. The CLI prints the session expiry. Delete the session file when finished or expired. To sign in again, choose a new session file.

The remote commands include `organization create`, `member create|block|unblock` and `administrator grant|revoke`. Use `remote --session SESSION_FILE request METHOD PATH` with an `/api/` or `/v1/` route for the other [documented management operations](management-operation-catalog.md), including directories, audit history, enrollment, providers and application registrations. Pass the JSON body on standard input for a mutation. For example, `memberid remote --session SESSION_FILE request POST /api/organization-enrollments < enrollment.json` submits a previously prepared enrollment request. Output is the API response. Handle retries according to the individual operation's receipt contract.

The saved session selects the private API origin. The CLI checks HTTP errors, refuses redirects and performs no local fallback. An organization administrator can manage only their own organization. The server checks current assignments on each operation and records the same Member ID in history as the console.

For [sensitive operations](management-api.md#recent-authentication) the administrator must have authenticated less than five minutes ago. If prompted, repeat the login command with `--fresh` and a new session file. Verify the signed-in Member and target before resubmitting the command. The CLI never repeats the write for you.

Use the protected deployment environment for installation configuration and keys, database initialization and upgrades, backup or recovery, protected client registration, initial administrator setup, and local recovery when no administrator can sign in. The existing operator subcommands use deployment authority. The `remote` commands require only the workstation session and network access.

## First-time setup

Database initialization and recovery when no administrator can sign in require a trusted installation operator in the protected deployment environment. Use the administration console or remote CLI for routine Member management.

Successful initialization records one `database.initialize` event in the same transaction as the schema and system organization. Its organization ID identifies the system organization. The event records the schema version and whether the bootstrap Member was provisioned. If provisioned, the Member ID identifies the affected `root` account. The actor is always `installation-operator`. Correlate the event time with host access, deployment job, or privileged command logs to identify the person or job that ran the command. Rolled-back initialization and attempts against a populated database add no success event.

During deployment, initialize the fresh database with an operator-owned password output path:

```sh
memberid database init --initial-root-password-file /path/to/protected/initial-root-password
```

The command creates a Member with a generated ID in the system organization with the permanent username `root`, binds a generated password, and explicitly grants platform administrator access. The plaintext password is written only to the new file. Read access to that file is the deployment operator's credential for first login. Keep the parent directory private and outside serving containers. Use mode `0700` for the directory on POSIX or a restrictive ACL on Windows. MemberID checks for an existing output file before connecting to the database, then creates it exclusively with mode `0600` on POSIX. If the file appears after the check or writing fails, MemberID rolls back database initialization. If the connection fails after the file is written, preserve the file and run `memberid database check` to determine whether initialization committed before retrying.

After starting the services, open the standard administration console. Sign in with organization login name `system`, username `root`, and the password in the file. Save it in a password manager and remove the initial file when no longer needed. The password remains valid until it is rotated.

If the initial password is lost, run `memberid setup reset-password` from the protected deployment environment. Save the replacement from stdout and use the permanent login `system/root` reported on stderr. Recovery targets the same generated bootstrap Member ID. This rotates the same Member's credential and revokes its existing grants and password-authenticated SSO sessions. Offline JWT verifiers can still accept already-issued access tokens until expiry. The command preserves existing administrator assignments and blocks.

## Organization-scoped passwords

Platform administrators can set or reset a Member's password from the console in any organization. Open **登录方式** on the Member detail page. Use the assigned username when creating the credential, or choose one if the Member has none. Reset uses the current username. The console shows the random password once in the success dialog. Save it before closing the dialog.

Regardless of the [self-service policy](console.md#self-service-login-usernames), organization administrators can set a first login username or rename any Member in their own organization, including themselves. Platform administrators can do this across organizations. Setting the name alone creates no usable password. A rename immediately releases the old username and allows another Member in that organization to claim it. Update saved password-manager entries after a rename. The system bootstrap Member permanently retains `root`. The existing password, Member ID, authentication factor, bindings, administrator assignment, and active sessions are preserved. Subsequent password sign-ins require the new name. The console records the acting administrator and the operation without including the credential in the history.

An installation operator can provision or rotate an existing Member's password with `memberid member set-password --organization ORGANIZATION_ID --member MEMBER_ID --username USERNAME`. Save the generated password from stdout. Usernames contain 1–64 ASCII letters, digits, dots, underscores, or hyphens, beginning with a letter or digit. Input accepts either ASCII letter case. For example, `Casey` is stored and displayed as `casey`, and both spellings sign in to the same account. Each username is unique within its organization. A Member has one locally managed username. Repeating the command with the current username rotates the password and revokes prior grants and password sessions.

MemberID generates passwords from 24 bytes of cryptographic randomness and persists a PBKDF2-HMAC-SHA-256 hash with an independent 16-byte salt and a stored work factor. Sign-in throttles each organization and username to ten attempts in five minutes and bounds concurrent password derivations per process. Passwords and password hashes are excluded from event payloads. Use HTTPS and keep the database, deployment shell, and operator command output protected.

Password attempts use the organization UUID and canonical username. The schema 53 upgrade requires existing throttle windows to expire before cutover.

## Bootstrap and recovery

To provision the first platform administrator through an external provider, initialize the fresh database with `memberid database init` without a password output path. Run `memberid setup identities` to read the generated `organizationId`. Use it as `SYSTEM_ORGANIZATION_ID` below. The command includes `rootMemberId` only if password bootstrap provisioned that Member. Create the intended platform Member explicitly:

```sh
memberid member create --organization SYSTEM_ORGANIZATION_ID --name "Installation administrator"
```

Retain the returned `id` as `MEMBER_ID`. Use an enabled authentication provider to establish an eligible binding.

**Phone:** start a standard OIDC login with a registered Member client and complete phone verification. Verification persists the factor even before a Member is selectable. Inspect that already verified phone with `memberid factor inspect --phone PHONE_NUMBER`, then bind the returned factor ID explicitly:

```sh
memberid member bind-factor --organization SYSTEM_ORGANIZATION_ID --member MEMBER_ID --factor FACTOR_ID
```

**DingTalk without SMS:** configure a dedicated DingTalk application for the system organization using the [provider commands](dingtalk.md). Independently confirm the intended person's exact union ID in that application's namespace and prepare admission to the existing Member:

```sh
memberid dingtalk allow-system-member --member MEMBER_ID --union-id PROVIDER_UNION_ID
```

This approval lasts 24 hours and is consumed atomically by successful fresh DingTalk verification of that exact identity. It creates neither authentication evidence nor an administrator assignment. The person then selects `system` in an OIDC DingTalk login and completes verification. Unapproved corporation employees cannot automatically create system Members. Approval cannot replace or restore an existing or revoked DingTalk binding. Repeating preparation replaces only that Member's pending approval; cancel it with `memberid dingtalk cancel-system-member --member MEMBER_ID`.

After a verified, eligible binding exists, explicitly assign administrator access:

```sh
memberid administrator grant --organization SYSTEM_ORGANIZATION_ID --member MEMBER_ID
```

For an ordinary organization, use its ID with the same command. Creating a Member does not verify a phone number or fabricate a provider binding. Another Member sharing a contact attribute or natural person receives no implied access.

`memberid administrator revoke --organization ORGANIZATION_ID --member MEMBER_ID` removes an assignment. Trusted CLI/database operator access remains independent of MemberID management roles and must be protected. Recovery after provider departures requires provisioning another verified, eligible Member; commands cannot bypass authentication or silently restore revoked bindings. There is no default password or automatically privileged bootstrap Member.

## Availability and audit

Keep at least two platform administrators. Give at least one an independently usable local password and verify it periodically. These are recommendations. An installation can operate without a bootstrap account and can have zero available administrators. An [authoritative departure](member-lifecycle.md) removes management assignments immediately. A confirmed provider revocation disables the affected method immediately, even for the last administrator. Other eligible Members can continue to sign in. MemberID neither elects a replacement nor disables the organization.

An administrator cannot directly revoke their own assignment, even with a backup administrator. Someone else with authority over the assignment must revoke it. Before confirming a [high-risk operation](management-api.md#administrator-access-review), check the affected Members, your own access, remaining administrators and the recovery route. The CLI prints the impact and exits without writing. To approve that exact impact, repeat the command with `--confirm-impact DIGEST`. For remote commands place the option before the operation, as in `memberid remote --session SESSION_FILE --confirm-impact DIGEST administrator revoke --organization ORGANIZATION_ID --member MEMBER_ID`. For local commands place it after `administrator revoke` or `member block`. Review any changed impact again.

### Recover management access

The protected installation CLI requires database access and works without a management session. Run `memberid administrator status` to inspect the system organization or add `--organization ORGANIZATION_ID` for an ordinary organization. Monitor `administratorStatus.available` for zero. The count uses distinct assigned Members with an eligible binding. Multiple methods count once and application identities never count. The check uses stored eligibility and cannot verify live upstream availability or possession of a password.

* For an ordinary organization with no available administrator, a platform administrator can appoint an eligible Member in that organization. If the organization was intentionally disabled, review its status separately.
* When platform access is lost, verify an eligible system Member and explicitly grant the role. Alternatively, provision a replacement in the protected installation environment. Use the system ID returned by `administrator status` and the new Member ID returned by `member create`. Securely deliver the generated password printed once by `set-password`.

```sh
memberid member create --organization SYSTEM_ORGANIZATION_ID --name "Recovery administrator"
memberid member set-password --organization SYSTEM_ORGANIZATION_ID --member MEMBER_ID --username recovery
memberid administrator grant --organization SYSTEM_ORGANIZATION_ID --member MEMBER_ID
memberid administrator status
```

Verify sign-in and the assignment in management history. This works with or without `system/root`. A password reset cannot restore a removed assignment or clear a block. If protected deployment access is also lost, use the deployment owner's infrastructure recovery procedure.

### Audit records

Successful administrator changes, admission preparation, and selected organization/Member updates or binding revocations write atomic management events. Trusted CLI entry points use `installation-operator`; private API mutations use the acting Member ID or application identity ID. Operations accepted before the shared-credential cutover retain `installation-manager`. Management mutation services require an explicit server-created principal. An empty principal is denied, and HTTP input cannot select an installation identity. Rejected operations do not leave success events. Records contain target IDs, action, changed fields, and time; admission union IDs, tokens, codes, and provider secrets are excluded.

Each management history item keeps the original identifiers, changes, previous values and name snapshot. The separate `links` object carries available current identifiers (`organizationId`, `memberId`, `applicationId` or `providerId`) for navigation. The console leaves unresolved targets as text. A link never grants permission to open a resource. Use the current Member ID to filter history.

These events are a limited management change history, not a complete authentication/security log. Historical actions, failed attempts, and provider reconciliation are not reconstructed. Administrators can read events within their scope through the console. Configure database access, backups, and retention for private identity data; automatic retention is not implemented.

The [authentication event contract](authentication-events.md) separately defines
authentication/lifecycle events, organization visibility, retention, and
best-effort delivery. Its store, writer, retention cleanup, and SMS send and
supported-method verification, grant issuance, confirmed OIDC reuse, and explicit
session/grant revocation events are implemented. Authorized queries remain planned.
This does not change the existing transactional management events.

## Validation boundaries

Database integration tests cover reserved-ID handling, system admission, administrator eligibility, concurrent removal, rollback, external-departure precedence, actor scope, and provider/audit lock ordering. Provider evidence is synthetic. Real SMS delivery, live DingTalk login, and deployed acceptance are separate checks.
