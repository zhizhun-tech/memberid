# Database upgrades and recovery

Schema 26 is the first supported baseline. Upgrades are explicit operator operations during a maintenance window. Ordinary startup and `database check` never initialize, migrate, reset or downgrade a database.

This guide covers the core database. The [Admin Portal BFF database](portal-storage.md)
starts at its own schema 1 with independent checksums, backup and recovery.

## Preparing the OIDC renewal cutover

Release 0.14.0 froze schema 60. Before changing its client registrations,
run [the read-only inventory](renewal-preflight.sql) on an isolated restored
copy with the schema owner. Use `psql -X -v ON_ERROR_STOP=1 -f docs/renewal-preflight.sql`
with the connection selected through protected PostgreSQL settings. Repeat
after stopping writers before the coordinated upgrade. Keep the report
private. It contains client IDs and counts, without token values or Member
identifiers. The report alone does not activate the new policy.

| Schema 60 evidence | Required treatment during the coordinated upgrade |
| --- | --- |
| Custom idle or maximum age | End grants issued under the override before removing the settings. Changing either limit already revokes earlier grants. |
| Session-only renewal | End the grant. Replace affected registrations, including the protected portal registration, without inferring offline permission. |
| Offline scope or any refresh family | End the grant because the old approval ended access at ordinary logout. Even a narrowed RT may have dropped the scope. Require explicit offline approval for independent renewal. |
| Affected pending request or code | Restart authorization. Reject obsolete browser-held login entries as well. They are outside the database counts. Preserve consumed code evidence. |
| Consumed RT, revoked or expired grant, or missing registration | Keep access denied. Do not copy consumed credentials into the reusable set. Reconcile missing registrations before proceeding. |
| Other online grant | Preserve the subject, scope, approvals, revocations and existing deadlines. Online approval provides no evidence of consent to offline use. |

The report counts each grant once. An inactive record takes precedence over
reauthorization. Counts describe stored policy evidence, not live eligibility.
The consumed-token column counts credentials separately. Pending counts
exclude expired and consumed requests. No inventory can recall an already
issued JWT from an offline verifier.

Rehearse the upgrade and a second invocation on the same populated copy.
Check both affected and unaffected grants for a shared sign-in, code
redemption, renewal, introspection and cleanup. Prepare new readers, client
registrations and logout delivery before activating new issuance. Keep old
and new RT handlers from serving the same credentials concurrently. For
recovery follow the [same-version procedure](#recover-an-unusable-deployment).
Reconcile intervening consumption, withdrawals, revocations and cutover
invalidations before reopening traffic. If evidence is incomplete, keep
the affected credentials disabled.

## Operator client references

The frozen 58 → 59 step adds an empty `operator_client_registrations`
table to the core database. It binds a [registration reference](operations.md#register-clients-by-stable-reference)
to the originating issuer and one permanent client ID. Creating the table
leaves existing clients, credentials and sign-ins unchanged. No reference is inferred
during upgrade. Only the installation operator uses this table. Keep it
with the core database for same-version backup and recovery.

## API verifier upgrade

Schema 55 assigns each previous verifier slot a permanent ID. Its initial name is the consuming organization ID. The migration preserves the exact single selection, revision, API and organization lifecycle snapshots, credential ID and digest. Revoked slots stay revoked and stale credentials stay invalid. No installation opts into broader coverage on upgrade. Each surviving credential starts without a retirement deadline or usage timestamp. Existing immediate replacement remains available. An administrator must explicitly start a [staged rotation](management-api.md#rotating-introspection-credentials) to enable an overlap.

Stop writers and retain the matching database, configuration, keys and executable before upgrading. Compare each migrated selection with the source, exercise existing Basic credentials, check revoked and out-of-scope access, and migrate [management clients](management-api.md#resource-verifiers). For recovery restore the pre-upgrade set into a separate installation with its matching executable. Reconcile rotations and revocations since backup before restoring service.

## Schema version policy

Stable release [0.16.0](https://github.com/zhizhun-tech/memberid/releases/tag/0.16.0) froze schema 62. [0.17.0](https://github.com/zhizhun-tech/memberid/releases/tag/0.17.0) reused it. MemberID supports forward upgrades from **every schema from 26 through 62**, including intermediate versions, and from every subsequent frozen schema. This includes schemas first shipped in a Beta or RC, even if the series never reaches a stable release. Preserve the schema 26 fixture, the ordered steps through 62, and their checksums. An older installation follows all outstanding steps in order up to the selected target.

Track three values independently. The executable's `SchemaVersion` declares its target. A numbered service release other than Alpha freezes the definition and migration history it ships. Each database records its applied version in `memberid_schema` only when initialization or upgrade commits successfully. A tag, image rollout, or failed service check cannot change that record.

### When a schema freezes

1. Start at the latest frozen schema `N`. Any release can reuse it for service-only changes. The first change requiring DDL or a stored-data transformation opens one logical `N → N+1` migration. The source may target `N+1` immediately, even in a commit with no service version. Define the starting state, ordered operations, and verifiable end state. Keep the fresh-install definition equivalent to the upgraded result.
2. **Unversioned commits and Alpha releases follow the same schema rules.** Committing, merging a PR, publishing a SHA snapshot, or issuing an Alpha never increments or freezes a schema by itself. Keep refining the pending step under the same number. Preserve every issued build and its checksums. If all pending changes are withdrawn before the step freezes, a newly validated build may target `N` again.
3. **Only publication of a numbered service release other than Alpha freezes the schema.** This includes every Beta, RC, and stable release. Freeze the exact definition, migration steps, and checksums the release ships. Publication makes that schema a supported upgrade source even if deployment fails or the release is superseded.
4. Once `N+1` is frozen, the next change requiring an upgrade opens `N+1 → N+2`. This also applies to fixes to frozen migrations and to later Alphas. When a stabilization branch ships first, carry its frozen step back to `main` and move any remaining database changes to the next step.

The following hypothetical example starts at frozen schema 52.

| Development or release event | Database change | Result |
| --- | --- | --- |
| Unversioned commit | Add a table | Set `SchemaVersion` to 53 and open `52 → 53`. |
| Further commits, PR merges, and SHA snapshots | Revise the table | Keep target 53 and edit the same pending step. |
| Alpha 1 and Alpha 2 | Refine the same migration | `52 → 53` remains pending. |
| Beta 1 | Publish the reviewed migration | Freeze `52 → 53` and support upgrades from 53. |
| Beta 2 | Add a column | Freeze `53 → 54`. |
| RC 1 | Service-only fix | Reuse 54. |
| RC 2 | Transform stored data | Freeze `54 → 55`. |
| Stable promotion of RC 2 | Promote the same build | Reuse 55. |

### Checking frozen migrations

[The migration check](../scripts/check_migrations.py) uses published Beta, RC
and stable release receipts to find the highest frozen version of each
database independently. It verifies the corresponding Git tag against the
recorded commit. Drafts, tags alone, Alpha builds and snapshots do not
establish a published baseline. Missing baseline evidence blocks validation.

The check compares file paths and contents for the core migration directory,
the schema 26 fixture, the core base schema and the BFF SQL files.
Keep frozen files unchanged. Put new work in the next numbered step.
The check cannot detect changes in Go migration logic or prove that
installations upgrade successfully. Keep the populated upgrade and
recovery rehearsals.

### Verifying candidate databases

Use the [release and staging records](releases.md#staging-acceptance) to identify the installed and proposed builds. Compare `database_upgrades.migration_sha256` with the SHA-256 of the exact SQL each step executes. For example, the `37 → 38` step joins two embedded scripts with an additional LF byte. For a fresh installation with an empty ledger, use the installation record and the installing build's embedded SQL in `internal/identity/database.go` and `internal/identity/database_upgrade.go` to establish the definition for that version. The current `upgrade-plan` compares version numbers. Operators must check provenance and compatibility separately.

For `51 → 52`, release `0.6.0` records SHA-256 `6a5fd87832b650ed8d6c3a4c78b9eb9fba8c727ca99e9926bd5f8964a79f95cc`. To reproduce it, read these files from `internal/identity/migrations/` at tag `0.6.0` in order. Preserve every byte, including each trailing newline, and insert one additional LF between consecutive files before hashing the combined SQL.

1. `0052_oauth_api_resources.sql`
2. `0052_resource_codec.sql`
3. `0052_resource_ids.sql`
4. `0052_resource_constraints.sql`

For `52 → 53`, release `0.7.0` records SHA-256 `77ea56623401dd72136e37cf53d0ad3cb3ffa8a7d9ba243c97d4213377f225c2`. Use the same joining rule with `0053_resource_ids.sql`, `0053_event_references.sql`, `0053_uuid_contract.sql`, `0053_rekey_prepare.sql`, `0053_rekey_apply.sql` and `0053_uuid_checks.sql` in that order.

| Observed state | Operator action |
| --- | --- |
| Supported source below target with matching history | Rehearse the path from the actual source version with representative synthetic records. Apply each outstanding step in order using the maintenance and backup procedure below. |
| Equal versions and matching definitions | Verify compatibility with existing records and start the selected service without replaying SQL. |
| Different definitions at the same number, missing or uncertain history, or source above target | Stop the rollout and preserve the database. Investigate before allowing writes. Never overwrite the ledger, replay a different script under the same number, or downgrade automatically. |

Direct upgrades from a provisional Alpha or development snapshot with a superseded definition are optional. For a disposable test instance with a changed step, notify testers and prepare a separate database from the latest frozen schema with synthetic fixtures. Apply the replacement build there. For retained data, preserve the original installation and require a separately verified migration or recovery plan. Any checksum conflict involving a frozen step requires investigation before rollout.

## Support matrix

Schema 61 sets upgraded organizations to administrators only for new
consent. Verify `administrators` through the
[organization consent policy](management-api.md#organization-consent-policy).
Explicit empty consumer withdrawals stay blocked for existing definitions.
Existing valid consent continues. A previous selection requiring a
personal decision cannot supply missing consent. An administrator must
approve the permission or explicitly enable Member consent. Review
outstanding permissions and Member lists before enabling it.
Record this choice and later withdrawals for reconciliation after recovery.

Schema 61 retains existing per-client API owner lists, including empty
withdrawals, and their original client review bindings. Existing permissions
remain restricted, even for applications with no previous owner decision.
New delegated permissions are open for requests by default. Review
[default and per-client policies](management-api.md#client-eligibility-for-delegated-requests)
before opening existing definitions. Check a restricted client and a client
with no offer after upgrade. Reconcile later changes to both rules before
reopening access after a restore.

Schema 61 starts each OIDC registration with an empty `redirect_revisions`
map. Existing login and API recipient revisions retain their stored values,
including invalidations recorded before upgrade. A newly added callback
uses the current edit revision as its starting point. Entries disappear
when the callback is removed. No historical configuration is required.
Verify that after upgrade a continuously registered address still works
and that a removed address cannot receive pending responses. After a restore
reconcile subsequent callback changes before reopening login.

Schema 61 preserves the enabled or disabled state of existing APIs. No
registration enters the [recycle bin](management-api.md#recovering-a-deleted-api)
on upgrade. Check both states on the upgraded installation. When recovering
a backup reconcile later deletions, restored registrations and released
HTTPS names before reopening traffic. Keep access closed where ownership
or continued authorization is uncertain. The original deadlines still
apply when [cleanup resumes](operations.md#api-recycle-bin-cleanup).

Schema 61 adds organization domain verification and API URI bindings.
Before rollout, [inventory existing HTTPS identifiers](#inventory-existing-https-identifiers).
Reapply [runtime grants](../scripts/runtime-grants.sql) before starting
the management service. Verify that upgraded organizations initially
list no domains. Existing registrations do not prove DNS control. The
identity role reads usable names through `oauth_api_active_uris` for [permission
resolution](oidc.md#registered-api-identifiers). Only the management
role needs access to DNS challenges. Existing OIDC and SAML registrations
start without a publisher domain. The identity role reads only application
IDs and public domain names from the `application_publishers` view. After
restoring a backup, check publisher selections against changes to domain
ownership before resuming sign-in. Reconcile any subsequent domain
suspensions and confirmed releases against the restored URI bindings.

The frozen schema 61 upgrade resolves each registered API permission
within its own resource. Owner, client and consumer decisions, eligibility
policies, application grants and both ends of delegations retain those
IDs. Pending OIDC interactions, codes, grants and online token records
keep the IDs of their requested permissions alongside the original names.
This does not change an issued token, refresh a deadline, broaden an
approval or override the renewal cutover below. Before resuming writes,
check a known API through the management API and confirm that the same
permission IDs appear after a second read. Check restricted Members and
groups as well as an authorized client. A recovery to schema 60 uses
the original recovery set and executable. Repeating the upgrade from
that source assigns fresh IDs, so discard IDs from an abandoned attempt.

### Directory upgrade to schema 63

The source target is **63**. The pending 62 → 63 step moves the directory
changes out of the frozen 61 → 62 migration. Upgrade from released 0.16.0
or 0.17.0 with writers stopped. The portal BFF database stays at version 2.
Keep the matched backup, configuration, keys and original executables for
recovery. Reapply [runtime grants](../scripts/runtime-grants.sql) before restart.

**Development builds reporting 62.** Some unreleased builds starting at
`aa1104f` used that same number after retiring the departure tables.
Planning and upgrade reject a missing `member_departures` table or a
conflicting migration receipt. Fresh installations have no receipt.
The released 61 → 62 SQL checksum is
`b63fef8c25fe131888059e8039420d38e531344f518cfbf7bd9abe78ca63061e`.
Preserve a divergent installation. Use a separate database for disposable
tests or plan a verified recovery for retained data. Never relabel a
database or edit its ledger to force the upgrade.

When upgrading from 61 or earlier, existing OIDC uses start with [email sharing](management-api.md#oidc-email-sharing) disabled. Check the policy for each consuming organization before enabling it. New uses default to Member consent. Earlier approvals and credentials retain their original disclosure limits.

The pending migration permits shared [Member email](member-email.md) and
adds optional email, display name and work profile mappings. Field outcomes
include a failure category for [administrator review](management-api.md#directory-sync-review).
Existing values and audit history remain intact. All sources start without mappings. Review downstream
accounts that rely on unique addresses before permitting duplicates.

The pending migration also adds independent DingTalk and Feishu callback credentials,
durable pending checks and Feishu event receipts. Existing Feishu sources
continue polling until [explicit activation](feishu.md#directory-events).
DingTalk Stream remains the default. Follow the [cutover procedure](dingtalk.md#switching-rotation-and-recovery)
when enabling HTTPS event delivery.

### Releasing revoked directory identities

The pending 62 → 63 migration releases previously revoked DingTalk and
Feishu identities. Review the [Member choices](directory-synchronization.md#choosing-a-member-on-return)
and connection settings before upgrading. If admission needs review,
disable automatic creation and reactivation in advance. A released identity
can create a separate Member at its next eligible sign-in. A returning Member
with an active binding can regain retained administrator rights before review.

On a stopped schema 61 or 62 installation or an isolated restored copy, inventory
affected records with `SELECT factor_type, count(*) FROM member_auth_factor_bindings WHERE status='revoked' AND factor_type IN ('dingtalk','feishu') GROUP BY factor_type;`.
Check the same counts after upgrading. Historical bindings, original external
subjects, revocation timestamps and audit records remain. The upgrade disables
their old factors and removes their live DingTalk lookup entries. It creates
no Member or binding, restores no access and leaves active bindings intact.
Use the [normal recovery procedure](#recover-an-unusable-deployment) if needed.

### Retiring departure snapshots

The pending 62 → 63 migration retires the separate correction workflow.
Check for outstanding cases on the stopped installation or an isolated
restored copy before upgrading. For schemas 54–62 run
`SELECT count(*) FROM member_departures;` as the owner. Review any open
cases with organization administrators. Complete intended corrections
on the old version or keep the backup for later review.

The upgrade records subsequent departures per binding so a secondary
departure invalidates that method's pending proofs without ending
independent continuing grants. It drops the four recovery tables.
Historical selections are not
active assignments. The upgrade grants no access and preserves the Member
restriction, employment evidence and audit events. For unresolved cases,
review the recorded departure and grant any necessary assignments through
normal administration. New departures retain current assignments. Review
automatic reactivation settings before restarting because a retained
administrator role may become usable on verified return.

Upgrade the management API, BFF and portal together. Replace `correct` with
`rehire` and remove `groupIds`, `clientIds` and `apiScopeReviews` from lifecycle
requests. Reload previews and stop reading recovery fields. Reapply the
[runtime privileges](../scripts/runtime-grants.sql). To recover, restore
the previous database, keys, configuration and matching executable together
using the [recovery procedure](#recover-an-unusable-deployment).

The frozen `61 → 62` step creates an empty browser sign-in inventory and initializes each session's list of signed-out Members to empty. After a scoped sign-out, the session can still serve its other Members. Preserve these exclusions with their session. Preserve the schema 61 backup, installation, keys and 0.15.0 executable together. Reapply the [runtime grants](../scripts/runtime-grants.sql) before restarting. Verify that the Identity role can list, add, renew and expire inventory entries. Existing sessions, pending login requests and grants keep their original evidence and deadlines. Only presented, live browser credentials can populate the inventory. For a restore, clearing authentication sessions also clears the associated inventory by cascade.

The frozen `60 → 61` step records delegated consent by organization, Member, client, recipient and permission. It assigns each existing registered API permission a UUIDv4 and binds each imported consumer approval to that specific definition. Legacy array entries without a nonempty string `name` remain in storage and receive no permission identity or approval. Removing a permission retires its UUID. Adding the same name creates a separate definition. An existing consumer waiver covers online use only. No personal decision is inferred from old sessions, grants or tokens. The same step classifies existing requests and grants before removing `grantIdleMinutes` and `grantMaxAgeMinutes`. It invalidates affected pending interactions and grants under the [cutover matrix](#preparing-the-oidc-renewal-cutover), preserves consumed code evidence and leaves unaffected deadlines intact. After classification, the migration deletes spent RT verifiers and drops their consumption column. Historical audit events are retained. The identity database role needs DELETE on expired refresh credentials and no longer needs UPDATE on this table. Never mix single-use and reusable RT issuers against the same database. Retain the schema 60 recovery set, configuration, keys and 0.14.0 executable. Stop writers, upgrade the database and reapply [runtime privileges](../scripts/runtime-grants.sql) before restarting either service. Verify that online approvals remain online only and that a fresh informed decision allows offline use for eligible clients.

The frozen `59 → 60` step added [Service Accounts](management-api.md#service-accounts), direct clients, keys, enrollment, trust, permissions, service-bound delegation and issuance evidence. It reserves distinct kinds for the account and its optional direct client. Existing permissions remain Member-delegated. Upgrading creates no accounts, clients, credentials, service tokens or grants. Keep the 0.13.0 executable, schema 59 backup, configuration and keys together for recovery.

Reapply [runtime grants](../scripts/runtime-grants.sql) for installations using separate runtime roles after migration. Include the issuer's column-level update of `oauth_api_verifiers.last_used_at` for verifier authentication. Verify introspection with the deployed role. Restore the service token journal with the rest of the database to retain revocation and key attribution.

The same step marks all existing registered API permissions as `delegated`.
It preserves their order, descriptions, revision bindings and Member approvals.
Review [permission modes](management-api.md#permission-modes) before enabling application access.

Existing Application Identities keep their IDs, assignments and token revisions.
The new direct service decision starts disabled and the Trust Binding table
starts empty. No management or directory grant authorizes a hosted account.
The application-only grant table also starts empty. Retain all Member
approvals, consent, renewal and one-hop delegation records. After recovery
check each affected client, subject and trust decision before reopening access.

Existing clients keep their authentication method. The new public key and
assertion replay tables start empty. Back up and restore these tables together
with their clients and token records. A backup cannot contain later withdrawals
or assertion IDs. Before reopening a restored installation, reconcile any
subsequent compromise, key or access changes and let the two-minute assertion
window pass. Private service keys stay with their owners.

Installation invitations start empty on upgrade. Restore activation receipts
with their accounts, clients and keys. A restored snapshot can predate an
activation or cancellation. Keep enrollment writes closed for the ten-minute
invitation lifetime after the last pre-recovery preparation and reconcile
receipts before retrying interrupted deliveries.

The frozen `58 → 59` step introduces [operator client references](#operator-client-references) and [independent directory grants](#directory-grant-migration). Preserve existing client registrations and review the directory inventory before upgrading. Recover schema 58 with its original 0.12.0 executable, installation, keys and database.

The frozen `57 → 58` step adds independent read grants for [enrolled organizations](scim.md#migrating-directory-readers) and the [group directory](scim.md#migrating-directory-readers), plus [per-Member API scope policies and loss records](authorization-boundaries.md#member-eligibility-for-registered-api-scopes). Existing identities and tokens start without either read grant. Saved group visibility lists remain unchanged. API policies and losses start empty, preserving access for all otherwise eligible Members. Clients and stored authorizations start at loss revision zero. Verify existing API renewal, independent sign-in, identifiers, other grants and token lifetimes before reopening traffic. Recover schema 57 using the original 0.11.0 executable, installation, keys and database.

The frozen step also introduced recovery entries for removed direct API selections. [Schema 63 retires these snapshots](#retiring-departure-snapshots).

The frozen `56 → 57` step initializes the login and API recipient revisions from each client's current edit revision. It copies each API resource revision to its access revision without rewriting approvals, grants, delegations or verifier lifetimes. Existing approval revisions remain the original bindings at permission version zero. Removed permissions, withdrawn decisions and expired credentials stay unavailable. It creates an empty installation-wide [private logout policy](oidc.md#private-logout-destinations). Existing pending requests and approvals retain their exact comparison values, including stale ones. Verify an existing login and API renewal after the upgrade. Recover schema 56 with its original 0.10.0 executable, installation, keys and database.

The frozen `55 → 56` step adds [initial directory usernames](management-api.md#initial-directory-usernames) with automatic assignment disabled. It also adds Feishu invitation tracking and snapshots previous DingTalk provisioning grants onto existing connections in the same organization. Check the [individual grants](management-api.md#provision-a-member-from-the-dingtalk-directory) after migration. Verify existing names, bindings and provider revisions after upgrade. Recover a schema 55 backup using the original 0.9.0 executable, database, configuration and keys. The frozen `54 → 55` step adds [named API verifiers](#api-verifier-upgrade). Schema 54 added [Member authority and departure recovery](member-lifecycle.md#upgrading) without changing issued identities. The frozen `53 → 54` step adds the [read-only Member directory grant](scim.md#migrating-directory-readers). It defaults to false for every existing application identity and preserves its ID, revision, administrator role, DingTalk provisioning grant and tokens. The same step renames `organizations.name` to `organizations.display_name` in place. It preserves values (including duplicates), IDs, login slugs, enrollment receipts and audit history. [Migrate management clients and pending requests](management-api.md#organization-display-name-migration) before resuming writes. The table shows the next checkpoint. Keep production installations on a numbered release while this step is pending.

The frozen `51 → 52` step adds an empty [API resource registry](management-api.md#oauth-api-resources), an empty [API approval table](management-api.md#api-access-decisions), an empty [resource verifier table](management-api.md#resource-verifiers) and an empty [delegation table](management-api.md#api-delegations). It reserves evidence audiences from current client registrations and their recorded history. It preserves existing clients, grants, consent and sessions. No client receives API access. Before reopening traffic, check the resource list and an existing resource-indicator client. For recovery, restore the matching pre-upgrade set as described below.

Grant issuance records direct API resources in `oidc_grant_api_resources` and any delegation in `oidc_grants.delegation_id`. Both references use native UUIDs. Upgrades from schemas 26 through 51 leave the resource links empty and the delegation ID null because those versions did not issue API grants. Grant cleanup removes its resource links.

For OIDC and SAML applications the upgrade preserves explicit consumer withdrawals in `application_withdrawals`. It reads the latest retained enablement event by event ID for each organization, protocol and application. A current enrollment takes precedence. Missing history cannot establish a withdrawal. The upgrade leaves audit records intact and creates no enrollment.

The same step adds an empty table for [back-channel logout](oidc.md#back-channel-logout). Existing clients remain opted out. Recovery cleanup removes pending notifications with their restored sessions.

| Source | Target | Result |
| --- | --- | --- |
| Empty database | 63 | Explicit initialization and generated IDs for all new registrations. |
| 26–31 | 52 | Apply each outstanding version in one transaction with a matching recovery set and reviewed application ID manifest. |
| 32 | 52 | Preserve application IDs. Apply sharing and the audience cutover with a recovery set. |
| 33 | 52 | Validate the opt-in organization disclosure policy. Existing registrations remain opted out. |
| 34 | 52 | Preserve SAML registrations and pairwise subjects with owner-only admission and an empty consumer enrollment table. |
| 35 | 52 | Release the organization login names `callback`, `dingtalk` and `feishu` while preserving existing assignments. |
| 36 | 52 | Add a unique key for new enrollments and preserve existing receipt lookup by organization ID. |
| 37 | 52 | Generate installation identities and bind the permanent system and root login names. |
| 38 | 52 | Normalize ordinary Member OIDC audiences and withdraw implicit external access. |
| 39 | 52 | Preserve owner access, existing enrollment activation IDs and grants. External enrollments inherit the initial organization default of allow. |
| 40 | 52 | Retain existing bindings and reserve the historical records of permanently deleted sources. |
| 41 | 52 | Keep existing sessions and grants. New organization sign-ins record the Member for self-service session management. |
| 42 | 52 | Preserve all registrations, identities and receipts. Create empty tables for explicit application management assignments and their short-lived access tokens. |
| 43 | 52 | Remove application management tokens issued under an obsolete registration revision. Preserve other tokens with their original assignment and expiry. |
| 44 | 52 | Add the per-organization directory provisioning grant, initially false on every application identity. Existing administrator assignments and tokens are preserved. |
| 45 | 52 | Keep existing DingTalk applications, authorization status, bindings and event receipts. Add an empty table for short-lived provisioning checks. Repeat any pending directory search after the upgrade. |
| 46 | 52 | Disable automatic Member creation on every existing DingTalk and Feishu source. Preserve existing Members, bindings and provider revisions. |
| 47 | 52 | Disable first-time self-service username assignment in every organization. Preserve assigned usernames and administrator access. |
| 48 | 52 | Preserve SAML owner-only and open registrations, enrollment activations and NameIDs. Initialize login revisions from registration revisions with no approvals. |
| 49 | 52 | Preserve existing SAML registrations with username release disabled. Validate the optional template map without rewriting registrations. |
| 50 | 52 | Require a valid SAML Username on every registration. Preserve templates, NameIDs and other settings. |
| 51 | 52 | Convert resource references to PostgreSQL UUIDs, reserve known evidence audiences and start with no back-channel logout associations. |
| 52 | 63 | Apply the frozen [UUIDv4 cutover](identity-model.md#planned-resource-id-cutover) with the reviewed manifest, retire transient authentication state, add the disabled grant and rename the organization display column. |
| 53 | 63 | Add the disabled read grant, rename the organization display column and create empty group and membership tables. Keep all issued IDs and existing grants. |
| 54 | 63 | Migrate each API verifier to its own policy with the original consumer and credential state. |
| 55 | 63 | Preserve existing names and disable automatic username assignment on all connections. |
| 56 | 63 | Preserve pending login and API approval boundaries for existing OIDC registrations and API resources. |
| 57 | 63 | Leave enrollment and group directory reads disabled for existing application identities. Preserve group selections, outstanding tokens, API approvals and authorizations with no additional Member restrictions. |
| 58 | 63 | Add the empty operator reference table. Translate the locked directory inventory, retain proven grants and preserve unrelated authority. |
| 59 | 63 | Add empty service identity and authorization records. Preserve subjects, approvals, Member delegation and client registrations. |
| 60 | 63 | Follow the renewal cutover above before opening traffic. |
| 61 | 63 | Initialize the empty inventory and disable email sharing on existing uses. Preserve sessions and grants. |
| 62 | 63 | Apply the [directory upgrade](#directory-upgrade-to-schema-63). Preserve the browser inventory and current delegations. |
| 63 | 63 | Return `upgraded: false` without creating a recovery set or generating IDs. |
| Earlier than 26, later than 63, missing/ambiguous version | 63 | Refuse the upgrade. |
| 63 | Earlier version | Restore the matching source database, installation, consumer configurations and executable to new destinations. |

The schema 26 baseline executable is the ordinary distribution built from commit `a7c3ebed19d4cfb7196108f80c6360fc9449f882`. The schema 27 baseline is the distribution built from `2e6881ef0190b4fbf9cc9ed84edd3fe9c6a55902`. Schema 27 introduced the `database_upgrades` ledger. Schema 28 adds `feishu_memberships`, seeding pending checks for existing Feishu bindings without inferring employment state.

Schema 29 imports the legacy OIDC client file from the installation copy in the verified recovery set. It keeps every client ID, credential verifier, registered URI, and protocol policy. When the installation has a `console.json`, its matched console client becomes protected and the upgrader verifies its configured callback and secret. The original installation files remain available to the source executable through the matching recovery set. The new executable uses the database registry for registration and authentication. Existing organization, Member, session, grant, and SAML records are preserved.

Schema 30 adds an empty organization login slug table. Existing organizations retain their permanent IDs. Organizations can remain without a slug after the upgrade. See the [current assignment and rename policy](operations.md#provision-identities).

Schema 31 records a management owner for each OIDC registration. All existing and legacy-file registrations belong to `org_system`, including clients restricted to another organization for sign-in. The migration preserves the protocol registration, credentials, revision, and grants. The protected console client must always belong to the system organization.

Schema 33 adds OIDC publication and explicit external organization enablements. All registrations start unpublished. Existing single-organization policies retain their exact restriction, and unrestricted clients continue to admit existing and future organizations. The migration preserves IDs, verifier hashes, requests, grant state and authentication times. It creates no enablements and never reactivates retired grants.

Schema 34 validates the optional organization-scope setting in each registration. Existing policies omit it and remain opted out. The upgrade preserves application IDs, credentials, organization enablements, grants and authentication times.

Schema 35 adds an empty SAML enrollment table. It preserves existing registration contents, NameIDs, trust material, and owner-only login policies.

Schema 36 widens the login slug constraint. Before switching binaries, register the new exact sign-in callbacks `{issuer}/auth/dingtalk/callback` and `{issuer}/auth/feishu/callback` with each configured upstream provider. Let pending external sign-ins finish or have members restart sign-in after the switch. Test a fresh sign-in, then remove the old sign-in callbacks. On recovery, restore the source executable, database and installation together and ensure the old provider callbacks are registered before reopening sign-in. Account-linking registrations under `/account` remain separate.

Schema 37 preserves existing enrollment receipts with a null key and enforces uniqueness for new enrollment keys. Follow the [caller cutover procedure](management-api.md#cut-over-callers-with-pending-enrollments) before reopening provisioning.

Each applied migration records its source and target versions and SQL checksum together with the recovery-set receipt. Registration import, all applied migrations, and the ledger commit in the same transaction. Fresh schema 63 installations have an empty ledger.

### Continuing delegation in schema 62

The frozen 61 → 62 upgrade also creates empty continuing policy and
personal decision tables and extends the service token journal with
an optional policy reference. It infers no delegation from existing
sign-ins, service credentials, personal consent or exchange approvals.
Reapply the runtime grants before startup. Management maintains policies.
Identity reads those policies and records Member decisions and issuance.

Recover the backed-up executable, installation, keys and database together.
On a restored database at schema 62 or later, the [recovery cleanup](recovery-sessions.sql)
withdraws restored policies and personal decisions while retaining history.
The backup might predate a withdrawal or narrowing. Review service keys
and trust, recreate the policies, and collect fresh approvals before resuming
jobs. A schema 61 restore has no continuing delegation records.

### Member work profiles

The new SAML mapping table also starts empty. Existing enrollments keep
their selections. Reapply the runtime grants so identity can resolve
mapped inputs when signing. Confirm that applications have no additional
outputs until explicitly configured. Back up mappings together with
registrations and local field definitions.

Schema 61 initializes empty organization field definitions and Member
values. Reapply the runtime grants. Check that the existing Member list
and sign-in identities are unchanged and that custom fields start empty.
Include the field tables in the ordinary full database backup. Recovery
restores the state at backup time, including fields deleted after backup.
Review intervening deletions before making a restored installation available.

Schema 61 adds optional local work profiles. Reapply the runtime grants
before restarting the services. Check that existing Members return revision
zero and empty values, with unchanged identifiers and sign-in eligibility.
The upgrade infers no profile values from directory connections. Recover
with matching binaries, configuration and backup. A pre-upgrade backup
does not contain subsequent profile edits.

### Owner enrollment

Schema 61 moves the ordinary OIDC owner's existing sign-in choice and
activation to its local enrollment. A null historical activation remains
null until a block changes the generation. The upgrade reuses the owner's
Application Identity, including any assignments, and allocates an unassigned
subject only where missing. It leaves management-only external identities
and protected system clients out of enrollment. Retain the original audit
events and the upgrade receipt as evidence of how the relationship began.

Compare blocked and allowed owners, subject IDs, active approvals and
SCIM enrollment counts before and after upgrade. Check that the owner's
directory grants still work while sign-in is blocked. Restore a matching
backup and executable together for recovery.

### Local SAML attribute selections

Schema 61 creates the owner's local SAML enrollment for each active
registration. It copies the effective shared selection into every existing
use, including an empty selection when the old list was absent. Compare
the owner and external uses with the pre-upgrade registration, including
an SP that omitted email. Check NameIDs, Member admission and the signed
attributes after an unrelated edit. Switch writers to the
[local disclosure operations](management-api.md#local-saml-disclosure).
On recovery use the matching service and backup. Before resuming issuance,
reconcile subsequent opt-outs. A restored shared policy cannot represent
different local choices.

### Inventory existing HTTPS identifiers

Before upgrading an installation with registered APIs, list the resources
of each owning organization through the [management API](management-api.md#oauth-api-resources).
Include disabled registrations. Record the owner, resource ID, exact URI
and clients using it in the operator's private inventory. Group HTTPS
hosts by normalized DNS name to identify claims by different owners.
Keep the original URI strings for exact comparison.

After upgrading, compare IDs, URIs and existing approvals with the
inventory. A historical HTTPS identifier stays reserved and usable under
its existing access rules. Editing the display name or permission
descriptions does not require domain verification. The upgrade creates
no domain claims or bindings for historical URIs. A historical identifier
alone cannot authorize a new registration under the same host. Retain the
exact legacy URI in `customUris` when adding a second name. Once removed,
the legacy name requires fresh domain coverage like any new binding.
Complete the [UUID audience cutover](oidc.md#moving-from-uri-audiences)
before releasing identifiers. Reapply the runtime grants so management
can remove bindings.

Ask the responsible organizations to [verify their domains](management-api.md#organization-domains)
before registering new HTTPS names. Resolve conflicting claims with the
operators and check trusted network destinations independently. Keep the
existing identifiers in place during review. A new API can use its
generated default while verification is pending. Do not assign a domain
or move grants based on the inventory.

### Member groups in schema 54

Both fresh schema 54 installations and the frozen `53 → 54` migration register the `memberGroup` resource kind and create `member_groups` and `member_group_memberships`. Existing organizations start without groups. No names, bindings, roles or application settings seed memberships. An earlier unversioned schema 54 snapshot may lack these definitions. Check the candidate provenance before use.

Schema 54 also adds the OIDC admission counter, SAML enrollment ordering, organization-scoped OIDC and SAML Member policies, direct and group selections and the last loss revision per affected Member. Existing uses start unrestricted by this additional check, with counter zero and no selections or loss records. Existing sign-in restrictions, subjects, grants and sessions are unchanged by migration. Check an existing registration and enrollment with [Member admission](management-api.md#oidc-and-saml-member-admission) before reopening traffic. Recovery from a schema 53 backup uses the schema 53 executable and its matching installation. A schema 54 restore retains the saved rules and group references through session cleanup.

The [group upgrade and recovery test](../internal/identity/groups_integration_test.go) upgrades a populated schema 53 installation, adds a pre-existing Member to a new group, restores a current-schema backup to a separate database, applies the recovery session cleanup and verifies the same group and Member IDs. Use the normal matching-version recovery procedure for an installation.

### Reserved groups scope

Schema 54 starts every OIDC group visibility list empty. The exact scope `groups` is reserved for UserInfo. The database check and upgrade inspect all stored client registrations, including disabled clients. The upgrade repeats the check under table locks before applying any migration. For schemas 26–28 the installation registry is checked during backup preparation. An installation without a conflict needs no extra step.

If a conflict is reported, keep the existing version and use the listed client IDs to plan the rename.

1. Take a consistent recovery backup. Choose a distinct custom scope such as `member:evidence`. Update affected clients and evidence consumers to request and validate that scope for the existing audience.
2. On the existing release edit the Member application's evidence policy in the source version's console. Supply both the new `evidenceScope` and the unchanged `evidenceAudience`. For a file-based registry update the source installation before taking a new upgrade backup.
3. If the old release has no editor for the registration, such as a factor-only client on schema 53, schedule offline maintenance. With the service stopped, use a reviewed transaction on the backed-up schema 53 installation. Restrict it to the reported client ID and the exact old scope. Update `oidc_clients.registration` with `jsonb_set(registration,'{evidenceScope}','"member:evidence"')`, increment `revision` and revoke that client's remaining grants by setting `oidc_grants.revoked_at`. Verify the changed row and its audience before committing. Preserve the client ID and secret.
4. Verify the evidence flow on the existing release. Run the database check again and retry the upgrade with a new backup destination. If recovery is needed, [restore the matching installation and database](#recover-an-unusable-deployment).

No automatic rename is performed. A new authorization is required for UserInfo group access. Older pending requests, codes, tokens and refresh grants containing the same scope name cannot authorize membership disclosure.

### Member sign-ins in schema 54

The frozen schema 54 step orders new sign-ins and manual block transitions with one database sequence. Existing sign-ins and Members start at order zero. A manual block or unblock advances only the affected Member's minimum acceptable sign-in order. Existing sign-ins for other Members remain usable, including those sharing a verification. Preserve the sequence with the database during backup and recovery.

The upgrade cannot reconstruct block cycles completed before upgrading. Revoke any suspect grants and sign-ins from that period separately. A Member still blocked at upgrade will require fresh authentication when unblocked. Verify with a test Member and a second unaffected account. Use the matching schema 53 backup and executable for pre-upgrade recovery.

### Historical console confirmations in schema 54

Schema 54 introduced `console_action_confirmations` for the former console.
Keep the frozen definition and the backup history intact. No current service
uses it for authorization. The Admin Portal uses [BFF confirmations](portal-bff.md#sensitive-changes)
and its own database. Obtain fresh authorization after switching clients.

## Permanent resource IDs (schema 53)

The upgrade replaces the `application_ids` table with `resource_ids` in the maintenance transaction. The inventory reads the application subset through the `application_ids` view. The upgrade copies each existing key and its kind, including deleted providers, legacy binding UUIDs, withdrawn delegations, the unprovisioned root Member reservation and application IDs without a registration. It preserves the application type restriction on consumer withdrawals. A collision or missing application reservation aborts the transaction. Inspect the [extended inventory](administration.md#extended-schema-52-inventory) on the original schema 52 installation before retrying. Never discard a reservation or merge accounts to resolve a collision.

Each issued API verifier keeps its UUIDv4, secret digest, revision and existing scope. The upgrade validates the exact `_verify.<uuid>` spelling before converting the credential ID to PostgreSQL `uuid` and reserving it alongside other IDs. Revoked slots with no credential remain empty. A malformed ID or a collision aborts the upgrade. After upgrading, compare the verifier list with the source and check introspection using an existing current credential. Rotation issues a fresh ID and retires the previous reservation.

Fresh initialization applies the same registry definition after the frozen schema 52 definitions and before provisioning the installation. On a populated upgrade, compare the system organization and root Member IDs from `memberid-operator setup identities` with the reviewed destinations. Switch the staged settings and each downstream account before resuming traffic. Recover by restoring the complete pre-upgrade set with its matching executable.

### Historical event references

The historical migration preserves event evidence and the existing indexes. It detaches the stored UUIDs from their original text expressions and projects lookup keys on insert. Budget time and disk for scanning both event tables and backfilling management targets. Previously opaque organization strings remain unresolved. Conflicting owner references cannot enter an organization view.

The separate event reassignment operation is **not activated by this upgrade**. At cutover, verify the manifest on the locked schema 52 source, install the schema 53 projections and translate them once while the source reservations still exist. Verify kinds and omit missing targets. A retired SAML registration remains readable by its owner without restoring access for consumers. Allow space for updating both tables and their indexes. A failed step rolls back with the rest of the transaction. Preserve the original text, JSON, timestamps and snapshots when checking restored history.

## Resource IDs and authentication providers (schema 52)

OIDC clients and SAML service providers derive public identifiers from their registration columns. OIDC keeps the optional login organization separate from ownership and sharing. SAML keeps the original protocol entity ID. The upgrade removes duplicate identity fields from editable registration JSON and stops on conflicting SAML identifiers or invalid OIDC login organizations. It leaves audit snapshots and protocol documents intact.

The upgrade moves SAML username templates into rows keyed by the service provider and organization UUIDs. It rejects malformed rules, unresolved keys, retired registrations and rules for organizations outside the owner and enrolled consumers. Correct those rules on the source installation before retrying. The management response and assertion mapping are unchanged.

The upgrade builds indexed UUID projections for management and authentication event references. It keeps the original event fields, including references that no longer resolve. Allow space for rebuilding both tables and their indexes during maintenance.

Run `database upgrade-plan` before downtime. It checks stored identifiers, including retired application reservations, and reports the table, column and count of incompatible values without printing IDs. For sources 26–31, also run `database application-id-plan` to validate the inventory including file-based clients. Legacy strings that cannot round-trip through the resource UUIDv7 codec block the upgrade. Preserve the source installation and investigate incompatible records before proceeding. Do not delete reservations or rewrite subjects to pass this check. The built-in system and root placeholders still follow the schema 38 cutover below.

Schema 52 reserves hyphenated UUIDs in the organization login namespace. For schemas 30–51, both the plan and the locked upgrade refuse conflicting slugs before backup. On the source installation, identify affected organizations with the read-only query below. Have a platform administrator rename each slug, update bookmarks and saved username suffixes, and rerun the plan. The upgrade never renames a slug automatically.

```sql
SELECT organization_id FROM organization_login_slugs
WHERE slug ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$';
```

The following runtime keys also use PostgreSQL `uuid` in schema 52. Their existing lowercase, hyphenated UUIDs are preserved byte for byte in protocol messages and documents. New handles continue to use UUIDv4 under the [allocation policy](../AGENTS.md#uuid-allocation).

| Primary key | Referencing columns |
| --- | --- |
| `authentication_sessions.id` | `oidc_grants.session_id`, `account_link_requests.session_id`, `oidc_logout_sessions.session_id` |
| `oidc_grants.id` | `authentication_requests.grant_id`, `oidc_access_tokens.grant_id`, `oidc_refresh_tokens.grant_id`, `console_sessions.grant_id` |
| `authentication_requests.id`, `account_link_requests.id`, `oidc_access_tokens.id`, `oidc_refresh_tokens.id` | No incoming foreign keys |

Both planning and the locked upgrade check all six primary keys before backup. Malformed or noncanonical spellings block conversion because normalizing an opaque identifier can change its meaning. Existing foreign keys constrain the references. The conversion preserves each value independently, including grants whose request no longer exists. The composite browser login handle, upstream SAML request ID, phone challenge, credential hashes and historical event fields retain their own formats.

Schema 52 adds a nullable, unique `authentication_requests.grant_id`. Older OIDC exchanges used the request ID as the grant ID. The upgrade links a consumed code to a surviving grant only when their IDs and clients match. It leaves unmatched requests unlinked and preserves existing grant IDs, token documents, console references and audit history. New exchanges allocate [independent grant IDs](identity-model.md#oidc-authorization-request-and-grant-ids).

Stored UUID columns project the identity references used by active grants, authentication sessions and account link requests from their protocol documents. PostgreSQL builds these columns during the upgrade and maintains them on later writes. Member and organization pairs must agree, and a binding must refer to the same Member and factor. Factor-only grants can omit the Member and binding. Session ownership remains independent of the factor used to authenticate. Pending authorization requests already have relational client or SAML registration keys. Historical events remain unchanged.

Allow downtime and space for PostgreSQL to rewrite tables and rebuild indexes. The upgrade decodes existing resource IDs, including references, without allocating new subjects or changing external spellings. The earlier schema 32 and 38 cutovers still apply to installations crossing those steps. Keep the matching provider key available. Each DingTalk and Feishu configuration receives a new provider UUID, and its credential is authenticated and encrypted again in the same transaction. A missing or incorrect key for a stored credential aborts the transaction. Revoked bindings retain their source association after provider deletion.

Credentials are re-encrypted with version 2 associated data. Repeat any pending DingTalk directory search after the upgrade to obtain a fresh selection. The new service never tries the historical credential format when opening a stored secret.

The upgrade labels existing enrollment and Member update digests as version 1 without rewriting them. Exact retries use that version, including the original binding ID for enrollments and any original system IDs saved by schema 38. Changed inputs still conflict. New receipts use version 2.

Upgrade Identity, management, the Admin Portal, BFF and CLI together. Refresh saved provider IDs through the provider list, including any CLI selectors, and restart pending upstream sign-ins. Password factors now return `organizationId`, external factors return `providerId`, and phone factors omit both. Remove `bindingId` from enrollment requests and keep the original idempotency key for retries. See [management enrollment](management-api.md#organization-and-member-id-allocation). Existing binding IDs, receipts and historical event data are retained.

## SAML username cutover (schema 51)

**Breaking change for all source versions.** New and upgraded SAML applications require a valid mapped `Username`. Affected Members cannot sign in even with an existing session or NameID. OIDC and existing downstream sessions are unaffected by this requirement.

1. Before maintenance, inventory applications with `memberid-operator saml sp list --directory ./installation`. On schemas 26–49 every application lacks templates. On schemas 50 and 51 run [the legacy inventory](saml-username-preflight-legacy.sql). On schema 52 run [the current inventory](saml-username-preflight.sql) with an authorized PostgreSQL client. It lists missing rules and potentially affected Member IDs for owners and enrolled organizations, including disabled applications and blocked Members. Protect the output. Review it with each application owner. A missing rule affects the entire organization, including future enrollments.
2. On schema 50 prepare [username templates](saml.md#username-mapping) in advance. Ask organization administrators to assign missing Member login names. Check downstream naming conflicts separately. Adding a rule can start releasing usernames immediately. Coordinate the timing with the service provider.
3. Pause SAML traffic, follow the maintenance procedure below and upgrade. Before reopening sign-in, run the inventory on schemas 51 through 60. For each affected registration, inspect the current JSON with `memberid-operator saml sp inspect`, preserve the revision and other settings, then apply the complete mapping or explicitly set `"allowMissingUsername": true` with `memberid-operator saml sp apply`. The latter retains optional release for that application. Update clients that replace registrations to preserve the new field. Repeat the inventory and verify a fresh login for each participating organization, including an existing NameID. Restart pending logins after policy edits.

## Organization sign-in policies (schema 40)

Existing and new organizations allow enrolled external OIDC apps by default. Existing enrollments inherit that setting. The migration preserves their identifiers, pending authorizations and grants. An administrator can review the effective policy under **本组织使用** and change the default or an individual app. The schema 39 audience cutover below still applies when upgrading from an earlier version.

## Ordinary Member application audience cutover (schema 39)

Before upgrading schema 38, inventory registrations whose previous login scope differs from their owner:

```sql
SELECT client_id, display_name, owner_organization_id, registration->>'organizationId' AS previous_login_organization
FROM oidc_clients
WHERE NOT system AND registration->>'subjectKind' = 'member'
  AND registration->>'organizationId' IS DISTINCT FROM owner_organization_id;
```

An unrestricted application becomes enrollable. Its owner keeps access; each outside organization needs an explicit enrollment before signing in again. A registration previously restricted to a different organization becomes disabled and owner-only. Review the intended tenants with the publisher, select the audience, enable the registration and have each consuming administrator confirm enrollment. The cutover preserves ownership, identifiers, callbacks, credentials and existing explicit enrollment relationships. It revokes grants that lose eligibility. Protected system and factor registrations retain their previous rules. Use the matching recovery set and source executable for recovery.

## System organization and root cutover

Schema 38 generates a system organization ID and a bootstrap Member ID once in the upgrade transaction. Existing ordinary organization and Member IDs stay the same. A schema-only installation gains the permanent `system` login name and reserves `root` without creating a Member or granting privileges. The protected console registration moves with its owner and retains its application ID, credentials, callbacks and protection when upgrading from schema 37.

1. Before the window, inventory consumers of `org_system` and every relying party where `(issuer, mbr_root)` identifies an existing account. For each one, verify its issuer, external subject, local account primary key and current grants through the application's administrative records. Back up those associations and pause automatic provisioning and sign-in during the cutover. Keep the MemberID issuer, installation keys and credentials. For a renamed bootstrap username the upgrade restores `root` on the same password factor. If another system Member already holds that name, resolve ownership on the source installation before retrying. The upgrade aborts transactionally on ambiguity.
2. Stop writers, preserve the verified source recovery set and run the forward upgrade. Run `memberid-operator setup identities` on the upgraded database. Record the returned `organizationId` and, when provisioned, `rootMemberId`. Replace explicit system organization references in consumer configurations and bookmarks. Use `/login/system` for the permanent login entry. Update organization-scoped claim mappings independently of account associations.
3. In each affected relying party, use its supported administrative operation to update the verified account's external key from `(same issuer, mbr_root)` to `(same issuer, rootMemberId)`. Require exactly one matching old key, the expected local account, and a free destination key. Stop for manual reconciliation if any check fails. Keep the same local account ID and business grants. Contact details and display names cannot establish account ownership.
4. Sign in fresh as `system/root` to the Admin Portal or CLI, verify platform access and check its unchanged application ID and generated system owner. In each affected relying party verify a signed ID token for that client, the same issuer, the new subject, and the same local account and permissions. Exercise an ordinary account as a control. Reopen sign-in after these checks. Allow previously issued offline-validated tokens to expire or use the consuming application's revocation controls.
5. For recovery, stop traffic again and restore the matching database, executable, installation configuration and keys to isolated destinations as described below. Restore each relying party's verified pre-cutover association and configuration before reopening it. Test the original login, local account ID and grants. A later upgrade from that restored source generates new IDs, so capture the new mapping again.

## Preflight and maintenance

Use PostgreSQL 18 and its `pg_dump`/`pg_restore` clients (acceptance pins 18.6). The ordinary MemberID executable does not bundle those tools. The upgrading database role needs full read access for the backup and ownership/DDL privileges for the MemberID tables. Use a dedicated database. Preserve the old executable, its checksums and deployment configuration, including database credentials and any external TLS/service-manager configuration.

Connect directly to the dedicated PostgreSQL primary during maintenance, without a transaction pooler or independently routed replicas. The upgrader exports its transaction snapshot and passes it to `pg_dump`, tying the archive to that database snapshot while its write-excluding locks remain held.

Select the installation directory actually used with this database. Schema 26 has no installation-wide issuer/key binding that can prove that association automatically. Configuration validation checks the files and key pairs internally; successful login before maintenance and the deployment configuration establish which directory belongs with the database.

```sh
memberid-operator database upgrade-plan
```

This reads `MEMBERID_DATABASE_URL`, reports `currentVersion`, `targetVersion`, `supported` and `upgradeRequired`, and writes no data. Unsupported versions return a nonzero status after the report. This is version inspection, not a full audit of a manually modified schema. Only unmodified supported MemberID schemas are supported; preserve and investigate unexpected custom objects or constraints.

### Directory preflight

Run this inspection with the [Operator CLI](operations.md) and a protected
`MEMBERID_DATABASE_URL` for the core database. Use the installation directory
that belongs to the source. The command validates `memberid.json` to obtain
the exact issuer without loading signing keys or provider credentials.

```sh
memberid-operator database directory-preflight --directory DIR
```

Keep the JSON report private. It contains organization and application IDs,
policy and authorization decisions. Each invocation takes one read-only
snapshot and leaves the original access in force. It neither enables SCIM
nor enrolls clients. An earlier report cannot authorize a migration.

- Sources before 52 must first reach the [52 checkpoint](#resource-ids-and-authentication-providers-schema-52).
  Schemas 52 and 53 have audience reservations only. Member read first appears
  in 54. The independent group and enrollment grants first appear in 58.
- `scimResource` is the issuer followed by `/scim/v2`. If `apiReserved` or
  `evidenceReserved` is true the command prints the report and exits nonzero.
  An exact match, including a disabled API or a previous evidence recipient,
  blocks that audience for the whole installation. Stop and review the
  collision before enabling SCIM. Never reassign the URI, delete reservations
  or reinterpret existing tokens. Fix any other command error and rerun before
  relying on the output.
- From schema 54, `pairCount` counts distinct organization and OIDC client
  pairs with a stored application identity, explicit enrollment, withdrawal
  or group selection record. Each entry in `pairs` shows the owner, client
  and organization status, publication, enrollment, withdrawal, visibility
  revision and selected group count. `externalSignInDefault` is the consumer
  organization's default. `signInPolicy` and `policyAllowsSignIn` describe the
  current policy before other login checks. A block preserves an enrollment.
  A policy of `none` means no current policy row.
- `counts` totals the following outcomes separately for `memberRead`,
  `groupDirectoryRead` and `enrollmentRead`. Each total across statuses
  equals `pairCount`. A local review affects only that capability and does
  not cause a nonzero exit.

| Status | Meaning for the proposed migration |
| --- | --- |
| `retained` | Preserve existing rights for an owner or explicitly enrolled consumer. Enrollment read is owner-only. An empty group selection stays empty. |
| `inactive` | `notGranted` stays absent. Preserve a disabled client or organization's configured choices without activating them. |
| `pendingReview` | An external read lacks a current relationship. Check withdrawals, publication and enrollment before a fresh decision. This takes precedence over temporary disablement. |
| `invalid` | Isolate a conflicting relationship, a consumer's enrollment read, or a grant outside the ordinary confidential Member client profile with Client Credentials enabled. Exclude the system organization. |

Review the reasons with the responsible administrators. Before the
[directory migration](directory-access-design.md#upgrade-and-recovery), stop
writers, rerun the report and reconcile any change from the earlier snapshot.
Retain a verified backup of the database, matching configuration and keys,
and keep the exact source executable. Recheck under the upgrade lock. On
inconsistent results keep traffic stopped and follow [same-version recovery](#recover-an-unusable-deployment).

### Directory grant migration

**Rehearse on an isolated copy before cutover.** Have the
[management CLI](management-cli.md#directory-grant-review) and an authorized
administrator available. A `pendingReview` or `invalid` capability no longer
stops the entire upgrade. It creates a pending record with the questionable
rights isolated. The operator cannot approve them through migration. Do not
enroll a client to clear the preflight. Enrollment can reveal the consumer
to the publisher and may inherit an allow policy for sign-in.

Save the [preflight](#directory-preflight) JSON in a protected file. Supply
`--directory-preflight FILE` to `database upgrade` to require an exact match
to the reviewed report. The upgrade always recomputes the inventory in the
maintenance transaction, using the original schema and the issuer from the
recovery set. A changed report or a reserved SCIM audience stops the upgrade
before commit. Review a new preflight and retain the original installation.
Use a new recovery directory for the next attempt.

For a schema 58 rehearsal, follow the maintenance and backup procedure
below. After stopping writers, run the preflight again and review its
protected output before issuing the upgrade.

```sh
memberid-operator database directory-preflight --directory DIR > REVIEWED_FILE
memberid-operator database upgrade --directory DIR --backup-directory NEW_BACKUP_DIR \
  --maintenance-confirmed --directory-preflight REVIEWED_FILE
memberid-operator database backup-check --backup-directory NEW_BACKUP_DIR
```

The migration stores one snapshot per pair in `directory_grant_migrations`.
It verifies every saved outcome and returns `directory.sourceVersion`,
`pairCount`, `pendingPairs` and per-capability `counts`. Compare these with
the reviewed report. Verify a known Member lookup, group selection, enrollment
list, independent administrator and provisioning access, and a denied request
before resuming traffic.

After verifying the upgrade, [register the native workstation client](operations.md#register-clients-by-stable-reference)
if necessary. Registration grants no administrator role. With the issuer
and management service accessible to administrators, hand
off only the relevant organization and client IDs. Keep the report and
backup protected. A signed-in administrator can
[inspect, resolve and revoke](management-cli.md#directory-grant-review)
without the portal. During rehearsal verify a retained read, a pending
lookup approval with login blocked, a separate enrollment with an unchanged
login policy, and a revocation. Match each request ID to the Member and CLI
client in audit history. Reproduce this handoff with
[`TestWorkstationDirectoryMigration`](../internal/oidcprovider/workstation_directory_integration_test.go)
using the [native integration workflow](local-development.md).

- A proven Member read carries forward as full access, with separate
  generations for lookup and enumeration. Current unexpired management
  tokens retain only the generations their original authority covered.
  Existing group and owner enrollment generations and valid selections stay
  unchanged. Empty selections remain empty. No management token gains a
  SCIM audience. The pending step leaves `scim_scopes` null for all existing
  tokens. Only a new [directory token request](oidc.md#directory-application-access-tokens)
  records a SCIM scope set and the requested grant generations.
- Disabled clients and organizations keep configured choices. They must be
  re-enabled and acquire new tokens. Stale, expired and withdrawn authority
  stays inactive. A migration review snapshot confers no permissions.
  Enrolling later, republishing or changing sign-in policy cannot restore it.
  The migration creates no enrollment, default login policy or activation.
- Keep the recovery set, settings, keys and source executable together.
  Restore only with the [matching version](#recover-an-unusable-deployment)
  and reconcile decisions made after the snapshot before resuming service.

### Prepare the application ID cutover (sources 26–31 only)

The source checks, application manifest, intermediate bootstrap IDs and conversion to UUID columns use the original V1 resource ID encoding. A change to the public ID format must leave these upgrade inputs and the historical credential and receipt formats intact.

Schema 32 replaces each OIDC client ID (including the protected console) and each internal SAML SP ID. New registrations use the same generator. Each assignment encodes a fresh UUIDv7 using the MemberID alphabet with a 27-character suffix after `app_`. Assignments are independent of application names, owners and previous IDs.

1. Inventory every relying party and stage its configuration before downtime. Run the following with the current database and matching installation directory. Versions 26–28 also read the legacy client file. Retired and disabled registrations are included.

   ```sh
   memberid-operator database application-id-plan --directory ./installation \
     --output-file ./protected-backups/application-ids.json
   ```

2. Keep the resulting identifiers-only manifest with the change record. Look up the new ID by both `protocol` and `oldId`. Rehearse the upgrade and restoration on an isolated copy using the same file. For new registrations since rehearsal, supply `--previous-manifest OLD --output-file NEW` and review the additions. The planner preserves all previous assignments and refuses to overwrite output. Apply refuses unknown, duplicate or missing entries.
3. Stage `console.json` with its mapped `clientId` and each OIDC consumer (including GitLab) with the mapped client ID and audience settings. Keep the previous files and executable alongside the recovery set. Keep the issuer, credentials, registered URLs and keys. SAML management tools use the new internal IDs. The external SP entity ID, ACS, certificates and NameID values stay the same.

### Apply the upgrade

**From schema 53 (0.7.0), 54 (0.8.0), 55 (0.9.0), 56 (0.10.0), 57 (0.11.0), 58 (0.12.0), 59 (0.13.0), 60 (0.14.0), 61 (0.15.0), or 62 (0.16.0 and 0.17.0)**, stop all services and writers, disable automatic restarts and keep traffic closed. Prepare a new protected backup destination outside the installation. Preserve the source executable. No ID manifest is needed. For sources through 60, apply the renewal cutover requirements above.

```sh
memberid-operator database directory-preflight --directory ./installation > ./protected-backups/review.json
# Review the inventory before proceeding.
memberid-operator database upgrade --directory ./installation \
  --directory-preflight ./protected-backups/review.json \
  --backup-directory ./protected-backups/before-schema-63 --maintenance-confirmed
memberid-operator database backup-check --backup-directory ./protected-backups/before-schema-63
memberid-operator database check
```

Verify version 63. For a schema 62 source check that existing browser sign-ins are preserved. For earlier sources verify an empty browser inventory. For sources through 59 check the empty Service Account table. For sources through 58 also verify the empty operator reference table. Check retained grants and outstanding credentials against the [directory migration](#directory-grant-migration) report. Pending rights must be ineffective until an administrator acts. Only for sources through 57 confirm that `enrollmentRead` and `groupDirectoryRead` are initially false. For sources through schema 56 verify the client revisions. For sources through schema 55 check the disabled username defaults. For sources through schema 54 check [the migrated verifiers](#api-verifier-upgrade). For a schema 53 source also check [Member authority, preserved restrictions and provider switches](member-lifecycle.md#upgrading). The automatic migration requires no operator mapping. Check that application identities retain their independent administrator and provisioning assignments. For a source before schema 54 verify that `memberAccess` starts at `none`. Test sign-in and existing application access before reopening traffic. If recovery is required, [restore the source database and installation together](#recover-an-unusable-deployment) using the source executable. Skip the UUID cutover instructions below.

**For sources through schema 52, the following steps include the breaking change in schema 53.** Keep the same issuer. All clients must move together. Start with schema 52. Sources 26–51 first follow the historical steps to 52 with 0.6.0, including the application ID manifest for 26–31. The new upgrade tool also stops those sources at 52 for planning. Verify that checkpoint with 0.6.0 before continuing. Back it up separately. Startup with this executable requires 63.

1. Create and verify the [reassignment manifest](administration.md#uuid-reassignment-manifest). Retain the independently recorded SHA-256. Export only the mappings each consumer needs. Stage and verify paired settings. Review existing accounts by issuer and subject, all client IDs, organizations, scopes, API verifier generations, delegation actors, login URLs and stored resource references. Never match accounts by profile fields.
2. Follow [authentication retirement](#authentication-state-at-the-resource-id-cutover) before running the command. Record the conservative final issuance time including clock uncertainty and client leeway as an RFC3339 timestamp in QUIET_SINCE. Drain logout and wait for token and rate-limit windows. Back up downstream data and settings and stop traffic. [Recheck the manifest, every consumer export and any paired console settings](administration.md#coordinate-the-outage) after all writers stop. Resolve conflicts on the source before upgrading.
3. Use a private directory for reports. Supply the verified stage directory when console settings are present and omit it otherwise. The tool compares the paired settings against the backup and protected client. It never overwrites live files.

Before upgrading:

1. Schedule downtime and stop all authentication, console and management replicas, background workers, CLI writers and database clients. Disable automatic restart/rollout controllers. Stop configuration/key edits and rotations as well. Restrict access so another administrator cannot introduce direct SQL or file changes during the operation.
2. Keep traffic closed through upgrade and validation. Do not change the issuer, regenerate keys, or replace Member identities as part of this upgrade.
3. Prepare an existing, protected backup parent directory on suitable storage, with enough space for the database archive and the entire installation. On Windows, configure restrictive ACLs; Unix mode bits do not establish Windows ACLs. Keep recovery sets and any copied deployment secrets confidential.

```sh
memberid-operator database upgrade --directory ./installation \
  --backup-directory ./protected-backups/before-schema-53 \
  --manifest ./private/plan.json \
  --manifest-sha256 "$PLAN_SHA256" \
  --stage-directory ./private/staged \
  --quiet-since "$QUIET_SINCE" \
  --review-report ./private/renewals.json \
  --maintenance-confirmed
```

The locked upgrade checks the backup, digest, signed manifest, source inventory and expiry windows. Reassignment, evidence references, resealed credentials, authorization reviews, receipt inputs and authentication retirement commit together. A review report is created exclusively when renewed approval is required. Keep its source IDs private. Recheck the committed database version before acting on the report after any interruption. If a report is needed and cannot be written, the transaction aborts.

Keep ingress closed. Install the verified staged settings alongside the unchanged keys and credentials, apply scoped downstream mappings, invalidate local sessions and refresh client configuration. Use each mapped UUIDv4 directly, including the actor client ID. Keep the original SAML entity IDs and NameIDs. Verify fresh Admin Portal or CLI login, a real GitLab callback to the same account, code exchange, refresh, SAML continuity, API permissions and rejection of old IDs and tokens. Reopen only after every consumer is ready. On failure restore the original installation and downstream backups together. Never serve mixed versions.

`--pg-dump /path/to/pg_dump` selects an installed PostgreSQL 18 client if it is not on PATH. The upgrader supplies libpq connection settings and credentials through temporary service and password files. Keep the operator's temporary directory protected, especially on Windows where Unix permission modes do not establish ACLs. The files are removed when the command returns. The confirmation flag attests to the maintenance procedure; it does not stop services for the operator. Active or idle database clients cause a refusal. The installation files and source database remain in place.

The backup destination must be new and outside the installation. Existing destinations are never overwritten or removed. A successful recovery set contains:

- `database.dump`: a complete custom-format `pg_dump` archive, without ownership/ACL commands. Global database roles, tablespaces, external service settings and secrets outside the installation are not included; provision those separately on recovery.
- `installation/`: the complete protected directory, including the issuer/client configuration, SAML signing material, OIDC keys, protocol/provider secrets and management credentials. Symlinks and special files are rejected. Copied files are made owner-only on Unix and their contents flushed.
- `manifest.json`: the source schema (26 through 58), a random recovery-set ID, creation time and SHA-256 checksums for every file. Written last after verifying the copy and that source files did not change during backup. This detects damage/mixed sets, not a malicious operator able to rewrite both files and manifest.

The command creates the archive while holding PostgreSQL SHARE locks over the public tables, excluding writes while allowing `pg_dump` to read. It then takes an exclusive version-table lock, rechecks stopped clients and applies the migration and ledger atomically. A shared maintenance lock on current MemberID database connections prevents a new current-version process from starting during upgrade. The final version-table lock also prevents a late schema 26 process from reading the old version and starting after commit. These checks complement the required maintenance window; they do not coordinate arbitrary external SQL tools, filesystem writers or deployment controllers. See [PostgreSQL locking](https://www.postgresql.org/docs/18/explicit-locking.html) and [pg_dump](https://www.postgresql.org/docs/18/app-pgdump.html).

### Recover a missing or invalid console issuer CA

When `console.json` specifies `issuerCaFile`, `database upgrade` checks the file in the installation before creating the recovery directory. It checks the backup copy again before migrating the database. `database backup-check` performs the same check on the archived installation even if every checksum matches. These settings apply only to historical installations. The current BFF has [separate trust settings](portal-bff.md#installation).

1. Keep traffic and configuration writers stopped. Check the filename in `console.json` and the service account's read access to that file in the installation directory.
2. If the file is missing or damaged, restore the public PEM bundle from a known-good backup of the same installation or request it from the CA administrator. Confirm the certificate fingerprints through a trusted channel. Keep the original recovery set intact. Never remove `issuerCaFile` to bypass a failed check or substitute an unverified certificate.
3. On schema 52, repeat [`verify-config`](administration.md#stage-the-installation-pair) with the reviewed manifest and staged settings. Retry the upgrade with an unused backup path. If an archived set fails verification, use a separate verified recovery set or create a fresh one from the corrected source before upgrading.

The offline check requires at least one readable PEM certificate, as required by the original console. It cannot confirm that the bundle is the intended one or that the live issuer's certificate chain and hostname validate. Check sign-in on the restored version before reopening traffic.

## Failure, interruption and retries

- Record the database outcome and the service verification result separately. If migration commits and the service fails its smoke check, retain the committed schema and record the failed rollout. Inspect the database before retrying or recovering.
- Preflight or backup failure commits no database changes. An incomplete recovery directory may remain for inspection; it is not a completed backup without a valid manifest. Choose a new destination on a new attempt. Never delete the source to make initialization or upgrade pass.
- Concurrent upgrades fail promptly on the database advisory lock. No process is terminated automatically. Locks are released with the connection/transaction; there is no stale filesystem lock to remove.
- A SQL error or interruption before commit rolls back the DDL, ledger and version together. Keep the source offline, inspect it and correct the cause before retrying.
- A connection failure around commit is an uncertain response, not proof of rollback. Run `upgrade-plan` and `database check` after the first connection has ended. Schema 63 means the complete transaction committed. For sources before 52, verify the separate schema 52 checkpoint first. Inspect `database_upgrades` and verify the recorded recovery set. Repeating `upgrade` at schema 63 returns a no-op without touching its backup destination. An unchanged source version (26 through 62) means retry the supported upgrade with a new recovery destination. Never attempt a reverse SQL script.
- Filesystem or storage failure can invalidate a backup independently of the database transaction. Verify and protect the complete recovery set; the workflow is not a distributed transaction between PostgreSQL and backup storage, a continuous backup service or protection against losing both copies on one disk.

```sh
memberid-operator database backup-check --backup-directory ./protected-backups/before-schema-53
memberid-operator database check
```

`backup-check` needs no database connection. It checks the manifest, exact file inventory/checksums, loadable configuration/key pairs and any configured [console issuer CA](#recover-a-missing-or-invalid-console-issuer-ca), returning only the schema and recovery receipt. Keep that receipt with the deployment record. After upgrade, start the new executable with the unchanged installation and database, verify OIDC and SAML login, and then reopen traffic.

Backup checks and offline cleanup accept the source versions declared in `internal/recovery/schemas.txt`. Recovery support changes when a source version is admitted to that list. Unknown source versions are rejected before cleanup. Restore with the executable, configuration and keys matching the backup.

## Recover an unusable deployment

Recovery returns to the backup point. It does not preserve writes made after the backup and is not a reverse migration. Keep the upgraded database and failed deployment intact for investigation. Use new empty database and protected directory destinations; never restore over the source.

1. Keep traffic and all processes stopped. Verify the complete set with the new executable's `database backup-check`. Restore the external deployment configuration and retain the original issuer/keys.
2. Have the database administrator create a new empty destination with appropriate ownership and access. Restore using PostgreSQL 18 `pg_restore` with `--exit-on-error --single-transaction --no-owner --no-acl`. Set the destination host, port and user through `PGHOST`, `PGPORT` and `PGUSER`, and supply credentials through a protected `PGPASSFILE` or service configuration. Explicitly select the new database by name; do not put a password-bearing connection URI in command arguments. The following example uses `memberid_recovered`:

   ```sh
   pg_restore --dbname=memberid_recovered \
     --exit-on-error --single-transaction --no-owner --no-acl \
     ./protected-backups/before-schema-53/database.dump
   ```

3. Copy the backed-up `installation/` into a new protected directory, preserving contents and enforcing access controls. Select the matching source-schema executable and configure its connection to the **new restored database**. Verify `config check`, `database check`, and key/certificate validity before starting services. The backup does not renew expired certificates or change SP trust.
4. Before exposing the recovered installation, invalidate restored sessions, grants and pending authentication/linking proofs using the supplied [recovery session script](recovery-sessions.sql), against the restored database only:

   ```sh
   psql --dbname=memberid_recovered --no-psqlrc \
     --set ON_ERROR_STOP=1 --file ./docs/recovery-sessions.sql
   ```

   This preserves identities, bindings, administrator assignments, registrations and NameID values. It deletes recovered browser/console sessions and phone challenges, and marks authentication requests consumed while retaining their replay reservations until normal expiry. Session deletion cascades to grants, access/refresh token records and account-link requests. Require fresh login. Reconcile administrator assignments, factor status, application publication, consumer withdrawals, disclosure policies and other revocations that occurred after the backup before reopening traffic. Record any slugs published after the backup with their original organization IDs. Restore those reservations before accepting new assignments. Sources before schema 30 cannot store slugs. Sources before schema 36 cannot store `callback`, `dingtalk` or `feishu`. Retain the original name-to-ID mappings until those names can be restored on a compatible schema. Offline JWT validation and existing SP application sessions remain subject to downstream expiry/revocation policy; clearing MemberID state alone cannot invalidate them.

   For schema 61 and later the script withdraws remembered personal approvals and clears consumer waivers. A restored copy cannot prove continuity through a later withdrawal. Obtain new decisions before relying on them. For schema 60 and later the script also revokes unexpired service and service-delegated tokens and cancels pending installation requests. A snapshot can predate a withdrawal or a successful activation. Keep issuance history and assertion replay reservations. Reconcile accounts, keys, bindings, approvals, delegations and activation receipts against changes since backup. Allow outstanding client assertions to expire before reopening traffic if the backup may lack replay records (up to 120 seconds after stopping the original issuer with synchronized clocks). Have clients obtain fresh access tokens and administrators prepare new invitations as needed. Check [service recovery](service-identity-acceptance.md) online. Offline consumers can still accept already signed tokens until expiry.

   From schema 61 the script also retires pending DNS challenges. Ask
   administrators to request fresh values. Reconcile retained verified
   domains and URI bindings against releases and ownership changes since
   backup before allowing new registrations.
5. Start the old executable in isolation, verify metadata and complete a fresh OIDC/SAML login with the same subject/NameID. Verify that recovered Refresh Tokens are rejected. Reopen traffic only after validation and authorization-state reconciliation. Leave post-backup data in the preserved upgraded database for explicit investigation/reconciliation.

## Session and grant contract

Schema 32 consumes pending application requests and revokes existing OIDC grants, including console grants. Fresh authorization uses the new ID. Revocation takes effect at online validation; offline token verifiers and independent application sessions retain their own expiry and session policies. Existing Members, issuer keys, SP entity IDs, NameID mappings, request replay reservations and immutable audit evidence survive. Use the manifest to correlate historical IDs. A restored source-schema backup contains point-in-time state and can resurrect subsequently revoked or consumed credentials. Recovery therefore requires the explicit invalidation and reconciliation step above before traffic resumes.

### Authentication state at the resource ID cutover

The [one-time cutover](identity-model.md#planned-resource-id-cutover) includes an upgrade-only retirement step. Only the explicit 52 to 53 upgrade invokes it. Startup and [manifest commands](administration.md#uuid-reassignment-manifest) leave sessions and resources alone.

1. Close ingress to every issuer, management listener and portal replica. Stop authorizations, token issuance and renewal, provider callbacks, password attempts and SMS sends. Drain in-flight work. Keep the original registrations, keys and logout worker available until [back-channel logout](oidc.md#back-channel-logout) has drained. Pending and leased deliveries block retirement. Reconcile failed or expired deliveries directly with relying parties.
2. Stop all workers and database clients. Record the latest possible issuance time across replicas, including the last logout attempt. Add an allowance for clock differences and verifier leeway. Wait at least ten minutes after this adjusted time for schema 52 access tokens, browser-held login entries and shorter-lived signed artifacts to expire. Account for longer downstream acceptance windows separately. Missing token rows cannot prove expiry.
3. Let password attempt windows expire (normally five minutes). Allow a full rolling hour after the last admitted SMS send, including failed delivery and consumed codes. The hashes cannot reliably be moved to new identifiers. Synchronize clocks before maintenance. Never clear live counters to shorten downtime.
4. With the recovery set secured and the source locked, the upgrade checks the separately recorded manifest digest and verifies the manifest again in the same transaction. Retirement refuses outstanding deliveries, unexpired recorded access tokens or active throttle windows before writing. Resolve a refusal on the original installation and repeat preflight. If issuance resumes, establish a new stop time.

Retirement removes browser and console sessions, login attempts, interactions, codes, grants and token records, pending account links, phone challenges, expired counters and one-use system DingTalk admissions. Reapprove any needed pending admissions after the switch. Consumed SAML request markers keep their original request IDs and expiry to prevent replay. Credentials, administrator assignments, bindings, NameIDs, reservations, audit evidence and business receipts survive.

**Require fresh sign-in on every client.** An empty logout queue cannot establish that all application sessions ended. Clearing issuer state cannot revoke offline JWTs. Downstream operators must invalidate local sessions and cached authorization and remap existing accounts using the reviewed issuer and subject pairs before reopening.

Commit retirement and ID reassignment together. A later failure rolls both back. After commit, a retry must skip the completed upgrade so it cannot end new sessions. For [recovery](#recover-an-unusable-deployment), restore the original database, configuration, keys and matching downstream links together. Apply the restored-session cleanup and reconcile pending system admissions and downstream state before admitting traffic.

## Validation

See the [UUID cutover rehearsal](uuid-cutover-rehearsal.md) for the 0.6.0 release image, GitLab account checks, frozen source matrix and recovery criteria.

The populated schema 43 upgrade test issues token records with current and stale registration and assignment revisions. After the upgrade, the valid token still authorizes its application identity and both stale tokens are rejected. On 2026-12-03 the Windows amd64 schema 44 package also restored its own PostgreSQL 18.6 backup in an isolated HTTPS environment. The restored service rejected the old Refresh Token, required the old browser session to authenticate again and retained the original accounts on fresh OIDC and SAML sign-in.

On 2026-12-03 a Windows amd64 comparison reused a single populated schema 42 recovery set from a 42-to-43 upgrade on PostgreSQL 18.6. With the previous verifier, a migration target of 43 accepted the set and a target of 41 rejected it. With the independent recovery list, both targets accepted the same directory and returned the same backup ID and manifest hash. The archive was restored to a separate database, cleaned with the operator script and checked with the matching schema 42 executable. The seeded Member retained its ID.

On 2026-12-03 the Windows amd64 schema 43 package restored its own PostgreSQL 18.6 backup and installation into separate destinations. Over HTTPS the same refresh token succeeded on the source after the backup and returned `invalid_grant` on the cleaned restore. The pre-backup browser had to authenticate again. Fresh OIDC and SAML sign-ins identified the original accounts.

The required PR checks repeat this current-schema rehearsal for schema, migration and recovery changes. The test uses the recovery SQL shipped in the candidate package. Its result names the schema that was restored. A failed test or a missing completion result fails the check.

When adding a source version, extend the recovery list and run `python3 scripts/update_recovery_sql.py` from the repository root to refresh the version guard in the standalone SQL file. Review any schema-specific cleanup and require the candidate's populated restore, credential rejection and fresh sign-in rehearsal before merging. The recovery tests check the SQL guard against the list.

On 2026-12-02 a Windows amd64 rehearsal upgraded a populated schema 42 installation to 43 with PostgreSQL 18.6. The current executable verified the backup receipt and the upgraded database retained the seeded Member. After restoring to a separate database and installation and running the recovery SQL, the schema 42 executable verified the restored configuration and database. The Member ID, issuer and signing key ID matched the source.

On 2026-12-02 a Windows amd64 HTTPS rehearsal upgraded a populated schema 41 database to 42 using PostgreSQL 18.6 and the ordinary MemberID executable. The pre-upgrade app grant refreshed after upgrade. A fresh account login listed and revoked it, and its next refresh failed. The archived database and installation were restored to separate destinations, the recovery SQL invalidated the original refresh token, and the matching schema 41 executable signed in the same Member with the restored keys and configuration.

The PostgreSQL recovery test creates a populated source at each version from the frozen baseline through the executable's current schema. It dumps each source, restores it into a new database and runs the operator's recovery SQL there. Required PR checks select this test for migration, schema and recovery-script changes. The packaged rehearsals below additionally verify fresh sign-in with specific matching baseline executables.

PostgreSQL integration tests additionally preserve populated schema 27 Feishu identities and seed unknown membership observations. They cover backup refusal, active legacy clients, competing upgrades, blocked current-version startup, cancellation, SQL failure after DDL starts, rollback, retry, unsupported versions, and catalog equivalence between a migrated and freshly initialized schema 63. See the [versioned upgrade and recovery rehearsal](service-identity-acceptance.md#repeat-the-versioned-recovery-rehearsal). Recovery-set tests reject changed, missing and extra files.

For current artifacts follow [the cutover checks](management-cutover-acceptance.md#after-the-switch).
Use `node dev/test_recovery.mjs dist/package` for paired core and BFF backup
and recovery. Use `TestWorkstationDirectoryMigration` for the populated
58 to 59 upgrade, grant decisions without the portal and audit checks.

The two opt-in cases in `internal/interop/installation/cutover.test.mjs`
are historical only. Both require old launchers and routes. Never supply
a current package or workstation CLI. The original cases were:

* `MEMBERID_SCHEMA37_PACKAGE` and `MEMBERID_UPGRADE_PACKAGE` select schema
  37 and **38** distributions (`1c4b5a0` and `86e0d6a`) for root, protected
  console, relying-party relinking and source recovery.
* `MEMBERID_PRE_CUTOVER_EXECUTABLE` selects the pre-retirement schema 43
  executable (`7bf73c7`) that still creates `management-secret`.
  `MEMBERID_CUTOVER_EXECUTABLE` selects the historical schema 52 launcher
  with the UUID conversion (`0.6.0`) for named access and receipt reconciliation.
  A schema 51 source no longer issues that installation credential.

The [packaged SAML fixture](saml-interop.md) accepts `MEMBERID_UPGRADE_BASELINE_PACKAGE` pointing to an ordinary schema 26 or 27 distribution, with `MEMBERID_SAML_PACKAGE` pointing to the current distribution. It creates Members, password bindings, administrator assignments, managed email, persistent and legacy NameIDs, an OIDC client, sessions and a Refresh Token using the old executable. It checks retained data across upgrade, rejects old-client credentials, obtains the reviewed replacement subject on a fresh grant, and confirms that an unmapped SAML login fails until a rule is added, then succeeds with the original NameID. It then restores the generated recovery set into new destinations, invalidates restored sessions, rejects the old Refresh Token, and completes fresh SAML login with the matching old executable. The original upgraded database is retained until owned fixture cleanup. CI builds the pinned baseline and runs this rehearsal on Linux; the same fixture supports Windows native packages. This is automated HTTPS acceptance, not actual-browser inspection or real external-provider verification.

On 2026-11-27, the Windows amd64 schema 32 package passed the schema 26 upgrade and recovery rehearsal with PostgreSQL 18.6 and Node-SAML 5.2.0 over HTTPS. The old client ID, pending code and Refresh Token failed after cutover. Fresh OIDC login and renewal retained the Member subject. The SAML account retained its NameID through upgrade and recovery with the schema 26 executable. All 18 test results passed, including the parent.

On the same date, a separate fresh Linux amd64 installation verified the generated client ID with unmodified GitLab CE 19.5.5. GitLab sent a PKCE S256 request, completed its OIDC callback, and established a session for the previously linked GitLab account. Its authenticated user endpoint returned 401 before sign-in and 200 for that account afterward.

Before schema 28, on 2026-11-16, the Windows amd64 `0.0.0-upgrade106-acceptance` package passed all 17 scenarios (18 passing results including the parent) on HTTPS port 19001 with Go 1.27.4, Node 26.13.1, PostgreSQL 18.6 and Node-SAML 5.2.0. Its executable SHA-256 was `5a080532f8ab0187b3e3119ad457a7a33347faba1e2019be84eca226b6cc387b`. The baseline was the ordinary `0.0.0-nameid103` schema 26 package with executable SHA-256 `4598f5b6325a2c639fc85b79be2f16b205f721c846e563dfe41eb2fc077fa289`. The fixture removed its owned temporary environment and data after the run; it did not upgrade a persistent preview or user installation.

A populated schema 32 installation upgraded to 33 on Windows amd64 with PostgreSQL 18.6. Registration and grant snapshots matched before and after upgrade. A pre-upgrade Refresh Token retained its Member subject and authentication time, and an unrestricted client admitted a newly created organization. The matching schema 32 executable completed fresh login against the restored database and installation.

A populated schema 33 installation upgraded to 34 on Windows amd64 and PostgreSQL 18.6. Its original registration and Refresh Token retained the Member subject and authentication time with disclosure off. A new opted-in client received the signed organization ID. After restoring the paired schema 33 database and configuration and running the recovery session script, the original executable rejected the recovered Refresh Token and completed a fresh login for the same Member.

A populated schema 34 installation upgraded to 35 on Windows amd64 with PostgreSQL 18.6. The original SP registration, signing certificates and NameID remained unchanged, and the consumer enrollment table was empty. The same independent SP verified a fresh login after recovery to a separate database using the matching schema 34 executable and installation.

### Application authentication policy in schema 52

The frozen `51 → 52` step adds nullable policy columns to OIDC and SAML registrations and enrollments. Existing rows retain unrestricted methods. Confirm the method lists on an owned and an enrolled application after upgrade. Recovery restores the matching database and installation as described above.
