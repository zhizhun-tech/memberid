# Switching an existing installation

This is a breaking change. Plan a maintenance window for the whole installation.
Switch the services, clients and proxy rules together. Mixed-version traffic
could let old configuration or credentials reach the wrong service. There are
no compatibility routes, redirects or launcher aliases. Upgrading software is
separate from publishing a release or changing a deployment.

## Before the outage

1. Inventory scripts, service units, client registrations, proxy rules,
   directory readers, scheduled jobs and login callbacks. Preserve the exact
   old binaries or pinned images, role settings, configuration, client secrets,
   TLS material, signing keys and provider encryption keys. Record the issuer,
   application and organization IDs, existing grant limits and database versions.
   Do not change the issuer, reassign IDs or rotate unrelated credentials.
2. Build or obtain one [verified distribution](distribution.md). Compare
   `SHA256SUMS` and the trusted `release.json`, including each payload version,
   digest, target and both schema numbers. Rehearse on isolated copies, including
   restoring the source version into another database. Keep backup and recovery
   evidence outside the installation and available if the new services fail.
3. Review [client registrations](operations.md#register-clients-by-stable-reference),
   prepare the [two core runtime roles](service-boundaries.md#prepare-the-database)
   and distinct HTTPS origins. Reserve a separate runtime login, database and
   protected directory for the optional [BFF](portal-storage.md). Restrict the
   management ingress as required. Public and restricted ingress use exactly
   the same application grants and live authorization checks.
4. With the new Operator and the protected owner connection, run the
   [directory preflight](database-upgrades.md#directory-preflight). Keep its
   JSON private. Resolve a collision with the reserved SCIM resource or
   historical audience evidence before upgrading. Identify who can review
   each pending decision and verify that an administrator can reach Identity
   and management without the portal. For sources before schema 58, also
   complete the [source-specific steps](database-upgrades.md), including
   consumer ID handoff where required.

## Programs and routes

Use the programs in `components/NAME/`. There is no package-root executable.
The complete image starts Identity. Choose another program explicitly by
`/opt/memberid/NAME/NAME` or build its [individual target](distribution.md).

| Previous invocation | Replacement |
| --- | --- |
| `memberid serve` | `memberid-identity --directory IDENTITY_DIR` |
| `memberid serve-management` | `memberid-management --directory MANAGEMENT_DIR` |
| `memberid serve-console` | Serve `memberid-admin-portal` as static files and run `memberid-admin-portal-bff --directory PORTAL_DIR` at the same origin. Omit both in a CLI-only deployment. |
| `memberid remote …` | [Sign in again with `memberid login`](management-cli.md). Use a new local profile, no `remote` prefix or old session file. |
| `memberid database …`, `memberid client …` and other installation commands | `memberid-operator` with the appropriate [local subcommand](operations.md). Keep owner access offline. |

* **Management.** Replace the old `/api` and `/v1` representations according
  to the [operation map](management-operation-map.md) and
  [current OpenAPI](../internal/contracts/management.json). Do not apply a
  blind prefix rewrite. Confirm method, parameters, body and status codes.
  For example, `POST /api/v1/organizations` returns 201, member details use
  `?view=detail`, and failures carry `code` and `requestId` in Problem Details.
  Preserve idempotency keys and receipt URLs relative to the new origin.
  The protected `GET /healthz` still requires a management bearer.
* **Directory.** Replace Member, group and enrolled-organization reads with
  [SCIM Users, Groups and EnrolledOrganizations](scim.md#migrating-directory-readers).
  Obtain a fresh client credentials token at the issuer for `ISSUER/scim/v2`,
  the explicit `memberid_organization` and the necessary `memberid.members.lookup`,
  `memberid.members.read`, `memberid.groups.read` or `memberid.enrollments.read`
  scopes. Preserve percent-encoded schema identifiers as one segment, including
  `%2F` and `%23`. A management bearer cannot call SCIM. Keep
  `POST /api/v1/organizations/{organizationId}/member-eligibility` on management
  with its own bearer. Lookup alone does not grant eligibility checks.
* **Browser.** Replace cookie calls to `/api` with the [BFF contract](portal-bff.md).
  Route `/auth/*` and `/bff/v1/*` to the BFF before static fallback. Deny
  legacy API prefixes at that origin. Deploy the portal assets with their
  notices. Do not copy core credentials into the BFF or expose its secrets
  to JavaScript. Keep the three [Swagger surfaces](api-contracts.md) on their
  own listeners and apply each listener's documentation policy.

## Switch and verify

1. Stop sign-in and management traffic, all writers, workers and scheduled
   imports. Record the last committed work. Back up the core database,
   configuration and keys together. If a BFF is already deployed, stop its
   replicas and capture its [own backup and key set](portal-storage.md)
   within the same maintenance window. Keep clean copies of original files.
2. With the owner connection, repeat the preflight against the stopped
   installation. Compare it with the earlier inventory and obtain review for
   changes. For a populated schema 58 installation use a new backup directory
   and the final approved report.

   ```sh
   memberid-operator database directory-preflight --directory DIR > REVIEWED_FILE
   memberid-operator database upgrade --directory DIR --backup-directory NEW_BACKUP_DIR \
     --maintenance-confirmed --directory-preflight REVIEWED_FILE
   memberid-operator database backup-check --backup-directory NEW_BACKUP_DIR
   memberid-operator database check
   ```

   The 58 → 59 transaction rechecks the approved inventory, rejects drift
   and reserved audience conflicts, and records the decisions atomically.
   Compare the counts with the report. Pending or invalid grants remain
   inactive for the affected permission. They do not halt an otherwise valid
   upgrade. A fresh installation uses [database init](operations.md#initialize-an-empty-database)
   once. Never initialize over existing data.
3. Apply the packaged `memberid-operator/runtime-grants.sql` under `components/`
   as the owner. Prepare the separate [service directories](service-boundaries.md).
   Identity keeps the signing key. Management gets `management.json`, issuer
   public verification keys, its own allowed origins and the provider key.
   Give each runtime its own `MEMBERID_DATABASE_URL`. Register the native CLI
   and, if used, confidential web client with the correct callback and
   `ISSUER/management` resource. Use [inspect-console and reviewed adoption](operations.md#review-an-existing-console-client)
   only for an eligible registration. Otherwise register a new web client and
   distribute its one-time secret securely. Registration grants no roles.
4. Start Identity and management behind restricted ingress first. Test
   discovery, issuer and management Host routing, authenticated health and an
   anonymous 401. Use Authorization Code with S256 PKCE and
   `openid memberid.management` for `ISSUER/management`. Check `memberid me`
   with the selected profile, cross-organization denial and a recorded write.
   Review the [directory migration](management-cli.md#directory-grant-review)
   with `directory list`, `inspect` and `resolve`. Use the reviewed revision.
   Revoke, explicitly enroll with sign-in blocked or grant to an existing
   enrollment as offered. Never infer interactive login permission from a
   backend grant. Verify a retained read, a denial and independent permissions.
5. For a new portal, initialize the independent BFF database at schema 1.
   For an existing BFF, follow its own version and backup checks. Configure
   `portal.json`, `client-secret` and trust roots as described in the
   [BFF installation guide](portal-bff.md#installation). Start the BFF and
   publish the matching static files. Require fresh authorization. Existing
   console cookies, confirmation state and profile-only grants cannot become
   BFF sessions. Do not invalidate unrelated issuer sessions or relying-party
   grants merely because the software changed.
6. Check [portal logout registration and delivery](portal-bff.md#back-channel-logout)
   from the issuer's network, including any private gateway rule.
   Verify session creation, CSRF, sensitive confirmation, logout, independent
   workstation use, audit attribution, directory paging and current access
   before restoring traffic. Review any interrupted mutations by receipt or
   read-back. Preserve old registration evidence and disable obsolete access
   only after confirming its consumers have moved.

## Recovery

If migration or validation fails, keep traffic stopped. Preserve the failed
state, reports and any post-backup writes for reconciliation. Never point
old programs at an upgraded database or attempt reverse migrations. Restore
the [backed-up core version](database-upgrades.md#recover-an-unusable-deployment)
to a separate database with its matching configuration and keys. Apply the
documented session retirement procedure, restore role grants and check it
with the retained executable. Recover the [matching BFF set](portal-storage.md)
separately if one existed. A restored BFF requires sign-in again because the
backup cannot establish which sessions were consumed or revoked later.
Restore matching routes, registrations and client versions together. Recheck
sign-in, management access, consumer identities and denials before reopening
traffic. Reconcile later writes deliberately. A later upgrade is a separate
maintenance operation.
