# Admin Portal BFF database

`memberid-operator bff` manages optional Admin Portal backend storage offline.
No BFF listener, HTTP login or portal assets are required for these commands.

## Prepare two dedicated logins

Use PostgreSQL 18. The BFF owner is a protected migration login. Only the
restricted runtime login and the BFF directory go to the BFF process.
Keep the core database URL, installation, signing keys and other service
credentials out of its environment, file system and backup set.

PostgreSQL grants [CONNECT and TEMPORARY to PUBLIC](https://www.postgresql.org/docs/18/ddl-priv.html)
by default. Review the current core users first and preserve explicit access
for every legitimate connection, including maintenance tools. On one cluster
a DBA can provision the following example, substituting the actual names.
Set credentials through protected prompts or use certificates.

```sql
CREATE ROLE portal_owner LOGIN;
CREATE ROLE portal_runtime LOGIN;
CREATE DATABASE memberid_portal OWNER portal_owner;
REVOKE ALL ON DATABASE memberid_portal FROM PUBLIC;
GRANT CONNECT ON DATABASE memberid_portal TO portal_runtime;

BEGIN;
GRANT CONNECT ON DATABASE memberid TO memberid_identity, memberid_management;
REVOKE CONNECT ON DATABASE memberid FROM PUBLIC;
COMMIT;
```

Keep both BFF logins unprivileged with no role memberships. Restrict host
authentication rules and TLS to the intended service and operator. Check
for existing sessions before rollout. Revoking CONNECT does not terminate
open connections. Superusers remain trusted database administrators.
The BFF checks the database ACL, both BFF logins, effective core CONNECT
privileges and runtime grants before opening the store. Only the BFF
owner and runtime logins may appear in its database ACL. The runtime
login can read schema history, manage login, session, logout receipt and revocation rows,
and update only operational session columns. It cannot change the schema
or original authentication time.

## Initialize and check

Set `MEMBERID_BFF_DATABASE_URL` in the protected environment of each
command. Use the owner for `init`, `backup`, `upgrade` and `recover`. Use
the runtime login for `check`. The offline `backup-check` needs no connection.
The examples use a same-cluster core database named `memberid`. On a
separate cluster replace `--core-database memberid` with `--separate-cluster`
and enforce both directions of isolation in network and authentication
policy. The BFF cannot inspect another cluster.

```sh
memberid-operator bff init --directory /etc/memberid-portal \
  --runtime-role portal_runtime --core-database memberid
# Switch to the runtime profile.
memberid-operator bff check --directory /etc/memberid-portal
```

Use a new empty database and a new directory under a protected parent.
Initialization writes `portal-store.json` once with a random 256-bit key,
the runtime login and cluster choice. Protect it with mode 0600 or an
equivalent Windows ACL and use read-only mounts for replicas. Share the
same protected BFF settings across replicas. Use separate operating system
credentials for offline maintenance. Preserve the directory if a commit
result is uncertain. Check the original database and key before retrying.
Never generate a replacement key to repair a failed check.

The [storage implementation](../internal/portalstore/sessions.go) hashes
opaque lookup secrets. AES-GCM protects OAuth credentials, CSRF values,
browser transaction bindings and revocation work with record-specific
associated data. Keep plaintext browser secrets, token responses, PKCE
verifiers and keys out of logs. [Login transactions](../internal/portalstore/sessions.go#L91-L103)
expire after [30 minutes by default](login-timeouts.md).
Only explicit foreground activity can extend idle time, up to four hours
and capped by the grant and 24 hours from original authentication. The BFF
must separately verify live authority and all [browser protections](management-architecture-design.md#browser-session-and-operations).

BFF schema 2 adds a browser hash and active flag to the existing session
rows. Schema 1 rows retain their original cookie lookup, encrypted data,
authentication time, refresh state and deadlines. No login transaction
changes during the upgrade. The browser holds one opaque cookie regardless
of account count. A partial unique index allows at most one active account
per browser. Adding or selecting an account rotates the browser lookup
and form binding under a transaction lock on the saved sessions. A racing
switch using the old cookie cannot redirect a pending operation to another
account. Grant credentials stay sealed to the original immutable row key.
Neither switching nor listing extends the deadlines of inactive grants.

One session owns each grant's rotation. Commit the claim before sending
the refresh request. An in-flight marker survives a process restart.
After 16 seconds a subsequent bound request can replace an interrupted
claim for the same generation. Only the matching claim can save credentials,
release the claim or retire the session on denial. A late response cannot
overwrite a newer result. On uncertain delivery, keep the latest saved
credentials and suppress repeated early attempts until access token expiry.
A new request can then use the saved refresh token under its original
expiry and eligibility checks. Deploy the issuer's reusable refresh token
contract before enabling this behavior. Maintain durable PostgreSQL commits.
A standby missing acknowledged writes requires the same continuity
precautions as backup recovery.

Local logout, replacement, verified back-channel logout and expiry queue
an encrypted revocation credential atomically with session removal. Keep
it until acknowledgement or 90 days after queueing. It cannot renew access.
A failed queue insert rolls back removal. Expired sessions still deny access.
Drain outstanding work and call cleanup regularly. Each cleanup pass
removes at most 100 expired rows per table.

## Back up and upgrade

The baseline is BFF schema 1. Follow the [schema freeze policy](database-upgrades.md#schema-version-policy)
independently for each database. The BFF records an ordered SHA-256 history
of its definition and each SQL step. A frozen step is immutable. A new
database change opens one pending step until a numbered non-Alpha release
freezes it. Service-only releases keep the schema. Initialization applies
the ordered steps in one transaction. Normal startup only checks them.

Stop all replicas, writers and automatic restarts. For an aligned upgrade
also stop core writes and capture the [core recovery set](database-upgrades.md).
Record the exact binaries, versions, configuration, both backup receipts
and manifest digests in protected storage. Keep the two backup directories
separate. Use PostgreSQL 18 `pg_dump` and `pg_restore` from PATH.

```sh
# Back up with the current executable as the BFF owner.
memberid-operator bff backup --directory /etc/memberid-portal \
  --backup-directory /protected/portal-before --maintenance-confirmed
memberid-operator bff backup-check --backup-directory /protected/portal-before

# Upgrade with the target executable. Use a new destination.
memberid-operator bff upgrade --directory /etc/memberid-portal \
  --source-version "$INSTALLED_VERSION" \
  --backup-directory /protected/portal-upgrade --maintenance-confirmed
```

A current-version upgrade returns `upgraded: false` without a dump.
An actual forward step requires the installed version, locks out writes,
captures a verified snapshot and commits migrations and their backup
receipt together. There is no reverse step. Core and BFF upgrades commit
separately. Keep traffic closed on partial failure and verify both runtime
profiles before enabling traffic. Ordinary upgrades and restarts retain
valid sessions, pending transactions and durable refresh claims.

## Recover to new destinations

Use the **backed-up executable** and a trusted backup. Compare the receipt
with its independently stored digest. Checksums detect damage and mismatched
sets. They cannot establish trust in an unknown archive. Provision a new
empty database with the same role boundaries and configure its owner URL.
The core database name in the BFF settings must identify the corresponding
core installation. Keep the source installation intact.

```sh
memberid-operator bff backup-check --backup-directory /protected/portal-before
memberid-operator bff recover --backup-directory /protected/portal-before \
  --directory /etc/memberid-portal-restored --maintenance-confirmed
# Switch to the restored runtime profile.
memberid-operator bff check --directory /etc/memberid-portal-restored
```

Recovery copies the protected directory, restores the schema with
`pg_restore` and verifies history and key binding before applying runtime
grants. A failed operation can leave partial files or an offline database.
Keep both for diagnosis and retry only with new destinations.

A snapshot cannot prove whether a refresh completed, a transaction was
consumed or an administrator signed out **after** it was taken. Restoring
those rows could restore obsolete credentials or revive revoked access.
The dump therefore [omits login and session data](https://www.postgresql.org/docs/18/app-pgdump.html)
while retaining schema history, bounded logout receipts and encrypted revocation work. Recovery
refuses a restored database containing any such login or session. Users
of this restored BFF must sign in again, using valid issuer SSO where
available. This does not revoke unrelated issuer or application grants.
Reconcile outstanding revocations, including actions after the snapshot,
against the matched issuer before reopening traffic. Perform any later
upgrade as a separate forward operation.
