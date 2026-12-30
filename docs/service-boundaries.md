# Independent Identity and management services

Build both executables from the same revision. Neither requires the Admin Portal assets.

```sh
go build -o .local/ ./cmd/memberid-identity ./cmd/memberid-management
```

| Process | Default upstream | Responsibilities |
| --- | --- | --- |
| `memberid-identity` | `127.0.0.1:8080` | Sign-in, account self-service, OIDC, OAuth, SAML, provider callbacks and synchronization, logout and protocol cleanup |
| `memberid-management` | `127.0.0.1:8081` | [Bearer management API](management-api.md) under `/api/v1`, authorization, administration of provider connections and audit |

See [switching an installation](management-cutover.md) before upgrading. Use [component packaging](distribution.md) for builds
with local documentation assets and a common version.

## Prepare the database

Initialize or [upgrade](database-upgrades.md) the core database with the installation
owner. Use a dedicated database and keep ownership and DDL privileges with
the operator. Use two fresh PostgreSQL logins with separate protected credentials,
no memberships and no inherited grants beyond the required database access.
For example, provision these roles as a database administrator, then set
their passwords through protected prompts or use certificate authentication.

```sql
CREATE ROLE memberid_identity LOGIN;
CREATE ROLE memberid_management LOGIN;
GRANT CONNECT ON DATABASE memberid TO memberid_identity, memberid_management;
```

Replace the example database name. Check PUBLIC privileges and connection
rules, including access to other databases. Restrict each role to the core
database and deny schema creation. As the core schema owner run the
[grant script](../scripts/runtime-grants.sql) from the matching revision.
For example, use the protected libpq service profile for the owner.

```sh
psql 'service=memberid_owner' -X -v ON_ERROR_STOP=1 \
  -v identity_role=memberid_identity -v management_role=memberid_management \
  -f scripts/runtime-grants.sql
```

The script grants access explicitly by object and operation. It removes only
the privileges named in its revocations. Review existing grants on upgrades and
apply the matching grants after restore. The database backup omits role
definitions and ACLs. The services check the schema version, reject owner
or mixed credentials and check key role differences at startup. These checks
cannot audit all PostgreSQL privileges or role memberships.

Reapply the grants after the schema 62 upgrade and before starting either
service. Management configures directory mappings. Both services record
profile checks and write mapped email, display names and work fields during employment checks. Only
Identity receives and deduplicates DingTalk and Feishu events.

Before enabling [self-service password changes](account-linking.md#change-your-password),
reapply the matching grant script. Identity needs column updates on
`password_credentials` for `salt`, `digest` and `iterations`. These replace its
former column update privilege on `authentication_factor_id`. Identity cannot
insert a password credential or change the factor it belongs to.

Only Identity creates login sessions and issues tokens. Management can
revoke grants, issue or reset passwords and administer roles. For Member
revocation, reapply the runtime grants before starting the updated services.
Management needs column-level updates to queue logout on existing bindings
(`logged_out_at` and `next_attempt_at` on `oidc_logout_sessions`). It cannot
read password digests, insert token records or read Admin Portal sessions with
these grants. Both services need current policy, provider reconciliation
and departure handling. Departure blocks access and retains assignments.
Only management can add or revoke administrators. Some
[PostgreSQL row locks](https://www.postgresql.org/docs/18/sql-select.html)
require column-level update privileges even on a read path.

## Prepare separate service directories

Use separate OS accounts and read-only mounts or equivalent file permissions.
Keep the [issuer configuration](operations.md#create-protected-installation-configuration),
OIDC and optional SAML signing keys, protocol and phone secrets with Identity.
Register an enabled client or configure the SAML-only installation before
starting Identity. Keep the existing SMS and provider environment settings
on that process.

Give management only a protected `management.json` and the public PEM bundle
named by `publicKeysFile`. Populate the following template through the
deployment secret manager.

```json
{
  "issuer": "https://id.example.test",
  "issuerValidation": {"allowLoopbackHttp": false},
  "oidc": {"loginRedirectUris": {"allowLoopbackHttpRegistration": false}},
  "authenticationEventRetentionDays": 90,
  "publicKeysFile": "public-keys.pem",
  "providerKey": "<base64 value of the installation providerKey>",
  "origins": ["https://management.example.test", "https://management.internal.example.test"]
}
```

Match the issuer, URL policy and authentication event retention to Identity.
The provider key is the existing 32-byte encryption key for DingTalk and
Feishu connections. Copy only that field from the protected secrets file.
Never mount the issuer installation in management. Protect the integrity
of the verification bundle as carefully as the configuration. Missing or
invalid verification material prevents startup.

Set `MEMBERID_DATABASE_URL` independently in each process's protected
environment using the corresponding login for the **same core database**.
Run the two commands under their respective service accounts.

```sh
.local/memberid-identity --directory /etc/memberid/identity
.local/memberid-management --directory /etc/memberid/management
```

Both commands accept `--listen`. Use a literal loopback address. Only opt
into a private or wildcard bind with `--allow-private-listen` on an isolated
upstream network restricted to the trusted proxy. The upstream listeners
speak HTTP. Keep the proxy on the same host or protect the upstream transport.

## Route HTTPS explicitly

| Incoming HTTPS authority | Allowed routing |
| --- | --- |
| `id.example.test` | Identity only, including discovery, login, account pages and protocol endpoints |
| `management.example.test` | Optional public route to management |
| `management.internal.example.test` | Optional network-restricted route to the same management service |

Configure only the desired management origins. Include explicit nondefault
ports and omit paths. At the TLS terminator allowlist the SNI and matching
Host, reject all other authorities, preserve the configured Host with its
port, and route management paths only to management. Strip untrusted
`Forwarded` and `X-Forwarded-*` headers before adding proxy values.
Configure [phone trusted proxies](phone-authentication.md) only for the
actual proxy addresses. Neither process uses forwarded hostnames to choose
its issuer, route or audience. An unexpected Host returns 421.

Pin the selected management HTTPS origin in each client. Changing that
route never changes the exact token audience `ISSUER/management`. Both
routes require the same access token, check the live grant and recheck
authority on the target operation. Neither accepts browser-origin requests
or grants permissions based on the source network. Keep the public route
disabled unless explicitly needed.

## Optional management documentation

The independent management service serves the local Swagger UI only when
`management.json` includes `documentationOrigin` set to an exact entry in
`origins`, for example `"https://management.internal.example.test"`.
Build the [local assets](api-contracts.md#reproduce-the-checks) before
compilation. Enabling documentation without them prevents startup.

Protect that origin's `/api/v1/docs/` subtree at the trusted HTTPS proxy.
Anyone reaching that host and path can read the UI, `openapi.json` and assets
without a management credential. The host restriction applies to every file.
No live data or submission is available through the UI. Keep this option
unset when the proxy cannot restrict access appropriately. Documentation
access never authorizes an API operation.

## Check availability and rotate keys

- On Identity, `GET /healthz` checks liveness and `GET /ready` runs the
  provider readiness probes including database access.
- On management, `GET /healthz` is bearer protected. An anonymous 401
  confirms only that the listener responds. A 200 confirms verification
  and live token lookup for the supplied credential. It says nothing
  about permission to perform another operation or availability of
  upstream providers. A failed live verification lookup returns 503
  without an invalid-token challenge. Retry a read after recovery.
- Before changing the active OIDC signer, install the public bundle with
  both old and new verification keys on every management replica and
  restart them. Activate the new signer on Identity with both public keys
  and restart Identity. Verify tokens from both generations. Keep the old
  public key until all credentials requiring it have expired, then replace
  the bundles and restart both services. Bundles are read at startup.
  Keep the [issuer rotation procedure](operations.md) and backups aligned.
