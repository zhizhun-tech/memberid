# Native local development

MemberID runs as local processes with a dedicated PostgreSQL cluster. Install the Go and Node.js versions in [.mise.toml](../.mise.toml), npm, PostgreSQL 18 server and client tools, Python 3, Git and OpenSSL with `req -addext` support. Use a POSIX shell or Git Bash for the shell scripts. Run commands from the repository root as an ordinary user. If `pg_config --bindir` selects a different PostgreSQL installation, set `MEMBERID_PG_BINDIR` to the directory containing the PostgreSQL 18 executables.

## First-time setup

```sh
npm --prefix web ci
python3 dev/local.py init-ca
python3 dev/local.py start
```

Run `init-ca` once per developer account. It prints the public root certificate path. The default state directory is `~/.local/share/memberid`. To select a different private directory, set `MEMBERID_DEV_HOME` consistently across commands and worktrees. On Windows, use a directory whose ACL restricts access to your account. Keep the CA private key, database credentials, bootstrap password and installation keys in that directory.

To trust the two HTTPS origins, import only `dev-ca/root-ca.pem` into the development browser's trust store. On Windows, use the current user's Trusted Root Certification Authorities store. On macOS, use the login keychain and set trust for SSL. The development root constrains DNS names to `.memberid.localhost` and excludes IP addresses. Check those constraints in the verifier you use.

`start` builds the embedded console and executables, initializes a dedicated database and installation on first use, and stays in the foreground. It prints the assigned issuer, console URL, private management listener and the path to the initial password file. Browsers resolve the two `.localhost` names to loopback. The console connects to its development issuer on IPv4 loopback and verifies its hostname against the certificate. For command-line clients whose resolver needs explicit mappings, use the names from the instance's `instance.env` with `127.0.0.1`.

Open the console, choose **Sign in with MemberID**, and enter organization `system`, username `root`, and the generated password. Remove the initial password file after storing it securely. External providers are optional. Supply the documented development settings in the launching environment for [phone verification](phone-authentication.md), [DingTalk](dingtalk.md) or [Feishu](feishu.md).

The HTTPS proxy binds to IPv4 loopback. It routes the issuer and console by hostname. PostgreSQL, the issuer backend, the console backend and the private management API each listen on their own ephemeral loopback port. Use a [scoped management access token](management-api.md#signed-in-member-access) for the private management API. For deployment guidance, see [production hostnames](console.md#production-hostnames).

## Temporary feature deployments

A checkout gets one temporary instance. `start` automatically reserves a free public HTTPS port from **19001–19009** and distinct auth and admin hostnames. To request a particular port, use `start --port 19003`. A per-user SQLite registry serializes reservations across worktrees. The allocator checks registered reservations, listening ports and existing checkouts' legacy Compose configurations. It reports exhaustion when all nine ports are in use.

Run these commands in a second terminal using the same developer state directory:

```sh
python3 dev/local.py list
python3 dev/local.py check
python3 dev/local.py operator -- database check
python3 dev/local.py stop
python3 dev/local.py clean
python3 dev/local.py clean --confirm
```

`list` shows each registered port, checkout and state directory. `operator` runs the instance's executable with its private database connection and its state directory as the working directory. Pass `--directory installation` to operator commands that require the installation. A normal stop, including Ctrl+C, retains the reservation, installation, credentials and database. Restart with `start` to rebuild the current checkout and reuse its data.

`clean` previews the exact temporary instance. `--confirm` removes its verified state and releases its port. After removing a checkout, use `stop --port PORT` and `clean --port PORT` from another checkout sharing the registry. Inspect an interrupted instance before removal if its supervisor marker or PostgreSQL PID file remains. Verify the recorded process and data directory before stopping any orphaned service. Leave the shared CA and other instances in place.

### Run the packaged services

Use the development CA above and a fresh temporary instance. Build the [distribution](distribution.md#build-a-local-distribution) for the host OS. After checking its provenance, choose one of these starts. Each stays in the foreground.

```sh
python3 dev/local.py start --package dist/memberid-example

# Alternatively, run Identity and management without a browser portal.
python3 dev/local.py start --package dist/memberid-example --without-portal
```

The launcher verifies the installed components against `release.json` and builds only the local TLS proxy from source. Keep the package unchanged while running. The portal-free path needs just the manifest and the Identity, management, Operator and workstation components. It creates no portal registration, directory or database. Keep the [third-party notices](distribution.md#build-a-local-distribution) with distributed programs.

On first start the Operator creates a private PostgreSQL cluster installation and registers the CLI. Identity and management use separate runtime logins to the same core database. Only Identity receives the signing configuration. Management has its own settings, provider key and public verification bundle. When enabled, the BFF gets its own client registration, secret, configuration, session key, runtime role and PostgreSQL database. The supervisor retains owner credentials for local maintenance. All processes run as the developer, so use only synthetic data. Follow the [separate service account guidance](service-boundaries.md) for a deployed installation.

The proxy serves discovery and sign-in at the issuer. The management origin accepts only `/api/v1/` and `/healthz`. The optional portal serves its own static files. It routes `/auth/` and `/bff/` to the BFF before resolving browser deep links. Startup checks that `/api/v1/me` returns 404 at the issuer and portal and 401 at management without credentials. Management documentation is enabled on its loopback origin. The CLI and BFF resolve names ending in `.memberid.localhost` on IPv4 loopback while verifying the original HTTPS name and trust chain ([RFC 6761 §6.3](https://www.rfc-editor.org/rfc/rfc6761.html#section-6.3)).

In another terminal, put `dist/memberid-example/components/memberid/` first on PATH. Run the printed `memberid login` command with an unused [workstation profile](management-cli.md#sign-in). On Linux you can set `SSL_CERT_FILE` for the CLI to the development CA certificate. Sign in as `root@system` in the browser. Check the printed profile and end the session with these commands.

```sh
memberid --profile local me
memberid --profile local logout
```

When the portal is present, open its printed origin, sign in and check the same-origin `/bff/v1/session` response. Use the same `check`, `renew`, `operator`, `stop` and `clean` commands as above. Restart with the same package and topology. Use a separate temporary instance for a different topology. The package options never apply to the persistent preview.

### Persistent preview

Port **19000** is reserved for the persistent preview at `https://auth.memberid.localhost:19000` and `https://admin.memberid.localhost:19000`. Start or update it only on an explicit human request using `python3 dev/local.py start --preview`. Pass `--preview` to select it for `stop`, `check`, `renew` or `operator`. Automated cleanup only retires temporary instances.

An existing Compose installation retains its original installation directory, credentials and database volume. Native startup creates a separate installation. For a planned migration of existing data, preserve its original issuer, client configuration, keys and database together and follow the [backup and recovery procedure](database-upgrades.md#recover-an-unusable-deployment). Do not remove the original installation as part of feature cleanup.

## Local TLS and CA changes

```sh
python3 dev/local.py check
python3 dev/local.py renew
```

`check` verifies the live certificate, chain and hostname for each HTTPS origin. `renew` backs up the current leaf, key and public CA certificate under the instance directory, issues a new 90-day leaf under the same CA, and checks the new certificate on every configured origin. The proxy loads the certificate for each new handshake. If verification fails, renewal restores the previous files. For manual recovery, restore all three files from the printed backup and run `check`. The console uses its installation's public issuer CA file for OIDC requests.

Before changing a persistent installation's TLS setup, use a temporary instance. In the affected browser, sign in through the console, follow the redirect to the issuer and complete the callback. Renew the leaf, verify that the served fingerprint changed, and sign in again with the existing CA trust. Report browser results separately from the live TLS checks. Rotate the five-year root through an explicit trust change before expiry.

## Database tests

Run `sh scripts/test-integration.sh` for PostgreSQL integration tests. The default creates a separate, short-lived cluster with a generated SCRAM password, runs tests on disposable databases, stops the server and removes its directory. A running development instance or system PostgreSQL service is unnecessary. See [integration testing](../CONTRIBUTING.md) for focused test selection and query profiling. Container image and real GitLab compatibility checks have their own CI environments.
