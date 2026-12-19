# Distribution and deployment

One release set contains three independent services, a static Admin Portal and two CLI programs. A portal-free installation runs only Identity and management. The workstation CLI consumes the same management API as the BFF. The Go SDK stays internal. During the transition the full package also includes the existing launcher at the package root for the [old console](console.md) and interoperability checks.

## Build a local distribution

Use the Go version in `go.mod`, Node.js 26.13.1 LTS with npm 11.20.0, Python 3.11 or later, a POSIX shell, and the standard `cp`, `find`, `sort`, `xargs`, and `sha256sum` tools. Git Bash supplies the shell tools on Windows. Run from a clean, reviewed checkout after the [contributor checks](../CONTRIBUTING.md).

```sh
mkdir -p dist
sh scripts/package.sh dev-example dist/memberid-example
(cd dist/memberid-example && sha256sum --check SHA256SUMS)
python3 -B packaging/components.py verify dist/memberid-example dev-example

# Build just one program. Compare it to the retained complete release.
sh scripts/package.sh dev-example dist/management memberid-management
python3 -B packaging/components.py verify dist/management dev-example memberid-management \
  --manifest dist/memberid-example/release.json
```

The selected version appears in `memberid version` and `BUILDINFO`; it is an explicit build label, not a claim that a tagged release was published. Packaging currently supports `linux/amd64` and `windows/amd64`. It uses the current Go target by default; set `GOOS=linux GOARCH=amd64` before invoking the script when cross-building the Linux package from Windows. Use a different new output directory for each target or version.

Use any row's component name as the optional third argument. A selected build omits the transitional launcher and builds only that component. Use separate clean worktrees for simultaneous builds because generators share local caches and outputs. A complete distribution puts the following payloads under `components/NAME/`.

| Component | Linux image target | Installed content |
| --- | --- | --- |
| `memberid-identity` | `identity` | Issuer and SCIM reference |
| `memberid-management` | `management` | Management service and REST reference |
| `memberid-admin-portal-bff` | `bff` | Confidential client and browser API reference |
| `memberid-admin-portal` | `portal` | Static files, `version.json` and `NOTICES.txt` |
| `memberid` | `workstation` | Management CLI |
| `memberid-operator` | `operator` | Operator CLI and core `runtime-grants.sql` |

Each Go program has the same name as its directory, with `.exe` on Windows. Keep `third_party/` with any Go program. Each backend carries its own OpenAPI JSON and local Swagger UI files under `api/` for offline use. The packaged files are references. A service exposes only its [registered routes](api-contracts.md) under its documentation policy. Never publish the distribution directory itself through a static host. Only the portal directory is browser content. A full package additionally builds the old embedded UI from `web/`. No JavaScript package manager is required at runtime.

Keep the original `release.json` with the protected recovery records. It pins the version, platform, two independent schema targets and every component file by SHA-256. Verify against that retained manifest before using recovered files. Run the verifier on the target OS with matching packaging tools. A version match alone cannot detect two builds with different contents. The verifier runs each selected executable's `version` command after checking its payload, so use only trusted builds and manifests.

The script disables parent workspaces and cgo, uses the existing module lockfile without updates, trims filesystem paths and disables implicit VCS metadata. The package includes the verification tool, public documentation and third-party notices. Linux packages include a container recipe. No Git history, installation keys, database or cache is required. `SHA256SUMS` covers every package file except the checksum file itself. Use a separately trusted digest or receipt to establish origin.

The destination must not exist and its parent must already exist. Failed builds may leave an incomplete directory; inspect it and choose another new destination. The script never removes an existing directory or overwrites an earlier distribution. Packaging does not create Git tags, publish releases, or push images. MemberID's project license remains undecided.

## Automatically published images

A successful push to `main` or a `release/X.Y` stabilization branch publishes the Linux amd64 image to
`ghcr.io/zhizhun-tech/memberid:sha-<full-commit-sha>`. Pull requests run validation without
publishing. Publication waits for repository security. The Linux job packages the executable, checks
its file hashes, builds the image, and verifies its version. Full CI independently pulls
the published digest and compares its executable to the Linux package under test.

Images published before the repository transfer remain under `ghcr.io/euyuil/memberid`.
Keep the full image reference, including its original namespace and digest, when
restoring a deployment from one of those snapshots.

The workflow uses GitHub's short-lived `GITHUB_TOKEN` with `packages: write` only
in the publishing job. It requires no custom registry credential or deployment
secret. The first package is private by default: the repository owner must select
public visibility in the package settings once to allow anonymous pulls. See
[GitHub's container registry documentation](https://docs.github.com/en/packages/working-with-a-github-packages-registry/working-with-the-container-registry).

The SHA image contains the release set at `/opt/memberid/NAME/`, the matching
manifest at `/usr/share/memberid/release.json`, and the transitional launcher.
Deployment hostnames, addresses, credentials, configuration, and CA bundles stay
outside the repository and workflow. Do not supply them through CI secrets,
variables, build arguments, artifacts, or logs. CI has no deployment step or
cluster access; a publication never updates a running installation.

Pin a published image by its `ghcr.io/zhizhun-tech/memberid@sha256:...` reference.
SHA tags identify the source
revision, but are not registry-enforced immutable references; a rerun may replace
the tag. The digest pins the exact published image. Only Linux amd64 is currently
published; there is no `latest` tag or multi-architecture image.

The publishing job also retains an image digest receipt for its specific CI run
and attempt. A maintainer can select that receipt to [publish a versioned release](releases.md).
The executable and its OCI version label continue to identify the tested SHA build.

Before a manual rollout, back up the database, configuration, keys, and current
image digest; follow the [explicit database upgrade procedure](database-upgrades.md)
if required. Configure the installation and trust mounts separately, then verify
the deployed issuer, console, and an actual login. Rolling back an image alone
cannot undo a database migration: recovery requires the matching recovery set.
The small Actions receipt follows repository artifact retention. The pushed image is a
separate registry artifact. These CI snapshots do not create Git tags or GitHub
Releases, and do not select MemberID's project license.

## Run natively

Place only the selected programs on each account's PATH. For the workstation CLI use `components/memberid/memberid` on Linux or `.\components\memberid\memberid.exe` in Windows PowerShell. The package root still contains the legacy launcher during migration.

Use [operator setup](operations.md) for an empty installation. Register a native client with `memberid-operator`. Set up [separate core database roles and service directories](service-boundaries.md). The grants script ships beside the operator executable. Each process gets its own protected environment. Run the following separately from the package root under the corresponding accounts.

```sh
components/memberid-identity/memberid-identity --directory /etc/memberid-identity
components/memberid-management/memberid-management --directory /etc/memberid-management
# Optional, after independent BFF database setup and client registration
components/memberid-admin-portal-bff/memberid-admin-portal-bff --directory /etc/memberid-portal
```

Identity holds signing keys. Management holds the public verification bundle and the provider encryption key. Each uses its own `MEMBERID_DATABASE_URL`. Keep issuer private keys out of management. Use a separately registered web client, secret, session encryption key and `MEMBERID_BFF_DATABASE_URL` for the [BFF](portal-bff.md). Its [database and roles](portal-storage.md) must not allow cross-database connections. Use PostgreSQL TLS with verified identity on remote connections.

Terminate TLS at a trusted proxy, preserve Host, discard incoming forwarding headers and omit credentials, cookies, query strings and bodies from logs. Keep the upstream listeners private. Route the issuer origin only to Identity on port 8080. Send management API traffic to its own allowed authority on port 8081 with the same checks over restricted and public routes. Keep the management audience at `ISSUER/management`. Use the [workstation CLI](management-cli.md) directly with these two origins when the portal is absent.

On the optional portal origin send `/auth/*` and `/bff/v1/*` only to the BFF on port 8083. Serve the [static portal](admin-portal.md) after those routes. Never fall back to HTML on API errors. Keep management and issuer credentials out of static files. Serve documentation only as described by its owning service.

## Build the container from the Linux package

```sh
docker build --tag memberid:local dist/memberid-example
docker build --target identity --tag memberid-identity:local dist/memberid-example
docker build --target management --tag memberid-management:local dist/memberid-example
docker build --target bff --tag memberid-bff:local dist/memberid-example
docker build --target portal --output type=local,dest=dist/static dist/memberid-example
docker run --rm --read-only --network none --cap-drop ALL \
  --security-opt no-new-privileges memberid:local version
```

Use a Linux package for this command. The build context is the completed distribution directory, with an allowlist for its executable, notices, build information, and Docker recipe. The Dockerfile performs no compilation or network download: it copies the exact packaged Linux executable into Docker's [minimal scratch filesystem](https://docs.docker.com/build/building/base-images/#create-a-minimal-base-image-using-scratch). CI compares the copied executable byte-for-byte with the native package.

The default image retains `/usr/local/bin/memberid` during migration. Build a single target for a minimal image or use `--entrypoint /opt/memberid/NAME/NAME` and the corresponding flags with the full image. Select the matching target when building from a single-component package. Runtime images use numeric UID/GID `65532:65532` and include `BUILDINFO` and notices under `/usr/share/memberid/`. They include no shell, CA bundle, database or writable application state. Use the native Operator CLI where PostgreSQL utilities are needed. The portal target is an export of files and requires a separate static host.

## Container configuration and trust

Give the runtime UID read-only access to just the corresponding service directory. Use a dedicated operator account for initialization, rotation and recovery. No runtime service needs the operator account.

A maintained PEM CA trust bundle is required for outbound HTTPS and any database TLS that uses system trust. Supply it from the deployment's managed trust store; include the public roots needed for the enabled providers and any required private database roots. Mount it read-only at `/etc/memberid-ca.pem` and set `SSL_CERT_FILE` to that path. The application uses [Go's normal certificate verification](https://pkg.go.dev/crypto/x509#SystemCertPool), with no insecure fallback. Missing or insufficient trust makes certificate verification fail. The operator owns CA updates and must restart processes after changing the bundle. The image does not redistribute the host trust store.

For example, after preparing the database, provider, client, and installation, set `MEMBERID_INSTALLATION_DIRECTORY`, `MEMBERID_CA_BUNDLE`, and `MEMBERID_ENV_FILE` to protected absolute host paths. The environment file supplies `MEMBERID_DATABASE_URL` and the chosen provider settings. Create a private Docker network for the database and trusted callers, then run:

```sh
docker run --name memberid-login --read-only --cap-drop ALL \
  --security-opt no-new-privileges --network memberid-private \
  --publish 127.0.0.1:8080:8080 \
  --mount "type=bind,source=$MEMBERID_INSTALLATION_DIRECTORY,target=/etc/memberid-identity,readonly" \
  --mount "type=bind,source=$MEMBERID_CA_BUNDLE,target=/etc/memberid-ca.pem,readonly" \
  --env-file "$MEMBERID_ENV_FILE" --env SSL_CERT_FILE=/etc/memberid-ca.pem \
  memberid-identity:local
```

The host address is loopback for a same-machine TLS proxy. The service targets bind to all container interfaces with `--allow-private-listen`. Restrict access to the intended proxy. Configure database connections and HTTPS origins reachable through that private network. Keep credentials out of build arguments, labels, Dockerfiles and distribution directories.

For management use the `management` target with its own environment, `/etc/memberid-management` mount and port 8081. For the BFF use the `bff` target with only its portal settings at `/etc/memberid-portal`, BFF credentials and port 8083.

## Lifecycle and verification

1. Stop writers and close ingress. Run the [directory preflight and core backup checks](database-upgrades.md) and, when installed, [BFF backup checks](portal-storage.md). Preserve the selected manifest, digest, databases, settings, credentials and keys as one coordinated recovery point with separate access controls.
2. Verify each backup before the first change. With the new Operator CLI, run the explicit core upgrade and reapply the matching runtime grants. Upgrade the optional BFF database separately with its own owner. Never resume on a partial failure. For recovery restore both original versions into new destinations with matching keys, settings and binaries. Follow the session and revocation reconciliation procedures before reopening traffic.
3. Start Identity and management. Check issuer discovery, JWKS and `/ready`. Management `/healthz` requires a management access token. An anonymous 401 only verifies listener reachability. Verify `memberid --profile team me` with a signed-in profile.
4. Start the optional BFF after both upstreams and its own database are ready. Verify the static portal version, login, a 200 from `/bff/v1/session` in the authenticated browser and logout. Confirm a fresh browser receives 401. Reopen traffic only after these checks.

Use the service manager or container runtime for restart policy, resource limits and secret injection. A read-only filesystem and dropped Linux capabilities are supported. Identity `/healthz` checks liveness. Preserve the issuer and Member identifiers across changes.

Back up the dedicated PostgreSQL database and protected installation material together. File configuration changes require coordinated process restarts. OIDC signing-key rollover must retain verification keys for still-valid tokens; [SAML signing rollover and recovery](saml-signing.md) coordinates X.509 trust separately, and [management credential cutover](management-api.md#migrating-an-existing-installation) requires stopping every previous management replica. Startup refuses incompatible schemas without automatic migration or reset. [Explicit forward upgrades](database-upgrades.md) support schema 26 as the first baseline and require a matching recovery set and old executable. Preserve the old database and configuration when evaluating a new installation; do not treat deployment or rollback as authorization to replace data.

The package and container checks establish the artifact's build and startup boundaries. They do not by themselves establish live SMS/DingTalk authorization, GitLab compatibility, OIDC certification, or any downstream application's acceptance.
