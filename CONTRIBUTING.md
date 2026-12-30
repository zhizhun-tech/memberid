# Contributing

## Setup

Use Git, Go 1.27.4, Node.js 26.13.1 LTS with npm 11.20.0, a POSIX shell, and Gitleaks 8.x (8.30.1 or newer). On Windows, Git Bash provides the shell. Reuse matching system or user installations and keep new toolchains outside temporary directories. If only Go is missing or mismatched, run `mise install go` from the repository root when mise is available. For Node.js, use `mise install node` in the same way. Each command installs only the named runtime at the version in `.mise.toml`. The [standalone Admin Portal](docs/admin-portal.md#build-from-a-clean-checkout) uses the lockfile in `portal/`.

From the repository root, inspect the existing hooks configuration and verify that `.githooks/pre-commit`, `commit-msg`, and `pre-push` exist before enabling them.

```sh
git config --local core.hooksPath .githooks
```

The hooks require Python 3 and Gitleaks on Git's PATH and reject whitespace errors, detected secrets, and known coding-agent attribution patterns. Never bypass them with `--no-verify`. Review identities, messages, and raw collaboration text against the [attribution rules](AGENTS.md#coding-agent-attribution) even when automated checks pass.

Every commit requires a successful scan of exactly what is staged. If the versioned pre-commit hook is unavailable, run `git diff --cached --check`, `python3 -B scripts/check_migrations.py --staged` and `gitleaks git --pre-commit --staged --redact` directly. Repeat the checks whenever the staged content changes. If Gitleaks is missing, fails to finish, or reports a finding, stop before committing and report the reason with secrets redacted. Obtain explicit installation approval separately from permission to commit.

Review each fixture exception. For a confirmed false positive, add the finding's fingerprint to `.gitleaksignore` or limit a `.gitleaks.toml` allowlist entry to that specific finding. Include the following section when creating `.gitleaks.toml` to keep the built-in rules active.

```toml
[extend]
useDefault = true
```

## Local development stack

See [native local development](docs/local-development.md) for first-time setup, temporary feature deployments and cleanup, and the persistent local preview.

Build the [independent services](docs/service-boundaries.md) with `go build -o .local/ ./cmd/memberid-identity ./cmd/memberid-management`. Run `sh scripts/test-integration.sh` with the default disposable PostgreSQL cluster to exercise distinct service logins. The role tests require `CREATEROLE` and remove their own random roles. A pre-provisioned test account without that permission cannot verify role separation.

Build the [Operator CLI](docs/operations.md) independently with `go build -o .local/ ./cmd/memberid-operator`. Run `.local/memberid-operator --help` for command groups. The integration suite exercises its setup, client, upgrade and recovery paths in `internal/operatorcli` without starting MemberID services.

For the [Admin Portal BFF database](docs/portal-storage.md), run `MEMBERID_TEST_SELECTION='{"internal/operatorcli":["TestPortalDatabaseLifecycle"]}' sh scripts/test-integration.sh` with the native disposable PostgreSQL 18 cluster. The test provisions dedicated logins and databases, exercises concurrent rotation and a test-only future migration, then verifies same-version recovery with real PostgreSQL tools.

Run `go test ./examples/web-session` for the relying party's HTTP acceptance tests.
For registration, `go run ./examples/web-session "$REPORTS_DIR"`, browser checks and cleanup,
follow the [web session example](docs/web-session-example.md).

## Identity service pages

Use the [Admin Portal design rules](AGENTS.md#admin-portal-ui-design) and `portal/` as the interaction reference. The independent Go issuer must render forms without a running portal, BFF, client bundle or CDN. Compose native controls, headings and links in `internal/oidcprovider` templates. Keep server-side validation, nonce-based content security policy, form origins, CSRF fields, language and the optional installation footer intact.

- Use `internal/pagefooter/brand.css` and the `auth` body for one focused sign-in or approval task. For personal pages use `accountTemplate`, `account_layout.html` and `account.css`. Keep the account name and organization visible and allow IDs to be inspected.
- Match Ant Design 6 defaults for typography, spacing, radii and control sizes. The issuer uses a darker action blue for contrast on white, larger mobile inputs to prevent focus zoom and native keyboard focus indicators with a visible outline. Keep shared colors in `brand.css`. In React use Ant Design components and centralized ConfigProvider tokens.
- Test without the portal at desktop and 320 CSS pixels, including reflow at 200% zoom. Tab through each destination and submit with the keyboard. Exercise equal names, long labels, inline errors, pending work and optional footer links. Reserve feedback space without hiding messages or replacing a focused input during updates.

## Checks

See the [CI operating guide](docs/ci.md) for PR timing, nightly failure handling, and release verification.

```sh
sh scripts/check.sh
go test -race ./...
gitleaks git --redact --no-banner --no-color
git diff --check
```

The check script installs the locked frontend dependencies, tests and builds the standalone Admin Portal under `portal/dist/`, disables parent Go workspaces, checks Go formatting, runs vet and tests, and builds the five Go programs under `dist/` (with `.exe` on Windows). Builds use `-trimpath -buildvcs=false` to omit local paths and implicit VCS metadata. The race detector requires a supported C toolchain; CI runs it on Linux.

For a focused frontend change, follow the [Admin Portal generation and build steps](docs/admin-portal.md#build-from-a-clean-checkout). Run `npm --prefix portal test` before packaging.

The independent Identity service hosts the [OIDC provider](docs/oidc.md), with an optional native [SAML IdP](docs/saml.md) sharing its browser authentication flow. Operator commands and the separate [management process](docs/management-api.md) manage stored organizations, Members, and explicit factor bindings. See [the implementation plan](docs/implementation-plan.md) for the remaining identity and OIDC work.

Select focused checks for the affected behavior and preserve the required PR CI checks. Actual-browser inspection is targeted to UI or browser-specific uncertainty. Report automated real-client interoperability and interactive browser results separately.

### API contracts

Follow [the contract workflow](docs/api-contracts.md) for target management, SCIM and Admin Portal BFF operations. Run generation before building a generated client or tidying Go modules. The main check builds the local Swagger UI, validates all three documents and exercises generated HTTP transports. Use `npm --prefix contracts ci --ignore-scripts` for the isolated generator lockfile. Do not commit generated code or browser bundles.

For Go-only work, run `go generate ./internal/contracts` on a clean checkout and after contract changes before testing all packages or building [Management SDK](docs/api-contracts.md#internal-go-management-sdk) consumers. Run `go test ./internal/managementsdk` for focused HTTPS tests. Run `MEMBERID_TEST_PATTERN='^TestManagementAdministratorContext$' sh scripts/test-integration.sh` for live grants, pagination, switching and revocation. Both the main check and the integration script generate the Go bindings.

Build the [standalone workstation CLI](docs/management-cli.md) with `go build -trimpath -buildvcs=false -o dist/ ./cmd/memberid`. Run `go test ./internal/managementcli/workstation ./internal/managementsdk` and `MEMBERID_TEST_PATTERN='^TestWorkstationManagement$' sh scripts/test-integration.sh` for the public client, HTTPS callback flow, cross-organization denial and audit attribution.

### Reviewing access changes

When a change can interrupt access, apply the [access invalidation rule](AGENTS.md#access-invalidation). Explain which condition changed, what must stop and what must keep working. Trace both explicit revocations and later checks that can reject previously valid state, including revision comparisons during sign-in, renewal and introspection.

Use focused regression tests that cover loss of access, continuity and reversal. For example, when one organization withdraws access to an application, its old grant must fail, another organization's eligible grant must still renew, and re-enrollment must leave the old grant unusable. For a display-only edit, verify continuity and rejection of a conflicting stale write. For a new permission, verify that existing approvals still work without granting the new permission.

If an affected grant cannot safely be narrowed, explain why it must end, identify the affected users or integrations and document the smallest recovery step. Avoid requiring unrelated users to sign in again or operators to repeat approvals or replace credentials.

### Database changes

Follow the [schema version policy](docs/database-upgrades.md#schema-version-policy). Keep the schema 26 fixture and all released migration steps intact. Check the latest frozen schema and the pending step on `main` before assigning a number. The first change requiring an upgrade opens the next step. Fold concurrent changes into that step while it is pending and test the combined result in execution order.

You may set `SchemaVersion` to `N+1` in the first commit that requires a migration, before assigning a service version. Keep editing that step under `N+1` across unversioned commits, PR merges, SHA snapshots, and Alpha releases. None of these events consumes another schema number or freezes the step.

The pre-commit hook checks staged migration changes offline against the highest local Beta, RC or stable version tag and its component manifest. Run `git fetch --tags` to refresh missing or stale tags. A local tag can precede publication. The required `Repository security` check uses [published releases](docs/database-upgrades.md#checking-frozen-migrations) for the PR merge result.

Recheck the release history before merging. If a numbered service release other than Alpha has shipped that step, preserve its exact contents and move any further database changes into the next forward migration. This applies even between two Betas or two RCs for the same service version.

Keep the target version, fresh installation, migration, recovery support, tests, and support matrix consistent. For each change to a pending step, verify fresh-install equivalence, upgrade with populated data from the latest frozen schema, and rehearse recovery. Retain coverage of all supported historical sources, including frozen prerelease schemas. Changes unrelated to persistence require another rehearsal only for a relevant regression risk.

Before merging a new or revised schema, restore its own database backup and matching installation in isolation and run the packaged recovery SQL. The candidate executable must reject the backed-up refresh credential, require the old browser session to authenticate again and admit the same Member on a fresh sign-in.

## Local distributions

After the checks, run `sh scripts/package.sh VERSION NEW_OUTPUT_DIRECTORY [COMPONENT]` from the repository root with Python 3.11+ available as `python3`. The output parent must exist. Packaging supports Linux and Windows amd64, includes notices and file checksums, and refuses existing destinations. See [distribution and deployment](docs/distribution.md) for component names, manifest validation, cross-building, image targets and runtime configuration. These commands create local artifacts only.

Push CI publishes a smoke-tested Linux SHA image. Full CI verifies Linux and Windows packages and compares the pinned image's programs, assets, manifest and notices with the package under test. See [published images](docs/distribution.md#automatically-published-images) for tags, digests and package visibility.

For [native packaged acceptance](docs/local-development.md#run-the-packaged-services), affected PRs and Linux Full CI run `python3 -B dev/test_native_https.py dist/package` with the candidate package path. Use a disposable Linux runner with Chrome, ChromeDriver, NSS certutil, PostgreSQL 18 tools, the development prerequisites and a checkout prepared by `sh scripts/check.sh`. The test uses temporary trust stores and verifies browser sign-in before and after certificate renewal for the existing Admin Portal, a workstation without the portal installed, and the standalone Admin Portal.

## Pull requests

Create a focused purpose-named branch from current `main`. For each independent issue, implement and validate the fix, submit one PR, wait for required checks, resolve blocking findings, and squash-merge it. Verify the merge, then start the next issue from the updated `main`. Do not accumulate completed, unmerged PRs unless the owner explicitly requests that workflow.

Merge pull requests using squash merge. The PR merge operation must not create a merge commit; merge commits already present in the source branch are allowed.

Use an English Conventional Commit PR title. Configure the repository squash title as `PR_TITLE` and preserve it when merging. Release calculations use the final first-parent commit subjects. See the [title rules and manual release procedure](docs/releases.md).

Use English throughout issues, work items, PRs, reviews, inline comments, and replies. Follow the [security and responsible development rules](AGENTS.md#security-and-responsible-development) when investigating or reporting a finding.

Direct pushes and force pushes to `main` are prohibited. You may rebase local work before its first push. When a published branch needs changes from `main`, run `git fetch origin` and `git merge origin/main` on the feature branch. Resolve conflicts there, validate, and push normally to the existing PR. Rebasing to synchronize a published branch is prohibited. Reserve `git push --force-with-lease` for a separate, necessary history correction on a non-`main` branch. Inspect and preserve remote work before retrying a rejected lease.

Require the two GitHub Actions checks `Repository security` and `PR checks` for merges to `main`. Keep "Require branches to be up to date before merging" disabled and the PR branch-update option enabled. A newer `main` commit alone does not require updating or replacing the PR. Resolve merge conflicts or incompatible changes in the existing PR, and wait for required checks on its latest revision before squash merging.

Every PR gets title, metadata and full-history secret checks with the checksum-verified Gitleaks baseline. Product changes run Linux formatting, vet, unit tests and the build. Release automation runs its Python tests. Packaging and Dockerfile changes exercise the affected distribution or image before merge. Schema, token and identity changes select focused PostgreSQL integration tests in parallel with the Linux build. The required `PR checks` job verifies the results against the selection. Markdown-only documentation skips runtime setup. Target ordinary code PRs at 1–2 minutes and documentation at tens of seconds.

Full CI runs nightly at 19:17 UTC (03:17 Asia/Shanghai the following day) and on demand. It tests the selected SHA image, both supported platforms, race detection, PostgreSQL integration and the packaged SAML upgrade and recovery rehearsal. Maintainers monitor Actions failure notifications and fix failures on main. Before confirming any version tag, verify [staging acceptance](docs/releases.md#staging-acceptance) for the selected commit and immutable image digest. The release workflow can dispatch missing Full CI and GitLab checks. The maintainer verifies staging separately.

For runtime, queue time and failure trends, open **Insights → Actions Performance Metrics** in the repository. **Actions Usage Metrics** shows runner minutes. Each Full CI PostgreSQL job reports provisioning, cluster startup, Go test wall time, package durations and the 20 slowest top-level tests. Subtests count toward their parent. Package times can overlap. Use the job log for individual timings and failure details.

Full CI runs the OIDC package on two independent PostgreSQL runners using complementary Go filters. `oidc_a_l` runs top-level names matching `^Test[A-L]`. `oidc_rest` skips that same pattern. The `other` runner tests every remaining package discovered by Go. All three groups run with race detection and must pass before the final validation records the image digest and reports the 20 slowest tests across groups. Older commits without support for these groups run once with their original scripts.

Before committing, inspect the full staged diff and verify the configured human author and committer. Run the staged secret scan; do not bypass hooks. Before publication, review public text, Git metadata, configuration, examples, and build output for private information. Automated secret scanning does not establish that all sensitive information has been removed.

## Licensing

The project license remains undecided. Review exact dependency and bundled-material licenses before adoption, record the outcome in [the component inventory](docs/third-party-components.md), and retain required notices.

For changes to dependencies, inventories, or packaging, CI must compare resolved Go modules and npm lockfiles (`portal`, `contracts` and `internal/interop/saml`) with their reviewed inventories, including transitive and optional packages. It must flag missing, stale, or unreviewed entries and verify that distributions carry the required license and notice files. Review license terms and the intended use of each component manually.

Review every change to the full `go list -mod=readonly -m all` graph and the Linux and Windows modules linked into `./cmd/...`. Review all lockfile changes including transitive and platform-specific packages. Record the results before updating the resolved graph fingerprint in `scripts/check.sh` or the reviewed input hashes in `packaging/reviewed.sha256`. Keep `packaging/components.json` aligned with both schema targets. Run `go test ./packaging` and the normal checks before packaging.

## PostgreSQL integration tests

Changes to `scripts/runtime-grants.sql` select integration tests that run the independent services with their deployed PostgreSQL roles. Database migrations include all numbered `TestSchema` integration tests in `internal/identity`, including those named for the behavior they preserve.

Run `sh scripts/test-integration.sh` with the pinned Go and Node.js toolchains, Git Bash or a POSIX shell, and a host installation of PostgreSQL 18 including the server and client utilities. Set `MEMBERID_PG_BINDIR` to its bin directory if `pg_config --bindir` selects another installation. The script builds the Admin Portal, initializes a private SCRAM-authenticated cluster on an ephemeral loopback port, runs the tests and stops and removes the cluster. Each test creates and drops only its own randomly named database.

For a focused run, set `MEMBERID_TEST_PATTERN` to a Go test name expression. The full suite uses the race detector where supported. Windows with cgo disabled runs without it. Linux CI runs the race-enabled suite. To use a pre-provisioned test service, explicitly set `MEMBERID_TEST_DATABASE_URL` for a dedicated role with permission to create test databases, and place PostgreSQL 18 `pg_dump` and `pg_restore` on PATH. Keep credentials in protected local settings. Never point the tests at a user's working database.

With the disposable test database configured and Node.js on PATH, set `MEMBERID_TEST_BROWSER` to a local Chromium-based browser executable and run `go test -tags integration ./internal/oidcprovider -run TestFeishuTopLevelBrowser -count=1`. The test uses isolated browser profiles and synthetic provider redirects for sign-in and account linking, including cancellation after navigating back. When adding an identity provider, follow the [browser redirect guide](docs/browser-authorization-redirects.md#from-memberid-to-an-upstream-identity-provider) to test the form submission, additional origin and final application state.

To measure Admin Portal SQL calls and local HTTP latency, run
`MEMBERID_TEST_QUERY_PROFILE=1 sh scripts/test-integration.sh`. This optional mode
preloads the bundled `pg_stat_statements` extension in its disposable native PostgreSQL
cluster and runs only the management API query profile, without the race detector.
It does not replace the normal integration suite. See
[management API query validation](docs/console-query-validation.md) for the fixture,
query budgets, and interpretation of the results.

## Sign-in acceptance

Run the affected checks yourself. The PR selector includes login and account templates even when no Go test changed. The Firefox job exercises saved credentials, organization navigation and removing individual or all recent organization shortcuts. For a focused run with the [PostgreSQL prerequisites](#postgresql-integration-tests), use the following command from the repository root.

```sh
MEMBERID_TEST_SELECTION='{"internal/oidcprovider":["TestOIDCOrganizationChoiceBeforeAuthentication","TestRecentOrganizationsFollowCompletedSignIns","TestRecentOrganizationApplicationSignIn","TestSignInAndLinkingUseSeparateActions","TestLinkAnotherProviderAndSignIn","TestPortalSavedAccounts","TestPortalIdentitySwitch"]}' sh scripts/test-integration.sh
```

The two provider orders use synthetic upstream responses. Each starts with an existing method, links the other, signs in with both in fresh sessions and checks cancellation in another session. For interactive gaps, use the built-in browser with a [temporary instance](docs/local-development.md#temporary-feature-deployments) and synthetic identities. Check the affected interaction, including keyboard focus or a second tab where relevant. Close the owned tabs and clean up the instance.

When GitLab acceptance is in scope, select the successful push CI run and attempt for the intended commit. Run `gh workflow run gitlab-candidate.yml --ref main -f source=RUN_ID/ATTEMPT` and verify the completed session job and the recorded commit and image digest. Report it separately from browser inspection.

For live provider checks, first identify an authorized isolated tenant, test application, callback registrations and test identities. Finish all independent checks before requesting any unavoidable approval or scan. Keep the same candidate throughout. Record the versions, redacted outcomes and any missing prerequisites per provider. Never include credentials, callback parameters, cookies, QR codes or personal details in evidence. Shared deployments require their own authorization. [Release acceptance](docs/releases.md#staging-acceptance) still applies.

## GitLab interoperability

See [Grafana Generic OAuth acceptance](docs/oidc.md#grafana-generic-oauth-acceptance) for the optional native managed email check.

See [the GitLab guide](docs/gitlab.md) for the pinned unmodified client, packaged-provider fixture, local prerequisites, synthetic SMS boundary, and separate browser inspection. Full CI compiles the interoperability checks. The dedicated GitLab candidate workflow runs the real session against the selected distribution and digest. Release confirmation requires success from both workflows.

## SAML interoperability

See [independent SAML consumer acceptance](docs/saml-interop.md) for the pinned Node-SAML consumer, ordinary packaged executable, temporary HTTPS environment, and replay/constraint checks. Its isolated npm lockfile is `internal/interop/saml/package-lock.json`; these dependencies are test-only and are not part of the Admin Portal or MemberID distribution. Linux full CI runs this acceptance with its freshly built package.
