# Rehearsing the UUID cutover

Use disposable infrastructure and synthetic accounts. Follow the [operator procedure](database-upgrades.md#preflight-and-maintenance) for a real maintenance window. Keep the reviewed digest separate from the manifest. Never advance expiry times, simulate the stop time or run the fixture's account edits on a working installation.

## Release and GitLab

Run **UUID cutover rehearsal** on the revision under review. The [workflow](../.github/workflows/uuid-cutover.yml) runs on changes to the rehearsal in a same-repository PR and supports manual runs. Its log identifies the candidate commit and requires `TestGitLabCutover` to pass. Skipping fails the job. It builds the candidate locally on Ubuntu 24.04 amd64 and publishes nothing.

| Component | Input |
| --- | --- |
| [MemberID 0.6.0](https://github.com/zhizhun-tech/memberid/releases/tag/0.6.0) | Schema 52, build `sha-331ed594b64f3d1340d34400cec8e91fc737adcd` |
| Source image | `ghcr.io/zhizhun-tech/memberid@sha256:ea4ceced68b7942b3c807d26c5a3ba2c40531af8f7848979ce69a26dd130e204` |
| Candidate | Schema 53, Go 1.27.4, Node.js 26.13.1, npm 11.20.0 |
| Unmodified client | GitLab CE `19.5.5-ce.0` with its standard OmniAuth OpenID Connect provider |
| Database and backup tools | PostgreSQL 18.6. Both container digests are pinned in [the fixture](../internal/interop/gitlab_test.go). |

To reproduce on a disposable Linux amd64 runner, follow the [GitLab fixture prerequisites](gitlab.md) and use a fresh checkout with read access to the source image. Leave image and fixture overrides unset.

```sh
set -eu
docker pull ghcr.io/zhizhun-tech/memberid@sha256:ea4ceced68b7942b3c807d26c5a3ba2c40531af8f7848979ce69a26dd130e204
mkdir -p dist
sh scripts/package.sh "sha-$(git rev-parse HEAD)" dist/candidate
(cd dist/candidate && sha256sum --check --quiet SHA256SUMS)
MEMBERID_INTEROP_PACKAGE="$PWD/dist/candidate" MEMBERID_INTEROP_CUTOVER=1 \
  go test -tags=interop -run '^TestGitLabCutover$' -v -count=1 -timeout=45m ./internal/interop
```

1. Start the released installation with a stable HTTPS issuer. Create a preliminary plan, then add another Member and password bindings. Authenticate the two prelinked GitLab users independently. Each login starts with an empty cookie jar, checks PKCE S256 and the callback, reads the username and numeric account ID from GitLab's authenticated `/api/v4/user` and verifies logout.
2. Stop the source. Detect new mappings, reconcile and verify the final digest. Export and verify just this client, organization and its two subjects. Check that both targets are distinct. The fixture models elapsed time only in its private database. Separate boundary tests exercise refusal while outstanding state is live.
3. Back up the database and installation, commit the upgrade once, repeat the command and verify the backup. Check that source sessions and grants are gone before starting the candidate. With GitLab's web service stopped, check the exact two existing links, update them in one transaction and switch the standard provider client ID. Restart and repeat both logins. Any change in numeric account ID, extra link or alias between the users fails the rehearsal.
4. Stop the candidate. Restore the archive into another database, run the packaged session cleanup and restore configuration and keys into a separate directory. Return the links and client registration to the source values. Require two fresh callbacks into the original accounts using the original image. Retain the upgraded database until fixture cleanup.

The two-account transaction belongs only to this disposable fixture. Each relying party owns its production migration and recovery. Before reopening traffic, require matched client settings, unambiguous account mappings, valid recovery evidence, fresh successful logins and rejection of old access. If verification fails, keep traffic closed. Follow [recovery](database-upgrades.md#recover-an-unusable-deployment) with the backed-up version and corresponding downstream state. Resolve any post-cutover writes before deciding whether a restore is safe.

## Additional checks

Use the [native test prerequisites](../CONTRIBUTING.md) and leave `MEMBERID_TEST_DATABASE_URL` unset. Run the tests from the repository root. Each group creates and removes a private PostgreSQL cluster.

```sh
MEMBERID_TEST_SELECTION='{"internal/identity":["TestDatabaseUpgradeAtomicFailureAndRetry","TestFrozenIDCutover","TestDatabaseUpgradeRecovery"]}' sh scripts/test-integration.sh
MEMBERID_TEST_SELECTION='{"cmd/memberid":["TestDatabaseIDHandoff"],"internal/identity":["TestBoundMemberCutover","TestIDExportDelegation","TestIDAuthenticationRetirement","TestResourceIDUpgrade"],"internal/oidcprovider":["TestConsoleLoginReturnsToRequestedPage","TestConsoleOIDCOrganizationScopeAndRevocation","TestRefreshSurvivesBrowserExpiryAndPreservesDeadline","TestEligibilityRevocationAndLogout"]}' sh scripts/test-integration.sh
```

Also run the [packaged Node-SAML rehearsal](saml-interop.md#run) with both package variables set. Use the pinned schema 26 source `a7c3ebed19d4cfb7196108f80c6360fc9449f882` and confirm the upgrade and recovery subtest ran.

## Evidence and limits

On 2026-12-14 the following checks passed on Windows amd64 with native PostgreSQL 18.7. The schema 53 implementation was merged in [#474](https://github.com/zhizhun-tech/memberid/pull/474).

- Populated sources 26 through 52 reached 53 through the schema 52 checkpoint. Columns, defaults, constraints, indexes, views and triggers matched a fresh install. Dump, restore and session cleanup ran separately for every schema from 26 through 53. Only the packaged tests start historical executables.
- The CLI rejected stale exports and staged console settings, accepted the reviewed replacement and preserved the backed-up source configuration. Separate HTTPS tests exercised console sign-in, scope and revocation, browser expiry and logout.
- The approved actor authenticated against its exported delegation, and the old client IDs failed lookup. A stubbed DingTalk login retained its Member and factor through credential re-encryption. A repeated update returned its saved result, a conflicting retry failed and a single historical event linked to the remapped Member.
- The independent Node-SAML 5.2.0 suite passed all 19 checks, including preserved persistent NameID, mapped OIDC subject on a fresh grant, rejection of old credentials and fresh sign-in after recovery.

The GitLab workflow records all six callbacks separately from these native checks. The clients use automated HTTP sessions. The exercise covers neither interactive browser rendering, live external providers, delivery to operator installations nor release approval.
