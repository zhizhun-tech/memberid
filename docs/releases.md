# Versioned releases

Daily PRs land on `main` through squash merge. CI tests and publishes a SHA image. That build receipt identifies a snapshot. A maintainer decides when to cut a release candidate, publish a stable version directly, or promote an accepted candidate. Git tags, GitHub Releases, and GHCR release tags use the same version, such as `0.1.0-rc.1` or `0.1.0`.

## Version selection

The [component set](distribution.md) has one release schedule. For component builds
the release record lists the six payloads, their shared SHA build version and
the core and BFF schema versions. The pinned image contains `release.json`
with each payload's file hashes. Promotion preserves those exact bytes.
Both schemas must match before declaring a rolling source.

Write PR titles as `type(scope)!: description` in English. The scope and breaking marker are optional. Explain a breaking change and the consumer migration in the PR. CI checks the PR title, and the release planner reads squash commits since the most recent stable release.

| Example title | Effect |
| --- | --- |
| `fix(portal): preserve the login return path` | Patch. Performance improvements and behavior reverts also default to patch. |
| `feat(oidc): add an optional claim` | Minor. |
| `fix(api)!: remove the obsolete binding field` | Major after 1.0, minor during 0.x. A breaking marker applies to every type. |
| `docs: clarify the upgrade procedure` | Maintenance. Types `docs`, `ci`, `test`, `build`, `chore`, `style`, and `refactor` alone do not advance a stable version. Classify user-visible fixes by their effect. |

Use the highest impact across the selected changes. The initial target is `0.1.0`. Explicitly select **Declare the first stable public API** to target `1.0.0` during bootstrap or 0.x. Keep that selection for further candidates of 1.0. Compare changes with the contract of the last stable release, including when fixing an RC.

For example, after `1.4.2`, a fix gives `1.4.3-rc.1`. A further compatible fix gives `1.4.3-rc.2`. A necessary breaking fix instead gives `2.0.0-rc.1`. Only the current RC in the open series can be promoted. Previous tags remain available. A stable target with an open RC goes through promotion.

## Preview the build

1. Open **Actions → Release → Run workflow** on `main`. Choose `rc` or `stable` and copy `RUN_ID/ATTEMPT` from the successful push CI image publication summary for this repository. For `promote`, supply the exact current RC tag and leave the compatibility and declaration inputs at their defaults.
2. For a new RC or direct stable release, list the stable source versions verified for a rolling upgrade, separated by spaces. The source and target schemas must match. Leave the list empty when rolling compatibility is unverified.
3. Leave **confirm_version** and **staging_build** empty. Review the proposed version, full commit SHA, immutable image digest, schema, rolling sources and the separate Full CI and GitLab session results. Preview creates no version tags.

## Staging acceptance

Every version tag requires a passing staging result for the **exact commit and image digest** in the preview. This includes RCs, direct stable releases and RC promotions. A push CI snapshot can be tested before it has a version tag.

Apply the [schema version policy](database-upgrades.md#schema-version-policy) to each selected build. Keep the target schema and SHA-256 checksums of the fresh-install definition and each migration's executed SQL with the build evidence. Identify each accepted build by commit and digest. Revising a pending migration after a development snapshot or Alpha requires a new build and fresh acceptance.

1. Have an authorized operator deploy the selected image by digest to staging using the installation's own tooling. Verify the Identity and management programs and core schema. For the Admin Portal, verify the static files, BFF program and separate BFF schema. For a schema change, follow the [upgrade and recovery procedure](database-upgrades.md).
2. Check HTTPS discovery against the expected issuer and complete a fresh Admin Portal sign-in. Verify the authenticated session and exercise the flows affected by the changes, including relevant external integrations.
3. Keep a dated operator record of the full commit, running digest, source and applied schemas, definition checksums, database outcome, service checks and results, unresolved issues and release decision. For an upgrade, verify the rehearsed starting state still matches the installation before deployment. Keep installation details, credentials and personal data out of this repository and workflow inputs.
4. Stop at preview if the record is missing, any required check failed or was blocked, or the build differs. Resolve the problem and repeat the affected checks. A changed commit or digest requires fresh acceptance, including after a rebuild. A promotion may reuse a passing RC record when the commit, digest and tested conditions still match.

## Confirm and publish

Preview and publication both [check frozen migrations](database-upgrades.md#checking-frozen-migrations) on the exact commit selected by the CI run or RC before updating registry aliases or creating a release. A new freeze since preview can therefore block confirmation. Keep checksum evidence with the operator record. The release workflow reads the numeric target from source and offers `rc`, `stable`, and `promote`.

Unversioned commits and Alpha releases follow the same schema rules. Both leave a pending migration open under its current target number, as do PR merges and `sha-<commit>` images. Only publication of a numbered service release other than Alpha freezes the schema. If the same commit later ships as a Beta, RC, or stable release, the freeze takes effect at that publication.

After an RC ships, a subsequent RC requiring a database change must supply a new forward step. A service-only RC can reuse the frozen schema. Promoting an RC carries its exact schema and checksums into the stable release.

Run the workflow again with the same selection. Enter the exact proposed version in **confirm_version**. In **staging_build**, enter the full commit SHA, an `@` and the full `sha256:` digest from the passing operator record, without spaces. This is the maintainer's confirmation that staging passed. The workflow compares both identifiers with the selected build. It cannot verify the private test results or deploy to staging.

Review a changed proposal again before confirming. If the CI receipt expired, rerun CI and preview the new attempt. Confirmation dispatches missing Full CI and GitLab session checks and waits for both to pass for that commit and digest before writing any version tag. Promotion inherits the RC's compatibility data and reuses matching validation attempts. Each release links the attempts as `fullValidation` and `gitlabValidation`.

The workflow serializes release operations. It copies the original registry manifest by digest, verifies the alias, and creates the matching GitHub Release and Git tag. Each release starts with a JSON record of the version, source, commit, image digest, schema and explicitly supported rolling sources, followed by the commit summaries. RCs are GitHub prereleases. Publication uses the repository's Actions token. Keep version tags under this workflow's control. If publication is interrupted, repeat the same inputs and confirmation. A conflicting existing tag stops publication.

Normally a new candidate is built on `main`. If unrelated changes have landed during acceptance, branch `release/X.Y` from that series' RC and apply the reviewed fix via PR. Its push CI supplies the same image receipt. Bring the fix back to `main` as an equivalent patch. The planner checks for missing stable fixes across the two histories.

Run the release tests with Python 3.10+ and Git:

```sh
python3 -B -m unittest discover -s scripts -p test_release.py
```

## Rollback and database compatibility

MemberID supports forward database migrations only. A release's `rollingFrom` list records verified upgrades **from** the listed versions **to** that release. Switching back to an older image requires separate verification, even when both versions use the same schema. Check that the older version can use the current configuration, read and update records written by the newer version, and still enforce recorded credential revocations.

If the older executable requires an earlier schema, restore the pre-upgrade recovery set to a new database and installation directory. Use the matching executable, configuration, keys, and any affected consumer configuration. The restored database contains data as of the backup. Keep the upgraded database intact for reconciliation. Review subsequent access changes, including revocations, and apply them to the recovered installation before reopening traffic. Follow the [database recovery procedure](database-upgrades.md#recover-an-unusable-deployment).
