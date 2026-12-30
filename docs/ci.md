# Continuous integration

| Event | Verification | Outcome |
| --- | --- | --- |
| Pull request | Repository security and PR checks, including any selected integration tests | Both GitHub Actions checks must pass to merge. |
| Push to main or a stabilization branch | Package, check the file hashes, run the Linux image, and record its digest | A SHA snapshot becomes available for verification. |
| Nightly or requested full run | Windows and Linux build and package checks, race tests, isolated PostgreSQL integration, packaged SAML interoperability, and upgrade and recovery rehearsal | A successful run records the tested commit and registry digest. |
| RC or stable publication | Verify Full CI and the GitLab OIDC session for the selected commit and digest | An accepted RC can be promoted using the same evidence. |

## Pull request timing

Aim for 1–2 minutes of checks for ordinary code changes and tens of seconds for Markdown-only documentation. Compare the elapsed time to the last required check, including runner queue time.

`Select PR checks` computes the scope once and runs any automation tests. The Linux build and selected PostgreSQL tests then run on independent runners so neither waits for the other. Package recovery and HTTPS acceptance stay with the build that produces their inputs. Editing the PR workflow exercises both runners. The required `PR checks` job accepts only a successful selection and a success for each selected job. Unselected jobs must be skipped. `Repository security` runs independently.

The PR runners and the SHA image build use the same Go module and build cache key inputs. Include `go.mod`, `go.sum` and the contract generator directives so a change to the tools or generation steps can replace a cache that predates them. Each runner still generates its own clients from the checked-out specifications. Packaging must also work from a clean checkout.

In the November 27 rollout, the previous PostgreSQL job took six minutes on PR #194. PR #198 completed the new Linux job in 88 seconds, including a focused PostgreSQL run. These are observations from individual runs. [Previous checks](https://github.com/zhizhun-tech/memberid/actions/runs/45930838965) and [tiered checks](https://github.com/zhizhun-tech/memberid/actions/runs/45938780471).

The PR job selects checks from the complete change set, including removed paths. Documentation runs the title, metadata, and secret checks. Adding a code file to the same PR also selects the Linux build and unit tests. Schema and recovery changes select database upgrade cases. Go changes in identity, management, Admin Portal and OIDC packages select isolation and refresh-token regressions. Maintain these path and test mappings together in `scripts/pr_checks.py`.

Administrator, binding eligibility, organization storage and OIDC enrollment queries can refer to columns absent from historical installations. Changes to these files, the schema 52 fixture, database inputs or the selector itself also run the historical API review, rekey, authentication retirement and delegation export tests. These cases exercise older schemas even though their names do not start with a schema version.

Changes to token issuance, organization claims or refresh also select `TestMemberTokenOrganization`. New or edited top-level tests tagged `integration` run against disposable PostgreSQL. A change to a private helper function or method selects its file's integration tests when all callers stay in that file. This keeps local fixture changes from selecting hundreds of unrelated tests. Cross-file references, including indirect calls, package initialization and uncertain cases still select the package.

Changes to the shared database fixture select all consuming packages. Manual browser fixtures and the opt-in SQL profile use their dedicated prerequisites. The PR log reports the selected package and test names and checks Go's JSON results for an explicit pass for each one. The nightly job continues to run the full PostgreSQL suite.

Release calculation, publication and their Python tests run the automation tests without setting up Node or Go. Packaging inputs select a fresh Linux distribution, checksum verification and a packaged `version` check. The package script, Dockerfile and Docker build context also select a local image build and a containerized version check. Workflows that build a package or image select the corresponding smoke checks. Mixed changes accumulate all applicable checks. Other code and unclassified paths retain the product checks. PR images stay on the runner. Push CI publishes the image after the same smoke check succeeds.

## Nightly failures and release verification

If the registry reports `unknown blob` at the end of a failed SHA image push, CI retries that same tested image after 5 and 15 seconds. Other push errors stop publication immediately. CI records a receipt only when Docker reports a digest for the expected tag and the tested image lists the same repository and digest. Versioned release publication is unchanged.

Full CI is scheduled for 03:17 Beijing time (19:17 UTC on the previous day). Use GitHub Actions notifications for failed runs. Open the failed job and note the selected SHA and digest before investigating. Fix reproducible regressions on a normal PR. For a transient runner failure, rerun the failed jobs for that snapshot.

The full PostgreSQL suite and PR test selections allow 35 minutes per Go package. The OIDC and SAML tests share one package and repeatedly initialize isolated databases under the race detector in Full CI. Two full runs reached 20 minutes with different tests active for only one or two seconds. If a package times out, compare its elapsed time with previous runs and check how long the active test ran before investigating it as a hang.

Full CI also requires **Password manager / Firefox credentials**. A fresh Firefox profile saves two organization-qualified accounts at one HTTPS issuer and selects each account through the browser's autocomplete popup. The check rotates one password, then renames that Member, verifies rejection of the old login and confirms both Member and organization IDs after successful sign-ins. The log names the Firefox version and operation. Pull requests changing the browser fixture exercise it directly.

To reproduce on Linux, point `MEMBERID_TEST_DATABASE_URL` at disposable PostgreSQL and run `xvfb-run -a sh scripts/test-firefox.sh` from the repository root with Go, Firefox, geckodriver, Xvfb, xdotool, OpenSSL, NSS certutil and Python 3 on PATH. The script trusts its one-day issuer only in the temporary profile. It removes the profile and test keys when it exits.

To run the nightly path immediately, choose **Actions → Full CI → Run workflow** on `main`. An empty source selects the main commit for that run. To verify an older snapshot, enter its SHA build `RUN_ID/ATTEMPT`. To recheck a published candidate, enter its RC tag. The workflow pulls the image by digest and compares its executable byte-for-byte with the Linux package used for acceptance.

A release preview reports matching Full CI and GitLab evidence. To run only the GitLab check, open **Actions → GitLab candidate validation → Run workflow** on `main` and supply a SHA build `RUN_ID/ATTEMPT` or RC tag. The Linux job matches the packaged executable to the pinned registry image, runs that image with an unmodified GitLab and checks the authenticated GitLab account. Publication confirmation dispatches missing checks and waits. A missing or skipped session test blocks publication. The release links both attempts under `fullValidation` and `gitlabValidation`. A changed commit or digest requires fresh evidence.

CI uses disposable test systems. Before confirming a version tag, the maintainer must also verify [staging acceptance](releases.md#staging-acceptance) for the same commit and digest. The release workflow checks that the maintainer's confirmation matches the selected build. It has no access to the staging installation or its private records.
