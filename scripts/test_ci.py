import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import ci_image
import full_ci
from pr_checks import select
from run_selected_tests import verify


class PRChecks(unittest.TestCase):
    def test_runtime_grants_alone_exercise_deployed_roles(self):
        selected = json.loads(select(["scripts/runtime-grants.sql"])["integration"])
        self.assertIn("TestIndependentServices", selected["internal/managementserver"])
        self.assertIn("TestOIDCStartsWithoutPhoneCredentials", selected["internal/identityserver"])
        self.assertIn("TestDirectoryCapabilityContinuity", selected["internal/identity"])

    def test_migration_alone_includes_schema_specific_checks(self):
        result = select(["internal/identity/migrations/0061_delegated_consent.sql"])
        selected = json.loads(result["integration"])["internal/identity"]
        for test in ("TestSchema60RenewalPreflight", "TestSchema60OrganizationConsent",
                     "TestSchema60SAMLDisclosure", "TestSchema59ServiceAccountUpgrade",
                     "TestDatabaseUpgradeRecovery"):
            self.assertIn(test, selected)

    def test_historical_administrator_checks_follow_schema_and_query_changes(self):
        historical = {"TestAPIApprovalAuthorityAndReview", "TestAPIReviewRekey",
                      "TestIDAuthenticationRetirement", "TestIDExportDelegation"}
        for path in ("administrators.go", "eligibility.go", "store.go", "oidc_sharing.go",
                     "schema52_fixture.go", "migrations/0062_browser_sign_ins.sql"):
            with self.subTest(path=path):
                selected = json.loads(select(["internal/identity/" + path])["integration"])
                self.assertLessEqual(historical, set(selected["internal/identity"]))
        unrelated = json.loads(select(["internal/oidcprovider/login.go"])["integration"])
        self.assertTrue(historical.isdisjoint(unrelated["internal/identity"]))

    def test_dingtalk_release_during_reconciliation(self):
        test = "TestReconcileContinuesAfterBindingRelease"
        for path in ("store.go", "dingtalk_reconcile.go"):
            with self.subTest(path=path):
                selected = json.loads(select(["internal/identity/" + path])["integration"])
                self.assertIn(test, selected["internal/identity"])
        unrelated = json.loads(select(["internal/identity/administrators.go"])["integration"])
        self.assertNotIn(test, unrelated["internal/identity"])

    def test_portal_database_lifecycle(self):
        for path in ("internal/portalstore/0001_portal.sql", "internal/portalstore/sessions.go",
                     "internal/operatorcli/bff.go", "internal/recovery/backup.go",
                     "internal/recovery/portal.go", "internal/pgtools/dump_connection.go"):
            with self.subTest(path=path):
                selected = json.loads(select([path])["integration"])
                self.assertIn("TestPortalDatabaseLifecycle", selected["internal/operatorcli"])

    def test_documentation_and_mixed_changes(self):
        self.assertEqual(select(["README.md", "docs/releases.md"]),
                         {"code": "false", "automation": "false", "package": "false",
                          "image": "false", "recovery": "false", "native": "false", "integration": ""})
        for path in ("dev/local.py", "dev/test_native_https.py", "scripts/ci-postgres.sh", ".github/workflows/ci.yml"):
            result = select([path])
            self.assertEqual((result["native"], result["package"]), ("true", "true"))
        self.assertEqual(select(["docs/releases.md", "portal/src/app.tsx"])["code"], "true")
        recovery = json.loads(select(["docs/recovery-sessions.sql"])["integration"])
        self.assertIn("TestDatabaseInitRecordsInstalledVersion", recovery["internal/operatorcli"])
        self.assertIn("TestDatabaseUpgradeRecovery", recovery["internal/identity"])
        self.assertIn("TestBackupCheckIndependentOfMigrationTarget", recovery["internal/recovery"])
        self.assertEqual(select(["portal/package-lock.json"])["integration"], "")
        self.assertEqual(select(["scripts/publish_release.py"])["automation"], "true")

    def test_release_automation_and_package_selection(self):
        def checks(*paths):
            return {key for key, value in select(paths).items() if value == "true"}

        for path in ("scripts/release_version.py", "scripts/publish_release.py", "scripts/test_release.py",
                     "scripts/check_migrations.py",
                     ".github/workflows/release.yml"):
            self.assertEqual(checks(path), {"automation"})
        self.assertEqual(checks("packaging/Dockerfile"), {"package", "image"})
        self.assertEqual(checks("packaging/components.py"), {"package", "image", "native"})
        self.assertEqual(checks("packaging/components.json"), {"code", "package", "image", "native"})
        self.assertEqual(checks("packaging/reviewed.sha256"), {"code", "package", "image"})
        self.assertEqual(checks("scripts/compare-image.sh"), {"automation", "package", "image"})
        self.assertEqual(checks("scripts/package.sh"), {"automation", "package", "image", "native"})
        self.assertEqual(checks("packaging/README.md"), {"package"})
        self.assertEqual(checks("unknown/input"), {"code"})
        self.assertEqual(checks("portal/package.json", "scripts/release_version.py", "packaging/Dockerfile"),
                         {"code", "automation", "package", "image"})
        workflow = ".github/workflows/release.yml"
        self.assertEqual(select([workflow], {workflow: "run: docker build ."})["image"], "true")

    def test_targeted_regressions(self):
        changed = ["internal/identity/migrations/0032_example.sql", "internal/oidcprovider/refresh.go"]
        selected = json.loads(select(changed)["integration"])
        self.assertIn("TestDatabaseUpgradeRecovery", selected["internal/identity"])
        self.assertIn("TestSchema30UpgradePreservesOIDCRegistrations", selected["internal/identity"])
        self.assertIn("TestConcurrentRefreshAndExplicitRevocation", selected["internal/oidcprovider"])
        self.assertIn("TestManagementOrganizationIsolationAndEligibility", selected["internal/management"])

    def test_pr_workflow_exercises_both_jobs(self):
        result = select([".github/workflows/ci.yml"])
        self.assertEqual(result["code"], "true")
        tests = json.loads(result["integration"])
        self.assertIn("TestOrganizationIsolationAndExplicitBindings", tests["internal/identity"])
        self.assertIn("TestConcurrentRefreshAndExplicitRevocation", tests["internal/oidcprovider"])

    def test_current_schema_recovery_uses_the_candidate_package(self):
        for path in ("internal/identity/migrations/0044_example.sql", "internal/identity/schema.sql",
                     "internal/identity/database_upgrade.go", "internal/operatorcli/database_upgrade.go",
                     "docs/recovery-sessions.sql",
                     "internal/recovery/backup.go", "internal/interop/saml/acceptance.test.mjs",
                     "internal/interop/management-token.mjs", "scripts/pr_checks.py", ".github/workflows/ci.yml"):
            with self.subTest(path=path):
                result = select([path])
                self.assertEqual((result["package"], result["recovery"]), ("true", "true"))
        self.assertEqual(select(["portal/package.json"])["recovery"], "false")

    def test_sign_in_regressions_without_test_changes(self):
        for name in ("login_entry.html", "login.html", "account_center.html", "recent_organizations.go"):
            tests = json.loads(select(["internal/oidcprovider/" + name])["integration"])["internal/oidcprovider"]
            self.assertIn("TestRecentOrganizationApplicationSignIn", tests)
            self.assertIn("TestSignInAndLinkingUseSeparateActions", tests)
        for name in ("account.html", "account_home.html", "feishu.go", "dingtalk.go"):
            tests = json.loads(select(["internal/oidcprovider/" + name])["integration"])["internal/oidcprovider"]
            self.assertIn("TestLinkAnotherProviderAndSignIn", tests)
            self.assertNotIn("TestRecentOrganizationApplicationSignIn", tests)

    def test_organization_claim_changes(self):
        changed = """internal/operatorcli/configure.go docs/admin-portal.md docs/oidc.md internal/managementapi/oidc_applications.go
            internal/identity/oidc_client_policy.go internal/identity/oidc_clients.go
            internal/oidcprovider/application_launch_integration_test.go internal/oidcprovider/dingtalk_integration_test.go
            internal/oidcprovider/http.go internal/oidcprovider/http_integration_test.go internal/oidcprovider/model.go
            internal/oidcprovider/oidc_applications_integration_test.go internal/oidcprovider/organization_claim_integration_test.go
            internal/oidcprovider/storage.go portal/src/OIDCApplications.tsx""".split()
        for paths in (changed, ["internal/oidcprovider/storage.go"], ["internal/oidcprovider/refresh.go"]):
            result = json.loads(select(paths)["integration"])
            self.assertIn("TestMemberTokenOrganization", result["internal/oidcprovider"])

    def test_changed_test_and_shared_helper(self):
        path = "internal/oidcprovider/http_integration_test.go"
        current = Path(path).read_text(encoding="utf-8")
        for before, expected in ((current.replace("TestFactorSubjectAndAuthenticationAge(", "TestOldName("),
                                  "TestFactorSubjectAndAuthenticationAge"),
                                 (current.replace("func newFixture(", "func oldFixture("),
                                  "TestMemberTokenOrganization")):
            tests = json.loads(select([path], {path: before})["integration"])["internal/oidcprovider"]
            self.assertIn(expected, tests)
            self.assertNotIn("TestManagementQueryProfile", tests)

    def test_local_helper_runs_its_file_but_shared_or_uncertain_changes_run_the_package(self):
        header = "//go:build integration\n\npackage example\n"
        with TemporaryDirectory() as folder:
            path = Path(folder) / "local_test.go"
            other = path.with_name("other_test.go")

            def selected(helper, indirect="", sibling=""):
                current = (header + helper + "\n" + indirect + "\n"
                           "func TestLocal(t *testing.T) { local() }\nfunc TestAnother(t *testing.T) {}\n")
                path.write_text(current, encoding="utf-8")
                other.write_text(header + "func TestOther(t *testing.T) { " + sibling + " }\n", encoding="utf-8")
                previous = {path.as_posix(): current.replace("before()", "after()")}
                return json.loads(select(list(previous), previous)["integration"])[path.parent.as_posix()]

            helper = "func local() { before() }"
            self.assertEqual(selected(helper), ["TestAnother", "TestLocal"])
            method = "func (f fixture) local() { before() }"
            self.assertEqual(selected(method, "func wrapper() { f.local() }"), ["TestAnother", "TestLocal"])
            for args in ((helper, "", "local()"), (helper, "func shared() { local() }", "shared()"),
                         ("func init() { before() }",), (method, "type caller interface { local() }"),
                         (method, "", "f.local()"),
                         ("var local = before()",)):
                with self.subTest(args=args):
                    self.assertIn("TestOther", selected(*args))

    def test_expected_results_require_named_pass_in_correct_package(self):
        selection = {"internal/example": ["TestSelected"]}
        event = {"Package": "github.com/zhizhun-tech/memberid/internal/example", "Test": "TestSelected",
                 "Action": "pass"}
        verify(selection, [json.dumps(event)])
        for changes in ({"Action": "skip"}, {"Action": "fail"}, {"Test": "TestOther"}, {"Package": "other"}):
            with self.assertRaisesRegex(ValueError, "TestSelected"):
                verify(selection, [json.dumps(event | changes)])


class SnapshotPush(unittest.TestCase):
    repo = "ghcr.io/example/memberid"
    tag = "sha-" + "1" * 40
    image = repo + ":" + tag
    digest = "sha256:" + "2" * 64
    success = subprocess.CompletedProcess([], 0, f"{tag}: digest: {digest} size: 1153\n")
    missing = subprocess.CompletedProcess([], 1, "layer: Pushed\nunknown blob\n")

    def test_retry_same_snapshot_and_check_digest(self):
        pinned = self.repo + "@" + self.digest
        with (patch.object(ci_image.time, "sleep") as sleep,
              patch.object(subprocess, "run", side_effect=[self.missing, self.success]) as run,
              patch.object(subprocess, "check_output", return_value=json.dumps([pinned])) as inspect):
            self.assertEqual(ci_image.push_snapshot(self.image), pinned)
            self.assertEqual([call.args[0] for call in run.call_args_list], [["docker", "push", self.image]] * 2)
            self.assertIn(self.image, inspect.call_args.args[0])
            sleep.assert_called_once()

    def test_bound_retries_and_stop_on_other_errors(self):
        denied = subprocess.CompletedProcess([], 1, "denied\n")
        for failures in ([denied], [self.missing, denied], [self.missing] * 3):
            with (patch.object(ci_image.time, "sleep") as sleep,
                  patch.object(subprocess, "run", side_effect=failures) as run,
                  self.assertRaises(subprocess.CalledProcessError)):
                ci_image.push_snapshot(self.image)
            self.assertEqual(run.call_count, len(failures))
            self.assertEqual(sleep.call_count, len(failures) - 1)

    def test_no_receipt_for_missing_or_mismatched_digest(self):
        for result in (self.success, subprocess.CompletedProcess([], 0, "layer: Pushed\n")):
            with (patch.object(subprocess, "run", return_value=result) as run,
                  patch.object(subprocess, "check_output", return_value='["ghcr.io/other@' + self.digest + '"]'),
                  self.assertRaises(ValueError)):
                ci_image.push_snapshot(self.image)
            run.assert_called_once()


class FullValidation(unittest.TestCase):
    repo = "example/memberid"
    sha = "1" * 40
    digest = "sha256:" + "2" * 64

    def test_trusts_only_the_matching_completed_job(self):
        run = {"path": ".github/workflows/full.yml", "event": "schedule", "head_branch": "main",
               "head_repository": {"full_name": self.repo}, "conclusion": "success"}
        job = {"name": f"Full validation {self.sha} {self.digest}", "conclusion": "success"}
        firefox = {"name": "Password manager / Firefox credentials", "conclusion": "success"}
        with patch.object(full_ci, "api", side_effect=lambda path: {"jobs": [job, firefox]} if "/jobs?" in path else run):
            self.assertTrue(full_ci.exact_run(self.repo, "42/1", self.sha, self.digest))
            with patch.dict(firefox, {"conclusion": "skipped"}):
                self.assertFalse(full_ci.exact_run(self.repo, "42/1", self.sha, self.digest))
            self.assertFalse(full_ci.exact_run(self.repo, "42/1", "3" * 40, self.digest))
            self.assertFalse(full_ci.exact_run(self.repo, "42/1", self.sha, "sha256:" + "4" * 64))
            job["conclusion"] = "skipped"
            self.assertFalse(full_ci.exact_run(self.repo, "42/1", self.sha, self.digest))
            job["conclusion"] = "success"
            for key, value in (("path", ".github/workflows/ci.yml"), ("event", "pull_request"),
                               ("head_branch", "other"), ("conclusion", "failure")):
                with patch.dict(run, {key: value}):
                    self.assertFalse(full_ci.exact_run(self.repo, "42/1", self.sha, self.digest))

    def test_preview_dispatch_reuse_and_failure(self):
        url = "https://github.com/" + self.repo + "/actions/runs/42"
        with patch.object(full_ci, "gh") as gh, patch.object(full_ci, "exact_run") as exact:
            exact.return_value = False
            gh.return_value = ""
            self.assertIsNone(full_ci.validated_run(self.repo, "10/1", self.sha, self.digest, publish=False))
            self.assertEqual(gh.call_count, 1)
            gh.return_value = url + "/attempts/2"
            exact.side_effect = [False, True]
            self.assertEqual(full_ci.validated_run(self.repo, "10/1", self.sha, self.digest, publish=True), "42/2")
            for accepted in (True, False):
                gh.side_effect = ["", "42"]
                exact.side_effect = [False, accepted]
                with patch.object(full_ci, "api", return_value={"status": "completed", "run_attempt": 1}):
                    if accepted:
                        self.assertEqual(full_ci.validated_run(self.repo, "10/1", self.sha, self.digest, publish=True), "42/1")
                    else:
                        with self.assertRaisesRegex(ValueError, "did not validate"):
                            full_ci.validated_run(self.repo, "10/1", self.sha, self.digest, publish=True)

    def test_gitlab_requires_exact_candidate_and_successful_session_step(self):
        run = {"path": ".github/workflows/gitlab-candidate.yml", "event": "workflow_dispatch", "head_branch": "main",
               "head_repository": {"full_name": self.repo}, "conclusion": "success"}
        step = {"name": "Verify the GitLab application session", "conclusion": "success"}
        session = {"name": "GitLab OIDC session", "conclusion": "success", "steps": [step]}
        evidence = {"name": f"GitLab validation {self.sha} {self.digest}", "conclusion": "success"}
        jobs = [evidence, session]
        with patch.object(full_ci, "api", side_effect=lambda path: {"jobs": jobs} if "/jobs?" in path else run):
            def accepted(sha=self.sha, digest=self.digest):
                return full_ci.exact_run(self.repo, "12/3", sha, digest, full_ci.GITLAB)
            self.assertTrue(accepted())
            with patch.object(full_ci, "gh") as dispatch:
                self.assertEqual(full_ci.validated_run(self.repo, "0.1.0-rc.1", self.sha, self.digest, "12/3",
                                                       publish=True, check=full_ci.GITLAB), "12/3")
                dispatch.assert_not_called()
            self.assertFalse(accepted(sha="f" * 40))
            self.assertFalse(accepted(digest="sha256:" + "f" * 64))
            for target, fields in ((step, {"conclusion": "skipped"}), (session, {"conclusion": "failure"}),
                                   (session, {"steps": []}), (evidence, {"conclusion": "skipped"}),
                                   (run, {"event": "schedule"}), (run, {"path": ".github/workflows/full.yml"})):
                with patch.dict(target, fields):
                    self.assertFalse(accepted())

    def test_gitlab_preview_and_dispatch_use_the_candidate_workflow(self):
        check = full_ci.GITLAB
        with (patch.object(full_ci, "gh") as gh, patch.object(full_ci, "exact_run") as exact,
              patch.object(full_ci, "api", return_value={"status": "completed", "run_attempt": 1})):
            exact.return_value = False
            gh.return_value = ""
            self.assertIsNone(full_ci.validated_run(self.repo, "10/1", self.sha, self.digest, publish=False, check=check))
            self.assertEqual(gh.call_count, 1)
            gh.side_effect = ["", "43"]
            exact.side_effect = [False, True]
            result = full_ci.validated_run(self.repo, "10/1", self.sha, self.digest, publish=True, check=check)
            self.assertEqual(result, "43/1")
            self.assertIn(f"repos/{self.repo}/actions/workflows/gitlab-candidate.yml/dispatches", gh.call_args.args)
