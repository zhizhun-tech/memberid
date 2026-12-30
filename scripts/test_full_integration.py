"""Check the Full CI report with interleaved Go test events."""

import io
import json
import subprocess
from contextlib import redirect_stdout
import unittest
from unittest.mock import patch

from full_integration import timings, summary
from integration_shards import groups, targets


class IntegrationGroups(unittest.TestCase):
    def test_select_groups_from_the_tested_revision(self):
        with patch("integration_shards.subprocess.check_output", return_value="") as git:
            self.assertEqual(groups("old"), ["all"])
            self.assertIn("old", git.call_args.args[0])
            git.return_value = "scripts/integration_shards.py\n"
            self.assertEqual(groups("new"), ["oidc_a_l", "oidc_rest", "other"])

    def test_oidc_groups_are_complements(self):
        left, package = targets("oidc_a_l", [])
        right, other_package = targets("oidc_rest", [])
        self.assertEqual(package, other_package)
        self.assertTrue(package.endswith("/internal/oidcprovider"))
        self.assertEqual(left, "-run=^Test[A-L]")
        self.assertEqual(right, "-skip=^Test[A-L]")
        with self.assertRaises(ValueError):
            targets("unknown", [])

    def test_other_includes_new_packages_and_propagates_listing_errors(self):
        oidc = "github.com/zhizhun-tech/memberid/internal/oidcprovider"
        with patch("integration_shards.subprocess.check_output", return_value=f"first\n{oidc}\nnew\n") as go:
            self.assertEqual(targets("other", ["-race", "-tags=integration", "-timeout=35m"]), ["first", "new"])
            self.assertEqual(go.call_args.args[0], ["go", "list", "-race", "-tags=integration", "./..."])
            go.side_effect = subprocess.CalledProcessError(1, ["go", "list"])
            with self.assertRaises(subprocess.CalledProcessError):
                targets("other", [])


class IntegrationTimings(unittest.TestCase):
    def test_interleaved_packages_and_failed_test(self):
        def event(package, action, test="", seconds=0, output=""):
            return json.dumps(dict(Package=package, Action=action, Test=test, Elapsed=seconds, Output=output))

        lines = [
            event("one", "output", output="passing test output"),
            event("two", "output", output="failure details"),
            event("two", "fail", "TestLogin/case", 1.5),
            event("one", "pass", "TestLogin", 3),
            event("one", "skip", "TestSkipped", 9),
            event("one", "pass", seconds=4),
            event("two", "fail", "TestLogin", 2),
            event("two", "fail", seconds=2.5),
            event("three", "build-output", output="compiler error"),
        ]
        log = io.StringIO()
        with redirect_stdout(log):
            packages, tests = timings(lines)
        self.assertIn("failure details", log.getvalue())
        self.assertIn("compiler error", log.getvalue())
        self.assertNotIn("passing test output", log.getvalue())
        self.assertCountEqual(packages, [(4, "one"), (2.5, "two")])
        self.assertCountEqual(tests, [(3, "one.TestLogin"), (2, "two.TestLogin")])
        report = summary(packages, tests, 5, "0.37")
        self.assertIn("0.37 s", report)
        self.assertIn("5.00 s", report)
        self.assertNotIn("failure details", report)

    def test_keep_only_the_slowest_twenty_tests_but_all_packages(self):
        report = summary([(i, f"pkg{i}") for i in range(25)],
                         [(i, f"pkg.Test{i}") for i in range(25)], 26, "1.20")
        self.assertEqual(report.count("pkg.Test"), 20)
        self.assertLess(report.index("pkg.Test24"), report.index("pkg.Test5"))
        self.assertNotIn("pkg.Test4", report)
        self.assertIn("pkg0", report)
