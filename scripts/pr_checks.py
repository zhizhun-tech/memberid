"""Select PR checks from both sides of a rename and the complete PR diff."""

import fnmatch
import json
import os
from pathlib import Path
import re
import subprocess
import sys


ISOLATION = {
    "internal/identity": ["TestOrganizationIsolationAndExplicitBindings"],
    "internal/management": ["TestManagementOrganizationIsolationAndEligibility"],
    "internal/oidcprovider": ["TestRefreshRotationAndScopeNarrowing", "TestConcurrentRefreshAndExplicitRevocation"],
}
OPT_IN = {"TestManagementQueryProfile", "TestFeishuTopLevelBrowser"}
CLAIM_PATHS = {"internal/oidcprovider/" + name + ".go" for name in ("http", "model", "storage", "refresh")}
UPGRADE = re.compile(r"Test(?:DatabaseUpgrade|Schema[0-9]+|InitializationRefuses)")
DATABASE_INPUTS = (
    "internal/identity/*database*", "internal/identity/migrations/*", "internal/identity/*.sql",
    "internal/identity/testdata/*.sql", "internal/recovery/*", "internal/operatorcli/database*",
    "internal/testbuild/migration_target.go", "docs/recovery-sessions.sql",
    "scripts/update_recovery_sql.py", "scripts/test-integration.sh", "scripts/run-integration.sh",
    "dev/postgres.mjs", "scripts/native-integration.mjs", "scripts/ci-postgres.sh", "internal/pgtools/*",
)
RELEASE_AUTOMATION = {
    "scripts/check_migrations.py", "scripts/ci_image.py", "scripts/full_ci.py", "scripts/publish_release.py",
    "scripts/release_version.py", "scripts/test_release.py", "scripts/test_ci.py",
    ".github/workflows/release.yml",
}


def declarations(source):
    """Index top-level declarations in gofmt-formatted integration test files."""
    tests, helpers = {}, []
    for block in re.split(r"(?=^(?:func|var|const|type)\s)", source, flags=re.M):
        test = re.match(r"func (Test[A-Z0-9_]\w*)\(", block)
        if test:
            if test[1] not in OPT_IN:
                tests[test[1]] = block
        elif re.match(r"(?:func|var|const|type)\s", block):
            helpers.append(block)
    return tests, helpers


def package_tests(directory):
    for path in sorted(Path(directory).glob("*_test.go")):
        source = path.read_text(encoding="utf-8")
        if "//go:build integration" in source.splitlines()[:5]:
            yield from declarations(source)[0]


def local_helpers(path, helpers, old_helpers, previous):
    """Keep private helper chains local only when no reference escapes the file."""
    private = re.compile(r"func (?:\([^)\n]+\) )?([a-z]\w*)\(")
    names = set()
    for block in set(helpers) ^ set(old_helpers):
        match = private.match(block)
        if not match or match[1] == "init":
            return False
        names.add(match[1])
    if not names:
        return False
    # Follow callers in both versions. A method can also be used implicitly
    # through an interface, so count its name in any declaration as a reference.
    while True:
        reference = re.compile(r"\b(?:" + "|".join(names) + r")\b")
        before = len(names)
        for block in helpers + old_helpers:
            if reference.search(block):
                match = private.match(block)
                if not match or match[1] == "init":
                    return False
                names.add(match[1])
        if len(names) == before:
            break
    for sibling in path.parent.glob("*.go"):
        if sibling != path and reference.search(sibling.read_text(encoding="utf-8")):
            return False
    return not any(reference.search(source) for name, source in previous.items()
                   if Path(name).parent == path.parent and Path(name) != path)


def integration_tests(paths, previous, database_changed):
    selected = {}

    def add(directory, names):
        selected.setdefault(directory, set()).update(names)

    if ".github/workflows/ci.yml" in paths or any(
            path.startswith(("internal/identity/", "internal/oidcprovider/", "internal/management/",
                            "internal/portalbff/", "internal/managementapi/")) and path.endswith(".go") for path in paths):
        for directory, names in ISOLATION.items():
            add(directory, names)
    issuer = {Path(path).name for path in paths if Path(path).parent.as_posix() == "internal/oidcprovider"}
    login = issuer.intersection({"login.html", "login_entry.html", "account_center.html", "account_list.html",
                                 "login.go", "direct_login.go", "oidc_login.go", "page.go", "recent_organizations.go"})
    if login:
        add("internal/oidcprovider", ["TestOIDCOrganizationChoiceBeforeAuthentication", "TestOIDCOrganizationLaunch",
                                      "TestDirectAuthenticationLocksOrganization", "TestRecentOrganizationsFollowCompletedSignIns",
                                      "TestRecentOrganizationApplicationSignIn"])
    if login or issuer.intersection({"account.html", "account_home.html", "account_layout.html", "account.go",
                                      "account_home.go", "dingtalk.go", "feishu.go", "external_login_callback.go"}):
        add("internal/oidcprovider", ["TestSignInAndLinkingUseSeparateActions", "TestLinkAnotherProviderAndSignIn",
                                      "TestAccountLinkKeepsOrganizationsIndependent", "TestPersonalReauthenticationKeepsMember"])
    if CLAIM_PATHS.intersection(paths):
        add("internal/oidcprovider", ["TestMemberTokenOrganization"])
    if "internal/identity/store.go" in paths or "internal/identity/dingtalk_reconcile.go" in paths:
        add("internal/identity", ["TestReconcileContinuesAfterBindingRelease"])
    if "scripts/runtime-grants.sql" in paths:
        # Use the deployed roles, including tests that require CREATEROLE.
        add("internal/managementserver", ["TestIndependentServices"])
        add("internal/identityserver", ["TestOIDCStartsWithoutPhoneCredentials"])
        add("internal/identity", ["TestAPIResourceRecovery", "TestDirectoryCapabilityContinuity",
                                  "TestDomainReviewEvidence", "TestServiceTrustParallelWithdrawal"])
    if database_changed:
        add("internal/operatorcli", ["TestDatabaseInitRecordsInstalledVersion"])
        add("internal/identity", [name for name in package_tests("internal/identity") if UPGRADE.match(name)])
        add("internal/recovery", ["TestBackupCheckIndependentOfMigrationTarget"])
    # These pre-cutover fixtures use administrator queries but have no schema prefix.
    if database_changed or any(path in {
        "internal/identity/administrators.go", "internal/identity/eligibility.go",
        "internal/identity/store.go", "internal/identity/oidc_sharing.go",
        "internal/identity/schema52_fixture.go", "scripts/pr_checks.py",
    } for path in paths):
        add("internal/identity", ["TestAPIApprovalAuthorityAndReview", "TestAPIReviewRekey",
                                  "TestIDAuthenticationRetirement", "TestIDExportDelegation"])
    if any(path.startswith(("internal/portalstore/", "internal/operatorcli/bff", "internal/pgtools/"))
           or path in {"internal/recovery/backup.go", "internal/recovery/portal.go"} for path in paths):
        add("internal/operatorcli", ["TestPortalDatabaseLifecycle"])
    if any(path.startswith("internal/testdb/") for path in paths):
        directories = {path.parent.as_posix() for root in ("cmd", "internal")
                       for path in Path(root).rglob("*_integration_test.go")}
        for directory in directories:
            add(directory, package_tests(directory))
    for name in paths:
        if not name.endswith("_test.go"):
            continue
        path = Path(name)
        current = path.read_text(encoding="utf-8") if path.is_file() else ""
        old = previous.get(name, "")
        if not any("//go:build integration" in s.splitlines()[:5] for s in (old, current)):
            continue
        directory = path.parent.as_posix()
        tests, helpers = declarations(current)
        old_tests, old_helpers = declarations(old)
        if helpers == old_helpers:
            add(directory, [test for test, body in tests.items() if old_tests.get(test) != body])
        elif tests and "TestMain" not in tests and local_helpers(path, helpers, old_helpers, previous):
            add(directory, tests)
        else:
            add(directory, package_tests(directory))
    return {directory: sorted(names) for directory, names in sorted(selected.items()) if names}


def select(paths, previous=None):
    previous = previous or {}
    product = False
    package = False
    image = False
    for path in paths:
        if path in {"README.md", "AGENTS.md", "CONTRIBUTING.md"} or (path.startswith("docs/") and path.endswith(".md")):
            continue
        if path.startswith(".github/workflows/"):
            # Inspect both versions: removing a build command also affects its checks.
            file = Path(path)
            workflow = previous.get(path, "") + "\n" + (file.read_text(encoding="utf-8") if file.is_file() else "")
            package |= "scripts/package.sh" in workflow
            image |= any(command in workflow for command in ("docker build", "scripts/smoke-package.sh"))
        if path in RELEASE_AUTOMATION:
            continue
        if path in {"scripts/package.sh", "scripts/smoke-package.sh", "scripts/compare-image.sh",
                    "packaging/Dockerfile", "packaging/dockerignore", "packaging/components.py",
                    "packaging/components.json", "packaging/reviewed.sha256"}:
            image = True
            product |= path in {"packaging/components.json", "packaging/reviewed.sha256"}
        elif path == "packaging/schemas_test.go":
            product = True
        elif path.startswith("packaging/"):
            package = True
        else:
            product = True
    automation = any(path.startswith((".github/workflows/", "scripts/")) for path in paths)
    database_changed = any(fnmatch.fnmatchcase(path, pattern) for path in paths for pattern in DATABASE_INPUTS)
    recovery = database_changed or any(
        path.startswith("internal/interop/saml/") or path in (
            "internal/interop/management-token.mjs", "scripts/pr_checks.py", ".github/workflows/ci.yml",
        ) for path in paths)
    tests = integration_tests(paths, previous, database_changed)
    native = any(path.startswith("dev/") or path in {
        "scripts/ci-postgres.sh", ".github/workflows/ci.yml", ".github/workflows/full.yml", "scripts/package.sh",
        "packaging/components.py", "packaging/components.json",
    } for path in paths)
    return {"code": str(product).lower(), "automation": str(automation).lower(), "native": str(native).lower(),
            "package": str(package or image or recovery or native).lower(), "image": str(image).lower(),
            "recovery": str(recovery).lower(),
            "integration": json.dumps(tests, separators=(",", ":")) if tests else ""}


if __name__ == "__main__":
    base, head = sys.argv[1:]
    base = subprocess.check_output(["git", "merge-base", base, head], text=True).strip()
    changes = subprocess.check_output(["git", "diff", "--no-renames", "--name-status", "-z", base, head])
    fields = os.fsdecode(changes).split("\0")
    paths, previous = [], {}
    for status, name in zip(fields[::2], fields[1::2]):
        paths.append(name)
        if status != "A" and (name.endswith("_test.go") or name.startswith(".github/workflows/")):
            previous[name] = subprocess.check_output(["git", "show", base + ":" + name]).decode("utf-8")
    for key, value in select(paths, previous).items():
        print(f"{key}={value}")
