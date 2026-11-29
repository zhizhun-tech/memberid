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
    "internal/oidcprovider": ["TestRefreshRotationAndScopeNarrowing", "TestConcurrentRefreshRevokesFamily"],
}
OPT_IN = {"TestConsoleBrowserFixture", "TestConsoleQueryProfile", "TestFeishuTopLevelBrowser"}
CLAIM_PATHS = {"internal/oidcprovider/" + name + ".go" for name in ("http", "model", "storage", "refresh")}
UPGRADE = re.compile(r"Test(?:DatabaseUpgrade|Schema[0-9]+Upgrade|InitializationRefuses)")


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


def integration_tests(paths, previous):
    selected = {}

    def add(directory, names):
        selected.setdefault(directory, set()).update(names)

    if any(path.startswith(("internal/identity/", "internal/oidcprovider/", "internal/management/",
                            "internal/console/")) and path.endswith(".go") for path in paths):
        for directory, names in ISOLATION.items():
            add(directory, names)
    if CLAIM_PATHS.intersection(paths):
        add("internal/oidcprovider", ["TestMemberTokenOrganization"])
    if any(any(fnmatch.fnmatchcase(path, pattern) for pattern in (
            "internal/identity/*database*", "internal/identity/migrations/*", "internal/identity/*.sql",
            "internal/identity/testdata/*.sql", "internal/recovery/*", "cmd/memberid/database*",
            "docs/recovery-sessions.sql", "scripts/test-integration.sh")) for path in paths):
        add("internal/identity", [name for name in package_tests("internal/identity") if UPGRADE.match(name)])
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
        if helpers != old_helpers:
            add(directory, package_tests(directory))
        else:
            add(directory, [test for test, body in tests.items() if old_tests.get(test) != body])
    return {directory: sorted(names) for directory, names in sorted(selected.items()) if names}


def select(paths, previous=None):
    docs = all(path in {"README.md", "AGENTS.md", "CONTRIBUTING.md"} or
               (path.startswith("docs/") and path.endswith(".md")) for path in paths)
    automation = any(path.startswith((".github/workflows/", "scripts/")) for path in paths)
    tests = integration_tests(paths, previous or {})
    return {"code": str(not docs).lower(), "automation": str(automation).lower(),
            "integration": json.dumps(tests, separators=(",", ":")) if tests else ""}


if __name__ == "__main__":
    base, head = sys.argv[1:]
    base = subprocess.check_output(["git", "merge-base", base, head], text=True).strip()
    changes = subprocess.check_output(["git", "diff", "--no-renames", "--name-status", "-z", base, head])
    fields = os.fsdecode(changes).split("\0")
    paths, previous = [], {}
    for status, name in zip(fields[::2], fields[1::2]):
        paths.append(name)
        if status != "A" and name.endswith("_test.go"):
            previous[name] = subprocess.check_output(["git", "show", base + ":" + name]).decode("utf-8")
    for key, value in select(paths, previous).items():
        print(f"{key}={value}")
