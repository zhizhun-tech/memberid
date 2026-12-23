"""Run the PR's selected PostgreSQL tests and verify each Go test result."""

import json
import os
import subprocess
import sys


def verify(selected, events):
    expected = {("github.com/zhizhun-tech/memberid/" + package, name): "missing"
                for package, names in selected.items() for name in names}
    for line in events:
        event = json.loads(line)
        key = event.get("Package"), event.get("Test")
        if key in expected and event["Action"] in {"pass", "skip", "fail"}:
            expected[key] = event["Action"]
        if event["Action"] in {"output", "build-output"}:
            print(event["Output"], end="")
    failures = [f"{package}/{name}: {result}" for (package, name), result in expected.items() if result != "pass"]
    if failures:
        raise ValueError("Selected tests did not pass:\n" + "\n".join(failures))


if __name__ == "__main__":
    selected = json.loads(os.environ["MEMBERID_TEST_SELECTION"])
    if sys.argv[1:] == ["--verify"]:
        verify(selected, sys.stdin)
        sys.exit(0)
    for package, tests in selected.items():
        print(f"Selected {package}: {', '.join(tests)}", flush=True)
    names = sorted({name for tests in selected.values() for name in tests})
    # A protocol change can select almost the entire package. Match the
    # per-package limit used by the full integration run.
    args = ["go", "test", "-json", "-tags=integration", "-count=1", "-timeout=35m",
            "-run", "^(" + "|".join(names) + ")$"] + ["./" + package for package in selected]
    with subprocess.Popen(args, stdout=subprocess.PIPE, encoding="utf-8") as process:
        try:
            verify(selected, process.stdout)
        except ValueError as error:
            sys.exit(str(error))
        sys.exit(process.wait())
