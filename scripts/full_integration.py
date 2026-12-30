"""Report Full CI timings from the same Go test process that gates the image."""

import json
import os
import subprocess
import sys
import time

from integration_shards import targets


def timings(lines):
    packages, tests = [], []
    output = {}
    for line in lines:
        event = json.loads(line)
        action = event["Action"]
        package = event.get("Package", "").removeprefix("github.com/zhizhun-tech/memberid/")
        test = event.get("Test")
        if action == "build-output":
            print(event["Output"], end="")
        elif action == "output":
            # Keep diagnostics for failing packages without publishing successful test chatter.
            output.setdefault(package, []).append(event["Output"])
        elif action in ("pass", "fail", "skip"):
            seconds = event.get("Elapsed", 0)
            if not test:
                messages = output.pop(package, [])
                if action == "fail":
                    print("".join(messages), end="")
                if action != "skip":
                    packages.append((seconds, package))
            elif action != "skip" and "/" not in test:
                # A top-level test already includes its subtests.
                tests.append((seconds, f"{package}.{test}"))
                print(f"{action} {package}.{test} {seconds:.3f}s", flush=True)
    return packages, tests


def summary(packages, tests, elapsed, startup, group="all"):
    rows = [f"### PostgreSQL integration ({group})", "",
            f"Cluster startup {startup} s · Go test wall time {elapsed:.2f} s · {len(tests)} top-level tests", "",
            "Package times overlap when Go runs packages concurrently.", ""]
    for title, entries in [("Package", sorted(packages, reverse=True)),
                           ("Slowest top-level tests", sorted(tests, reverse=True)[:20])]:
        rows.extend([f"| {title} | Seconds |", "| --- | ---: |"])
        rows.extend(f"| `{name}` | {seconds:.3f} |" for seconds, name in entries)
        rows.append("")
    return "\n".join(rows)


if __name__ == "__main__":
    start = time.monotonic()
    group = os.environ.get("MEMBERID_TEST_GROUP", "all")
    flags = sys.argv[1:]
    command = ["go", "test", "-json", "-count=1", *flags, *targets(group, flags)]
    with subprocess.Popen(command, stdout=subprocess.PIPE, encoding="utf-8") as process:
        packages, tests = timings(process.stdout)
    report = summary(packages, tests, time.monotonic() - start, os.environ["MEMBERID_PG_START_SECONDS"], group)
    print(report)
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as file:
        file.write(report)
    if group != "all" and "GITHUB_OUTPUT" in os.environ:
        # A global top 20 can only contain entries from a group's own top 20.
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as file:
            print(f"{group}=" + json.dumps(sorted(tests, reverse=True)[:20]), file=file)
    sys.exit(process.returncode)
