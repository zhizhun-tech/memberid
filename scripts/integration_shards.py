"""Split only the long-running OIDC package and keep Go's default test discovery."""

import json
import subprocess
import sys


def groups(revision):
    # The workflow on main can select an older image whose scripts only run the full suite.
    if not subprocess.check_output(["git", "ls-tree", "--name-only", revision, "--", "scripts/integration_shards.py"]):
        return ["all"]
    return ["oidc_a_l", "oidc_rest", "other"]


def targets(group, flags):
    oidc = "github.com/zhizhun-tech/memberid/internal/oidcprovider"
    # Both filters match top-level names, so all subtests run with their parent.
    split = "^Test[A-L]"
    if group == "oidc_a_l":
        return ["-run=" + split, oidc]
    if group == "oidc_rest":
        return ["-skip=" + split, oidc]
    if group == "other":
        build = [flag for flag in flags if flag == "-race" or flag.startswith("-tags=")]
        packages = subprocess.check_output(["go", "list", *build, "./..."], text=True).splitlines()
        return [package for package in packages if package != oidc]
    if group == "all":
        return ["./..."]
    raise ValueError(f"Unknown PostgreSQL test group {group}")


if __name__ == "__main__":
    print("groups=" + json.dumps(groups(sys.argv[1])))
