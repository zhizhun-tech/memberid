"""Keep released migration files intact in the index or a selected commit."""

import json
import os
import re
import subprocess
import sys

from ci_image import gh, release_receipt
from release_version import NUMBER, git


RELEASE = re.compile(rf"{NUMBER}\.{NUMBER}\.{NUMBER}(?:-(?:beta|rc)(?:\.{NUMBER})?)?")
DATABASES = {
    "schemaVersion": ("internal/identity/migrations", "internal/identity/schema.sql",
                      "internal/identity/testdata/schema26.sql"),
    "bffSchemaVersion": (":(glob)internal/portalstore/*.sql",),
}


def check(tag, key, version, candidate=None):
    """Treat a rename as deletion plus addition, including across version numbers."""
    paths = DATABASES[key]
    target = ["--cached"] if candidate is None else [candidate]
    changed = git("diff", "--no-renames", "--name-only", "-z", f"refs/tags/{tag}", *target, "--", *paths)
    for path in filter(None, changed.split("\0")):
        number = re.fullmatch(r"([0-9]{4})_.+\.sql", path.rsplit("/", 1)[-1])
        if not number or int(number[1]) != version + 1:
            raise ValueError(f"{tag} freezes {key} through {version}: {path}. "
                             f"Keep released files intact and use version {version + 1}.")


def check_staged():
    paths = [path for group in DATABASES.values() for path in group]
    if not git("diff", "--cached", "--no-renames", "--name-only", "--", *paths):
        return
    tags = git("-c", "versionsort.suffix=-beta", "-c", "versionsort.suffix=-rc",
               "tag", "--list", "--sort=-version:refname").splitlines()
    tag = next((name for name in tags if RELEASE.fullmatch(name)), None)
    if not tag:
        raise ValueError("No local release baseline for staged migrations. Fetch release tags with git fetch --tags.")
    manifest = json.loads(git("show", f"refs/tags/{tag}:packaging/components.json"))
    for key in DATABASES:
        check(tag, key, manifest[key])


def check_published(repo, candidate):
    pages = json.loads(gh("api", "--paginate", "--slurp", f"repos/{repo}/releases?per_page=100"))
    records = []
    for page in pages:
        for release in page:
            tag = release["tag_name"]
            if release["draft"] or not release["published_at"] or not RELEASE.fullmatch(tag):
                continue
            receipt = release_receipt(release, tag)
            if not receipt.get("schemaVersion"):
                raise ValueError(f"Missing schema version for {tag}")
            records.append(receipt)

    # A maintenance release can be newer in time and still ship an older schema.
    for key in DATABASES:
        record = max(records, key=lambda row: row.get(key, 0), default=None)
        if not record or not record.get(key):
            raise ValueError(f"No published release baseline for {key}")
        tag, version = record["version"], record[key]
        if git("rev-parse", "--verify", f"refs/tags/{tag}^{{commit}}") != record["commit"]:
            raise ValueError(f"Release receipt and tag disagree for {tag}")
        print(f"Checking {key} through {version} from {tag} against {candidate}")
        check(tag, key, version, candidate)


if __name__ == "__main__":
    try:
        if sys.argv[1:] == ["--staged"]:
            check_staged()
        elif sys.argv[1:] == ["--published"]:
            check_published(os.environ["GITHUB_REPOSITORY"], "HEAD")
        else:
            sys.exit("Use --staged or --published")
    except (ValueError, KeyError, OSError, subprocess.CalledProcessError) as error:
        sys.exit(f"Migration check failed: {error}")
