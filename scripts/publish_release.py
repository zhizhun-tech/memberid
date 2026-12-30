"""Manually publish the exact image selected by a CI run or a tested RC."""

import base64
import hashlib
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request

from check_migrations import check_published
from ci_image import api, from_release, from_run
from full_ci import FULL, GITLAB, attempt_url, validated_run
from release_version import VERSION, git, plan, tags


MEDIA = ", ".join([
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
])
CHECKS = {"fullValidation": FULL, "gitlabValidation": GITLAB}


class Registry:
    def __init__(self, repo, publish):
        scope = "pull,push" if publish else "pull"
        query = urllib.parse.urlencode({"service": "ghcr.io", "scope": f"repository:{repo}:{scope}"})
        credentials = os.environ["GITHUB_ACTOR"] + ":" + os.environ["GH_TOKEN"]
        basic = base64.b64encode(credentials.encode()).decode()
        req = urllib.request.Request("https://ghcr.io/token?" + query,
                                     headers={"Authorization": "Basic " + basic})
        with urllib.request.urlopen(req, timeout=30) as response:
            self.token = json.load(response)["token"]
        self.url = f"https://ghcr.io/v2/{repo}/manifests/"

    def read(self, reference):
        req = urllib.request.Request(self.url + reference, headers={
            "Authorization": "Bearer " + self.token, "Accept": MEDIA})
        try:
            with urllib.request.urlopen(req, timeout=30) as response:
                return response.read(), response.headers.get_content_type()
        except urllib.error.HTTPError as error:
            if error.code == 404:
                return None
            raise

    def alias(self, digest, version, publish):
        source = self.read(digest)
        if not source or "sha256:" + hashlib.sha256(source[0]).hexdigest() != digest:
            raise ValueError("The pinned CI manifest is unavailable or has changed")
        existing = self.read(version)
        if existing:
            if existing[0] != source[0]:
                raise ValueError("Versioned image tag already identifies a different manifest")
            return
        if publish:
            req = urllib.request.Request(self.url + version, data=source[0], method="PUT", headers={
                "Authorization": "Bearer " + self.token, "Content-Type": source[1]})
            with urllib.request.urlopen(req, timeout=30) as response:
                if response.status != 201:
                    raise ValueError("Registry did not confirm manifest publication")
            if self.read(version) != source:
                raise ValueError("Published manifest failed read-back verification")


def component_metadata(sha, schema):
    # Read the selected snapshot, including during promotion or retry.
    path = "packaging/components.json"
    if not git("ls-tree", "--name-only", sha, "--", path):
        return {}
    spec = json.loads(git("show", f"{sha}:{path}"))
    if spec["schemaVersion"] != schema or spec["bffSchemaVersion"] < 1:
        raise ValueError("Check the component manifest against the database versions")
    return {"bffSchemaVersion": spec["bffSchemaVersion"], "components": sorted(spec["components"]),
            "componentVersion": "sha-" + sha}


def main():
    repo = os.environ["GITHUB_REPOSITORY"].lower()
    mode, source = os.environ["RELEASE_MODE"], os.environ["RELEASE_SOURCE"]
    confirm = os.environ.get("CONFIRM_VERSION", "").strip()
    declare_api = os.environ.get("DECLARE_API") == "true"
    rolling = sorted(set(os.environ.get("ROLLING_FROM", "").split()))
    known = tags()
    if confirm and not VERSION.fullmatch(confirm):
        raise ValueError("Confirmation must be the exact proposed version")
    if any(v not in known or len(known[v]) != 3 for v in rolling):
        raise ValueError("Rolling compatibility must name existing stable version tags")
    prior = {}
    if mode == "promote":
        if source not in known or len(known[source]) != 4 or rolling or declare_api:
            raise ValueError("Promotion takes an existing RC tag and inherits its metadata")
        rc = from_release(repo, source)
        if not rc:
            raise ValueError("Missing published RC")
        prior = rc
        sha, digest, rolling = rc["commit"], rc["digest"], rc["rollingFrom"]
    elif mode in {"rc", "stable"}:
        sha, digest = from_run(repo, source)
    else:
        raise ValueError("Unknown release operation")

    if confirm and os.environ.get("STAGING_BUILD", "").strip() != f"{sha}@{digest}":
        raise ValueError("Enter the exact COMMIT@sha256:DIGEST from the passing staging acceptance record")

    schema_source = git("show", f"{sha}:internal/identity/database_upgrade.go")
    schema_match = re.search(r"^const SchemaVersion = ([0-9]+)$", schema_source, re.M)
    if not schema_match:
        raise ValueError("Cannot establish the database schema of the selected build")
    schema = int(schema_match[1])
    components = component_metadata(sha, schema)
    check_published(repo, sha)
    if mode != "promote":
        for name in rolling:
            rolling_release = from_release(repo, name)
            if not rolling_release or rolling_release["schemaVersion"] != schema:
                raise ValueError("A rolling source must have the same database schema")
            if rolling_release.get("bffSchemaVersion") != components.get("bffSchemaVersion"):
                raise ValueError("A rolling source must have the same BFF schema")
    metadata = {"commit": sha, "digest": digest, "image": f"ghcr.io/{repo}@{digest}",
                "schemaVersion": schema, "rollingFrom": rolling, "operation": mode, "source": source}
    metadata.update(components)
    # A retry after publication must validate the original selection before returning.
    if confirm and confirm in known:
        existing = from_release(repo, confirm)
        if existing is not None:
            evidence = {key: existing.pop(key, None) for key in CHECKS}
            if existing != dict(metadata, version=confirm):
                raise ValueError("Confirmed version already exists with different release metadata")
            for key, check in CHECKS.items():
                validated_run(repo, source, sha, digest, evidence[key], publish=True, check=check)
            Registry(repo, True).alias(digest, confirm, True)
            print("Verified existing release", confirm)
            return
        # Recover the tag-only interval of a failed GitHub Release creation.
        if git("rev-parse", confirm + "^{commit}") != sha:
            raise ValueError("Existing Git tag points to a different commit")
        del known[confirm]
    version, base, titles = plan(mode, sha, source if mode == "promote" else None,
                                 declare_api, versions=known)
    if confirm and confirm != version:
        raise ValueError(f"Release plan changed. Review and confirm {version}")
    receipt = dict(metadata, version=version)
    print(f"{version} from {sha} at {digest}; schema {schema}; rolling from {rolling}")
    if components:
        print("Component set:", json.dumps(components, sort_keys=True))
    for key, check in CHECKS.items():
        evidence = validated_run(repo, source, sha, digest, prior.get(key), publish=bool(confirm), check=check)
        if evidence:
            receipt[key] = evidence
    registry = Registry(repo, bool(confirm))
    registry.alias(digest, version, bool(confirm))
    if not confirm:
        print("Before tagging, verify staging acceptance for this commit and digest. "
              "Use the accepted build from the operator record when confirming publication.")
        return
    body = "```json\n" + json.dumps(receipt, sort_keys=True) + "\n```\n\n"
    body += " · ".join(f"[{check.label}]({attempt_url(repo, receipt[key])})" for key, check in CHECKS.items()) + "\n\n"
    earlier = {k: v for k, v in known.items() if len(v) == 4 and
               (not base or v[:3] > known[base])}
    if earlier:
        body += f"Supersedes candidate {max(earlier, key=earlier.get)}.\n\n"
    if base:
        body += f"Changes since {base}\n\n"
    body += "\n".join("- " + title for title in titles)
    api(f"repos/{repo}/releases", {"tag_name": version, "target_commitish": sha,
        "name": version, "prerelease": mode == "rc", "body": body,
        "make_latest": "false" if mode == "rc" else "true"})
    print("Published", version)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        sys.exit(str(error))
