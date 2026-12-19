"""Build the selected payloads or verify them against a retained release manifest."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys


HERE = Path(__file__).resolve().parent
SPEC = json.loads((HERE / "components.json").read_text())
COMPONENTS = SPEC["components"]
PORTAL = "memberid-admin-portal"


def write_json(path, value):
    path.write_bytes((json.dumps(value, indent=2, sort_keys=True) + "\n").encode())


def files(directory):
    result = {}
    for path in directory.rglob("*"):
        if path.is_symlink():
            raise ValueError(f"Unexpected link in distribution: {path}")
        if path.is_file():
            with path.open("rb") as stream:
                result[path.relative_to(directory).as_posix()] = hashlib.file_digest(stream, "sha256").hexdigest()
    return result


def build(root, version, target, names, complete):
    # Generators execute on the host even when building for another OS.
    host = {k: v for k, v in os.environ.items() if k not in ("GOOS", "GOARCH")}
    npm = "npm.cmd" if os.name == "nt" else "npm"

    def run(*args, env=host):
        subprocess.run(args, check=True, env=env)

    if complete:
        run(npm, "--prefix", "web", "ci")
        run(npm, "--prefix", "web", "run", "build")
    with_docs = any("api" in COMPONENTS[name] for name in names)
    if with_docs or PORTAL in names:
        run(npm, "--prefix", "contracts", "ci", "--ignore-scripts")
    if with_docs:
        run(npm, "--prefix", "contracts", "run", "assets")
    if "memberid" in names or "memberid-admin-portal-bff" in names:
        run("go", "generate", "./internal/contracts")
    if PORTAL in names:
        run(npm, "--prefix", "contracts", "run", "generate", "--", "--bff")
        run(npm, "--prefix", "portal", "ci", "--ignore-scripts")
        run(npm, "--prefix", "portal", "run", "build")

    def compile_go(output, source):
        run("go", "build", "-mod=readonly", "-trimpath", "-buildvcs=false", "-ldflags",
            "-X main.version=" + version, "-o", str(output), source, env=os.environ)

    extension = ".exe" if target == "windows" else ""
    if complete:
        compile_go(root / ("memberid" + extension), "./cmd/memberid")
    manifest = dict(SPEC, version=version, target=target + "/amd64", components={})
    for name in names:
        spec = COMPONENTS[name]
        dest = root / "components" / name
        if name == PORTAL:
            source = Path(spec["static"])
            dest.mkdir(parents=True)
            shutil.copytree(source / "assets", dest / "assets")
            for item in ("index.html", "NOTICES.txt"):
                shutil.copy(source / item, dest)
            write_json(dest / "version.json", {"version": version})
            assets = files(dest / "assets")
            if not (dest / "NOTICES.txt").stat().st_size or not any(p.endswith(".js") for p in assets):
                raise ValueError("Missing Admin Portal assets")
        else:
            dest.mkdir(parents=True)
            compile_go(dest / (name + extension), spec["package"])
            if "api" in spec:
                source = Path("internal/contracts")
                docs = dest / "api"
                docs.mkdir()
                shutil.copyfile(source / (spec["api"] + ".json"), docs / "openapi.json")
                for asset in ("index.html", "init.js", "dist/swagger-ui.css",
                              "dist/swagger-ui-bundle.js", "dist/NOTICES.txt"):
                    shutil.copy(source / "swagger" / asset, docs)
            if name == "memberid-operator":
                shutil.copy("scripts/runtime-grants.sql", dest)
        manifest["components"][name] = {"version": version, "sha256": files(dest)}
    write_json(root / "release.json", manifest)


def verify(directory, record, version, names):
    manifest = json.loads(record.read_text(encoding="utf-8"))
    target = ("windows" if os.name == "nt" else "linux") + "/amd64"
    if (manifest["version"] != version or manifest["target"] != target
            or any(manifest[key] != SPEC[key] for key in ("schemaVersion", "bffSchemaVersion"))):
        raise ValueError("Mismatched version, platform or database schemas")
    # Reject a mixed recovery set before running any of the programs.
    for name in names:
        dest = directory / "components" / name
        payload = manifest["components"][name]
        if (payload["version"] != version or not payload["sha256"]
                or dest.parent.is_symlink() or dest.is_symlink() or files(dest) != payload["sha256"]):
            raise ValueError(f"Mismatched recovery payload for {name}")
    for name in names:
        dest = directory / "components" / name
        if name == PORTAL:
            actual = json.loads((dest / "version.json").read_text())["version"]
        else:
            binary = dest / (name + (".exe" if os.name == "nt" else ""))
            line = subprocess.check_output([binary, "version"], text=True).strip()
            actual = json.loads(line)["version"] if name == "memberid" else line
        expected = version if name in (PORTAL, "memberid") else "MemberID " + version
        if actual != expected:
            raise ValueError(f"Wrong installed version for {name}")
    print(f"Verified MemberID {version}: {', '.join(names)}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["build", "verify"])
    parser.add_argument("directory", type=Path)
    parser.add_argument("version")
    parser.add_argument("component", nargs="?", choices=COMPONENTS)
    parser.add_argument("--target", choices=["windows", "linux"])
    parser.add_argument("--manifest", type=Path)
    args = parser.parse_intermixed_args()
    selected = [args.component] if args.component else list(COMPONENTS)
    try:
        if args.action == "build":
            if not args.target or not re.fullmatch(r"[a-zA-Z0-9._+-]+", args.version):
                parser.error("Provide a target and a valid build version")
            build(args.directory.resolve(), args.version, args.target, selected, not args.component)
        else:
            verify(args.directory.resolve(), args.manifest or args.directory / "release.json", args.version, selected)
    except (OSError, KeyError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(str(error))
