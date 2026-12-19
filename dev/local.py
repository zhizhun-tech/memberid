#!/usr/bin/env python3
"""Manage MemberID's native local instances. Run from a MemberID checkout."""
import argparse
import contextlib
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import sqlite3
import subprocess
import sys
import time


ROOT = Path(__file__).resolve().parents[1]
HOME = Path(os.environ.get("MEMBERID_DEV_HOME", Path.home() / ".local/share/memberid")).resolve()
NATIVE = HOME / "native"


@contextlib.contextmanager
def instance_lock(key):
    # The OS releases this lock after a crash. Keep it outside the removable state.
    with (NATIVE / (key + ".lock")).open("a+b") as handle:
        if os.name == "nt":
            import msvcrt
            if handle.tell() == 0:
                handle.write(b"0")
                handle.flush()
            handle.seek(0)
            msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def available(port):
    with socket.socket() as probe:
        try:
            probe.bind(("127.0.0.1", port))
            return True
        except OSError:
            return False


def legacy_ports():
    listing = subprocess.check_output(["git", "worktree", "list", "--porcelain", "-z"], cwd=ROOT)
    ports = set()
    for item in listing.split(b"\0"):
        if item.startswith(b"worktree "):
            config = Path(os.fsdecode(item[9:])) / ".local/compose/compose.env"
            if config.is_file():
                values = dict(line.split("=", 1) for line in config.read_text().splitlines() if "=" in line)
                ports.add(int(values.get("MEMBERID_LOCAL_HTTPS_PORT", "19000")))
    return ports


def reserve(db, preview, requested):
    legacy = legacy_ports()
    with db:
        db.execute("BEGIN IMMEDIATE")
        row = db.execute("SELECT * FROM instances WHERE checkout=? AND preview=?", (str(ROOT), preview)).fetchone()
        if row:
            if requested and requested != row["port"]:
                raise ValueError("This checkout already owns another port; see list")
            return row
        ports = [19000] if preview else ([requested] if requested else range(19001, 19010))
        for port in ports:
            if port in legacy or db.execute("SELECT 1 FROM instances WHERE port=?", (port,)).fetchone() or not available(port):
                continue
            key = secrets.token_hex(12)
            db.execute("INSERT INTO instances VALUES (?,?,?,?)", (port, str(ROOT), preview, key))
            return db.execute("SELECT * FROM instances WHERE port=?", (port,)).fetchone()
    raise ValueError("No free port in the requested range")


def select(db, args):
    if args.port:
        row = db.execute("SELECT * FROM instances WHERE port=?", (args.port,)).fetchone()
    else:
        row = db.execute("SELECT * FROM instances WHERE checkout=? AND preview=?", (str(ROOT), args.preview)).fetchone()
    if not row:
        raise ValueError("No matching instance; see list")
    return row


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("init-ca", "start", "stop", "list", "clean", "check", "renew", "operator"))
    parser.add_argument("--port", type=int, choices=range(19000, 19010))
    parser.add_argument("--preview", action="store_true")
    parser.add_argument("--package", type=Path, help="start a trusted native component package")
    parser.add_argument("--without-portal", action="store_true", help="omit BFF, portal and their database")
    parser.add_argument("--confirm", action="store_true", help="remove the listed temporary instance")
    cli_args = sys.argv[sys.argv.index("--") + 1:] if "--" in sys.argv else []
    args = parser.parse_args(sys.argv[1:sys.argv.index("--")] if "--" in sys.argv else None)
    if bool(cli_args) != (args.command == "operator"):
        parser.error("use operator -- COMMAND [ARGS...] to run an operator command")
    if args.without_portal and not args.package:
        parser.error("--without-portal requires --package")
    if args.package:
        if args.command != "start" or args.preview:
            parser.error("--package is for a temporary start")
        args.package = args.package.resolve()
        version = json.loads((args.package / "release.json").read_text())["version"]
        verify = [sys.executable, "-B", str(ROOT / "packaging/components.py"), "verify", str(args.package), version]
        if args.without_portal:
            for name in ("memberid-identity", "memberid-management", "memberid-operator", "memberid"):
                subprocess.run([*verify, name], check=True)
        else:
            subprocess.run(verify, check=True)
    os.umask(0o077)
    tls = [sys.executable, str(ROOT / "dev/tls.py"), "--ca-dir", str(HOME / "dev-ca")]
    if args.command == "init-ca":
        subprocess.run([*tls, "init"], check=True)
        return
    NATIVE.mkdir(mode=0o700, parents=True, exist_ok=True)
    db = sqlite3.connect(NATIVE / "registry.sqlite", timeout=10)
    db.row_factory = sqlite3.Row
    db.execute("CREATE TABLE IF NOT EXISTS instances (port INTEGER PRIMARY KEY, checkout TEXT, preview INTEGER, id TEXT UNIQUE, UNIQUE(checkout,preview))")
    if args.command == "list":
        for row in db.execute("SELECT * FROM instances ORDER BY port"):
            print(row["port"], row["checkout"], NATIVE / row["id"])
        return
    if args.command == "start":
        if args.preview and args.port not in (None, 19000) or args.port == 19000 and not args.preview:
            raise ValueError("Use --preview for port 19000; temporary ports are 19001 through 19009")
        if not (HOME / "dev-ca/root-ca.pem").is_file():
            raise ValueError("Create the development CA once with init-ca")
        row = reserve(db, args.preview, args.port)
    else:
        row = select(db, args)
    port, key = row["port"], row["id"]
    state = NATIVE / key
    if len(key) != 24 or any(c not in "0123456789abcdef" for c in key) or state.resolve().parent != NATIVE or state.is_symlink():
        raise ValueError("Invalid registered instance directory")
    if args.command in ("check", "renew"):
        subprocess.run([*tls, "--native-dir", str(state), args.command], check=True)
        return
    if args.command == "operator":
        connection = json.loads((state / "connection.json").read_text())
        name = "memberid-operator" if "workstation" in connection else "memberid"
        executable = state / (name + (".exe" if os.name == "nt" else ""))
        subprocess.run([str(executable), *cli_args], env={**os.environ, "MEMBERID_DATABASE_URL": connection["url"]},
                       cwd=state, check=True)
        return
    if args.command == "stop":
        if not state.exists():
            raise ValueError("Instance has no state")
        (state / "stop").touch()
        for _ in range(100):
            try:
                with instance_lock(key):
                    return
            except OSError:
                time.sleep(0.2)
        raise ValueError("Timed out waiting for the instance to stop")
    with instance_lock(key):
        current = db.execute("SELECT id FROM instances WHERE port=?", (port,)).fetchone()
        if not current or current[0] != key:
            raise ValueError("Instance reservation changed")
        marker = state / "owner"
        if state.exists() and (not marker.is_file() or marker.read_text() != key):
            raise ValueError("Instance ownership mismatch")
        removing = NATIVE / (key + ".removing")
        if removing.is_symlink() or removing.resolve().parent != NATIVE:
            raise ValueError("Invalid cleanup directory")
        if removing.exists() and (args.command != "clean" or state.exists()):
            raise ValueError("Finish the interrupted cleanup first")
        if args.command == "clean":
            if row["preview"]:
                raise ValueError("Cleanup is limited to temporary instances")
            print(f"Temporary instance {port} for {row['checkout']}: {state}", flush=True)
            if args.confirm:
                if (state / "running").exists() or (state / "postgres/data/postmaster.pid").exists():
                    raise ValueError("Inspect the interrupted instance before removing its data")
                if state.exists():
                    state.rename(removing)
                if removing.exists():
                    shutil.rmtree(removing)
                with db:
                    db.execute("DELETE FROM instances WHERE id=?", (key,))
            return
        if not available(port):
            raise ValueError(f"Port {port} is occupied")
        if not state.exists():
            state.mkdir(mode=0o700)
            marker.write_text(key)
        suffix = "" if row["preview"] else "-dev-" + key[:10]
        hosts = ["auth" + suffix + ".memberid.localhost", "admin" + suffix + ".memberid.localhost"]
        if args.without_portal:
            hosts[1] = "-"
        settings = f"MEMBERID_LOCAL_AUTH_HOST={hosts[0]}\nMEMBERID_LOCAL_ADMIN_HOST={hosts[1]}\nMEMBERID_LOCAL_HTTPS_PORT={port}\n"
        if args.package:
            hosts.append("management" + suffix + ".memberid.localhost")
            settings += f"MEMBERID_LOCAL_MANAGEMENT_HOST={hosts[2]}\n"
        instance = state / "instance.env"
        if instance.exists() and instance.read_text() != settings:
            raise ValueError("This instance has a different topology. Use a fresh temporary instance.")
        instance.write_text(settings)
        if not (state / "tls/server.pem").exists():
            subprocess.run([*tls, "--native-dir", str(state), "issue"], check=True)
        (state / "stop").unlink(missing_ok=True)
        env = {**os.environ, "GOWORK": "off"}
        builds = [("proxy", "./dev/proxy")]
        serve_args = [str(state), str(port), *hosts]
        if args.package:
            serve_args.append(str(args.package / "components"))
            name = "memberid-operator" + (".exe" if os.name == "nt" else "")
            shutil.copy2(args.package / "components/memberid-operator" / name, state / name)
        else:
            npm = shutil.which("npm.cmd" if os.name == "nt" else "npm")
            if not npm:
                raise ValueError("npm is required to build the console")
            subprocess.run([npm, "--prefix", "web", "run", "build"], cwd=ROOT, env=env, check=True)
            builds.append(("memberid", "./cmd/memberid"))
        for binary, package in builds:
            target = state / (binary + (".exe" if os.name == "nt" else ""))
            subprocess.run(["go", "build", "-trimpath", "-buildvcs=false", "-o", str(target), package], cwd=ROOT, env=env, check=True)
        child = subprocess.Popen(["node", str(ROOT / "dev/serve.mjs"), *serve_args], cwd=ROOT, env=env)
        try:
            code = child.wait()
        except KeyboardInterrupt:
            (state / "stop").touch()
            code = child.wait()
        if code:
            raise ValueError(f"Native services exited with status {code}")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, sqlite3.Error, subprocess.CalledProcessError) as error:
        sys.exit(str(error))
