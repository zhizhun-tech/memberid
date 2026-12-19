"""Exercise native HTTPS login and leaf renewal with Chrome on a disposable Linux runner."""
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from urllib.error import URLError
from urllib.request import Request, urlopen


def browser_login(origin, password, env, *, portal=False, authorization=None):
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    base = f"http://127.0.0.1:{port}"
    driver = subprocess.Popen(["chromedriver", f"--port={port}"], env=env, stdout=subprocess.DEVNULL)

    def call(method, route, body=None):
        request = Request(base + route, method=method, headers={"Content-Type": "application/json"},
                          data=json.dumps(body).encode() if body is not None else None)
        with urlopen(request, timeout=30) as result:
            return json.load(result)["value"]

    try:
        for _ in range(100):
            try:
                call("GET", "/status")
                break
            except URLError:
                if driver.poll() is not None:
                    raise RuntimeError("ChromeDriver stopped")
                time.sleep(0.1)
        session = call("POST", "/session", {"capabilities": {"alwaysMatch": {
            "browserName": "chrome", "acceptInsecureCerts": False,
            "goog:chromeOptions": {"args": ["--headless", "--no-proxy-server", "--disable-dev-shm-usage"]},
        }}})["sessionId"]
        prefix = "/session/" + session
        try:
            start = origin + "/auth/login" + ("?returnTo=%2Fsession" if portal else "")
            call("POST", prefix + "/url", {"url": authorization or start})

            def submit(field, values, action):
                for _ in range(100):
                    result = call("POST", prefix + "/execute/sync", {"script": """
                        const [field, values, action] = arguments;
                        const form = document.querySelector('input[name="' + field + '"]')?.form;
                        if (!form) return false;
                        for (const [name, value] of Object.entries(values)) {
                            const input = form.elements[name];
                            if (input.type === "checkbox") input.checked = value;
                            else input.value = value;
                        }
                        const button = form.querySelector('button[value="' + action + '"]');
                        if (button) form.requestSubmit(button); else form.requestSubmit();
                        return true;
                    """, "args": [field, values, action]})
                    if result:
                        return
                    time.sleep(0.1)
                raise RuntimeError("Browser did not reach the " + field + " form")

            submit("password", {"username": "root@system", "password": password}, "password")
            if authorization:
                # The public workstation registration requires explicit consent.
                submit("consent", {"consent": True}, "continue")
            for _ in range(120):
                page = call("GET", prefix + "/url")
                if authorization:
                    if page.startswith("http://127.0.0.1:") and "/memberid/callback" in page:
                        return
                elif portal and page == origin + "/session":
                    if call("POST", prefix + "/execute/sync", {"script": """
                        const resources = performance.getEntriesByType("resource");
                        return document.querySelector("time[datetime]") !== null
                            && resources.some(r => new URL(r.name).pathname === "/bff/v1/session" && r.responseStatus === 200)
                            && resources.every(r => {
                                const url = new URL(r.name);
                                return url.origin === location.origin && !url.pathname.startsWith("/api/");
                            });
                    """, "args": []}):
                        return
                elif not portal and page.startswith(origin + "/"):
                    call("POST", prefix + "/url", {"url": origin + "/api/session"})
                    actor = call("POST", prefix + "/execute/sync", {
                        "script": "return Boolean(JSON.parse(document.body.innerText).actor)", "args": []})
                    if actor:
                        return
                time.sleep(0.1)
            raise RuntimeError("Browser did not reach the expected authenticated destination")
        finally:
            call("DELETE", prefix)
    finally:
        driver.terminate()
        driver.wait(timeout=10)


def workstation_login(package, state, password, env):
    registration = json.loads((state / "workstation.json").read_text())
    cli = [package / "components/memberid/memberid", "--profile", "local"]
    login = subprocess.Popen([*cli, "login", "--manual", "--issuer", registration["issuer"],
                              "--api", registration["api"], "--client-id", registration["clientId"]],
                             env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        # The URL is private. Never pass it through a command line or CI log.
        login.stderr.readline()
        address = login.stderr.readline().strip()
        if not address.startswith(registration["issuer"] + "/"):
            raise RuntimeError("Management CLI did not start a sign-in")
        browser_login(registration["issuer"], password, env, authorization=address)
        output, _ = login.communicate(timeout=30)
        assert login.returncode == 0
        signed = json.loads(output)
        me = json.loads(subprocess.check_output([*cli, "me"], env=env))["result"]
        assert signed["memberId"] == me["memberId"] and me["platform"]
        assert signed["clientId"] == registration["clientId"] and "accessToken" not in signed
        subprocess.run([*cli, "logout"], env=env, check=True, stdout=subprocess.DEVNULL)
    finally:
        if login.poll() is None:
            login.kill()
            login.wait()


def main(package=None, without_portal=False):
    with tempfile.TemporaryDirectory(prefix="memberid-native-https-") as temporary:
        home = Path(temporary)
        env = {**os.environ, "MEMBERID_DEV_HOME": str(home)}
        cli = [sys.executable, "-B", "dev/local.py"]
        subprocess.run([*cli, "init-ca"], env=env, check=True)
        browser_home = home / "browser"
        nss = browser_home / ".pki/nssdb"
        nss.mkdir(parents=True)
        current = browser_home / ".local/share/pki"
        current.mkdir(parents=True)
        (current / "nssdb").symlink_to(nss, target_is_directory=True)
        subprocess.run(["certutil", "-N", "-d", "sql:" + str(nss), "--empty-password"], check=True)
        subprocess.run(["certutil", "-A", "-d", "sql:" + str(nss), "-t", "C,,", "-n", "MemberID test CA",
                        "-i", str(home / "dev-ca/root-ca.pem")], check=True)
        start = [*cli, "start"]
        if without_portal:
            # Only install the four required payloads and the trusted manifest.
            minimal = home / "minimal"
            shutil.copytree(package / "components", minimal / "components",
                            ignore=shutil.ignore_patterns("memberid-admin-portal", "memberid-admin-portal-bff"))
            shutil.copy(package / "release.json", minimal)
            package = minimal
            start.append("--without-portal")
        if package:
            start.extend(["--package", package])
        service = subprocess.Popen(start, env=env)
        try:
            deadline = time.monotonic() + 150
            while time.monotonic() < deadline:
                files = list((home / "native").glob("*/connection.json"))
                if files:
                    break
                if service.poll() is not None:
                    raise RuntimeError("Native instance stopped during startup")
                time.sleep(0.2)
            else:
                raise RuntimeError("Native startup timed out")
            state = files[0].parent
            values = dict(line.split("=", 1) for line in (state / "instance.env").read_text().splitlines())
            port = int(values["MEMBERID_LOCAL_HTTPS_PORT"])
            assert 19001 <= port <= 19009
            origin = "https://" + values["MEMBERID_LOCAL_ADMIN_HOST"] + ":" + str(port)
            password = (state / "initial-root-password").read_text().strip()
            if package:
                assert {p.name for p in (state / "management").iterdir()} == {"management.json", "public-keys.pem"}
                if without_portal:
                    assert not (state / "portal").exists()
                else:
                    assert {p.name for p in (state / "portal").iterdir()} == {
                        "ca.pem", "client-secret", "portal-store.json", "portal.json",
                    }
                subprocess.run([*cli, "operator", "--", "database", "check"], env=env, check=True)
            client_env = {**os.environ, "HOME": str(browser_home), "XDG_CONFIG_HOME": str(home / "client"),
                          "SSL_CERT_FILE": str(home / "dev-ca/root-ca.pem")}
            cert = state / "tls/server.pem"
            before = cert.read_bytes()
            for command in ("check", "renew"):
                subprocess.run([*cli, command], env=env, check=True)
                if command == "renew":
                    assert cert.read_bytes() != before, "renewal must replace the leaf"
                if without_portal:
                    workstation_login(package, state, password, client_env)
                else:
                    browser_login(origin, password, client_env, portal=bool(package))
                client = "workstation CLI without portal" if without_portal else "Admin Portal" if package else "console"
                print("Verified Chrome login for", client, "after", command, flush=True)
        finally:
            if service.poll() is None:
                subprocess.run([*cli, "stop"], env=env, check=True)
            service.wait(timeout=45)
        subprocess.run([*cli, "clean", "--confirm"], env=env, check=True)
        assert not state.exists()
        assert not subprocess.check_output([*cli, "list"], env=env).strip()


if __name__ == "__main__":
    main()
    if len(sys.argv) > 1:
        main(Path(sys.argv[1]), without_portal=True)
        main(Path(sys.argv[1]))
