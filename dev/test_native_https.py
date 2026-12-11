"""Exercise native HTTPS login and leaf renewal with Chrome on a disposable Linux runner."""
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
from urllib.error import URLError
from urllib.request import Request, urlopen


def browser_login(origin, password, env):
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
            call("POST", prefix + "/url", {"url": origin + "/auth/login"})

            def submit(field, values, action):
                for _ in range(100):
                    result = call("POST", prefix + "/execute/sync", {"script": """
                        const [field, values, action] = arguments;
                        const form = document.querySelector('input[name="' + field + '"]')?.form;
                        if (!form) return false;
                        for (const [name, value] of Object.entries(values)) form.elements[name].value = value;
                        const button = form.querySelector('button[value="' + action + '"]');
                        if (button) form.requestSubmit(button); else form.requestSubmit();
                        return true;
                    """, "args": [field, values, action]})
                    if result:
                        return
                    time.sleep(0.1)
                raise RuntimeError("Browser did not reach the " + field + " form")

            submit("password", {"username": "root@system", "password": password}, "password")
            for _ in range(120):
                if call("GET", prefix + "/url").startswith(origin + "/"):
                    call("POST", prefix + "/url", {"url": origin + "/api/session"})
                    actor = call("POST", prefix + "/execute/sync", {
                        "script": "return Boolean(JSON.parse(document.body.innerText).actor)", "args": []})
                    if actor:
                        return
                time.sleep(0.1)
            raise RuntimeError("Browser did not establish an authenticated console session")
        finally:
            call("DELETE", prefix)
    finally:
        driver.terminate()
        driver.wait(timeout=10)


def main():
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
        service = subprocess.Popen([*cli, "start"], env=env)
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
            cert = state / "tls/server.pem"
            before = cert.read_bytes()
            for command in ("check", "renew"):
                subprocess.run([*cli, command], env=env, check=True)
                if command == "renew":
                    assert cert.read_bytes() != before, "renewal must replace the leaf"
                browser_login(origin, password, {**os.environ, "HOME": str(browser_home)})
                print("Verified Chrome login and console session after", command, flush=True)
        finally:
            if service.poll() is None:
                subprocess.run([*cli, "stop"], env=env, check=True)
            service.wait(timeout=45)
        subprocess.run([*cli, "clean", "--confirm"], env=env, check=True)
        assert not state.exists()
        assert not subprocess.check_output([*cli, "list"], env=env).strip()


if __name__ == "__main__":
    main()
