"""Exercise Firefox's own capture prompt and autocomplete popup on a disposable profile."""

from contextlib import contextmanager
import json
from pathlib import Path
import socket
import subprocess
import sys
import time
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


def wait_for(description, check):
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        value = check()
        if value:
            return value
        time.sleep(0.1)
    raise RuntimeError("Timed out waiting for " + description)


class Firefox:
    def __init__(self, port):
        self.url = f"http://127.0.0.1:{port}"

    def command(self, method, path, body=None):
        request = Request(self.url + path, method=method, headers={"Content-Type": "application/json"},
                          data=None if body is None else json.dumps(body).encode())
        try:
            with urlopen(request, timeout=35) as response:
                return json.load(response)["value"]
        except HTTPError as error:
            # WebDriver diagnostics can echo form inputs. Keep only its error class.
            kind = json.load(error)["value"]["error"]
            raise RuntimeError(f"Firefox {method} {path}: {kind}") from None

    def script(self, script, *args):
        return self.command("POST", "/execute/sync", {"script": script, "args": args})

    def node(self, selector):
        element = self.command("POST", "/element", {"using": "css selector", "value": selector})
        return "/element/" + element["element-6066-11e4-a52e-4f735466cecf"]

    def keys(self, selector, value):
        self.command("POST", self.node(selector) + "/value", {"text": value})

    def click(self, selector):
        self.command("POST", self.node(selector) + "/click", {})

    @contextmanager
    def chrome(self):
        self.command("POST", "/moz/context", {"context": "chrome"})
        try:
            yield
        finally:
            self.command("POST", "/moz/context", {"context": "content"})


@contextmanager
def launch(profile):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    driver = subprocess.Popen(["geckodriver", "--host", "127.0.0.1", "--port", str(port), "--allow-system-access"],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    browser = Firefox(port)

    def ready():
        if driver.poll() is not None:
            raise RuntimeError("geckodriver exited before startup")
        try:
            return browser.command("GET", "/status")["ready"]
        except URLError:
            return False

    try:
        wait_for("geckodriver", ready)
        options = {"args": ["-profile", str(profile)], "prefs": {
            "signon.rememberSignons": True, "signon.autofillForms": True, "browser.formfill.enable": True,
            "identity.fxaccounts.enabled": False,
            "network.dns.localDomains": "passwords.localhost",
        }}
        session = browser.command("POST", "/session", {"capabilities": {"alwaysMatch": {
            "browserName": "firefox", "acceptInsecureCerts": False, "moz:firefoxOptions": options}}})
        browser.url += "/session/" + session["sessionId"]
        print("Firefox", session["capabilities"]["browserVersion"], flush=True)
        try:
            windows = subprocess.check_output(["xdotool", "search", "--onlyvisible", "--class", "firefox"],
                                              text=True, timeout=5).splitlines()
            subprocess.run(["xdotool", "windowfocus", windows[-1]], check=True, timeout=5)
            yield browser
        finally:
            browser.command("DELETE", "")
    finally:
        driver.terminate()
        driver.wait(timeout=10)


def exercise(browser, stage, issuer, accounts):
    def login_page(path="/login"):
        browser.command("POST", "/url", {"url": issuer + path})
        browser.command("DELETE", "/cookie")
        browser.command("POST", "/url", {"url": issuer + path})
        wait_for("login form", lambda: browser.script("return !!document.querySelector('#password')"))
        if path == "/login":
            browser.click("#use-full-username")

    def identity(slug):
        account = accounts[slug]
        wait_for("authenticated account " + slug, lambda: browser.script("""
            const ids = Array.from(document.querySelectorAll('main header .account-name details p'),
                                   row => row.textContent.trim());
            return location.pathname === '/account' &&
                   ids.includes('Member ' + arguments[0]) &&
                   ids.includes('Organization ' + arguments[1]);
        """, account["member"], account["organization"]))

    def enter(username, slug, prompt, scoped=False):
        print("Enter and capture", username, prompt, flush=True)
        login_page("/login/" + slug if scoped else "/login")

        def fill_credentials():
            # Autofill can populate the first saved account after the new form gains focus.
            browser.command("POST", browser.node("#username") + "/clear", {})
            browser.keys("#username", username.split("@")[0] if scoped else username)
            browser.keys("#username", "\ue004")  # Tab completes the visible scoped username.
            browser.command("POST", browser.node("#password") + "/clear", {})
            browser.keys("#password", accounts[slug]["password"])
            return browser.script("return document.querySelector('#username').value === arguments[0]", username)

        wait_for("manual entry of " + username, fill_credentials)
        browser.click("button[value=password]")
        identity(slug)
        with browser.chrome():
            def confirm():
                return browser.script("""
                    const notice = window.PopupNotifications.getNotification('password');
                    if (notice?.options.passwordNotificationType !== arguments[0]) return false;
                    if (notice.dismissed) { notice.reshow(); return false; }
                    const panel = notice.owner.panel;
                    const button = panel.firstElementChild?.button;
                    if (panel.state !== 'open' || !button || button.disabled) return false;
                    const delay = Services.prefs.getIntPref('security.notification_enable_delay');
                    if (ChromeUtils.now() - notice.timeShown < delay) return false;
                    button.click();
                    return true;
                """, prompt)
            wait_for("Firefox " + prompt + " button", confirm)
            wait_for("Firefox to accept " + prompt, lambda: browser.script(
                "return !window.PopupNotifications.getNotification('password')"))
            count = browser.script("return Services.logins.countLoginsAsync(arguments[0], '', null)", issuer)
            print("Saved credentials for the disposable issuer:", count, flush=True)

    def select(username, offered, slug=None):
        print("Select saved account", username, flush=True)
        login_page()
        browser.command("POST", browser.node("#username") + "/clear", {})
        # Wait for Firefox to attach its form-fill controller after navigation.
        def open_suggestions():
            with browser.chrome():
                if browser.script("return document.getElementById('PopupAutoComplete').state === 'open'"):
                    return True
            browser.click("#password")
            browser.click("#username")
            subprocess.run(["xdotool", "key", "Down"], check=True, timeout=5)
            time.sleep(0.4)
            with browser.chrome():
                return browser.script("return document.getElementById('PopupAutoComplete').state === 'open'")

        wait_for("Firefox to open the username suggestions", open_suggestions)
        with browser.chrome():
            def offered_row():
                return browser.script("""
                    const popup = document.getElementById('PopupAutoComplete');
                    if (popup?.state !== 'open') return null;
                    const labels = Array.from({length: popup.matchCount},
                        (_, i) => popup.mInput.controller.getLabelAt(i));
                    if (!arguments[1].every(user => labels.includes(user))) return null;
                    return popup.richlistbox.children[labels.indexOf(arguments[0])];
                """, username, offered)
            try:
                row = wait_for("native saved-account suggestions " + ", ".join(offered), offered_row)
            except RuntimeError:
                state = browser.script("""
                    const p = document.getElementById('PopupAutoComplete');
                    return {state: p.state, rows: p.matchCount,
                        offered: arguments[0].filter(user => Array.from({length: p.matchCount},
                            (_, i) => p.mInput.controller.getLabelAt(i)).includes(user))};
                """, offered)
                print("Native suggestion menu", state, flush=True)
                raise
            browser.command("POST", "/element/" + row["element-6066-11e4-a52e-4f735466cecf"] + "/click", {})
        wait_for("Firefox to fill the selected account", lambda: browser.script("""
            return document.querySelector('#username').value === arguments[0] &&
                   document.querySelector('#password').value.length > 0;
        """, username))
        browser.click("button[value=password]")
        if slug:
            identity(slug)
        else:
            wait_for("rejection of retired login name", lambda: browser.script("""
                return /incorrect/i.test(document.querySelector('#login-feedback')?.textContent);
            """))

    north, south, renamed = "casey@north", "casey@south", "renamed@north"
    if stage == "save":
        enter(north, "north", "password-save", scoped=True)
        enter(south, "south", "password-save")
    elif stage == "rotate":
        enter(north, "north", "password-change")
    else:
        select(north, [north, south])
        enter(renamed, "north", "password-save")
        north = renamed
    select(north, [north, south], "north")
    select(south, [north, south], "south")
    if stage == "save":
        browser.command("POST", "/url", {"url": issuer + "/login"})
        browser.click("details.add-account summary")
        browser.click("#another-organization")
        browser.click("#use-full-username")
        browser.click("#choose-organization")
        wait_for("one step back to recent organizations", lambda: browser.script("""
            return document.activeElement.matches('#recent-organizations button[name=organization]') &&
                   !document.querySelector('#password').value;
        """))
        browser.click("button[name=forget][value=all]")
        wait_for("cleared organizations", lambda: browser.script("""
            return !document.querySelector('#organization-form').hidden &&
                   !document.querySelector('#recent-notice').hidden;
        """))
        browser.click("#undo-recent")
        wait_for("restored organizations", lambda: browser.script("""
            return document.activeElement.matches('#recent-organizations button[name=organization]') &&
                   document.querySelector('#account-list .sign-in .active');
        """))


if __name__ == "__main__":
    stage, issuer, directory = sys.argv[1:]
    with launch(Path(directory) / "profile") as browser:
        exercise(browser, stage, issuer, json.load(sys.stdin))
