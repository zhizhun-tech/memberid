#!/bin/sh
set -eu
umask 077
export GOWORK=off
: "${MEMBERID_TEST_DATABASE_URL:?disposable PostgreSQL URL required}"
# The shared integration package includes a Management SDK test on newer revisions.
if [ -f internal/contracts/generate.go ]; then go generate ./internal/contracts; fi
MEMBERID_FIREFOX_SCRIPT=$(cd "$(dirname "$0")" && pwd)/firefox_passwords.py
MEMBERID_FIREFOX_DIR=$(mktemp -d)
export MEMBERID_FIREFOX_SCRIPT MEMBERID_FIREFOX_DIR
trap 'rm -rf -- "$MEMBERID_FIREFOX_DIR"' EXIT
firefox --version
geckodriver --version
mkdir "$MEMBERID_FIREFOX_DIR/profile"
(
  cd "$MEMBERID_FIREFOX_DIR"
  openssl req -x509 -newkey rsa:2048 -noenc -days 1 -subj /CN=MemberID-fixture-CA \
    -addext 'basicConstraints=critical,CA:TRUE' -keyout ca.key -out ca.pem
  openssl req -new -newkey rsa:2048 -noenc -subj /CN=passwords.localhost \
    -addext 'subjectAltName=DNS:passwords.localhost' -addext 'extendedKeyUsage=serverAuth' \
    -keyout issuer.key -out issuer.csr
  openssl x509 -req -in issuer.csr -CA ca.pem -CAkey ca.key -days 1 -copy_extensions copy -out issuer.pem
) >/dev/null 2>&1
certutil -N -d "sql:$MEMBERID_FIREFOX_DIR/profile" --empty-password
certutil -A -d "sql:$MEMBERID_FIREFOX_DIR/profile" -n 'Disposable MemberID CA' -t 'C,,' -i "$MEMBERID_FIREFOX_DIR/ca.pem"
go test -json -tags='integration firefox' -run '^TestFirefoxPasswordManager$' -count=1 -timeout=5m \
  ./internal/oidcprovider > "$MEMBERID_FIREFOX_DIR/events" || { cat "$MEMBERID_FIREFOX_DIR/events"; exit 1; }
python3 -B - "$MEMBERID_FIREFOX_DIR/events" <<'PY'
import json
import sys
passed = False
with open(sys.argv[1]) as events:
    for line in events:
        event = json.loads(line)
        if event["Action"] == "output":
            print(event["Output"], end="")
        if event.get("Test") == "TestFirefoxPasswordManager" and event["Action"] == "pass":
            passed = True
if not passed:
    sys.exit("Firefox credential test did not execute and pass")
PY
