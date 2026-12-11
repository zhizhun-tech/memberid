#!/bin/sh
set -eu
if [ "${MEMBERID_TEST_QUERY_PROFILE:-}" = 1 ]; then
  go test -tags=integration -timeout=5m -run '^TestConsoleQueryProfile$' -count=1 -v ./internal/oidcprovider
elif [ -n "${MEMBERID_TEST_SELECTION:-}" ]; then
  python3 -B scripts/run_selected_tests.py
elif [ -n "${MEMBERID_TEST_PATTERN:-}" ]; then
  go test -tags=integration -timeout=5m -run "$MEMBERID_TEST_PATTERN" -count=1 ./internal/identity ./internal/oidcprovider ./internal/management
else
  # The combined OIDC/SAML suite includes real password hashing under -race.
  # Allow the full package to finish while keeping a finite hang deadline.
  race=-race
  if [ "$(go env GOOS)" = windows ] && [ "$(go env CGO_ENABLED)" = 0 ]; then race=; fi
  go test $race -tags=integration -timeout=10m ./...
fi
