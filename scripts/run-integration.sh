#!/bin/sh
set -eu
tags=integration
if [ -n "${MEMBERID_TEST_GRAFANA:-}" ]; then tags=integration,grafana; fi
if [ "${MEMBERID_TEST_QUERY_PROFILE:-}" = 1 ]; then
  go test -tags=integration -timeout=5m -run '^TestManagementQueryProfile$' -count=1 -v ./internal/oidcprovider
elif [ -n "${MEMBERID_TEST_SELECTION:-}" ]; then
  python3 -B scripts/run_selected_tests.py
elif [ -n "${MEMBERID_TEST_PATTERN:-}" ]; then
  go test -tags="$tags" -timeout=5m -run "$MEMBERID_TEST_PATTERN" -count=1 ./internal/identity ./internal/oidcprovider ./internal/management
else
  # Go applies the deadline to the entire package. The combined OIDC/SAML
  # suite can exceed 20m with fresh schemas and real password hashing under -race.
  race=-race
  if [ "$(go env GOOS)" = windows ] && [ "$(go env CGO_ENABLED)" = 0 ]; then race=; fi
  set -- $race -tags="$tags" -timeout=35m
  if [ -n "${GITHUB_STEP_SUMMARY:-}" ] && [ -n "${MEMBERID_PG_START_SECONDS:-}" ]; then
    exec python3 -B scripts/full_integration.py "$@"
  fi
  go test "$@" ./...
fi
