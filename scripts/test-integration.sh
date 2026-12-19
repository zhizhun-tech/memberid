#!/bin/sh
set -eu
export GOWORK=off
go generate ./internal/contracts

if [ -n "${MEMBERID_TEST_DATABASE_URL:-}" ]; then
  exec sh scripts/run-integration.sh
fi
exec node scripts/native-integration.mjs
