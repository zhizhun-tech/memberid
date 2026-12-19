#!/bin/sh
set -eu
export GOWORK=off
npm --prefix web ci
npm --prefix web run lint
npm --prefix web test
npm --prefix web run build
npm --prefix contracts ci --ignore-scripts
npm --prefix contracts run assets
npm --prefix contracts run generate
node web/node_modules/typescript/bin/tsc -p contracts
go test -tags contracts -count=1 ./internal/contracts
unformatted=$(gofmt -l cmd internal)
if [ -n "$unformatted" ]; then
  printf 'Run gofmt on:\n%s\n' "$unformatted" >&2
  exit 1
fi
go vet ./...
go test ./...
go build -trimpath -buildvcs=false -o dist/ ./cmd/memberid
mkdir -p dist/third_party
cp -R third_party/. dist/third_party/
