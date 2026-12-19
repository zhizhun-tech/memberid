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
# The standalone Admin Portal consumes only the browser contract.
npm --prefix portal ci --ignore-scripts
npm --prefix portal test
npm --prefix portal run build
node web/node_modules/typescript/bin/tsc -p contracts
go test -tags contracts -count=1 ./internal/contracts
unformatted=$(gofmt -l cmd internal)
if [ -n "$unformatted" ]; then
  printf 'Run gofmt on:\n%s\n' "$unformatted" >&2
  exit 1
fi
go vet ./...
go test ./...
go build -trimpath -buildvcs=false -o dist/ ./cmd/memberid ./cmd/memberid-operator
go build -trimpath -buildvcs=false -o dist/workstation/ ./cmd/management/memberid
mkdir -p dist/third_party
cp -R third_party/. dist/third_party/
# Include the Windows-only console dependency when checking Linux builds.
for target in linux windows; do
  modules=$(GOOS=$target GOARCH=amd64 CGO_ENABLED=0 go list -deps -f '{{with .Module}}{{if .Version}}{{.Path}}@{{.Version}}{{end}}{{end}}' ./cmd/memberid-operator ./cmd/management/memberid)
  for module in $(printf '%s\n' "$modules" | sort -u); do
    notices="third_party/modules/$module"
    if [ ! -s "$notices/LICENSE" ] && [ ! -s "$notices/LICENSE.txt" ]; then
      echo "Missing CLI dependency license for $module" >&2
      exit 1
    fi
  done
done
