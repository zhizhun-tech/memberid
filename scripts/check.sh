#!/bin/sh
set -eu
export GOWORK=off
sha256sum --check --quiet packaging/reviewed.sha256
graph=$(go list -mod=readonly -m all | sha256sum)
if [ "${graph%% *}" != 33b8598663cfd9507e4de4825b89ab0958f7c13ab3b735edef64913229a6c545 ]; then
  echo "Review the resolved Go module inventory and notices" >&2
  exit 1
fi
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
unformatted=$(gofmt -l cmd internal packaging)
if [ -n "$unformatted" ]; then
  printf 'Run gofmt on:\n%s\n' "$unformatted" >&2
  exit 1
fi
go vet ./...
go test ./...
go build -trimpath -buildvcs=false -o dist/ ./cmd/memberid ./cmd/memberid-operator \
  ./cmd/memberid-identity ./cmd/memberid-management ./cmd/memberid-admin-portal-bff
go build -trimpath -buildvcs=false -o dist/workstation/ ./cmd/management/memberid
mkdir -p dist/third_party
cp -R third_party/. dist/third_party/
# Check all shipped Go dependencies, including the Windows-only CLI module.
linked=""
for target in linux windows; do
  modules=$(GOOS=$target GOARCH=amd64 CGO_ENABLED=0 go list -mod=readonly -deps -f '{{with .Module}}{{if .Version}}{{.Path}}@{{.Version}}{{end}}{{end}}' ./cmd/...)
  linked="$linked
$modules"
done
linked=$(printf '%s\n' "$linked" | sed '/^$/d' | LC_ALL=C sort -u)
licensed=$(cd third_party/modules && find . -type f \( -name LICENSE -o -name LICENSE.txt \) -size +0c | sed -nE 's#^\./(.*@[^/]+)/LICENSE(\.txt)?$#\1#p' | LC_ALL=C sort -u)
if [ "$linked" != "$licensed" ]; then
  echo "Review missing or stale third_party/modules licenses for the shipped programs" >&2
  exit 1
fi
