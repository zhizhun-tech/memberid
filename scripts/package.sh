#!/bin/sh
set -eu
export GOWORK=off CGO_ENABLED=0
if [ "$#" -lt 2 ] || [ "$#" -gt 3 ]; then
  printf 'Usage: sh scripts/package.sh VERSION NEW_OUTPUT_DIRECTORY [COMPONENT]\n' >&2
  exit 2
fi
version=$1
output=$2
case "$version" in
  ''|*[!A-Za-z0-9.+_-]*) printf 'Version must contain only letters, digits, dots, plus, underscore, and hyphen.\n' >&2; exit 2 ;;
esac
if [ ! -f go.mod ] || [ ! -d packaging ] || [ ! -d third_party ]; then
  printf 'Run from the MemberID repository root.\n' >&2
  exit 2
fi
goos=$(go env GOOS)
goarch=$(go env GOARCH)
case "$goos/$goarch" in
  linux/amd64|windows/amd64) ;;
  *) printf 'Packaging currently supports linux/amd64 and windows/amd64.\n' >&2; exit 2 ;;
esac
# Refuse an existing destination, including an incomplete earlier build.
# The caller chooses an existing parent directory; no data is removed on failure.
sha256sum --check --quiet packaging/reviewed.sha256
mkdir -- "$output"
output=$(cd "$output" && pwd)
shift 2
python3 -B packaging/components.py build "$output" "$version" --target "$goos" "$@"
cp -R third_party "$output/third_party"
cp -R docs "$output/docs"
cp packaging/README.md "$output/README.md"
mkdir "$output/packaging"
cp packaging/components.json packaging/components.py "$output/packaging/"
cp CONTRIBUTING.md "$output/CONTRIBUTING.md"
printf 'version=%s\ngoos=%s\ngoarch=%s\ngo=%s\ncgo=0\n' "$version" "$goos" "$goarch" "$(go env GOVERSION)" > "$output/BUILDINFO"
case "${1:-}" in
  memberid|memberid-operator) ;;
  *) printf 'node=%s\nnpm=%s\n' "$(node --version)" "$(npm --version)" >> "$output/BUILDINFO" ;;
esac
if [ "$goos" = linux ]; then
  cp packaging/Dockerfile "$output/Dockerfile"
  cp packaging/dockerignore "$output/.dockerignore"
fi
(cd "$output" && find . -type f ! -name SHA256SUMS -print0 | LC_ALL=C sort -z | xargs -0 sha256sum > SHA256SUMS)
printf 'MemberID %s packaged for %s/%s. Verify SHA256SUMS before use.\n' "$version" "$goos" "$goarch"
