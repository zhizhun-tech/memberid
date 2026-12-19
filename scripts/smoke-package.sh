#!/bin/sh
set -eu

# Test the same Linux distribution and optional image used by push CI.
version=${1:?version required}
directory=${2:?new package directory required}
image=${3:-}
sh scripts/package.sh "$version" "$directory"
(cd "$directory" && sha256sum --check --quiet SHA256SUMS)
test ! -e "$directory/memberid"
for retired in serve serve-console serve-management remote database client; do
  if result=$("$directory/components/memberid/memberid" "$retired" --help 2>&1); then
    echo "Accepted retired command: $retired" >&2
    exit 1
  fi
  case "$result" in
    *"invalid command"*) ;;
    *) echo "Unexpected response for $retired" >&2; exit 1 ;;
  esac
done
python3 -B "$directory/packaging/components.py" verify "$directory" "$version"
# A valid but differently versioned executable must fail against the retained set.
different=$(mktemp -d)
sh scripts/package.sh "other-$version" "$different/package" memberid-operator
if python3 -B packaging/components.py verify "$different/package" "$version" memberid-operator \
    --manifest "$directory/release.json" 2>"$different/error"; then
  echo "Accepted a mismatched recovery set" >&2
  exit 1
fi
grep -q "Mismatched recovery payload" "$different/error"
if [ -n "$image" ]; then
  for stage in identity management bff operator workstation; do
    target=$(docker build --quiet --target "$stage" "$directory")
    expected="MemberID $version"
    if [ "$stage" = workstation ]; then expected="{\"version\":\"$version\"}"; fi
    test "$(docker run --rm --read-only --network none "$target" version)" = "$expected"
  done
  static=$(mktemp -d)
  docker build --target portal --output "type=local,dest=$static" "$directory"
  diff -r "$directory/components/memberid-admin-portal" "$static"
  docker build --tag "$image" \
    --label "org.opencontainers.image.source=https://github.com/$GITHUB_REPOSITORY" \
    --label "org.opencontainers.image.revision=$GITHUB_SHA" \
    --label "org.opencontainers.image.version=$version" "$directory"
  test "$(docker run --rm --network none "$image" version)" = "MemberID $version"
  sh scripts/compare-image.sh "$directory" "$image"
fi
