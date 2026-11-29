#!/bin/sh
set -eu

# Test the same Linux distribution and optional image used by push CI.
version=${1:?version required}
directory=${2:?new package directory required}
image=${3:-}
sh scripts/package.sh "$version" "$directory"
(cd "$directory" && sha256sum --check --quiet SHA256SUMS)
test "$("$directory/memberid" version)" = "MemberID $version"
if [ -n "$image" ]; then
  docker build --tag "$image" \
    --label "org.opencontainers.image.source=https://github.com/$GITHUB_REPOSITORY" \
    --label "org.opencontainers.image.revision=$GITHUB_SHA" \
    --label "org.opencontainers.image.version=$version" "$directory"
  test "$(docker run --rm --network none "$image" version)" = "MemberID $version"
fi
