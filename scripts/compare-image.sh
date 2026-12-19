#!/bin/sh
set -eu
package=${1:?distribution required}
image=${2:?image required}
work=$(mktemp -d)
container=$(docker create "$image" version)
trap 'docker rm "$container" >/dev/null' EXIT
docker cp "$container:/usr/local/bin/memberid" "$work/memberid"
cmp "$package/memberid" "$work/memberid"
docker cp "$container:/opt/memberid" "$work/components"
diff -r "$package/components" "$work/components"
docker cp "$container:/usr/share/memberid/release.json" "$work/release.json"
cmp "$package/release.json" "$work/release.json"
docker cp "$container:/usr/share/memberid/third_party" "$work/third_party"
diff -r "$package/third_party" "$work/third_party"
