#!/bin/sh
# Provision the disposable Ubuntu Actions runner. Developers supply their own PostgreSQL.
set -eu
bindir=/usr/lib/postgresql/18/bin
if [ ! -x "$bindir/initdb" ]; then
  sudo /usr/share/postgresql-common/pgdg/apt.postgresql.org.sh -y
  sudo apt-get install -y --no-install-recommends postgresql-18
fi
"$bindir/postgres" --version
printf '%s\n' "$bindir" >> "$GITHUB_PATH"
printf 'MEMBERID_PG_BINDIR=%s\n' "$bindir" >> "$GITHUB_ENV"
