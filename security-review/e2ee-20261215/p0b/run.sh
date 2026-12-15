#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
: "${PGBIN:?Set PGBIN to the PostgreSQL 17 bin directory}"
unset PGHOST PGHOSTADDR PGPORT PGSERVICE PGDATABASE PGUSER PGPASSWORD PGOPTIONS PGSSLMODE
umask 077
root=$(mktemp -d /tmp/bl-lab.XXXXXXXX)
trap 'if [[ -e "$root/db/postmaster.pid" ]]; then "$PGBIN/pg_ctl" -D "$root/db" -m immediate -w stop >/dev/null || exit 1; fi; rm -rf -- "$root"' EXIT
"$PGBIN/initdb" -U fixture_admin -D "$root/db" --auth-local=trust --auth-host=reject --no-locale -E UTF8 >/dev/null
"$PGBIN/pg_ctl" -D "$root/db" -l "$root/server.log" -o "-k $root -c listen_addresses='' -c unix_socket_permissions=0700 -c log_min_error_statement=panic" -w start >/dev/null
node test.mjs "$root"
