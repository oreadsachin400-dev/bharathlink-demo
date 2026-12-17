#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
unset PGHOSTADDR PGHOST PGPORT PGOPTIONS PGSERVICE PGDATABASE PGUSER PGPASSWORD
umask 077
ulimit -c 0
bin="$(pg_config --bindir)"
root=$(mktemp -d /tmp/bl195.XXXXXXXX)
trap 'if [[ -e "$root/db/postmaster.pid" ]]; then "$bin/pg_ctl" -D "$root/db" -m immediate -w stop >/dev/null; fi' EXIT
"$bin/initdb" -D "$root/db" --no-locale -E UTF8 --auth-local=trust --auth-host=reject -U fixture195 >/dev/null
"$bin/pg_ctl" -D "$root/db" -l "$root/log" -o "-k $root -c listen_addresses='' -c unix_socket_permissions=0700 -c log_min_error_statement=panic" -w start >/dev/null
"$bin/psql" -Xq -h "$root" -U fixture195 -d postgres -v ON_ERROR_STOP=1 -f setup.sql
python -u integration_test.py "$root"
