#!/bin/sh
# C56.01: миграции центра на PostgreSQL 14, 16, 17 (решение 24.12 — PG 14+); дважды — повторный запуск без ошибки.
#   sh scripts/pg_versions_smoke.sh .dist/surveyscan-server [14 16 17]
set -eu
server=$(realpath "$1"); shift
d=$(mktemp -d); trap 'rm -rf "$d"' EXIT
head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$d/pw"; chmod 600 "$d/pw"
for v in ${*:-14 16 17}; do
  c=takt-pg$v-$$
  docker run -d --rm --name $c -e POSTGRES_USER=takt -e POSTGRES_DB=takt -e POSTGRES_PASSWORD="$(cat "$d/pw")" -p 127.0.0.1::5432 postgres:$v-bookworm >/dev/null
  port=$(docker port $c 5432 | head -1 | cut -d: -f2)
  ok=; for i in $(seq 60); do docker exec $c pg_isready -U takt -h 127.0.0.1 >/dev/null 2>&1 && ok=1 && break; sleep 1; done
  [ -n "$ok" ] || { docker rm -f $c >/dev/null; echo "FAIL PG $v not ready"; exit 1; }
  for run in 1 2; do
    SURVEYSCAN_V2_DATABASE_URL="postgres://takt@127.0.0.1:$port/takt?sslmode=disable" SURVEYSCAN_V2_DATABASE_PASSWORD_FILE="$d/pw" \
      "$server" migrate >/dev/null 2>"$d/err" || { cat "$d/err"; docker rm -f $c >/dev/null; echo "FAIL PG $v migrate $run"; exit 1; }
  done
  echo "OK PG $(docker exec $c psql -U takt -Atc 'SHOW server_version' takt): migrations applied, rerun ok"
  docker rm -f $c >/dev/null
done
