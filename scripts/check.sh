#!/usr/bin/env bash
# The check before a commit: gofmt, go vet and every test, also those with a database. CI runs
# the tests without one; those with one run here, on the machine that makes the change.
#   scripts/check.sh         MariaDB 11.8, in the container of scripts/test-db.sh (it stays)
#   scripts/check.sh --all   also MariaDB 10.11, MySQL 8.4, PostgreSQL 17 and the mail in segments
# scripts/hooks/pre-commit runs it; git config core.hooksPath scripts/hooks turns that on.
set -euo pipefail
cd "$(dirname "$0")/.."

bad=$(gofmt -l .)
[[ -z $bad ]] || { echo "not formatted with gofmt:" >&2; echo "$bad" >&2; exit 1; }
go vet ./...

# The container that is there already, when it answers: starting one takes a while.
database() {
  local image=$1
  if [[ $image == postgres:* ]]; then
    if [[ $(docker inspect -f '{{.Config.Image}} {{.State.Running}}' misiv-server-test-pg 2>/dev/null) == "$image true" ]] &&
      docker exec misiv-server-test-pg sh -c 'PGPASSWORD=test psql -h127.0.0.1 -Upostgres -c "SELECT 1"' >/dev/null 2>&1; then
      export MISIV_TEST_DATABASE_URL=postgres://postgres:test@127.0.0.1:54329/postgres
    else
      eval "$(scripts/test-db.sh "$image")"
    fi
  elif [[ $(docker inspect -f '{{.Config.Image}} {{.State.Running}}' misiv-server-test-db 2>/dev/null) == "$image true" ]] &&
    docker exec misiv-server-test-db sh -c 'c=$(command -v mariadb || command -v mysql); "$c" -h127.0.0.1 -uroot -ptest -e "SELECT 1"' >/dev/null 2>&1; then
    export MISIV_TEST_DATABASE_URL=mysql://root:test@127.0.0.1:33062/mysql
  else
    eval "$(scripts/test-db.sh "$image")"
  fi
}

run() {
  local image=$1 store=${2:-files}
  echo "== $image, mail in $store"
  database "$image"
  MISIV_TEST_MAIL_STORE=$store go test -race -count=1 ./...
}

run mariadb:11.8
if [[ ${1:-} == --all ]]; then
  run mariadb:11.8 segments
  run mariadb:10.11
  run mysql:8.4
  run postgres:17
  # Back to the one of every day.
  database mariadb:11.8
fi
