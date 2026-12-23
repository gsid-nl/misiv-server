#!/usr/bin/env bash
# Starts a database for the tests in Docker and prints the variable the tests read: MariaDB on
# 127.0.0.1:33062, or PostgreSQL on 127.0.0.1:54329 for an image postgres:*. Another image:
# scripts/test-db.sh mysql:8.4 or scripts/test-db.sh postgres:17
# Stop it with: docker rm -f misiv-server-test-db (misiv-server-test-pg for PostgreSQL)
set -euo pipefail

IMAGE=${1:-mariadb:11.8}
NAME=misiv-server-test-db
PORT=33062
URL="mysql://root:test@127.0.0.1:${PORT}/mysql"
# Over TCP: the server that the image starts first, to set itself up, has only a socket.
READY='c=$(command -v mariadb || command -v mysql); "$c" -h127.0.0.1 -uroot -ptest -e "SELECT 1"'
if [[ $IMAGE == postgres:* ]]; then
  NAME=misiv-server-test-pg
  PORT=54329
  URL="postgres://postgres:test@127.0.0.1:${PORT}/postgres"
  READY='PGPASSWORD=test psql -h127.0.0.1 -Upostgres -c "SELECT 1"'
fi

docker rm -f "$NAME" >/dev/null 2>&1 || true
if [[ $IMAGE == postgres:* ]]; then
  docker run -d --name "$NAME" -p "127.0.0.1:${PORT}:5432" --tmpfs /var/lib/postgresql/data \
    -e POSTGRES_PASSWORD=test "$IMAGE" >/dev/null
else
  docker run -d --name "$NAME" -p "127.0.0.1:${PORT}:3306" --tmpfs /var/lib/mysql \
    -e MARIADB_ROOT_PASSWORD=test -e MYSQL_ROOT_PASSWORD=test "$IMAGE" >/dev/null
fi
for _ in $(seq 1 60); do
  if docker exec "$NAME" sh -c "$READY" >/dev/null 2>&1; then
    echo "export MISIV_TEST_DATABASE_URL=$URL"
    exit 0
  fi
  sleep 1
done
echo "$IMAGE did not start within a minute" >&2
exit 1
