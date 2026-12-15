#!/usr/bin/env bash
# Starts a database for the tests in Docker, on 127.0.0.1:33062, and prints the variable
# the tests read. Another image: scripts/test-db.sh mysql:8.4
# Stop it with: docker rm -f misiv-server-test-db
set -euo pipefail

IMAGE=${1:-mariadb:11.8}
NAME=misiv-server-test-db
PORT=33062

docker rm -f "$NAME" >/dev/null 2>&1 || true
docker run -d --name "$NAME" -p "127.0.0.1:${PORT}:3306" --tmpfs /var/lib/mysql \
  -e MARIADB_ROOT_PASSWORD=test -e MYSQL_ROOT_PASSWORD=test "$IMAGE" >/dev/null
for _ in $(seq 1 60); do
  # Over TCP: the server that the image starts first, to set itself up, has only a socket.
  if docker exec "$NAME" sh -c 'c=$(command -v mariadb || command -v mysql); "$c" -h127.0.0.1 -uroot -ptest -e "SELECT 1"' >/dev/null 2>&1; then
    echo "export MISIV_TEST_DATABASE_URL=mysql://root:test@127.0.0.1:${PORT}/mysql"
    exit 0
  fi
  sleep 1
done
echo "$IMAGE did not start within a minute" >&2
exit 1
