#!/usr/bin/env bash
# Measures receiving mail: this server with MariaDB, or Postfix with Dovecot, on the same
# disk and with the same load. See bench/load for what is sent.
#
#   bench/run.sh misiv            or: bench/run.sh postfix
#
# With BENCH_READ=100000 it measures reading a mailbox of that many messages instead, over
# JMAP or over IMAP. See bench/read.
#
# Needs Docker. Everything it makes is in a temporary directory and two volumes, and gone
# when it ends.
set -euo pipefail
cd "$(dirname "$0")/.."
WHAT=${1:?misiv or postfix}
TMP=$(mktemp -d "${BENCH_DIR:-$HOME/.cache}/misiv-bench.XXXXXX")
cleanup() {
  set +e
  [ -n "${SERVER:-}" ] && kill "$SERVER" 2>/dev/null && wait "$SERVER" 2>/dev/null
  [ -f "$TMP/log" ] && grep '"level":"ERROR"' "$TMP/log" | head -3 | cut -c1-600 >&2
  docker rm -fv misiv-bench >/dev/null 2>&1
  rm -rf "$TMP"
}
trap cleanup EXIT
go build -o "$TMP/load" ./bench/load
go build -o "$TMP/misiv-server" ./cmd/misiv-server

wait_for() { # a command that works once it is ready
  for _ in $(seq 1 120); do "$@" >/dev/null 2>&1 && return; sleep 0.5; done
  echo "not ready: $*" >&2
  return 1
}

if [ "$WHAT" = postfix ]; then
  docker build -q -t misiv-bench-postfix bench/postfix >/dev/null
  docker run -d --name misiv-bench --network host -v /srv misiv-bench-postfix >/dev/null
  ADDR=127.0.0.1:2526
  delivered() { docker exec misiv-bench sh -c 'find /srv/mail -path "*/new/*" -type f | wc -l'; }
else
  docker run -d --name misiv-bench --network host -e MARIADB_ROOT_PASSWORD=bench -e MARIADB_DATABASE=misiv \
    "${BENCH_MARIADB:-mariadb:11.8}" --port=33063 --bind-address=127.0.0.1 ${BENCH_MARIADB_ARGS:-} >/dev/null
  wait_for docker exec misiv-bench mariadb -h127.0.0.1 -P33063 -uroot -pbench misiv -e 'SELECT 1'
  ADDR=127.0.0.1:2526
  export MISIV_DATABASE_URL=mysql://root:bench@127.0.0.1:33063/misiv MISIV_DATA_DIR=$TMP/data MISIV_HOSTNAME=mx.example.com
  export MISIV_SMTP_LISTEN=$ADDR MISIV_JMAP_LISTEN=127.0.0.1:8098 MISIV_HTTP_LISTEN=127.0.0.1:8099 MISIV_LOG_LEVEL=${BENCH_LOG_LEVEL:-info}
  export MISIV_SMTP_MAX_CONNECTIONS_PER_IP=1000
  "$TMP/misiv-server" domain:add example.com 2>/dev/null
  seq 0 99 | xargs -P 8 -I{} sh -c "echo testtest | '$TMP/misiv-server' account:add u{}@example.com"
  "$TMP/misiv-server" serve 2>"$TMP/log" &
  SERVER=$!
  delivered() { docker exec misiv-bench mariadb -h127.0.0.1 -P33063 -uroot -pbench misiv -N -e 'SELECT COUNT(*) FROM messages'; }
fi
wait_for bash -c "exec 3<>/dev/tcp/${ADDR%:*}/${ADDR#*:} && head -c 3 <&3 | grep -q 220"

total=0
measure() { # connections, messages, bytes, recipients
  total=$((total + $2 * $4))
  local began ended
  printf '%-8s c=%-4s %8s bytes, %s rcpt, flush %s: ' "$WHAT" "$1" "$3" "$4" "$("$TMP/load" -flush "$TMP")"
  began=$(date +%s.%N)
  "$TMP/load" -addr "$ADDR" -c "$1" -n "$2" -size "$3" -rcpt "$4"
  while [ "$(delivered)" -lt "$total" ]; do sleep 0.1; done
  ended=$(date +%s.%N)
  awk -v b="$began" -v e="$ended" -v n="$2" 'BEGIN { printf "%42s in the mailbox after %.2fs: %.0f/s\n", "", e - b, n / (e - b) }'
}
if [ -n "${BENCH_READ:-}" ]; then
  go build -o "$TMP/read" ./bench/read
  # Filling the mailbox is not what is measured, so here it does not wait for the disk, and
  # Postfix, which takes a quarter of an hour for it, has no part in it.
  if [ "$WHAT" = postfix ]; then
    docker exec -i misiv-bench perl - "$BENCH_READ" <<'PERL'
my $count = shift;
my $dir = "/srv/mail/u0/Maildir";
system("mkdir", "-p", "$dir/new", "$dir/cur", "$dir/tmp");
my $body = ("x" x 75 . "\r\n") x 52;
for my $n (0 .. $count - 1) {
  my $at = 1765000000 + $n;
  open(my $f, ">", sprintf("$dir/new/%d.M1P1.bench", $at)) or die;
  print $f "From: Load <load\@bench.invalid>\r\nTo: list\@example.com\r\nSubject: message $n\r\nMessage-ID: <$n\@bench.invalid>\r\n" .
    "Date: Tue, 15 Dec 2026 12:00:00 +0100\r\n\r\n$body";
  close($f);
}
system("chown", "-R", "vmail:vmail", "/srv/mail/u0");
PERL
    "$TMP/read" -imap 127.0.0.1:2143 -password test -n "$BENCH_READ" ${BENCH_READ_ARGS:-}
  else
    sql() { docker exec misiv-bench mariadb -h127.0.0.1 -P33063 -uroot -pbench misiv -e "$1"; }
    sql 'SET GLOBAL innodb_flush_log_at_trx_commit = 0'
    "$TMP/load" -addr "$ADDR" -c 50 -n "$BENCH_READ" -users 1
    sql 'SET GLOBAL innodb_flush_log_at_trx_commit = 1'
    "$TMP/read" -jmap http://127.0.0.1:8098 -n "$BENCH_READ" ${BENCH_READ_ARGS:-}
  fi
  exit
fi
N=${BENCH_N:-3000}
# Warm up. The large ones go through the whole log of a new database (96 MB), which is slower
# the first time than it ever is again.
"$TMP/load" -addr "$ADDR" -c 10 -n 200 >/dev/null
"$TMP/load" -addr "$ADDR" -c 10 -n 600 -size 240000 >/dev/null
total=800
while [ "$(delivered)" -lt "$total" ]; do sleep 0.1; done
if [ -z "${BENCH_ONLY_MANY:-}" ]; then
  measure 1 $((N / 5)) 4096 1
  measure 10 "$N" 4096 1
  measure 100 $((N * 3)) 4096 1
  measure 1 $((N / 10)) 1000000 1
  measure 10 $((N / 3)) 1000000 1
fi
# With Postfix this takes ten minutes, so it can be left out.
[ -n "${BENCH_NOT_MANY:-}" ] || measure 10 $((N / 5)) 4096 20
