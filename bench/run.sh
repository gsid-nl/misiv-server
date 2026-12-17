#!/usr/bin/env bash
# Measures receiving mail: this server with MariaDB, or Postfix or Exim with Dovecot, on the
# same disk and with the same load. See bench/load for what is sent.
#
#   bench/run.sh misiv            or: bench/run.sh postfix, or: bench/run.sh exim
#
# With BENCH_READ=100000 it measures reading a mailbox of that many messages instead, over
# JMAP and over IMAP. See bench/read. With BENCH_READ_OVER=imap it leaves JMAP out, and with
# BENCH_FTS=1 Dovecot has an index of words as well (dovecot-flatcurve), which it has not when it
# is just installed. With BENCH_IDLE=1000 it measures the memory of that many connections in IDLE.
#
# MariaDB gets 1 GB to keep tables in, as a server would have; its default of 128 MB is for a
# small computer. The others have all free memory for that: the files that Linux keeps there.
# The server connects to it over a Unix socket, as after installing the package. With
# BENCH_TCP=1 that is TCP, as with a database on another machine, only without the network.
#
# With BENCH_SEND=1 it measures sending instead: from a mail program that logs in, until the
# message is at a server that throws it away (bench/sink). That needs the source of LessorMQ,
# in ../lessormq or in BENCH_LESSORMQ. Misiv signs what it sends, and the others only with
# BENCH_DKIM=1.
#
# Needs Docker. Everything it makes is in a temporary directory and two volumes, and gone
# when it ends.
set -euo pipefail
cd "$(dirname "$0")/.."
WHAT=${1:?misiv, postfix or exim}
case $WHAT in misiv | postfix | exim) ;; *) echo "misiv, postfix or exim" >&2; exit 2 ;; esac
TMP=$(mktemp -d "${BENCH_DIR:-$HOME/.cache}/misiv-bench.XXXXXX")
cleanup() {
  set +e
  for pid in ${SERVER:-} ${QUEUE:-} ${SINK:-}; do kill "$pid" 2>/dev/null && wait "$pid" 2>/dev/null; done
  [ -f "$TMP/log" ] && grep '"level":"ERROR"' "$TMP/log" | head -3 | cut -c1-600 >&2
  docker rm -fv misiv-bench >/dev/null 2>&1
  rm -rf "$TMP"
}
trap cleanup EXIT
# A server that takes mail faster than it delivers can fill all memory with processes, and then
# the whole machine stops. With these limits only the container does.
LIMITS=(--memory "${BENCH_MEMORY:-8g}" --memory-swap "${BENCH_MEMORY:-8g}" --pids-limit 3000)
CGO_ENABLED=0 go build -o "$TMP/load" ./bench/load
go build -o "$TMP/misiv-server" ./cmd/misiv-server

if [ -n "${BENCH_SEND:-}" ]; then
  go build -o "$TMP/sink" ./bench/sink
  "$TMP/sink" -delay "${BENCH_SINK_DELAY:-0}" &
  SINK=$!
  LESSORMQ=$(realpath "${BENCH_LESSORMQ:-../lessormq}")
  [ "$WHAT" != misiv ] || (cd "$LESSORMQ/server" && go build -o "$TMP/lessormq" ./cmd/lessormq)
fi

wait_for() { # a command that works once it is ready
  for _ in $(seq 1 120); do "$@" >/dev/null 2>&1 && return; sleep 0.5; done
  echo "not ready: $*" >&2
  return 1
}

if [ "$WHAT" != misiv ]; then
  docker build -q -t "misiv-bench-$WHAT" -f "bench/$WHAT/Dockerfile" bench >/dev/null
  docker run -d --name misiv-bench "${LIMITS[@]}" --network host -v /srv ${BENCH_SEND:+-e RELAYHOST=[127.0.0.1]:2600} ${BENCH_DKIM:+-e DKIM=1} ${BENCH_FTS:+-e FTS=1} "misiv-bench-$WHAT" >/dev/null
  ADDR=127.0.0.1:2526
  delivered() { docker exec misiv-bench sh -c 'find /srv/mail -path "*/new/*" -type f | wc -l'; }
else
  mkdir -m 777 "$TMP/mysqld"
  docker run -d --name misiv-bench "${LIMITS[@]}" --network host -v "$TMP/mysqld:/run/mysqld" -e MARIADB_ROOT_PASSWORD=bench -e MARIADB_DATABASE=misiv \
    "${BENCH_MARIADB:-mariadb:11.8}" --port=33063 --bind-address=127.0.0.1 ${BENCH_MARIADB_ARGS---innodb-buffer-pool-size=1G} >/dev/null
  wait_for docker exec misiv-bench mariadb -h127.0.0.1 -P33063 -uroot -pbench misiv -e 'SELECT 1'
  ADDR=127.0.0.1:2526
  SOCKET="?socket=$TMP/mysqld/mysqld.sock"
  [ -z "${BENCH_TCP:-}" ] || SOCKET=
  export MISIV_DATABASE_URL=mysql://root:bench@127.0.0.1:33063/misiv$SOCKET MISIV_DATA_DIR=$TMP/data MISIV_HOSTNAME=mx.example.com
  export MISIV_SMTP_LISTEN=$ADDR MISIV_JMAP_LISTEN=127.0.0.1:8098 MISIV_ADMIN_LISTEN=127.0.0.1:8097 MISIV_HTTP_LISTEN=127.0.0.1:8099 MISIV_LOG_LEVEL=${BENCH_LOG_LEVEL:-info}
  export MISIV_SMTP_MAX_CONNECTIONS_PER_IP=1000
  export MISIV_IMAP_LISTEN=127.0.0.1:2143 MISIV_IMAP_TLS_LISTEN= MISIV_IMAP_MAX_CONNECTIONS_PER_IP=20000
  "$TMP/misiv-server" domain:add example.com 2>/dev/null
  # One RSA signature, as OpenDKIM makes for Postfix: without the Ed25519 key (48 bytes).
  docker exec misiv-bench mariadb -h127.0.0.1 -P33063 -uroot -pbench misiv -e 'DELETE FROM dkim_keys WHERE LENGTH(private_key) < 100'
  seq 0 99 | xargs -P 8 -I{} sh -c "echo testtest | '$TMP/misiv-server' account:add u{}@example.com"
  if [ -n "${BENCH_SEND:-}" ]; then
    docker exec misiv-bench mariadb -h127.0.0.1 -P33063 -uroot -pbench -e 'CREATE DATABASE lessormq'
    export DATABASE_QUEUE_URL=mysql://root:bench@127.0.0.1:33063/lessormq LISTEN=127.0.0.1:18097
    "$TMP/lessormq" migrate >/dev/null 2>&1
    OPERATOR=$("$TMP/lessormq" operator-key:create 2>/dev/null | tail -n 1)
    "$TMP/lessormq" serve >"$TMP/lessormq.log" 2>&1 &
    QUEUE=$!
    wait_for curl -sf http://127.0.0.1:18097/healthz
    MISIV_LESSORMQ_KEY=$(curl -sS -X POST http://127.0.0.1:18097/v1/tenants -H "Authorization: Bearer $OPERATOR" -H 'Content-Type: application/json' \
      -d '{"name": "misiv"}' | sed 's/.*"secret": *"\([^"]*\)".*/\1/')
    ADDR=127.0.0.1:2587
    export MISIV_LESSORMQ_KEY MISIV_LESSORMQ_URL=http://127.0.0.1:18097 MISIV_RELAY=smtp://127.0.0.1:2600 MISIV_RECIPIENTS_PER_HOUR=0
    export MISIV_SUBMISSION_LISTEN=$ADDR MISIV_SUBMISSION_TLS_LISTEN=
  fi
  "$TMP/misiv-server" serve 2>"$TMP/log" &
  SERVER=$!
  delivered() { docker exec misiv-bench mariadb -h127.0.0.1 -P33063 -uroot -pbench misiv -N -e 'SELECT COUNT(*) FROM messages'; }
fi
LOAD=()
if [ -n "${BENCH_SEND:-}" ]; then
  LOAD=(-from u0@example.com -domain example.org)
  # Both with a login, as a mail client.
  if [ "$WHAT" = misiv ]; then LOAD+=(-login testtest); elif [ "$WHAT" = postfix ]; then LOAD+=(-login test); fi
  delivered() { curl -s http://127.0.0.1:2601/; }
fi
wait_for bash -c "exec 3<>/dev/tcp/${ADDR%:*}/${ADDR#*:} && head -c 3 <&3 | grep -q 220"

total=0
measure() { # connections, messages, bytes, recipients
  local began ended copies=$4
  # What goes to several recipients in one domain is one message for the next server.
  [ -z "${BENCH_SEND:-}" ] || copies=1
  total=$((total + $2 * copies))
  printf '%-8s c=%-4s %8s bytes, %s rcpt, flush %s: ' "$WHAT" "$1" "$3" "$4" "$("$TMP/load" -flush "$TMP")"
  began=$(date +%s.%N)
  "$TMP/load" -addr "$ADDR" -c "$1" -n "$2" -size "$3" -rcpt "$4" "${LOAD[@]}"
  while [ "$(delivered)" -lt "$total" ]; do sleep 0.1; done
  ended=$(date +%s.%N)
  awk -v b="$began" -v e="$ended" -v n="$2" 'BEGIN { printf "%42s all delivered after %.2fs: %.0f/s\n", "", e - b, n / (e - b) }'
}
if [ -n "${BENCH_IDLE:-}" ]; then
  go build -o "$TMP/read" ./bench/read
  ulimit -n 65536
  if [ "$WHAT" = misiv ]; then
    # What logging in took is given back to Linux bit by bit.
    "$TMP/read" -imap 127.0.0.1:2143 -idle "$BENCH_IDLE" \
      -show "for after in 3 60 180; do sleep \$((after - \${before:-3})); before=\$after; echo \"server after \${after}s: \$(ps -o rss= -p $SERVER) KB\"; done"
  else
    # Memory that processes share counts once.
    "$TMP/read" -imap 127.0.0.1:2143 -password test -idle "$BENCH_IDLE" \
      -show "docker exec --privileged misiv-bench sh -c 'cat /proc/[0-9]*/smaps_rollup 2>/dev/null' | awk '/^Pss:/ { n += \$2 } END { print \"server: \" n \" KB\" }'"
  fi
  exit
fi
if [ -n "${BENCH_READ:-}" ]; then
  go build -o "$TMP/read" ./bench/read
  # Filling the mailbox is not what is measured, so here it does not wait for the disk, and
  # Postfix, which takes a quarter of an hour for it, has no part in it.
  if [ "$WHAT" != misiv ]; then
    docker cp -q "$TMP/load" misiv-bench:/load
    docker exec misiv-bench sh -c "/load -maildir /srv/mail/u0/Maildir -words -n $BENCH_READ && chown -R vmail:vmail /srv/mail/u0"
    if [ -n "${BENCH_FTS:-}" ]; then
      began=$(date +%s.%N)
      docker exec misiv-bench doveadm index -u u0@example.com INBOX
      awk -v b="$began" -v e="$(date +%s.%N)" 'BEGIN { printf "index of words made in %.1fs\n", e - b }'
      docker exec misiv-bench sh -c 'du -sm $(find /srv/mail/u0 -name fts-flatcurve)'
    fi
    "$TMP/read" -imap 127.0.0.1:2143 -password test -n "$BENCH_READ" ${BENCH_READ_ARGS:-}
  else
    sql() { docker exec misiv-bench mariadb -h127.0.0.1 -P33063 -uroot -pbench misiv -e "$1"; }
    sql 'SET GLOBAL innodb_flush_log_at_trx_commit = 0'
    "$TMP/load" -addr "$ADDR" -c 50 -n "$BENCH_READ" -users 1 -words
    # The worker makes the index of words after the messages came in.
    began=$(date +%s.%N)
    while [ "$(sql 'SELECT COALESCE(SUM(messages), 0) FROM word_segments WHERE making IS NULL' | tail -n 1)" -lt $((BENCH_READ - 200)) ] ||
      [ "$(sql 'SELECT COUNT(*) FROM word_segments WHERE making = 1' | tail -n 1)" != 0 ]; do sleep 0.5; done
    awk -v b="$began" -v e="$(date +%s.%N)" 'BEGIN { printf "index of words ready after %.1fs\n", e - b }'
    sql 'SELECT COUNT(DISTINCT s.id) segments, COUNT(*) pages, ROUND((SUM(LENGTH(p.words)) + SUM(LENGTH(p.lists))) / 1e6, 1) MB FROM word_segments s JOIN word_pages p ON p.segment_id = s.id'
    sql 'SET GLOBAL innodb_flush_log_at_trx_commit = 1'
    [ "${BENCH_READ_OVER:-jmap}" != jmap ] || "$TMP/read" -jmap http://127.0.0.1:8098 -n "$BENCH_READ" ${BENCH_READ_ARGS:-}
    [ "${BENCH_READ_OVER:-imap}" != imap ] || "$TMP/read" -imap 127.0.0.1:2143 -n "$BENCH_READ" ${BENCH_READ_ARGS:-}
  fi
  exit
fi
N=${BENCH_N:-3000}
# Warm up, so it is a server that runs for a while. A new database makes its files larger bit
# by bit, and everybody waits for that. The large ones go through its whole log (96 MB), which
# is slower the first time than it ever is again.
WARM=${BENCH_WARM:-20000}
"$TMP/load" -addr "$ADDR" -c 50 -n "$WARM" "${LOAD[@]}" >/dev/null
# What the server added to a message it sent: both sign with one RSA key.
[ "$DO" != send ] || echo "signed: $(curl -s http://127.0.0.1:2601/last | grep -i '^dkim-signature' | grep -o ' a=[a-z0-9-]*' | tr -d '\n')"
"$TMP/load" -addr "$ADDR" -c 10 -n 1200 -size 240000 "${LOAD[@]}" >/dev/null
total=$((WARM + 1200))
while [ "$(delivered)" -lt "$total" ]; do sleep 0.1; done
sleep 8 # until the worker moved them
if [ -z "${BENCH_ONLY_MANY:-}" ]; then
  measure 1 $((N / 5)) 4096 1
  measure 10 "$N" 4096 1
  measure 100 $((N * 3)) 4096 1
  measure 1 $((N / 10)) 1000000 1
  measure 10 $((N / 3)) 1000000 1
fi
# With Postfix this takes ten minutes, so it can be left out.
[ -n "${BENCH_NOT_MANY:-}" ] || measure 10 $((N / 5)) 4096 20
