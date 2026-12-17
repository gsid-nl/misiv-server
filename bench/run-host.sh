#!/usr/bin/env bash
# bench/run.sh for a server that has other work: without Docker, with a second MariaDB, and
# with Postfix and Dovecot in a directory of their own. Next to this script: bin/ with misiv-server,
# lessormq, load, read and sink, postfix/ with start.sh and dovecot.conf, usage.py, and
# postfix-root.tar.zst, the root of the image of bench/postfix/Dockerfile (docker export).
#
#   run-host.sh misiv|postfix receive|send|read
#
# Postfix and Dovecot have their users in the same MariaDB as Misiv (BENCH_POSTFIX_FILES=1 gives
# them files instead), BENCH_FTS=1 gives Dovecot its index of the text, and every test prints the
# CPU per message and the most memory of the mail server with its database.
#
# Everything listens on 127.0.0.1 only, and mail that goes out ends at bench/sink. It runs in
# one systemd scope with limits, and that scope ends with it. With BENCH_SITE set it stops when
# that site of this server answers slowly three times in a row.
set -euo pipefail
WHAT=${1:?misiv or postfix} DO=${2:?receive, send or read}
HERE=$(cd "$(dirname "$0")" && pwd)
if [ -z "${IN_SCOPE:-}" ]; then
  exec systemd-run --quiet --scope --unit="misiv-bench-$$" --setenv=IN_SCOPE=1 -p MemoryMax=12G -p MemorySwapMax=0 \
    -p TasksMax=4000 -p AllowedCPUs=0-3,6-9 -p CPUWeight=20 -p IOWeight=20 "$0" "$@"
fi
BIN=$HERE/bin
TMP=$(mktemp -d "$HERE/run.XXXXXX")
chmod 755 "$TMP"
ROOT=
cleanup() {
  set +e
  trap - EXIT TERM
  for pid in ${GUARD:-} ${SAMPLER:-} ${SERVER:-} ${QUEUE:-} ${SINK:-} ${DB:-}; do kill "$pid" 2>/dev/null && wait "$pid" 2>/dev/null; done
  # unshare does not listen to another signal, and with its first child goes all that is in there.
  [ -z "${POSTFIX:-}" ] || { pkill -9 -P "$POSTFIX"; wait "$POSTFIX" 2>/dev/null; }
  [ -f "$TMP/log" ] && grep '"level":"ERROR"' "$TMP/log" | head -3 | cut -c1-600
  [ -f "$TMP/slow" ] && cat "$TMP/slow"
  # Nothing of another file system may be left in there before it goes.
  [ -z "${BENCH_KEEP_LOGS:-}" ] || cp "$TMP"/root/var/log/*.log "$TMP"/postfix.log "$BENCH_KEEP_LOGS" 2>/dev/null
  if grep -q " $TMP" /proc/self/mountinfo; then echo "still mounted below $TMP, not removed"; else rm -rf --one-file-system "$TMP"; fi
}
trap cleanup EXIT
trap 'exit 3' TERM

site() { curl -sk -o /dev/null -m 10 -w '%{time_total}\n' --resolve "$1:443:127.0.0.1" "https://$1/" || echo 10; }
guard() {
  local slow=0 t worst=0
  while sleep 5; do
    t=$(site "$BENCH_SITE" | head -1)
    awk -v a="$t" -v b="$worst" 'BEGIN { exit !(a > b) }' && worst=$t && echo "slowest answer of a site: ${worst}s" >"$TMP/slow"
    if awk -v a="$t" 'BEGIN { exit !(a > 3) }'; then slow=$((slow + 1)); else slow=0; fi
    if [ "$slow" -ge 3 ]; then echo "STOPPED: a site took ${t}s" >>"$TMP/slow"; kill -TERM $$; return; fi
  done
}
if [ -n "${BENCH_SITE:-}" ]; then
  guard &
  GUARD=$!
fi
wait_for() { for _ in $(seq 1 120); do "$@" >/dev/null 2>&1 && return; sleep 0.5; done; echo "not ready: $*"; return 1; }
[ "$DO" != send ] || { "$BIN/sink" & SINK=$!; }

# The same MariaDB for both: Misiv keeps everything in it, Postfix and Dovecot their users.
database() {
  mkdir "$TMP/mysqld" && chown mysql: "$TMP/mysqld"
  mariadb-install-db --no-defaults --user=mysql --datadir="$TMP/mysqld/data" --auth-root-authentication-method=normal --skip-test-db >"$TMP/install-db.log" 2>&1
  sock=$TMP/mysqld/mysqld.sock
  mariadbd --no-defaults --user=mysql --datadir="$TMP/mysqld/data" --socket="$sock" --pid-file="$TMP/mysqld/pid" --port=33063 --bind-address=127.0.0.1 \
    --innodb-buffer-pool-size=1G --skip-name-resolve >"$TMP/mysqld.log" 2>&1 &
  DB=$!
  sql() { mariadb --no-defaults -S "$sock" -uroot "$@"; }
  wait_for sql -e 'SELECT 1'
}

if [ "$WHAT" = postfix ]; then
  ROOT=$TMP/root
  mkdir "$ROOT"
  tar -xpf "$HERE/postfix-root.tar.zst" --zstd -C "$ROOT"
  # The files of bench/postfix as they are now.
  cp "$HERE/postfix/start.sh" "$ROOT/start.sh" && cp "$HERE/postfix/dovecot.conf" "$ROOT/etc/dovecot/dovecot.conf"
  echo "127.0.0.1 localhost" >"$ROOT/etc/hosts"
  cp /etc/resolv.conf "$ROOT/etc/resolv.conf"
  relay=() dkim=() mysql=(MYSQL=1) fts=()
  [ "$DO" != send ] || { relay=("RELAYHOST=[127.0.0.1]:2600"); dkim=(DKIM=1); }
  [ -z "${BENCH_POSTFIX_FILES:-}" ] || mysql=()
  [ -z "${BENCH_FTS:-}" ] || fts=(FTS=1)
  [ -z "${mysql[*]}" ] || database
  mkdir -p "$ROOT/run/mysqld"
  # The mounts are in a name space of their own and go with the last process in it.
  unshare --mount --pid --fork --kill-child --uts bash -c '
    mount --bind "$0" "$0"; mount -t proc proc "$0/proc"; mount --rbind /dev "$0/dev"; hostname mx.example.com
    [ ! -S "$0/../mysqld/mysqld.sock" ] || mount --bind "$0/../mysqld" "$0/run/mysqld"
    root=$0; exec chroot "$root" /usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin "$@" /bin/bash /start.sh' "$ROOT" "${relay[@]}" "${dkim[@]}" "${mysql[@]}" "${fts[@]}" >"$TMP/postfix.log" 2>&1 &
  POSTFIX=$!
  ADDR=127.0.0.1:2526
  delivered() { find "$ROOT/srv/mail" -path '*/new/*' -type f | wc -l; }
else
  database
  # Getting ready does not have to be safe.
  sql -e 'CREATE DATABASE misiv; CREATE DATABASE lessormq; SET GLOBAL innodb_flush_log_at_trx_commit = 0'
  : >"$TMP/empty.conf"
  # Never without --config: the installed server has its settings in the default file.
  server() { "$BIN/misiv-server" --config "$TMP/empty.conf" "$@"; }
  ADDR=127.0.0.1:2526
  export MISIV_DATABASE_URL="mysql://root@127.0.0.1:33063/misiv?socket=$sock" MISIV_DATA_DIR=$TMP/data MISIV_HOSTNAME=mx.example.com
  export MISIV_SMTP_LISTEN=$ADDR MISIV_JMAP_LISTEN=127.0.0.1:18098 MISIV_ADMIN_LISTEN=127.0.0.1:18096 MISIV_HTTP_LISTEN=127.0.0.1:18099
  export MISIV_SMTP_MAX_CONNECTIONS_PER_IP=1000 MISIV_IMAP_LISTEN=127.0.0.1:2143 MISIV_IMAP_TLS_LISTEN= MISIV_IMAP_MAX_CONNECTIONS_PER_IP=20000
  export MISIV_SUBMISSION_LISTEN= MISIV_SUBMISSION_TLS_LISTEN=
  server domain:add example.com >/dev/null 2>&1
  # One RSA signature, as OpenDKIM makes for Postfix: without the Ed25519 key (48 bytes).
  sql misiv -e "DELETE FROM dkim_keys WHERE LENGTH(private_key) < 100"
  seq 0 99 | xargs -P 8 -I{} sh -c "echo testtest | '$BIN/misiv-server' --config '$TMP/empty.conf' account:add u{}@example.com" >/dev/null 2>&1
  [ "$(sql misiv -N -e 'SELECT COUNT(*) FROM accounts')" = 100 ]
  sql -e 'SET GLOBAL innodb_flush_log_at_trx_commit = 1'
  if [ "$DO" = send ]; then
    export DATABASE_QUEUE_URL="mysql://root@127.0.0.1:33063/lessormq?socket=$sock" LISTEN=127.0.0.1:18097
    queue() { "$BIN/lessormq" --config "$TMP/empty.conf" "$@"; }
    queue migrate >/dev/null 2>&1
    OPERATOR=$(queue operator-key:create 2>/dev/null | tail -n 1)
    "$BIN/lessormq" --config "$TMP/empty.conf" serve >"$TMP/lessormq.log" 2>&1 &
    QUEUE=$!
    wait_for curl -sf http://127.0.0.1:18097/healthz
    MISIV_LESSORMQ_KEY=$(curl -sS -X POST http://127.0.0.1:18097/v1/tenants -H "Authorization: Bearer $OPERATOR" -H 'Content-Type: application/json' \
      -d '{"name": "misiv"}' | sed 's/.*"secret": *"\([^"]*\)".*/\1/')
    ADDR=127.0.0.1:2587
    export MISIV_LESSORMQ_KEY MISIV_LESSORMQ_URL=http://127.0.0.1:18097 MISIV_RELAY=smtp://127.0.0.1:2600 MISIV_RECIPIENTS_PER_HOUR=0 MISIV_SUBMISSION_LISTEN=$ADDR
  fi
  SRV=${BENCH_SERVER:-$BIN/misiv-server}
  MISIV_BENCH_TIMING=$TMP/timing "$SRV" --config "$TMP/empty.conf" serve 2>"$TMP/log" &
  SERVER=$!
  delivered() { sql misiv -N -e 'SELECT COUNT(*) FROM messages'; }
fi
LOAD=()
if [ "$DO" = send ]; then
  LOAD=(-from u0@example.com -domain example.org)
  if [ "$WHAT" != postfix ]; then LOAD+=(-login testtest); else LOAD+=(-login test); fi
  delivered() { curl -s http://127.0.0.1:2601/; }
fi
wait_for bash -c "exec 3<>/dev/tcp/${ADDR%:*}/${ADDR#*:} && head -c 3 <&3 | grep -q 220"

if [ "$DO" = read ]; then
  N=${BENCH_N:-100000}
  if [ "$WHAT" = postfix ]; then
    "$BIN/load" -maildir "$ROOT/srv/mail/u0/Maildir" -words -n "$N" && chown -R 5000:5000 "$ROOT/srv/mail/u0"
    "$BIN/read" -imap 127.0.0.1:2143 -password test -n "$N"
  else
    sql -e 'SET GLOBAL innodb_flush_log_at_trx_commit = 0'
    "$BIN/load" -addr "$ADDR" -c 50 -n "$N" -users 1 -words
    while [ "$(sql misiv -N -e 'SELECT COALESCE(SUM(messages), 0) FROM word_segments WHERE making IS NULL')" -lt $((N - 200)) ] ||
      [ "$(sql misiv -N -e 'SELECT COUNT(*) FROM word_segments WHERE making = 1')" != 0 ]; do sleep 0.5; done
    sql -e 'SET GLOBAL innodb_flush_log_at_trx_commit = 1'
    "$BIN/read" -jmap http://127.0.0.1:18098 -n "$N"
    "$BIN/read" -imap 127.0.0.1:2143 -n "$N"
  fi
  exit
fi

# CPU and memory of the mail server, per part: every process of its trees, Postfix and Dovecot with
# all they start, or Misiv with its database and LessorMQ. Not the load, the sink or this script.
roots() {
  if [ "$WHAT" = postfix ]; then echo "postfix+dovecot=$POSTFIX ${DB:+mariadb=$DB}"
  else echo "misiv=$SERVER mariadb=$DB ${QUEUE:+lessormq=$QUEUE}"; fi
}
usage() { python3 -I "$HERE/usage.py" "$1" $(roots); }
# The most memory of all parts together, every 0.5 s, with the parts at that moment.
memory() {
  while :; do
    usage memory | awk -v f="$TMP/memory" '{ t += $2; s = s sprintf(" %s %d,", $1, $2 / 1024) }
      END { getline most < f; close(f); if (t > most + 0) { print t > f; print s > (f ".parts") } }'
    sleep 0.5
  done
}
flushes() { sql -N -e "SHOW GLOBAL STATUS WHERE Variable_name IN ('Innodb_os_log_fsyncs', 'Innodb_data_fsyncs', 'Innodb_dblwr_writes')" | tr '\n\t' ' ='; }
total=0
status() { sql -N -e "SHOW GLOBAL STATUS WHERE Variable_name IN ('Handler_commit', 'Innodb_data_fsyncs', 'Com_commit', 'Innodb_log_writes', 'Innodb_os_log_written')"; }
timing() { [ "$WHAT" != postfix ] && kill -USR1 "$SERVER" && sleep 0.5; }
measure() { # connections, messages, bytes
  local began ended before ticks
  if [ "$WHAT" != postfix ]; then timing; : >"$TMP/timing"; before=$(status); fi
  echo 0 >"$TMP/memory"
  : >"$TMP/memory.parts"
  memory &
  SAMPLER=$!
  usage cpu >"$TMP/cpu.before"
  total=$((total + $2))
  printf '%-8s %s c=%-4s %8s bytes, flush %s: ' "$WHAT" "$DO" "$1" "$3" "$("$BIN/load" -flush "$TMP")"
  began=$(date +%s.%N)
  "$BIN/load" -addr "$ADDR" -c "$1" -n "$2" -size "$3" "${LOAD[@]}"
  while [ "$(delivered)" -lt "$total" ]; do sleep 0.1; done
  ended=$(date +%s.%N)
  awk -v b="$began" -v e="$ended" -v n="$2" 'BEGIN { printf "%42s all delivered after %.2fs: %.0f/s\n", "", e - b, n / (e - b) }'
  # What it still does then counts as well.
  sleep 2
  usage cpu >"$TMP/cpu.after"
  kill "$SAMPLER" 2>/dev/null; wait "$SAMPLER" 2>/dev/null || true; SAMPLER=
  awk -v n="$2" 'NR == FNR { b[$1] = $2; next } { d = $2 - b[$1]; t += d; s = s sprintf(" %s %.2f,", $1, d * 10 / n) }
    END { printf "%42s cpu %.2f ms per message (%.1fs):%s\n", "", t * 10 / n, t / 100, s }' "$TMP/cpu.before" "$TMP/cpu.after"
  printf '%42s memory at most %d MB (MB:%s)\n' "" "$(($(cat "$TMP/memory") / 1024))" "$(cat "$TMP/memory.parts")"
  if [ "$WHAT" != postfix ]; then
    timing
    cat "$TMP/timing"
    { echo "$before"; echo AFTER; status; } | awk -v n="$2" '/AFTER/ { after = 1; next } !after { b[$1] = $2; next } { printf "  %-22s %7d  %.2f per message\n", $1, $2 - b[$1], ($2 - b[$1]) / n }'
  fi
}
N=${BENCH_N:-1000} WARM=${BENCH_WARM:-3000}
"$BIN/load" -addr "$ADDR" -c 50 -n "$WARM" "${LOAD[@]}" | sed 's/^/warming up: /'
[ "$DO" != send ] || echo "signed: $(curl -s http://127.0.0.1:2601/last | grep -i '^dkim-signature' | grep -o ' a=[a-z0-9-]*' | tr -d '\n')"
total=$WARM
while [ "$(delivered)" -lt "$total" ]; do sleep 0.1; done
sleep 5
[ "$WHAT" = postfix ] || BEFORE=$(flushes)
if [ -n "${BENCH_LARGE:-}" ]; then
  [ "$WHAT" = postfix ] || while [ "$(sql misiv -N -e 'SELECT COUNT(*) FROM pending_blobs')" != 0 ]; do sleep 0.5; done
  sleep 10
  measure 1 $((N / 25)) 1000000
  measure 10 $((N / 5)) 1000000
  measure 10 $((N / 5)) 1000000
  [ "$WHAT" = postfix ] || printf 'flushes before %s\nflushes after  %s\n' "$BEFORE" "$(flushes)"
  exit
fi
measure 1 $((N / 5)) 4096
measure 10 "$N" 4096
measure 100 $((N * 3)) 4096
measure 10 $((N / 5)) 1000000
[ "$WHAT" = postfix ] || printf 'flushes before %s\nflushes after  %s\n' "$BEFORE" "$(flushes)"
