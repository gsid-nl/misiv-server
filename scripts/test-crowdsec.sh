#!/usr/bin/env bash
# Tests packaging/crowdsec with CrowdSec itself, in Docker, on a log with attacks and with ordinary
# mistakes.
#
#   scripts/test-crowdsec.sh [IMAGE]
set -euo pipefail
cd "$(dirname "$0")/.."

image=${1:-crowdsecurity/crowdsec:v1.8.1}
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
chmod 755 "$dir"

# line MINUTE IP MESSAGE FIELDS: as rsyslog writes what the server says.
line() {
  local at
  at=$(date -u -d "@$((1767607200 + $1 * 60))" +%Y-%m-%dT%H:%M:%S)
  printf '%s.000000+00:00 mail misiv-server[42]: {"time":"%s.000000001Z","level":"INFO","msg":"%s","ip":"%s",%s}\n' "$at" "$at" "$3" "$2" "$4"
}
refused() { line "$1" "$2" "recipient refused" "\"role\":\"smtp-in\",\"from\":\"a@example.net\",\"to\":\"$3\",\"reason\":\"$4\""; }
nobody="550 5.1.1 This address does not exist"
no_relay="550 5.7.1 This server does not receive mail for that domain"
{
  for i in {1..9}; do line 1 192.0.2.1 "login failed" "\"role\":\"imap\",\"address\":\"ada@example.org\""; done
  for i in {1..8}; do line 2 192.0.2.2 "login failed" "\"role\":\"submission\",\"address\":\"ada@example.org\""; done
  for i in {1..9}; do line 3 2001:db8::3 "login failed" "\"role\":\"imap\",\"address\":\"user$i@example.org\""; done
  for i in {1..50}; do refused 4 192.0.2.4 old@example.org "$nobody"; done
  for i in {1..20}; do refused 5 192.0.2.5 "user$i@example.org" "$nobody"; done
  for i in {1..21}; do refused 6 192.0.2.6 "user$i@example.org" "$nobody"; done
  for i in {1..21}; do refused 7 192.0.2.7 "user$i@example.com" "$no_relay"; done
  for i in {1..40}; do refused 8 192.0.2.8 "user$i@example.org" "452 4.2.2 The mailbox is full"; done
  for i in {1..40}; do line 9 192.0.2.9 "message received" "\"to\":[\"user$i@example.org\"]"; done
  # One password every five minutes.
  for i in {1..30}; do line $((10 + i * 5)) 192.0.2.10 "login failed" "\"role\":\"imap\",\"address\":\"ada@example.org\""; done
} >"$dir/mail.log"

cat >"$dir/run" <<'RUN'
cp -a /staging/etc/crowdsec/. /etc/crowdsec/
# These need lists from the internet.
rm -rf /etc/crowdsec/postoverflows/*
cp /packaging/misiv-server-parser.yaml /etc/crowdsec/parsers/s01-parse/
cp /packaging/misiv-server-scenarios.yaml /etc/crowdsec/scenarios/
cscli machines add test --auto --force --file /etc/crowdsec/local_api_credentials.yaml --url http://127.0.0.1:8080
crowdsec -no-cs -no-capi &
until cscli lapi status >/dev/null 2>&1; do sleep 0.2; done
timeout 60 crowdsec -no-api -dsn file:///test/mail.log -type syslog
RUN
docker run --rm --network none --memory 512m --pids-limit 200 --entrypoint sh \
  -v "$dir:/test:ro" -v "$PWD/packaging/crowdsec:/packaging:ro" "$image" /test/run >"$dir.out" 2>&1 || { tail -20 "$dir.out"; rm -f "$dir.out"; exit 1; }
found=$(grep -oE "Ip [0-9a-f.:]+ performed '[^']+'" "$dir.out" | sort -u)
expected="Ip 192.0.2.10 performed 'gsid-nl/misiv-server-bf'
Ip 192.0.2.1 performed 'gsid-nl/misiv-server-bf'
Ip 192.0.2.6 performed 'gsid-nl/misiv-server-probing'
Ip 192.0.2.7 performed 'gsid-nl/misiv-server-probing'
Ip 2001:db8::3 performed 'gsid-nl/misiv-server-bf'"
if ! diff <(sort <<<"$expected") <(sort <<<"$found"); then
  grep -iE "error|warn|fatal" "$dir.out" | head -10
  rm -f "$dir.out"
  exit 1
fi
rm -f "$dir.out"
echo ok
