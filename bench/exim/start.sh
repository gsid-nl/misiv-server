#!/usr/bin/env bash
# Exim on 127.0.0.1:2526, delivering to Dovecot over LMTP. The queue and the mailboxes are on
# the volume /srv.
set -euo pipefail
mkdir -p /srv/mail /srv/spool && chown vmail:vmail /srv/mail && chown Debian-exim:Debian-exim /srv/spool
for i in $(seq 0 99); do echo "u$i@example.com:{PLAIN}test:5000:5000::/srv/mail/u$i::"; done > /etc/dovecot/users
for i in $(seq 0 99); do echo "u$i"; done > /etc/exim4/users
{
  # To measure sending: everything for other domains goes to bench/sink.
  [ -z "${RELAYHOST:-}" ] || echo 'BENCH_RELAY = yes'
  [ -z "${DKIM:-}" ] || echo 'BENCH_SIGN = yes'
  cat /exim.conf
} > /etc/exim4/exim4.conf
openssl genrsa -out /etc/exim4/dkim.pem 2048
chown Debian-exim /etc/exim4/dkim.pem
sed -i -e 's#/var/spool/postfix/private/dovecot-lmtp#/run/dovecot/lmtp-exim#' -e 's/= postfix$/= vmail/' /etc/dovecot/dovecot.conf
dovecot
exec exim4 -bdf -q1s
