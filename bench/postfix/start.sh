#!/usr/bin/env bash
# Postfix on 127.0.0.1:2526, delivering to Dovecot over LMTP. The queue and the mailboxes
# are on the volume /srv.
set -euo pipefail
mkdir -p /srv/mail && chown vmail:vmail /srv/mail
for i in $(seq 0 99); do echo "u$i@example.com:{PLAIN}test:5000:5000::/srv/mail/u$i::"; done > /etc/dovecot/users
postconf -e myhostname=mx.example.com mydestination= inet_interfaces=127.0.0.1 inet_protocols=ipv4 \
  virtual_mailbox_domains=example.com virtual_mailbox_maps=texthash:/etc/postfix/users \
  virtual_transport=lmtp:unix:private/dovecot-lmtp maillog_file=/var/log/postfix.log compatibility_level=3.10
for i in $(seq 0 99); do echo "u$i@example.com x"; done > /etc/postfix/users
postconf -M -X smtp/inet
postconf -M '127.0.0.1:2526/inet=127.0.0.1:2526 inet n - y - - smtpd'
mkdir -p /srv/spool && postconf -e queue_directory=/srv/spool
postfix check # makes the directories of the queue
sed -i 's#/var/spool/postfix/#/srv/spool/#' /etc/dovecot/dovecot.conf
dovecot
exec postfix start-fg
