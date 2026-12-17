#!/usr/bin/env bash
# Postfix on 127.0.0.1:2526, delivering to Dovecot over LMTP. The queue and the mailboxes
# are on the volume /srv.
set -euo pipefail
mkdir -p /srv/mail && chown vmail:vmail /srv/mail
# The same kind of hash as Misiv has.
password=$(doveadm pw -s ARGON2ID -p test)
postconf -e myhostname=mx.example.com mydestination= inet_interfaces=127.0.0.1 inet_protocols=ipv4 \
  virtual_transport=lmtp:unix:private/dovecot-lmtp maillog_file=/var/log/postfix.log compatibility_level=3.10 \
  smtpd_sasl_type=dovecot smtpd_sasl_path=private/auth smtpd_sasl_auth_enable=yes
if [ -n "${MYSQL:-}" ]; then
  # In MariaDB, as Misiv has them, on the socket /run/mysqld/mysqld.sock: Postfix asks through
  # proxymap, Dovecot with connections of its own.
  sql() { mariadb --skip-ssl -S /run/mysqld/mysqld.sock -uroot "$@"; }
  sql -e "CREATE DATABASE mail; CREATE TABLE mail.domains (domain VARCHAR(255) PRIMARY KEY);
    CREATE TABLE mail.users (email VARCHAR(255) PRIMARY KEY, password VARCHAR(255) NOT NULL, home VARCHAR(255) NOT NULL);
    INSERT INTO mail.domains VALUES ('example.com')"
  for i in $(seq 0 99); do echo "('u$i@example.com', '$password', '/srv/mail/u$i')"; done | paste -sd, | sed 's/^/INSERT INTO users VALUES /' | sql mail
  printf 'hosts = unix:/run/mysqld/mysqld.sock\nuser = root\ndbname = mail\nquery = SELECT 1 FROM domains WHERE domain = '"'%%s'"'\n' >/etc/postfix/mysql-domains.cf
  printf 'hosts = unix:/run/mysqld/mysqld.sock\nuser = root\ndbname = mail\nquery = SELECT 1 FROM users WHERE email = '"'%%s'"'\n' >/etc/postfix/mysql-users.cf
  postconf -e virtual_mailbox_domains=proxy:mysql:/etc/postfix/mysql-domains.cf virtual_mailbox_maps=proxy:mysql:/etc/postfix/mysql-users.cf
  cat >/etc/dovecot/auth-bench.conf <<'EOF'
sql_driver = mysql
mysql /run/mysqld/mysqld.sock {
  user = root
  dbname = mail
}
passdb sql {
  query = SELECT email AS user, password FROM users WHERE email = '%{user}'
}
userdb sql {
  query = SELECT home, 5000 AS uid, 5000 AS gid FROM users WHERE email = '%{user}'
  iterate_query = SELECT email AS user FROM users
}
EOF
else
  for i in $(seq 0 99); do echo "u$i@example.com:$password:5000:5000::/srv/mail/u$i::"; done >/etc/dovecot/users
  for i in $(seq 0 99); do echo "u$i@example.com x"; done >/etc/postfix/users
  postconf -e virtual_mailbox_domains=example.com virtual_mailbox_maps=texthash:/etc/postfix/users
  printf 'passdb passwd-file {\n  passwd_file_path = /etc/dovecot/users\n}\nuserdb passwd-file {\n  passwd_file_path = /etc/dovecot/users\n}\n' >/etc/dovecot/auth-bench.conf
fi
# To measure sending: everything for other domains goes to this server.
[ -z "${RELAYHOST:-}" ] || postconf -e "relayhost=$RELAYHOST"
if [ -n "${DKIM:-}" ]; then
  # A socket in the queue directory, which is all that smtpd sees. Over TCP every message
  # waits 80 ms, because the two ends wait for each other's acknowledgements.
  # One RSA signature; the bench takes the Ed25519 key of Misiv away, so both do the same.
  mkdir -p /etc/dkimkeys /run/opendkim /srv/spool/opendkim
  opendkim-genkey -b 2048 -d example.com -s bench -D /etc/dkimkeys
  chown -R opendkim:opendkim /etc/dkimkeys /run/opendkim /srv/spool/opendkim
  echo 'UMask 000' > /etc/opendkim.conf
  opendkim -x /etc/opendkim.conf -u opendkim -s bench -d example.com -k /etc/dkimkeys/bench.private -b s -c relaxed/relaxed \
    -p local:/srv/spool/opendkim/socket -P /run/opendkim/pid
  postconf -e smtpd_milters=unix:opendkim/socket
fi
postconf -M -X smtp/inet
postconf -M '127.0.0.1:2526/inet=127.0.0.1:2526 inet n - y - - smtpd'
mkdir -p /srv/spool && postconf -e queue_directory=/srv/spool
postfix check # makes the directories of the queue
sed -i 's#/var/spool/postfix/#/srv/spool/#' /etc/dovecot/dovecot.conf
if [ -n "${FTS:-}" ]; then
  cat >> /etc/dovecot/dovecot.conf <<'EOF'
mail_plugins {
  fts = yes
  fts_flatcurve = yes
}
language_tokenizers = generic email-address
language_filters = lowercase
language en {
  default = yes
}
fts_autoindex = yes
fts flatcurve {
}
EOF
fi
dovecot
exec postfix start-fg
