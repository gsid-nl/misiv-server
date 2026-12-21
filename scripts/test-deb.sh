#!/usr/bin/env bash
# Installs a package as docs/install.md tells, and sends a message from one account to another.
# It changes the whole machine, so only use it on one that is thrown away afterwards:
#
#   sudo scripts/test-deb.sh dist/misiv-server_*.deb
#
set -euo pipefail
DEB=$(realpath "$1")
export DEBIAN_FRONTEND=noninteractive
cd "$(mktemp -d)"
step() { echo "== $*"; }
# On a failure it also shows what listens, for a port that is already taken.
trap '[ $? = 0 ] || { journalctl --no-pager -u misiv-server -u misiv-queue -u lessormq -n 50 -o cat; ss -ltnp; echo FAILED; }' EXIT

step "the package"
# The machines of GitHub have MySQL, and MariaDB cannot be next to it.
if dpkg -l 'mysql-server*' 2>/dev/null | grep -q ^ii; then
  systemctl stop mysql
  apt-get -q -y purge 'mysql-server*' 'mysql-client*' mysql-common >/dev/null
  rm -rf /var/lib/mysql /etc/mysql
fi
apt-get -q update >/dev/null
apt-get -q -y install "$DEB" curl openssl python3 >/dev/null
if systemctl start misiv-server 2>/dev/null; then echo "it starts without settings" >&2; exit 1; fi
systemctl stop misiv-server

step "the database"
mariadb <<'SQL'
CREATE DATABASE misiv_server;
CREATE USER 'misiv-server'@'localhost' IDENTIFIED VIA unix_socket;
GRANT ALL PRIVILEGES ON misiv_server.* TO 'misiv-server'@'localhost';
CREATE DATABASE lessormq CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER 'lessormq'@'localhost' IDENTIFIED BY 'secret';
GRANT ALL PRIVILEGES ON lessormq.* TO 'lessormq'@'localhost';
SQL

step "LessorMQ"
version=$(curl -fsSI https://github.com/gsid-nl/lessormq/releases/latest | sed -n 's|^location: .*/tag/\([0-9.]*\).*|\1|Ip')
arch=$(dpkg --print-architecture)
curl -fsSL "https://github.com/gsid-nl/lessormq/releases/download/$version/lessormq-$version-linux-$arch.tar.gz" | tar -xz --strip-components=1
install -m 0755 lessormq /usr/local/bin/lessormq
useradd --system --home-dir /var/lib/lessormq --shell /usr/sbin/nologin lessormq
install -d -m 0750 -o root -g lessormq /etc/lessormq
sed -i 's|^DATABASE_QUEUE_URL=.*|DATABASE_QUEUE_URL=mysql://lessormq:secret@127.0.0.1:3306/lessormq|' lessormq.conf
install -m 0640 -o root -g lessormq lessormq.conf /etc/lessormq/lessormq.conf
install -m 0644 systemd/* /etc/systemd/system/
systemctl daemon-reload
systemctl enable -q --now lessormq.service
for _ in $(seq 60); do curl -sf http://127.0.0.1:8080/healthz >/dev/null && break; sleep 0.5; done
operator=$(runuser -u lessormq -- lessormq operator-key:create --name=misiv 2>/dev/null | tail -n 1)
key=$(curl -fsS -X POST http://127.0.0.1:8080/v1/tenants -H "Authorization: Bearer $operator" -H 'Content-Type: application/json' \
  -d '{"name": "Misiv server"}' | grep -o '"secret": *"[^"]*"' | cut -d'"' -f4)

step "the settings"
# Pebble, the authority that Let's Encrypt made for tests, in the place of Let's Encrypt itself.
echo "127.0.0.1 mail.example.com" >>/etc/hosts
certificate() { openssl req -x509 -newkey rsa:2048 -nodes -days 10 -subj "/CN=$1" -addext "subjectAltName=DNS:$1" -keyout privkey.pem -out fullchain.pem 2>/dev/null; }
certificate localhost
mkdir pebble
mv fullchain.pem privkey.pem pebble
cp pebble/fullchain.pem /usr/local/share/ca-certificates/pebble.crt
update-ca-certificates >/dev/null 2>&1
curl -fsSL "https://github.com/letsencrypt/pebble/releases/download/v2.10.3/pebble-linux-$arch.tar.gz" | tar -xz
cat >pebble/config.json <<EOF
{"pebble": {"listenAddress": "127.0.0.1:14000", "managementListenAddress": "127.0.0.1:15000", "httpPort": 80, "tlsPort": 443,
 "certificate": "$PWD/pebble/fullchain.pem", "privateKey": "$PWD/pebble/privkey.pem", "profiles": {"default": {"description": "", "validityPeriod": ${PEBBLE_SECONDS:-7776000}}}}}
EOF
pebble=$(find . -name pebble -type f)
chmod +x "$pebble"
PEBBLE_VA_NOSLEEP=1 "$pebble" -config pebble/config.json >/var/log/pebble.log 2>&1 &
sed -i 's|^MISIV_ACME=.*|MISIV_ACME=https://localhost:14000/dir|' /etc/misiv-server/misiv-server.conf
cat >>/etc/misiv-server/misiv-server.conf <<EOF
MISIV_HOSTNAME=mail.example.com
MISIV_LESSORMQ_URL=http://127.0.0.1:8080
MISIV_LESSORMQ_KEY=$key
EOF

step "start"
systemctl enable -q --now misiv-server
curl -fsS http://127.0.0.1:8090/healthz
# It starts misiv-queue, which takes in what comes in.
for _ in $(seq 60); do curl -sf http://127.0.0.1:8093/healthz >/dev/null && break; sleep 0.5; done
curl -fsS http://127.0.0.1:8093/healthz
issuer() { echo | openssl s_client -connect "127.0.0.1:$1" ${2:+-starttls $2} 2>/dev/null | sed -n 's/^issuer=.*CN *= *//p'; }
for _ in $(seq 60); do [ -z "$(issuer 993)" ] || break; sleep 0.5; done
for port in 993 465 443 "25 smtp" "143 imap" "4190 sieve"; do
  # shellcheck disable=SC2086
  [[ $(issuer $port) == Pebble* ]] || { echo "no certificate of the authority on port $port" >&2; exit 1; }
done
for domain in example.com example.net; do misiv-server domain:add $domain 2>/dev/null; done
for account in ada@example.com bob@example.net; do echo "correct horse" | misiv-server account:add $account 2>/dev/null; done
misiv-server domain:dns example.com 2>/dev/null | grep -q '^example.com. 3600 IN MX 10 mail.example.com.$'

step "a message"
cat >mail.py <<'EOF'
import imaplib, smtplib, ssl, sys, time
context = ssl._create_unverified_context()
if len(sys.argv) == 2:
    smtp = smtplib.SMTP_SSL("127.0.0.1", 465, context=context)
    smtp.login("ada@example.com", "correct horse")
    smtp.sendmail("ada@example.com", ["bob@example.net"], f"From: ada@example.com\r\nTo: bob@example.net\r\nSubject: {sys.argv[1]}\r\n\r\nHello\r\n")
imap = imaplib.IMAP4_SSL("127.0.0.1", 993, ssl_context=context)
imap.login("bob@example.net", "correct horse")
imap.select()
for _ in range(200):
    imap.noop()
    if imap.search(None, "SUBJECT", f'"{sys.argv[1]}"')[1][0]:
        sys.exit()
    time.sleep(0.1)
sys.exit("the message did not come")
EOF
python3 mail.py first

step "mail of the machine itself"
echo MISIV_SENDMAIL_ACCOUNT=bob@example.net >>/etc/misiv-server/misiv-server.conf
systemctl restart misiv-server
printf 'From: root (Cron Daemon)\nTo: root\nSubject: from cron\n\nThe disk is full\n' | runuser -u nobody -- /usr/sbin/sendmail -FCronDaemon -i -oem root
python3 mail.py "from cron" wait

step "an OpenPGP key"
apt-get -q -y install gnupg dirmngr >/dev/null
export GNUPGHOME=$PWD/ada
mkdir -m 0700 ada bob
gpg -q --batch --passphrase '' --quick-gen-key 'Ada <ada@example.com>' default default never 2>/dev/null
echo "127.0.0.1 openpgpkey.example.com" >>/etc/hosts
gpg --export ada@example.com | misiv-server openpgp:add ada@example.com 2>/dev/null | grep -q 'domain:dns'
fingerprint() { gpg --with-colons --fingerprint ada@example.com 2>/dev/null | sed -n 's/^fpr:*\([0-9A-F]*\):$/\1/p' | head -n 1; }
key=$(fingerprint)
curl -ks https://localhost:15000/roots/0 >/usr/local/share/ca-certificates/pebble-root.crt
update-ca-certificates >/dev/null 2>&1
# The server looks each minute for domains that have keys now.
for _ in $(seq 150); do curl -sf https://openpgpkey.example.com/.well-known/openpgpkey/example.com/policy && break; sleep 0.5; done
export GNUPGHOME=$PWD/bob
gpg --batch --auto-key-locate clear,nodefault,wkd --locate-keys ada@example.com >/dev/null 2>gpg.log || { cat gpg.log; exit 1; }
[ -n "$key" ] && [ "$(fingerprint)" = "$key" ]

step "again, with the package installed over itself"
# A setting that the file does not have comes back as an example, once, and the rest stays.
sed -i '/ClamAV looks at/d; /MISIV_CLAMD=/d' /etc/misiv-server/misiv-server.conf
settings=$(grep '^MISIV_' /etc/misiv-server/misiv-server.conf)
before=$(systemctl show -p MainPID --value misiv-server misiv-queue)
apt-get -q -y install --reinstall "$DEB" >/dev/null
after=$(systemctl show -p MainPID --value misiv-server misiv-queue)
[ "$(comm -12 <(sort <<<"$before") <(sort <<<"$after"))" = "" ] || { echo "the services were not restarted" >&2; exit 1; }
[ "$(grep -c '^#MISIV_CLAMD=' /etc/misiv-server/misiv-server.conf)" = 1 ] || { echo "the example of MISIV_CLAMD did not come back once" >&2; exit 1; }
[ "$(grep '^MISIV_' /etc/misiv-server/misiv-server.conf)" = "$settings" ] || { echo "the upgrade changed a setting" >&2; exit 1; }
python3 mail.py second

step "the files of a certificate"
certificate mail.example.com
RENEWED_LINEAGE=$PWD /usr/share/misiv-server/certbot-hook
sed -i 's|^MISIV_ACME=|#&|; s|^#\(MISIV_TLS_CERTIFICATE=\)|\1|; s|^#\(MISIV_TLS_KEY=\)|\1|' /etc/misiv-server/misiv-server.conf
systemctl restart misiv-server
[ "$(issuer 993)" = mail.example.com ]

step "everything belongs to the server"
[ -z "$(find /var/lib/misiv-server ! -user misiv-server)" ]

step "remove"
apt-get -q -y purge misiv-server >/dev/null
[ ! -e /etc/misiv-server ] && [ -d /var/lib/misiv-server/blobs ] && ! systemctl is-active -q misiv-server && ! systemctl is-active -q misiv-queue
echo OK
