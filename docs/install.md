# Installing Misiv server

This sets up one machine with Debian 12 or 13, or Ubuntu 24.04, that receives and sends the mail of
your domains. MariaDB (10.11 or newer) keeps the mailboxes, or MySQL (8.4) or PostgreSQL (17) if you
have that, and [LessorMQ](https://lessormq.dev) the queue for outgoing mail. SQLite does not hold the
mailboxes; the server only reads accounts from it, from the database of a control panel (see
[Accounts from another database](directory.md)). Give all commands as root. [Configuring Misiv server](configuration.md) has all the
settings, and [The logs](logs.md) tells how to find what the server did.

You need:

- a name for the server, such as `mail.example.com`, with an `A` record (and `AAAA` for IPv6);
- a `PTR` record that turns the address back into that name: the provider of the server sets it.
  Many servers refuse mail from an address without one;
- port 25 open in both directions. Some providers open it only when you ask.
- no other mail server on the machine: there can be one. Installing the package removes Exim and
  Postfix, and their command `sendmail` is replaced by [one of its own](#mail-of-the-machine-itself).

## 1. The package

The package comes from the signed repository at `apt.misiv.dev`, which also has LessorMQ. Add it
once, and every new release comes along with `apt upgrade`:

```sh
curl -fsSL https://apt.misiv.dev/misiv.sources -o /etc/apt/sources.list.d/misiv.sources
```

The key is in that file. Its fingerprint is `81B5 9995 93F5 E15E CD88 ECA0 EAD0 6B1F F31D 749A`.

Install it. MariaDB comes along; add `--no-install-recommends` when the database is on another
machine.

```sh
apt update && apt install misiv-server
```

Every release is also on [GitHub](https://github.com/gsid-nl/misiv-server/releases) as a `.deb`,
for a machine without the repository: `apt install ./misiv-server_*.deb`. `scripts/build-deb.sh`
makes one from the source, with Go 1.26.

The server does not run yet. First it needs the next three steps.

## 2. The database

```sh
mariadb <<'SQL'
CREATE DATABASE misiv_server;
CREATE USER 'misiv-server'@'localhost' IDENTIFIED VIA unix_socket;
GRANT ALL PRIVILEGES ON misiv_server.* TO 'misiv-server'@'localhost';
SQL
```

There is no password: MariaDB sees that it is the user `misiv-server` of this machine. A database on
another machine does need one, in `MISIV_DATABASE_URL`. The server makes its tables itself.

With PostgreSQL instead, install it before the package, with `apt install postgresql`, so that
MariaDB does not come along. Make the user and the database, and put
`MISIV_DATABASE_URL=postgres:///misiv_server?host=/run/postgresql` in the settings of step 4:

```sh
su postgres -c 'createuser misiv-server && createdb -O misiv-server misiv_server'
```

MariaDB keeps 128 MB of its tables in memory, which is little. With enough for the mailboxes that
people use, a quarter of the memory of the machine for a start, opening and searching them does not
wait for the disk:

```sh
printf '[mariadb]\ninnodb_buffer_pool_size = 1G\n' > /etc/mysql/mariadb.conf.d/60-misiv-server.cnf
systemctl restart mariadb
```

## 3. The queue for outgoing mail

Install LessorMQ as [its own guide](https://lessormq.dev/docs/self-hosting) tells, with a database
in the same MariaDB; it does not need Redis here. Then make a tenant for Misiv server, which can be
the only one. This shows its key:

```sh
OPERATOR_KEY=$(runuser -u lessormq -- lessormq operator-key:create --name=misiv | tail -n 1)
curl -sS -X POST http://127.0.0.1:8080/v1/tenants -H "Authorization: Bearer $OPERATOR_KEY" \
  -H 'Content-Type: application/json' -d '{"name": "Misiv server"}' | grep -o '"secret": *"[^"]*"'
```

Without LessorMQ the server only receives mail.

## 4. The settings

In `/etc/misiv-server/misiv-server.conf`, set the name of the server and the key of step 3:

```ini
MISIV_HOSTNAME=mail.example.com
MISIV_LESSORMQ_URL=http://127.0.0.1:8080
MISIV_LESSORMQ_KEY=...
```

The server gets a certificate for that name from [Let's Encrypt](https://letsencrypt.org) and renews
it, by itself. With the line `MISIV_ACME=letsencrypt` in the file you agree to their terms. When there
is a web server on port 443 already, see [below](#another-certificate).

The other settings are in [Configuring Misiv server](configuration.md).

## 5. Start

```sh
systemctl enable --now misiv-server
```

It starts `misiv-queue` as well, which takes in what comes in and sends what goes out. Both come back
by themselves after a restart of the machine. Some seconds later it has its certificate;
until then nobody can connect with encryption. When it does not start or gets no certificate, this
says why:

```sh
journalctl -u misiv-server -u misiv-queue -n 20
```

It needs these ports: 25, 587, 465, 143, 993 and 4190 for mail, 443 for JMAP, and on 127.0.0.1
8091 (the admin API), 8092 and 8093 (HTTP of the two services). When another program has one of
them, the log names the setting to change, such as `MISIV_JMAP_LISTEN=:443: another program has
this port already`. This shows who has which:

```sh
ss -ltnp | grep -E ':(25|587|465|143|993|4190|443|809[123]) '
```

[The logs](logs.md) tells what is in them, and how to search.

Open these ports in the firewall: 25 for mail from other servers, 465 and 587 for mail programs that
send, 993 and 143 for reading, 4190 for mail programs that change filters (ManageSieve), and 443 for
JMAP and the certificate.

## 6. The first domain

```sh
misiv-server domain:add example.com
misiv-server account:add ada@example.com "Ada Lovelace"
misiv-server domain:dns example.com
```

The last one shows the DNS records of the domain. Once they are there, mail comes in, and mail
programs that look for their settings find the server. Its name, the address and the password are all
that others need.

`misiv-server help` shows the other commands. They work as the user of the server, also when root
gives them.

## Mail of the machine itself

Cron, websites and other programs on the machine send mail with the command `sendmail`. Choose an
account for it in `misiv-server.conf`, and restart the server:

```ini
MISIV_SENDMAIL_ACCOUNT=ada@example.com
```

That account gets the mail for `root` and the other users of the machine. What programs send to others
goes out in its name, with the user it came from, and answers go to the address that the program gave.
So a website that was broken into cannot send as somebody else, nor more than an account may. A
website that needs an address of its own logs in, as a mail program does, at port 465 or 587.

## Another certificate

A server that others do not reach on port 443, because there is a web server for one, needs the files
of a certificate. With [certbot](https://certbot.eff.org), through a web server that has port 80 and
the files in `/var/www/html`:

```sh
apt install certbot
certbot certonly --webroot -w /var/www/html -d mail.example.com --deploy-hook /usr/share/misiv-server/certbot-hook
```

The hook copies the certificate to `/etc/misiv-server/tls`, now and each time certbot renews it. In
`misiv-server.conf`, turn the lines with `MISIV_TLS_CERTIFICATE` and `MISIV_TLS_KEY` on and the one with
`MISIV_ACME` off. The server uses a new certificate without a restart.

A certificate from somewhere else works in the same way: put `fullchain.pem` and `privkey.pem` in that
directory, so that the group `misiv-server` can read them and nobody else can.

## A web server on port 443

With `MISIV_JMAP_LISTEN=127.0.0.1:8443` in `misiv-server.conf`, JMAP is only there for this machine,
without encryption, and the web server passes it on. For nginx, in the `server` block for the name of
the mail server:

```nginx
location ~ ^/(\.well-known/jmap$|jmap/) {
    proxy_pass http://127.0.0.1:8443;
    proxy_http_version 1.1;
    proxy_set_header Connection "";
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_set_header X-Forwarded-Proto $scheme;
    client_max_body_size 60m;
    # News of new mail comes over a request that stays open.
    proxy_buffering off;
    proxy_read_timeout 1h;
}
```

Passwords come along, so this block must not answer on port 80. When it has another `location` that
refuses files with a dot in front, put this one before it. The server still needs a certificate for
SMTP and IMAP: see above.

## CrowdSec

The server itself refuses a network for a while after twenty wrong passwords. With
[CrowdSec](https://www.crowdsec.net) on the machine, who guesses passwords or looks for addresses is
blocked for all services, earlier, and for longer:

```sh
install -m 0644 /usr/share/misiv-server/crowdsec/misiv-server-parser.yaml /etc/crowdsec/parsers/s01-parse/
install -m 0644 /usr/share/misiv-server/crowdsec/misiv-server-scenarios.yaml /etc/crowdsec/scenarios/
```

CrowdSec has to read the journal. Skip this when it reads `/var/log/syslog` already, and the lines of
Misiv server are in there:

```sh
cat > /etc/crowdsec/acquis.d/misiv-server.yaml <<'YAML'
source: journalctl
journalctl_filter:
  - _SYSTEMD_UNIT=misiv-server.service
labels:
  type: syslog
YAML
```

Then `systemctl reload crowdsec`. A mail program that keeps trying an old password counts as one
wrong password, so nobody is blocked for that.

## Good to know

- **Logs** are lines of JSON in the journal: `journalctl -u misiv-server -u misiv-queue -f`. See
  [The logs](logs.md) for how to search in them, and how long they stay.
- **Monitoring:** `http://127.0.0.1:8092/healthz` (misiv-server) and `http://127.0.0.1:8093/healthz`
  (misiv-queue) answer 200 as long as the database and the disk work. Mail that waits in
  `/var/lib/misiv-server/queue` for more than a few seconds means that misiv-queue does not run.
- **From Postfix and Dovecot:** accounts, passwords, aliases, mail and Sieve scripts come along, see
  [Moving from Postfix and Dovecot](migrate.md).
- **A control panel** uses the [administration API](admin-api.md) on `127.0.0.1:8091`, with a key of
  `misiv-server key:add NAME`.
- **OpenPGP keys** of the addresses can be [published here](openpgp.md), so that others can send them
  encrypted mail.
- **Backup:** first the database, with `mariadb-dump --single-transaction misiv_server` (or
  `pg_dump misiv_server`), then
  `/var/lib/misiv-server/blobs`, where the messages are, and `/etc/misiv-server`.
- **DNS:** each message takes several lookups, so a resolver on the same machine, such as unbound,
  helps. Blocklists as those of Spamhaus only answer to a resolver of your own, and DANE needs one
  that checks DNSSEC.
- **Settings:** after a change in `misiv-server.conf`, `systemctl reload misiv-server`. Some
  settings need `systemctl restart misiv-server`: see
  [After a change](configuration.md#after-a-change).
- **Upgrade:** install the new package. It restarts the server, which changes its tables first when
  it has to.
- **Remove:** `apt purge misiv-server` leaves the mail, in `/var/lib/misiv-server` and the database.
