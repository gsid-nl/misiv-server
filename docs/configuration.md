# Configuring Misiv server

The settings are in `/etc/misiv-server/misiv-server.conf`, one `NAME=value` on a line. Lines that
start with `#` are skipped, and a value can be in quotes. The package puts the settings that most
servers need in there, turned off with a `#` in front, with what they do. Only root and the server
can read the file, because there are passwords in it.

The commands, such as `misiv-server domain:add`, read the same file, or the one of
`--config FILE`.

## After a change

Some settings count as soon as the server reads the file again:

```sh
systemctl reload misiv-server
```

That does it for `misiv-queue` too. Connections that are open stay, with the settings they had;
those that open after it get the new ones. These are the settings that change in this way:

- `MISIV_LOG_LEVEL`;
- `MISIV_BLOCKLISTS`, `MISIV_JUNK_BLOCKLISTS` and `MISIV_DOMAIN_BLOCKLISTS`;
- `MISIV_NEW_DOMAIN_DAYS` and `MISIV_YOUNG_DOMAIN_DAYS`;
- `MISIV_TRUSTED_NETWORKS` and `MISIV_TRUSTED_ARC_SEALERS`;
- `MISIV_ATTACHMENTS` and `MISIV_CLAMD`;
- `MISIV_RECIPIENTS_PER_HOUR`, for an account that sent a moment ago within a minute;
- `MISIV_DKIM_KEY` and `MISIV_DKIM_SELECTOR`. The key file is read again at every reload, so a new
  key in the same file counts too.

The certificates need neither: the server reads them again by itself when they change. The other
settings count after a restart, which closes the connections that are open. Mail programs connect
again by themselves, and no mail is lost: a message counts as received only once it is on the disk.

```sh
systemctl restart misiv-server
```

`misiv-queue` restarts with it. After a reload the log says which settings changed, and which
wait for a restart (see [the logs](logs.md#the-lines)).

A mistake in the file, such as a name that the server does not know or one that is there twice,
makes the reload fail with the number of the line, and the server goes on with the settings it
had. A restart with a mistake stops the server, so check the file first:

```sh
misiv-server config:check
```

When the server does not start, this says why:

```sh
journalctl -u misiv-server -u misiv-queue -n 20
```

## One service only

A setting in the environment goes before the one in the file. So one service can have a setting of
its own, such as more lines in [the log](logs.md) of `misiv-queue`, with `systemctl edit misiv-queue`:

```ini
[Service]
Environment=MISIV_LOG_LEVEL=debug
```

The services set `MISIV_ROLES` themselves in this way, and `misiv-queue` its own
`MISIV_HTTP_LISTEN`. A setting there counts after a restart, not after a reload.

## The server

| Setting | Default | |
|---|---|---|
| `MISIV_HOSTNAME` | | the name of this server in the MX records; needed to receive mail |
| `MISIV_DATABASE_URL` | | `mysql://user:password@host:3306/name`, or `?socket=/run/mysqld/mysqld.sock`: MariaDB or MySQL. `postgres://user:password@host:5432/name`, or `postgres:///name?host=/run/postgresql` for the socket and the user of the server: PostgreSQL. SQLite only for `MISIV_DIRECTORY_URL` |
| `MISIV_DATABASE_MAX_CONNECTIONS` | `100` | size of the connection pool; each message that comes in or is sent holds one until the database has it on its disk. The database must allow them all: MariaDB and MySQL allow 151 connections unless `max_connections` says otherwise |
| `MISIV_DATA_DIR` | `/var/lib/misiv-server` | where the messages are |

The server can only write in `/var/lib/misiv-server`. For another directory: stop the server with
`systemctl stop misiv-server`, which stops `misiv-queue` too, copy what is there with
`cp -a /var/lib/misiv-server /srv/mail`, set `MISIV_DATA_DIR`, and tell systemd about it with
`systemctl edit misiv-server` and `systemctl edit misiv-queue`:

```ini
[Service]
ReadWritePaths=/srv/mail
```

Give it a local disk: the server counts on a file being there after a power failure once it is
synced.

## Certificates

| Setting | Default | |
|---|---|---|
| `MISIV_ACME` | | `letsencrypt`: the server gets and renews the certificate for its name by itself, and you agree to the terms of Let's Encrypt. Others have to reach `MISIV_JMAP_LISTEN` on port 443. Or the `https://` address of the directory of another authority that speaks ACME |
| `MISIV_TLS_CERTIFICATE`, `MISIV_TLS_KEY` | | a certificate from somewhere else: files in PEM, read again when they change. Without any certificate mail comes in unencrypted, and nobody can log in over a network |
| `MISIV_TLS_DIR` | | certificates for other names, such as `mail.example.com` for every domain of a hosting company: a directory with a folder for each certificate, anywhere under it, with `fullchain.pem` and `privkey.pem` (as certbot keeps them in `/etc/letsencrypt/live`). A client gets the one for the name it asks for (SNI), by the names in the certificates, also `*.example.com`; for another name, or none, it gets the certificate of `MISIV_TLS_CERTIFICATE` or `MISIV_ACME`, or else the one in this directory for `MISIV_HOSTNAME`. New and renewed certificates are read within a minute. The user of the server must be able to read the keys |

With a web server on port 443, see [Another certificate](install.md#another-certificate).

## Ports

An empty value turns a port off.

| Setting | Default | |
|---|---|---|
| `MISIV_SMTP_LISTEN` | `:25` | where mail from other servers comes in |
| `MISIV_SMTP_MAX_CONNECTIONS`, `MISIV_SMTP_MAX_CONNECTIONS_PER_IP` | `1000`, `50` | connections from other servers at one time |
| `MISIV_SUBMISSION_TLS_LISTEN`, `MISIV_SUBMISSION_LISTEN` | `:465`, `:587` | where mail programs send, encrypted from the start and with STARTTLS. Empty turns one off. Both need a certificate, except for 587 on an address of this machine only |
| `MISIV_IMAP_TLS_LISTEN`, `MISIV_IMAP_LISTEN` | `:993`, `:143` | where mail programs read, in the same way |
| `MISIV_IMAP_MAX_CONNECTIONS`, `MISIV_IMAP_MAX_CONNECTIONS_PER_IP` | `20000`, `500` | connections of IMAP at one time. A mail program keeps several open |
| `MISIV_MANAGESIEVE_LISTEN` | `:4190` | where mail programs change Sieve filters (ManageSieve, with STARTTLS). Empty is not at all |
| `MISIV_JMAP_LISTEN` | `:443` | where mail clients connect with JMAP. It uses the certificate; on an address of this machine only, such as `127.0.0.1:8080`, it speaks plain HTTP for a reverse proxy, which must pass `Host`, `X-Forwarded-For` and `X-Forwarded-Proto` on (see [A web server on port 443](install.md#a-web-server-on-port-443)) |
| `MISIV_ADMIN_LISTEN` | `127.0.0.1:8091` | where control panels connect, see [the administration API](admin-api.md). It works as `MISIV_JMAP_LISTEN` does |
| `MISIV_HTTP_LISTEN` | `127.0.0.1:8092` | HTTP, with `/healthz`; `misiv-queue` has `127.0.0.1:8093` |

## Sending

| Setting | Default | |
|---|---|---|
| `MISIV_LESSORMQ_URL`, `MISIV_LESSORMQ_KEY` | | the LessorMQ server for outgoing mail, and the secret of a tenant there. Without them this server only receives mail |
| `MISIV_RELAY` | | a server that all outgoing mail goes through: `smtp://user:password@host:587`, or `smtps://`. Empty: straight to the servers of the recipients |
| `MISIV_OUTGOING_ADDRESS` | | the address of this machine that mail for others comes from, for a machine with more than one: the name that DNS has for it must be that of the server. An IPv4 and an IPv6 address can both be there, with a comma between them; without one of a kind nothing goes over that. Empty: the system decides |
| `MISIV_DKIM_KEY`, `MISIV_DKIM_SELECTOR` | | a private key in PEM (RSA or Ed25519) and its selector that sign the mail of every domain without a key of its own that signs, as a control panel that publishes one key for all its domains does ([docs/directory.md](directory.md)). A new domain then gets no keys, and `domain:dns` gives this one. The user of the server must be able to read the file |
| `MISIV_RECIPIENTS_PER_HOUR` | `1000` | how many recipients one account can send to in an hour, for when somebody steals a password; `0` is no limit. An account can have its own (`account:limit`, or `recipientsPerHour` in the administration API) |
| `MISIV_DELIVERIES_AT_ONCE` | `500` | how many deliveries are in hand at one time |
| `MISIV_CONNECTIONS_PER_DESTINATION` | `20` | how many connections one other mail server gets at one time |
| `MISIV_SENDMAIL_ACCOUNT` | | the account for the mail of the machine itself: it gets the mail for `root` and the other users, and programs that use the command `sendmail` send in its name. `sendmail` is this program under that name, as the package installs it; they meet at `/run/misiv-server/sendmail.sock`. Without this setting they cannot send (see [Mail of the machine itself](install.md#mail-of-the-machine-itself)) |

## Receiving and spam

| Setting | Default | |
|---|---|---|
| `MISIV_MAX_MESSAGE_MB` | `50` | the largest message that is accepted |
| `MISIV_TRUSTED_NETWORKS` | | addresses and networks that send as this machine does, such as `127.0.0.1,::1` for monit or cron, separated by commas: their mail on port 25 is not refused for SPF, DKIM or DMARC, and not judged as spam. Only for addresses here: to others they send with a login |
| `MISIV_TRUSTED_ARC_SEALERS` | | domains of forwarders to believe, such as `google.com`, separated by commas: a message that fails DMARC because they forwarded it is accepted when they say it passed before (ARC) |
| `MISIV_BLOCKLISTS` | | blocklists in DNS, such as `zen.spamhaus.org`, separated by commas: mail from a server on one of them is refused |
| `MISIV_JUNK_BLOCKLISTS` | | the same, but the mail is accepted and goes to Junk |
| `MISIV_DOMAIN_BLOCKLISTS` | | blocklists with domains, such as `dbl.spamhaus.org` and `multi.surbl.org`: mail from a domain on one of them, or with a link to it, goes to Junk |
| `MISIV_NEW_DOMAIN_DAYS` | `0` | mail from a domain that was registered fewer days ago, such as `7`, goes to Junk. The sender and the author in `From` count, by the part that was registered (`example.co.uk`); domains of this server do not. `0` is off |
| `MISIV_YOUNG_DOMAIN_DAYS` | `0` | for mail from a domain that was registered fewer days ago, such as `30`, the own spam filter needs a score 0.15 lower for Junk: 0.80 in place of 0.95. `0` is off |
| `MISIV_SPAM_HISTORY_DAYS` | `7` | how many days smtp-in keeps what it judged of each message, with the sender, From and the subject, for the [spam history](admin-api.md#spam-history) of the admin API. `0` keeps none, and removes what there was within an hour |
| `MISIV_FILTER_URL`, `MISIV_FILTER_PASSWORD` | | another spam filter that looks at every message, such as rspamd at `http://127.0.0.1:11334`, and its password |
| `MISIV_ATTACHMENTS` | `refuse` | what happens to mail with an attachment that can harm a computer: `refuse`, `junk` or `accept` |
| `MISIV_CLAMD` | | ClamAV, which looks at every message for a virus: the socket of clamd, such as `/run/clamav/clamd.ctl`, or `127.0.0.1:3310` |

When a domain was registered, the server asks its registry over RDAP, the successor of whois: the
list of IANA at `https://data.iana.org/rdap/dns.json` says which registry has a top level domain.
That sends the domain of the sender to the registry. A date is kept a week, and the answer that
there is none an hour; a top level domain without RDAP, such as many of countries, gives no date,
and then the age does not count. A registry that does not answer within 3 seconds does not hold
up the mail.

Most blocklists have rules for who may use them: look at those first. Spamhaus, for one, only
answers a DNS resolver of your own. A domain or an account can also have a
[spam policy](admin-api.md#spam-policies).

## Where the messages are

| Setting | Default | |
|---|---|---|
| `MISIV_MAIL_STORE` | `files` | how `MISIV_DATA_DIR` keeps the messages: `files` (a file per message), `segments` (large files per account, smaller and faster to back up; new, see [docs/mailstore.md](mailstore.md); a server that kept files moves them there in the background) or `maildir` (files, and a maildir per account as Dovecot keeps them, with the same files: the mail of Dovecot stays where it is, see [docs/migrate.md](migrate.md)) |
| `MISIV_MAILDIR` | | with `maildir`: where the maildir of an account is, such as `/var/vmail/%d/%n` (`%d` the domain, `%n` the part before the @, `%u` the whole address); on the file system of `MISIV_DATA_DIR`, and owned by the user of the server |
| `MISIV_MAILDIR_BACKUP` | | after `maildir`, with `segments`: where the maildir of an account goes once all its mail is in segments, such as `/mailbackup/%d/%n`, without the search index of Dovecot. Without it the maildirs stay, and keep the bytes of the mail on the disk until you remove them. See [docs/mailstore.md](mailstore.md#maildir-in-place) |
| `MISIV_QUEUE_LOG` | `on` | `on`: a message that comes in or is sent is written in the log of the queue folder, many with one sync, instead of in a file of its own (one of more than 4 MiB always is); `off`: a file each. See [docs/mailstore.md](mailstore.md) |
| `MISIV_WARRENFS_URL`, `MISIV_WARRENFS_BUCKET`, `MISIV_WARRENFS_TOKEN` | bucket `misiv` | a WarrenFS that keeps the messages instead of `MISIV_DATA_DIR`, which then has only the queue folder: its address, the app it knows this server by, and the token of that app. With `MISIV_MAIL_STORE=segments` it keeps a copy of the sealed segments instead, see [docs/mailstore.md](mailstore.md) |
| `MISIV_S3_ENDPOINT`, `MISIV_S3_BUCKET`, `MISIV_S3_REGION`, `MISIV_S3_ACCESS_KEY`, `MISIV_S3_SECRET_KEY` | bucket `misiv`, region `us-east-1` | with `MISIV_MAIL_STORE=segments`: an S3 store (AWS, MinIO, Garage, Ceph, ...) that keeps a copy of the sealed segments, such as `https://s3.eu-central-1.amazonaws.com` |
| `MISIV_SEGMENT_CACHE` | `all` | with segments in S3 or WarrenFS: how many bytes of them keep their file on the disk as well, the newest first, such as `50G`; `0` keeps only the segments that are being written |

## A control panel

A control panel manages domains, accounts and the rest with the [administration API](admin-api.md),
at `MISIV_ADMIN_LISTEN`, with a key of `misiv-server key:add NAME`. Or the server reads them from the
database of the panel, as Postfix and Dovecot did:

| Setting | Default | |
|---|---|---|
| `MISIV_DIRECTORY_URL` | | the database of a control panel that the domains, accounts and aliases come from, as Postfix and Dovecot read them: `mysql://`, `postgres://` or `sqlite:///path`. The settings `MISIV_DIRECTORY_DOMAINS_...`, `MISIV_DIRECTORY_ACCOUNTS_...` and `MISIV_DIRECTORY_ALIASES_...` say which tables and columns have what, see [docs/directory.md](directory.md) |
| `MISIV_DIRECTORY_INTERVAL` | `1m` | how often all of that is taken over; a new address and a new password count at once |

## Roles and logs

| Setting | Default | |
|---|---|---|
| `MISIV_ROLES` | `all` | the roles this process runs, separated by commas (`smtp-in`, `submission`, `jmap`, `imap`, `managesieve`, `admin`, `queue`, `delivery`, `worker`). The services of the package set it themselves. `queue` must run on every machine that runs `smtp-in`, `submission`, `jmap` or `worker`: they share the queue folder in `MISIV_DATA_DIR` |
| `MISIV_LOG_LEVEL` | `info` | `debug`, `info`, `warn` or `error`; see [the logs](logs.md) |
