# Misiv server

An open source mail server: SMTP, IMAP and JMAP in one Go program.

Status: early development. It receives mail for its own domains and stores it, after checking
SPF, DKIM, DMARC and ARC. Mail programs read and file it over IMAP, and send through it (SMTP on
ports 465 and 587). A JMAP client can do all of that too. Both see at once what is new. Addresses
can forward their mail to other servers. Every account has a spam filter that learns from what
is moved to Junk. Who writes to an address here finds its OpenPGP key. A control panel manages all
of it over HTTP. Telephones and browsers hear of new mail with Web Push.

## Why

A mail server today is usually four programs glued together: Postfix, Dovecot, Rspamd and
ClamAV, each with its own configuration, storage and logs, joined by milters, LMTP, Sieve and SQL
maps. Misiv server is one program with one configuration and an API for everything an
administrator or a control panel needs to do.

## Plan

- **Protocols:** SMTP (incoming and outgoing), IMAP for every mail client, and JMAP first, for
  web and mobile clients. No POP3.
- **Mailboxes** (folders, UIDs, flags, accounts and domains) in MariaDB or MySQL.
- **Messages** on local disk, in S3 (MinIO, Garage, Ceph, AWS), or in WarrenFS, GSID's
  replicated file store (to be published). They are moving to segments per account, for fast
  backups per account and domain: see [docs/mailstore.md](docs/mailstore.md).
- **Queues** (outgoing delivery with retries and bounces, incoming processing) in
  [LessorMQ](https://github.com/gsid-nl/lessormq). The first attempt at a delivery does not wait
  for it when the server that takes a message also delivers.
- **Forwarding** to other servers that survives their checks: SRS for the envelope sender and
  ARC for the results of SPF, DKIM and DMARC.
- **Spam and security:** SPF, DKIM, DMARC, ARC, blocklists, a per-user Bayes filter and a check of
  attachments that can harm a computer built in, plus a filter hook for external filters and ClamAV. The server accepts a message (250) only once it is in the
  queue folder on the disk.
- **A queue folder** for everything that comes in or is sent, over SMTP or JMAP: the message with
  its envelope, in one file that is synced once. The role `queue` takes it into the database, and
  its file becomes the stored message as it is, without a second write.
- **Push** to mobile devices through JMAP and Web Push, without keeping an IMAP connection open.

- **One program, several roles.** The package runs two services: `misiv-server` for what clients
  and other servers connect to, and `misiv-queue` for the queue folder, delivery and the rest, so
  that each can restart while the other works. A larger installation runs some of the roles on
  other servers, with the same program.

## Installing

There is a package for Debian and Ubuntu, and [docs/install.md](docs/install.md) goes from an empty
machine to the first message. The server runs under systemd, as a user of its own that has no more
rights than it needs. A server with Postfix and Dovecot moves over with its accounts, passwords,
aliases, mail and Sieve scripts: see [docs/migrate.md](docs/migrate.md).

## Development

Misiv server needs Go 1.26 and MariaDB (10.11 or newer) or MySQL (8.4). To run the tests, with
a database in Docker that is thrown away afterwards:

```sh
eval "$(scripts/test-db.sh)"
go test -race ./...
```

To run the server, give it a database and a directory, in the environment or in
`/etc/misiv-server/misiv-server.conf` (the same names, one `NAME=value` per line):

```sh
export MISIV_DATABASE_URL=mysql://misiv:secret@127.0.0.1:3306/misiv
export MISIV_DATA_DIR=$HOME/misiv-data
export MISIV_HOSTNAME=mail.example.com
export MISIV_SMTP_LISTEN=127.0.0.1:2525
export MISIV_JMAP_LISTEN=127.0.0.1:8080
export MISIV_IMAP_LISTEN=127.0.0.1:1143
export MISIV_IMAP_TLS_LISTEN=
export MISIV_MANAGESIEVE_LISTEN=127.0.0.1:4190
go run ./cmd/misiv-server domain:add example.com
go run ./cmd/misiv-server account:add ada@example.com "Ada Lovelace"
go run ./cmd/misiv-server serve
```

## Settings

| Setting | Default | |
|---|---|---|
| `MISIV_DATABASE_URL` | | `mysql://user:password@host:3306/name`, or `?socket=/run/mysqld/mysqld.sock` |
| `MISIV_DATABASE_MAX_CONNECTIONS` | `100` | size of the connection pool; each message that comes in or is sent holds one until the database has it on its disk. The database must allow them all: MariaDB and MySQL allow 151 connections unless `max_connections` says otherwise |
| `MISIV_DATA_DIR` | `/var/lib/misiv-server` | where the messages are |
| `MISIV_MAIL_STORE` | `files` | how `MISIV_DATA_DIR` keeps the messages: `files` (a file per message), `segments` (large files per account, smaller and faster to back up; new, see [docs/mailstore.md](docs/mailstore.md); a server that kept files moves them there in the background) or `maildir` (files, and a maildir per account as Dovecot keeps them, with the same files: the mail of Dovecot stays where it is, see [docs/migrate.md](docs/migrate.md)) |
| `MISIV_MAILDIR` | | with `maildir`: where the maildir of an account is, such as `/var/vmail/%d/%n` (`%d` the domain, `%n` the part before the @, `%u` the whole address); on the file system of `MISIV_DATA_DIR`, and owned by the user of the server |
| `MISIV_QUEUE_LOG` | `on` | `on`: a message that comes in or is sent is written in the log of the queue folder, many with one sync, instead of in a file of its own (one of more than 4 MiB always is); `off`: a file each. See [docs/mailstore.md](docs/mailstore.md). |
| `MISIV_WARRENFS_URL`, `MISIV_WARRENFS_BUCKET`, `MISIV_WARRENFS_TOKEN` | bucket `misiv` | a WarrenFS that keeps the messages instead of `MISIV_DATA_DIR`, which then has only the queue folder: its address, the app it knows this server by, and the token of that app. With `MISIV_MAIL_STORE=segments` it keeps a copy of the sealed segments instead, see [docs/mailstore.md](docs/mailstore.md) |
| `MISIV_S3_ENDPOINT`, `MISIV_S3_BUCKET`, `MISIV_S3_REGION`, `MISIV_S3_ACCESS_KEY`, `MISIV_S3_SECRET_KEY` | bucket `misiv`, region `us-east-1` | with `MISIV_MAIL_STORE=segments`: an S3 store (AWS, MinIO, Garage, Ceph, ...) that keeps a copy of the sealed segments, such as `https://s3.eu-central-1.amazonaws.com` |
| `MISIV_SEGMENT_CACHE` | `all` | with segments in S3 or WarrenFS: how many bytes of them keep their file on the disk as well, the newest first, such as `50G`; `0` keeps only the segments that are being written |
| `MISIV_HOSTNAME` | | the name of this server in the MX records; needed to receive mail |
| `MISIV_SMTP_LISTEN` | `:25` | where mail from other servers comes in |
| `MISIV_SMTP_MAX_CONNECTIONS`, `MISIV_SMTP_MAX_CONNECTIONS_PER_IP` | `1000`, `50` | connections from other servers at one time |
| `MISIV_JMAP_LISTEN` | `:443` | where mail clients connect with JMAP. It uses the certificate below; on an address of this machine only, such as `127.0.0.1:8080`, it speaks plain HTTP for a reverse proxy, which must pass `Host`, `X-Forwarded-For` and `X-Forwarded-Proto` on |
| `MISIV_ADMIN_LISTEN` | `127.0.0.1:8091` | where control panels connect, see [docs/admin-api.md](docs/admin-api.md). It works as `MISIV_JMAP_LISTEN` does |
| `MISIV_SUBMISSION_TLS_LISTEN`, `MISIV_SUBMISSION_LISTEN` | `:465`, `:587` | where mail programs send, encrypted from the start and with STARTTLS. Empty turns one off. Both need the certificate below, except for 587 on an address of this machine only |
| `MISIV_IMAP_TLS_LISTEN`, `MISIV_IMAP_LISTEN` | `:993`, `:143` | where mail programs read, in the same way |
| `MISIV_IMAP_MAX_CONNECTIONS`, `MISIV_IMAP_MAX_CONNECTIONS_PER_IP` | `20000`, `500` | connections of IMAP at one time. A mail program keeps several open |
| `MISIV_MANAGESIEVE_LISTEN` | `:4190` | where mail programs change Sieve filters (ManageSieve, with STARTTLS). Empty is not at all |
| `MISIV_ACME` | | `letsencrypt`: the server gets and renews the certificate for its name by itself, and you agree to the terms of Let's Encrypt. Others have to reach `MISIV_JMAP_LISTEN` on port 443. Or the `https://` address of the directory of another authority that speaks ACME |
| `MISIV_TLS_CERTIFICATE`, `MISIV_TLS_KEY` | | a certificate from somewhere else: files in PEM, read again when they change. Without any certificate mail comes in unencrypted, and nobody can log in over a network |
| `MISIV_DKIM_KEY`, `MISIV_DKIM_SELECTOR` | | a private key in PEM (RSA or Ed25519) and its selector that sign the mail of every domain without a key of its own that signs, as a control panel that publishes one key for all its domains does ([docs/directory.md](docs/directory.md)). A new domain then gets no keys, and `domain:dns` gives this one. The user of the server must be able to read the file |
| `MISIV_TLS_DIR` | | certificates for other names, such as `mail.example.com` for every domain of a hosting company: a directory with a folder for each certificate, anywhere under it, with `fullchain.pem` and `privkey.pem` (as certbot keeps them in `/etc/letsencrypt/live`). A client gets the one for the name it asks for (SNI), by the names in the certificates, also `*.example.com`; for another name, or none, it gets the certificate of `MISIV_TLS_CERTIFICATE` or `MISIV_ACME`, or else the one in this directory for `MISIV_HOSTNAME`. New and renewed certificates are read within a minute. The user of the server must be able to read the keys |
| `MISIV_LESSORMQ_URL`, `MISIV_LESSORMQ_KEY` | | the LessorMQ server for outgoing mail, and the secret of a tenant there. Without them this server only receives mail |
| `MISIV_SENDMAIL_ACCOUNT` | | the account for the mail of the machine itself: it gets the mail for `root` and the other users, and programs that use the command `sendmail` send in its name. `sendmail` is this program under that name, as the package installs it; they meet at `/run/misiv-server/sendmail.sock`. Without this setting they cannot send |
| `MISIV_RECIPIENTS_PER_HOUR` | `1000` | how many recipients one account can send to in an hour, for when somebody steals a password; `0` is no limit. An account can have its own (`account:limit`, or `recipientsPerHour` in the administration API) |
| `MISIV_RELAY` | | a server that all outgoing mail goes through: `smtp://user:password@host:587`, or `smtps://`. Empty: straight to the servers of the recipients |
| `MISIV_OUTGOING_ADDRESS` | | the address of this machine that mail for others comes from, for a machine with more than one: the name that DNS has for it must be that of the server. An IPv4 and an IPv6 address can both be there, with a comma between them; without one of a kind nothing goes over that. Empty: the system decides |
| `MISIV_DELIVERIES_AT_ONCE` | `500` | how many deliveries are in hand at one time |
| `MISIV_CONNECTIONS_PER_DESTINATION` | `20` | how many connections one other mail server gets at one time |
| `MISIV_MAX_MESSAGE_MB` | `50` | the largest message that is accepted |
| `MISIV_TRUSTED_ARC_SEALERS` | | domains of forwarders to believe, such as `google.com`, separated by commas: a message that fails DMARC because they forwarded it is accepted when they say it passed before (ARC) |
| `MISIV_TRUSTED_NETWORKS` | | addresses and networks that send as this machine does, such as `127.0.0.1,::1` for monit or cron, separated by commas: their mail on port 25 is not refused for SPF, DKIM or DMARC, and not judged as spam. Only for addresses here: to others they send with a login |
| `MISIV_BLOCKLISTS` | | blocklists in DNS, such as `zen.spamhaus.org`, separated by commas: mail from a server on one of them is refused |
| `MISIV_JUNK_BLOCKLISTS` | | the same, but the mail is accepted and goes to Junk |
| `MISIV_DOMAIN_BLOCKLISTS` | | blocklists with domains, such as `dbl.spamhaus.org` and `multi.surbl.org`: mail from a domain on one of them, or with a link to it, goes to Junk |
| `MISIV_FILTER_URL`, `MISIV_FILTER_PASSWORD` | | another spam filter that looks at every message, such as rspamd at `http://127.0.0.1:11334`, and its password |
| `MISIV_ATTACHMENTS` | `refuse` | what happens to mail with an attachment that can harm a computer: `refuse`, `junk` or `accept` |
| `MISIV_CLAMD` | | ClamAV, which looks at every message for a virus: the socket of clamd, such as `/run/clamav/clamd.ctl`, or `127.0.0.1:3310` |
| `MISIV_DIRECTORY_URL` | | the database of a control panel that the domains, accounts and aliases come from, as Postfix and Dovecot read them: `mysql://`, `postgres://` or `sqlite:///path`. The settings `MISIV_DIRECTORY_DOMAINS_...`, `MISIV_DIRECTORY_ACCOUNTS_...` and `MISIV_DIRECTORY_ALIASES_...` say which tables and columns have what, see [docs/directory.md](docs/directory.md) |
| `MISIV_DIRECTORY_INTERVAL` | `1m` | how often all of that is taken over; a new address and a new password count at once |
| `MISIV_HTTP_LISTEN` | `127.0.0.1:8090` | HTTP, with `/healthz` |
| `MISIV_ROLES` | `all` | the roles this process runs, separated by commas (`smtp-in`, `submission`, `jmap`, `imap`, `managesieve`, `admin`, `queue`, `delivery`, `worker`). The services of the package set it themselves. `queue` must run on every machine that runs `smtp-in`, `submission`, `jmap` or `worker`: they share the queue folder in `MISIV_DATA_DIR` |
| `MISIV_LOG_LEVEL` | `info` | `debug`, `info`, `warn` or `error` |

To send mail, the server also needs a [LessorMQ](https://github.com/gsid-nl/lessormq) server,
which can use the same MariaDB, and the DNS records of the domain:

```sh
export MISIV_LESSORMQ_URL=http://127.0.0.1:8081
export MISIV_LESSORMQ_KEY=the-secret-of-a-tenant
go run ./cmd/misiv-server domain:dns example.com
```

Domains, accounts, aliases, forwards and keys can be changed while the server runs, with the commands
(`misiv-server help` has them all) or with the [administration API](docs/admin-api.md), which a control
panel can use with a key:

```sh
go run ./cmd/misiv-server key:add panel
```

The server counts what it does: mail that comes in, is sent, delivered, refused or bounced, what is
spam and what is not, and who logs in, for all domains and for each of them. `misiv-server stats
[DOMAIN]` shows today, the last 7 days and the last 30; the API gives every day of 400 days and every
minute of 14 (see [Statistics](docs/admin-api.md#statistics)).

The server makes and upgrades its tables when it starts. Give `MISIV_DATA_DIR` a local disk:
the server counts on a file being there after a power failure once it is synced.

Every message that comes in over SMTP or is sent is first written in `MISIV_DATA_DIR/queue`, and
the server answers once it is synced: one write to the disk. Up to 4 MiB it is a record in the log
of that folder, where one sync covers all messages that wait (see `MISIV_QUEUE_LOG`); a larger one
is a file with its envelope in an extended attribute (so the file system must have those: ext4,
XFS and Btrfs do). The role `queue` puts it in the mailboxes or the queue for delivery, and in the
mail store: a file of the queue folder becomes the stored message as it is with `files`. It leaves
the folder once the database has the commit on its disk: at once with
`innodb_flush_log_at_trx_commit` at `1`, its default, and a few seconds later otherwise, so the
database need not wait for its disk at every commit. When the
server stops, what is in the folder is taken in when it starts again; a message that came in right
before can then be there twice, as with other mail servers.

A message that a client adds itself (IMAP APPEND, a JMAP upload) of up to 256 KB is first stored
in the database, in the transaction that puts it in the mailbox, and the `worker` role moves it to
`MISIV_DATA_DIR` within seconds. So make a backup of the database before one of the messages. A
larger one goes to `MISIV_DATA_DIR` while the transaction commits, and the server answers when both
are on the disk. When the machine stops before that, the message never got an answer: the server
removes it when it starts again (on Linux, which tells by its `boot_id` that it stopped; elsewhere
the file is synced first).
The default of 128 MB for `innodb_buffer_pool_size` is little: with enough
for the mailboxes that people use, opening and searching them does not wait for the disk.
`bench/run.sh` measures receiving, reading and sending, and compares them with Postfix, Exim and
Dovecot.

A JMAP client needs the name of the server, the address of the account and its password; it
starts at `https://mail.example.com/.well-known/jmap`. With a DNS record
`_jmap._tcp.example.com. SRV 0 1 443 mail.example.com.` the address and the password are enough.

Searching looks in the subject, the addresses and the text of the messages, with JMAP and with IMAP.
Capitals and accents make no difference, and a part of a word is enough: `morrow` finds `Tomorrow`,
and `東京` finds `東京都`. The role `worker` keeps an index of words for each account in the database,
about an eighth of the size of the texts. It looks for new mail every 15 seconds, and a search reads
what is not in the index yet, so a message is found from the moment it is there. What has a space in
it, such as `"see you tomorrow"`, is first looked up word for word, and then read in the messages
that have all of them. `TEXT` in IMAP looks in the header too, but not in signatures and the other
things that servers write there for each other.

A client can keep a connection open to hear at once that something changed, or have it sent to a
telephone or a browser that is closed, with Web Push (`PushSubscription` in JMAP). Then the server
calls the push service of the device, such as that of Google, Apple or Mozilla, on port 443. The
message says only which things changed, not who wrote or what. It is encrypted for the device and
signed with a key of this server (VAPID), which the server makes by itself. The role `worker` sends
them, and calls only public addresses, because it is the client that says where the push service is.
A new password ends all of them, and a client has to say once in 30 days that it is still there.

A client that comes back after a while asks only what changed since it last looked. For that the
server remembers what was removed for 90 days, and then the worker forgets it. A JMAP client that
was away longer reads the mailbox again from the start; an IMAP client that asks with QRESYNC also
hears about messages that went before it last looked, which it already knew.

People can publish the public OpenPGP key of their address here, and then GnuPG, Thunderbird and
Misiv find it when somebody writes to them: see [docs/openpgp.md](docs/openpgp.md).

What somebody sends is signed with the DKIM keys of the domain (RSA and Ed25519), which are made
with the domain. An account can use the addresses it gets mail for, also in From. The message is
stored before the server says yes, and then delivered at once to each domain. When that fails for
a reason that can pass, the server tries again after 2, 5, 10, 20 and 40 minutes, an hour, and
then every two hours; after five days, or at a refusal, the sender gets a report. It encrypts
wherever the other server can, and insists on it, with a certificate that is right, when that
server's domain asks for that with DANE or MTA-STS. DANE needs a resolver that checks DNSSEC. With
JMAP a message can also wait up to 30 days, and be taken back until it goes.

Domains that ask for it in DNS (TLSRPT, RFC 8460) get a report once a day about how the encryption of
the mail to them went, so they hear it when their certificate is wrong or somebody is between. It
goes to a website, or by mail from postmaster at the domain in `MISIV_HOSTNAME`, or the one above it,
when that domain is here: such a report must have a signature. When that address exists, the DNS
records for a domain ask others for the same reports about this server.

Somebody who is away can have an answer sent to who writes to them, from one date to another
(`VacationResponse` in JMAP). The same person gets it once in 7 days. A message gets no answer when
it has none of the addresses of the account in To or Cc, is spam, or comes from a list, a program or
somebody who uses the name of another, and an answer never gets an answer.

Every account can filter its mail with Sieve (RFC 5228): it keeps scripts, and one of them runs for
every message that comes in, also one sent from here. Mail programs change the scripts over
ManageSieve (RFC 5804, port 4190) and JMAP clients with `SieveScript` (RFC 9661). The extensions are
body, comparator-i;ascii-numeric, comparator-i;unicode-casemap, copy, date, duplicate, editheader,
enclose, encoded-character, enotify (mailto), envelope, environment, ereject, extracttext, fcc,
fileinto, foreverypart, ihave, imap4flags, include, index, mailbox, mailboxid, mime, regex, reject,
relational, replace, spamtest, spamtestplus, special-use, subaddress, vacation, vacation-seconds,
variables and virustest. When the scripts of all recipients refuse a message, the sender hears it at
once; otherwise a report goes to them later. An answer while away, or a report, never goes to the
sender of spam. A message that a script changed (editheader, replace, enclose) is a copy of its own
for that account; redirect sends it as the script made it, but without enclose.

Spam is recognised while the sender is still on the line:

- Blocklists in DNS know the servers that send it. None is asked until you set `MISIV_BLOCKLISTS`,
  because most lists have rules for who may use them. Spamhaus, for one, only answers when the
  server has a DNS resolver of its own, and asks money of larger users. Other lists know the domains
  in spam: those of the sender and of the links. With `MISIV_DOMAIN_BLOCKLISTS` they are asked too,
  and so they hear which domains are in the mail that comes in.
- Every account has a filter of its own, which learns when somebody moves a message to Junk or
  back, in any mail program. People do not tell it what is right, so it takes mail that was read
  and stayed where it was as examples of that. It starts to work once ten messages were moved to
  Junk, and what it takes for spam goes there too. Mail that comes from another server with
  `import:maildir` teaches it at once, from what is in Junk there (see
  [docs/migrate.md](docs/migrate.md)). `go run ./bench/spam` measures it on a collection of mail.
  Of the one of SpamAssassin it finds 91% of the spam once it has seen 700 spam and 1400 other
  messages, and takes 0.16% of the other mail for spam.
- Who did not teach theirs yet gets the help of one that learns from everybody. It starts when it has
  100 spam and 200 other messages, and as nobody can have given more than a quarter of those, it
  needs at least five people. Later it fills in what somebody's own filter does not know, and what
  they say themselves goes first. It does not keep words, only a number made of each, and in how many
  messages it was. In the mail of six people of Enron, when it learned 1000 spam and 2000 other
  messages of five of them, it finds 57% of the spam of the sixth and takes 0.03% of their other mail
  for spam.
- Neither takes mail for spam from somebody that the account wrote to before, or whose message it took
  out of Junk, when SPF or DKIM shows that they sent it.
- Another program can look at every message, and say that it is spam or has to be refused. It has
  to speak the protocol of [rspamd](https://docs.rspamd.com/developers/protocol), so rspamd itself
  fits: give it the address of its controller, which also learns from what people move. When it does
  not answer, mail comes in without it.

A domain or an account can have [a policy](docs/admin-api.md#spam-policies): refuse spam in place
of putting it in Junk, have the filter be more or less sure, and senders that always come in or are
always refused.

Spam is not forwarded to other servers, because they would blame this one for it. Who keeps a copy
finds it in Junk, and for an address that only forwards it is refused.

Most malware by mail is an attachment that runs as a program when somebody opens it, and that takes
no virus scanner to see. Mail is refused with a program or a script (the file types that Gmail
refuses, such as `.exe`, `.js`, `.iso` and `.lnk`, also when it has another name, is packed with
gzip or is in a zip), or with an Office file with macros. A zip with a password goes to Junk, as
nothing can look into it. `MISIV_ATTACHMENTS` can make the first go to Junk too. ClamAV can look at
every message as well: it is a process of its own that takes over a gigabyte of memory, so it is
only asked when `MISIV_CLAMD` says where it is. Messages over 25 MB, and all mail while it does not
answer, come in without it.

An address can send its mail on to others, here or at another server, with or without a copy in
its own mailbox. An address that nobody has here can do that too:

```sh
go run ./cmd/misiv-server forward:add ada@example.com ada@example.org
go run ./cmd/misiv-server forward:keep ada@example.com no
go run ./cmd/misiv-server forward:add sales@example.com grace@example.net
go run ./cmd/misiv-server forward:list
```

Mail for an address that does not exist is refused, unless the domain has an account for it. That
gets much spam, so it stays in the mailbox of that account and is never forwarded:

```sh
go run ./cmd/misiv-server domain:catch-all example.com ada@example.com
```

An alias domain is another name for a domain: x@example.net is x@example.com then, to receive mail,
to log in and to send as, unless example.net has x itself:

```sh
go run ./cmd/misiv-server domain:alias example.net example.com
```

An account sends as its own addresses. A login of a program that sends for others, such as the
websites of a hosting company, can send as every address of the domains it is given, or of every
domain (`*`), with a limit of its own per hour. What it sends as others to a mailbox here, the spam
filter of that mailbox looks at:

```sh
go run ./cmd/misiv-server account:send-as relay@example.com example.org,example.net
go run ./cmd/misiv-server account:limit relay@example.com 5000
```

A server that gets forwarded mail gets the message as it came in, so the signature of its sender stays good, with
two things that make it pass the checks there. The sender of the envelope becomes an address in
the domain that forwards (SRS), such as `srs0=mzxw6ytboi2dqnjw=1234@example.com`, so SPF passes
for this server. And the message gets what this server found out about the real sender, sealed
with the DKIM key of the domain (ARC). A bounce to that address goes on to the real sender,
until a month after the message was delivered. It takes nothing but bounces, and nobody can
make one up. When SPF said that the sender was somebody else, nobody gets a bounce. A report of
this server names the address that forwards, and not where its mail goes. A message that comes
back to an address that forwarded it before is not forwarded again. Forwarding needs LessorMQ,
like all sending.

What it refuses from other servers, besides unknown addresses and full mailboxes: a message that
fails DMARC (RFC 9989) when the domain in From asks for that (`p=reject`; with `p=quarantine` it
goes to Junk), one without exactly one valid address in From, one with a malformed header, and
one that passed more than 100 servers. Every check is in the log, as JSON. A caching DNS
resolver on the same machine is recommended: each message takes several lookups.

## License

Misiv server is available under the [GNU Affero General Public License, version 3](LICENSE).
A commercial license is available from GSID for use without the AGPL's obligations, such as
building it into a closed product.

Contributions are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md). Because of the two licenses they
need a [Contributor License Agreement](CLA.md), which you sign in your first pull request. You keep
the copyright on your work, and it stays open source.

Copyright 2026 GSID.
