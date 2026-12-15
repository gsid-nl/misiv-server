# Misiv server

An open source mail server: SMTP, IMAP and JMAP in one Go program.

Status: early development. The base is there (configuration, database, storage of messages); it
does not receive or send mail yet.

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
  replicated file store (to be published).
- **Queues** (outgoing delivery with retries and bounces, incoming processing) in
  [LessorMQ](https://github.com/gsid-nl/lessormq).
- **Forwarding** to other servers that survives their checks: SRS for the envelope sender and
  ARC for the results of SPF, DKIM and DMARC.
- **Spam and security:** SPF, DKIM, DMARC, ARC, blocklists and a per-user Bayes filter built in, plus
  a filter hook for external filters. The server accepts a message (250) only once it is stored
  and queued.
- **Push** to mobile devices through JMAP and Web Push, without keeping an IMAP connection open.

- **One program, several roles.** On one server everything runs in one process; a larger
  installation runs some of the roles on other servers, with the same program.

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
go run ./cmd/misiv-server domain:add example.com
go run ./cmd/misiv-server account:add ada@example.com "Ada Lovelace"
go run ./cmd/misiv-server serve
```

| Setting | Default | |
|---|---|---|
| `MISIV_DATABASE_URL` | | `mysql://user:password@host:3306/name`, or `?socket=/run/mysqld/mysqld.sock` |
| `MISIV_DATABASE_MAX_CONNECTIONS` | `32` | size of the connection pool |
| `MISIV_DATA_DIR` | `/var/lib/misiv-server` | where the messages are |
| `MISIV_HTTP_LISTEN` | `127.0.0.1:8090` | HTTP, with `/healthz` |
| `MISIV_ROLES` | `all` | the roles this process runs, separated by commas (so far: `worker`) |
| `MISIV_LOG_LEVEL` | `info` | `debug`, `info`, `warn` or `error` |

The server makes and upgrades its tables when it starts. Give `MISIV_DATA_DIR` a local disk:
the server counts on a file being there after a power failure once it is synced.

## License

Misiv server is available under the [GNU Affero General Public License, version 3](LICENSE).
A commercial license is available from GSID for use without the AGPL's obligations, such as
building it into a closed product.

Because of the dual license, contributions need a contributor license agreement (CLA). It will
be published here; until then, issues are welcome and pull requests have to wait.

Copyright 2026 GSID.
