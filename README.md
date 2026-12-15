# Misiv server

An open source mail server: SMTP, IMAP and JMAP in one Go program.

Status: planning. There is no code yet.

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
- **Spam and security:** SPF, DKIM, DMARC, blocklists and a per-user Bayes filter built in, plus
  a filter hook for external filters. The server accepts a message (250) only once it is stored
  and queued.
- **Push** to mobile devices through JMAP and Web Push, without keeping an IMAP connection open.

## License

Misiv server is available under the [GNU Affero General Public License, version 3](LICENSE).
A commercial license is available from GSID for use without the AGPL's obligations, such as
building it into a closed product.

Contributions are welcome once there is code. Because of the dual license, they need a
contributor license agreement (CLA), which will be published here.

Copyright 2026 GSID.
