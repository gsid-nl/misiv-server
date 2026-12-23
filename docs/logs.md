# The logs of Misiv server

Misiv server writes what it does in the journal of systemd: a line of JSON for each thing that
happens, such as a message that comes in, a delivery, a login or a refusal. This page tells where
the lines are, what is in them, and how to find the one you look for. Give the commands as root.

## Where they are

The package runs two services, and each writes its own lines:

- `misiv-server`, for what clients and other servers connect to: mail from other servers
  (`smtp-in`), mail programs that send (`submission`) and read (`imap`), JMAP (`jmap`), filters
  (`managesieve`) and control panels (`admin`).
- `misiv-queue`: the queue folder (`queue`), deliveries (`delivery`), and what has time, such as
  the index for searching, answers while somebody is away and Web Push (`worker`).

Both at once:

```sh
journalctl -u misiv-server -u misiv-queue
```

What the commands say, such as `misiv-server import:maildir`, goes to the terminal and not to the
journal.

## A line

```json
{"time":"2026-12-22T10:15:03.412+01:00","level":"INFO","msg":"message received","role":"smtp-in","ip":"203.0.113.7","id":"k3m7q2xw9abqcd4e","helo":"mail.example.org","from":"bob@example.org","to":["ada@example.com"],"size":4821,"spf":"pass","dkim":["example.org=pass"],"dmarc":"pass","arc":"none"}
```

Every line has `time`, `level` (`DEBUG`, `INFO`, `WARN` or `ERROR`) and `msg`, which says what
happened. Most have `role` too, the part of the server that wrote it. The other fields depend on
`msg`: see [the lines](#the-lines).

The level is in the JSON only. The journal gives all lines the same priority, so `journalctl -p err`
does not find the errors: [this](#warnings-and-errors) does.

## Reading

Follow what happens:

```sh
journalctl -u misiv-server -u misiv-queue -f -o cat
```

`-o cat` leaves out the date and the name of the machine that the journal puts in front of a line,
so that only the JSON is left. `-n 100` shows the last 100 lines, `-r` the newest first, and
`--since` and `--until` a time:

```sh
journalctl -u misiv-server -u misiv-queue -o cat --since "2026-12-22 09:00" --until "2026-12-22 10:00"
```

They also take `today`, `yesterday` and `"2 hours ago"`.

## Searching

For a piece of text, such as an address, an IP address or the id of a message, `grep` is enough:

```sh
journalctl -u misiv-server -u misiv-queue -o cat --since today | grep -F ada@example.com
```

That finds the address wherever it is: as the sender, a recipient, or who logged in.

[jq](https://jqlang.org) (`apt install jq`) looks at the fields. This shows the wrong passwords of
today:

```sh
journalctl -u misiv-server -o cat --since today | jq -cR 'fromjson? | select(.msg == "login failed")'
```

`fromjson?` skips the lines that are not JSON, such as those of systemd when a service starts. `-c`
keeps each line on one line; without it every field gets a line of its own. Each example below is
such a command.

### Mail that did not come in

Somebody sent mail to ada@example.com, and it never came:

```sh
journalctl -u misiv-server -o cat --since yesterday | jq -cR 'fromjson? | select(.msg == "recipient refused" or .msg == "message refused") | select(tostring | contains("ada@example.com")) | {time, msg, ip, from, to, reason}'
```

`recipient refused` says why the address was not taken, such as that it does not exist or that
the mailbox is full, and `message refused` why the whole message was not, such as DMARC or spam.
`reason` is the answer that the other server got. A message that came in but went to Junk has
`junk` or `own_filter` in its line `message received`. `spam_score` has the score of the own filter
of every recipient that has one, also when it was too low for Junk, so a spam that came through
can be explained. No line at all means that the other server never got this far: then its own
log, or the report that the sender got, tells why.

What was refused or went to Junk as spam is also kept per day, for 90 days: see
[Blocked mail](admin-api.md#blocked-mail).

### A message that came in

The server answers every message it takes with `250 2.0.0 Received as k3m7q2xw9abqcd4e`, and the
other server often keeps that answer in its log, or puts it in a report. It is the `id` in the line
of the message:

```sh
journalctl -u misiv-server -o cat --since "3 days ago" | grep -F k3m7q2xw9abqcd4e
```

### A message that was sent

A message that somebody sends gets a number. Their messages of today, with the numbers:

```sh
journalctl -u misiv-server -o cat --since today | jq -rR 'fromjson? | select(.msg == "message accepted" and .login == "ada@example.com") | [.time, .id, .recipients, .message_id] | @tsv'
```

Each attempt to deliver it has the same number in `id`, with the answer of the other server in
`reply`:

```sh
journalctl -u misiv-server -u misiv-queue -o cat --since today | jq -cR 'fromjson? | select(.id == 4711) | {time, msg, to, server, reply}'
```

`message delivered` means that the other server took it, and its answer often has the id that it
gave the message, for its own log. `message not delivered yet` means that it is tried again later,
and `message not delivered` that it never will be: the sender got a report. `server` is empty for a
mailbox here. `misiv-server queue:list` shows what still waits.

### Who logs in

```sh
journalctl -u misiv-server -o cat --since today | jq -rR 'fromjson? | select(.msg == "logged in") | [.time, .role, .address, .ip] | @tsv'
```

The networks with the most wrong passwords, and over which protocol:

```sh
journalctl -u misiv-server -o cat --since today | jq -rR 'fromjson? | select(.msg == "login failed") | [.ip, .role] | @tsv' | sort | uniq -c | sort -rn | head
```

The server refuses a network for a while after twenty of them, and [CrowdSec](install.md#crowdsec)
for longer. The mail programs that each account uses are counted per day: see
[Mail programs](admin-api.md#mail-programs).

### Warnings and errors

```sh
journalctl -u misiv-server -u misiv-queue -o cat --since today | jq -cR 'fromjson? | select(.level == "WARN" or .level == "ERROR")'
```

### What a control panel changed

```sh
journalctl -u misiv-server -o cat --since today | jq -cR 'fromjson? | select(.msg == "changed by the administration API")'
```

`key` is the name of the key that the panel used.

## The lines

These are the lines that tell what happened to mail and logins. The others say what the server does
by itself, such as `started`, `new certificate` or `migration applied`, and they say it in words.

Mail from other servers (`smtp-in`):

| `msg` | | Fields |
|---|---|---|
| `message received` | the message is on the disk, and the other server heard yes | `ip`, `id`, `helo`, `from`, `to` (a list), `size`, `spf`, `dkim`, `dmarc`, `arc`. When there is one: `junk` why it went to Junk, `own_filter` the recipients whose own filter took it for spam, `spam_score` the score of the own filter of each recipient that has one (Junk from 0.95), `young_domain` the domain of the sender or the author with its age, when it is younger than `MISIV_YOUNG_DOMAIN_DAYS` or `MISIV_NEW_DOMAIN_DAYS`, `forwarded` where it went on to, `filter` what [another spam filter](configuration.md#receiving-and-spam) said, `trusted` when it came from `MISIV_TRUSTED_NETWORKS` |
| `message refused` | the whole message was refused, or has to be tried again | the same, and `reason` |
| `recipient refused` | an address was not taken | `ip`, `from`, `to`, `reason` |
| `the connection broke off in a message` | the other server went away before the end | `ip`, `id`, `from`, `to` |

Logins:

| `msg` | | Fields |
|---|---|---|
| `logged in` | somebody logged in, with `submission`, `imap`, `jmap` or `managesieve` | `address`, `ip`, `tls`. IMAP has what the mail program said of itself with `ID`, such as `name` and `version`; JMAP has `program`, its User-Agent |
| `a mail program` | a program said what it is after the login (IMAP) | `address`, `ip`, and what it said |
| `login failed` | a wrong password (level `WARN`), with `role` the protocol | `address`, `ip` |
| `connection refused: too many` | a network has too many connections open (level `WARN`) | `ip` |

Mail that is sent (`submission`, `jmap`, `delivery`):

| `msg` | | Fields |
|---|---|---|
| `message accepted` | a message to send is on the disk | `ip`, `from`, `recipients` (how many), `id`, `account` (its number), `login`, `message_id`, `size` |
| `message refused` | a message to send was refused | `ip`, `from`, `recipients`, `login`, `reason` |
| `message of this machine accepted`, `message of this machine refused` | a program on the machine sent with `sendmail` | `user`, `recipients`, and `id` or `reason` |
| `message delivered` | the other server, or the mailbox here, took it | `id`, `from`, `attempt`, `to`, `server`, `reply`, `encrypted`, `seconds` since it was accepted |
| `message not delivered yet` | it is tried again later | `id`, `from`, `attempt`, `to`, `server`, `reply` |
| `message not delivered` | it bounced, and the sender gets a report | the same |

Other things:

| `msg` | | Fields |
|---|---|---|
| `changed by the administration API` | a control panel changed something (`admin`) | `method`, `path`, `ip`, `key`, `status` |
| `answered for somebody who is away` | an answer while away was sent (`worker`) | `account`, `to` |
| `the maildir of an account is moved to its backup` | with `MISIV_MAILDIR_BACKUP`, once its mail is in segments (`worker`) | `account`, `from`, `to`, `files`, `bytes`, `search_index_bytes` |
| `after the mail of an account was moved into segments` | the maildir stays where it is (level `ERROR`) | `account`, `error` |
| `taken over from the directory` | what came from the [database of a control panel](directory.md) | `added`, `changed`, `gone`, `removed` |
| `started`, `stopped` | a service started or stopped | `version`, `roles` |
| `settings read again` | `systemctl reload` read the settings, in each service | `changed`: those that count now |
| `settings changed that count after a restart` | they wait for `systemctl restart misiv-server` (level `WARN`) | `settings` |
| `the settings are not read again, the server goes on with those it had` | a mistake in the file, or a DKIM key it cannot read (level `ERROR`) | `error` |

## How long they stay

The journal keeps the lines until it gets too large: by default 10% of the file system, and at most
4 GB, for all services together. How far back it goes:

```sh
journalctl -u misiv-server -u misiv-queue -o short-iso | head -n 1
```

To keep the lines on the disk for three months, with room for that:

```sh
mkdir -p /etc/systemd/journald.conf.d && printf '[Journal]\nStorage=persistent\nSystemMaxUse=8G\nMaxRetentionSec=3month\n' > /etc/systemd/journald.conf.d/60-misiv-server.conf && systemctl restart systemd-journald
```

The journal also drops the lines of a service that writes more than 10,000 in 30 seconds, and
then says `Suppressed ... messages from misiv-server.service`. A busy server can do that. Then
turn it off for the service with `systemctl edit misiv-server` (and the same for `misiv-queue`):

```ini
[Service]
LogRateLimitIntervalSec=0
```

## More detail

`MISIV_LOG_LEVEL=debug` adds lines for what usually goes well, such as a connection to another
server that could not be encrypted. `systemctl reload misiv-server` turns it on and off again,
without a restart. To have it for one service only, see
[Configuring Misiv server](configuration.md#one-service-only).

The counts of what the server did, per day and per domain, are not in the log but in the database:
`misiv-server stats` shows them, and the [administration API](admin-api.md#statistics) gives every
day.
