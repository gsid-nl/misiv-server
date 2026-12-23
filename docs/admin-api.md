# The administration API

Everything a control panel needs to do with domains, accounts, aliases, forwards, keys and the queue,
over HTTP with JSON. It does the same as the commands of `misiv-server`, and what it changes counts at
once: there are no files to write and nothing to reload.

The `admin` role serves it, on `MISIV_ADMIN_LISTEN` (`127.0.0.1:8091`). On an address of this
machine only it speaks plain HTTP, for a program on the same machine or a reverse proxy. On any other
address it uses the certificate of the server.

## Keys

Every request needs a key. A key can do everything, so give each program its own, and keep it out
of browsers. It is shown once, when it is made:

```sh
misiv-server key:add panel
misiv-server key:list
misiv-server key:remove panel
```

```sh
curl -H "Authorization: Bearer $KEY" http://127.0.0.1:8091/v1/server
```

That answers `{"hostname": "mail.example.com", "version": "...", "sends": true}`. `sends` is false on
a server without LessorMQ, which cannot send or forward mail.

Every change is in the log, with the name of the key.

## Answers

| Status | |
|---|---|
| `200`, `201` | done; the answer has the thing as it is now |
| `204` | removed |
| `400` `invalid` | something in the request is not right |
| `401` `unauthorized` | no key, or not one of this server |
| `404` `not_found` | there is no such domain, account, address or key, or the message is not in the queue |
| `409` `exists`, `in_use`, `alias` | the name is taken; the domain still has addresses, or alias domains; the address is an alias and not the account |
| `409` `alias_domain` | the domain cannot be an alias of that one: it is itself, an alias itself, or the domain has alias domains |
| `409` `cannot_send` | the server has no LessorMQ, so it does not send |
| `409` `directory` | it comes from the database of a control panel (`MISIV_DIRECTORY_URL`, [directory.md](directory.md)): change it there |
| `413` `too_large` | the request has more than 1 MB |
| `500` `failed` | the server has a problem, and its log says which |

An error has a code for programs and a text for people:

```json
{"error": "exists", "message": "address ada@example.com: already exists"}
```

A field that does not exist is an error, so a typing mistake never goes unnoticed. Sizes are in
bytes and times in UTC. Domains with other letters (`bücher.example`) can be given as they are, and
come back in the form that DNS has (`xn--bcher-kva.example`). Characters that mean something in a URL
have to be encoded, such as a `/` in an address.

Lists have at most 1000 domains or accounts, or fewer with `?limit=`. When there are more, `next` is
not `null`, and `?after=` with that value gives the ones that follow.

## Domains

| | |
|---|---|
| `GET /v1/domains` | all of them, in the order of their names |
| `POST /v1/domains` | `{"name": "example.com"}`: receive mail for a domain, and make its DKIM keys; with `"aliasOf": "example.org"` as an alias domain |
| `GET /v1/domains/example.com` | one |
| `PATCH /v1/domains/example.com` | `{"catchAll": "ada@example.com"}`: who gets mail for addresses that do not exist; `{"aliasOf": "example.org"}` or `null`: an alias domain or not |
| `DELETE /v1/domains/example.com` | stop; its accounts and forwards have to be removed first |
| `GET /v1/domains/example.com/dns` | the DNS records it needs |

```json
{"name": "example.com", "createdAt": "2026-12-16T12:00:00Z", "accounts": 1, "addresses": 3, "usedBytes": 52428800, "catchAll": null,
 "fromDirectory": false, "aliasOf": null}
```

`fromDirectory` tells that the domain comes from the database of a control panel ([directory.md](directory.md)).

`accounts` are the ones with their first address in the domain, and `usedBytes` is what their mail
takes. `addresses` are all of them, with aliases and addresses that only forward.

`catchAll` is the account that gets the mail for addresses that nobody has in the domain. With `null`,
as a new domain has it, such mail is refused, and that is better for most: spammers try many names,
and somebody who makes a mistake in an address hears it at once. What is caught goes to the mailbox of
the account and nowhere else, also when the account forwards its own mail, because other servers
would blame this one for the spam. The account can send as any of those addresses too, to answer.

`aliasOf` makes the domain another name for a domain: x@example.com is x@example.org then, to
receive mail, to log in and to send as, unless example.com has x itself. Addresses that neither
has go to the catch-all of example.com, or else to that of example.org. The domain it is an alias
of is no alias itself, and is not removed while it has alias domains.

The DNS records are ready for the API of a DNS server. A `value` is a name without a dot at the end,
or the whole text of a TXT record, which can be longer than the 255 bytes that fit in one part of it.

```json
{"records": [
  {"purpose": "mx", "name": "example.com", "type": "MX", "ttl": 3600, "priority": 10, "value": "mail.example.com"},
  {"purpose": "spf", "name": "example.com", "type": "TXT", "ttl": 3600, "value": "v=spf1 mx ~all"},
  {"purpose": "dkim", "name": "rsa-202612._domainkey.example.com", "type": "TXT", "ttl": 3600, "value": "v=DKIM1; k=rsa; p=..."},
  {"purpose": "clients", "name": "_imaps._tcp.example.com", "type": "SRV", "ttl": 3600, "priority": 0, "weight": 1, "port": 993, "value": "mail.example.com"}
]}
```

`purpose` is `mx`, `spf`, `dkim`, `dmarc`, `clients`, `openpgp` when the server has
[keys](#openpgp-keys) of the domain, or `tlsrpt` when postmaster at the domain of the server is an
address here: that gets the reports of others about the encryption of their mail. The domain can have
an SPF or DMARC record already, for others that send its mail: add to that one, because two of them
count as none.

## Accounts

An account is a mailbox with one or more addresses. In a URL it goes by any of them.

| | |
|---|---|
| `GET /v1/accounts` | all of them, or with `?domain=example.com` those with their first address there |
| `POST /v1/accounts` | make one |
| `GET /v1/accounts/ada@example.com` | one |
| `PATCH /v1/accounts/ada@example.com` | change what is in the request, and nothing else |
| `DELETE /v1/accounts/ada@example.com` | remove it with all its mail. Only by its first address |
| `POST /v1/accounts/ada@example.com/aliases` | `{"address": "info@example.com"}`: add an address |
| `DELETE /v1/accounts/ada@example.com/aliases/info@example.com` | take it away |

A new account needs only an address:

```json
{"address": "ada@example.com", "name": "Ada Lovelace", "password": "correct horse", "quotaBytes": 10737418240, "aliases": ["info@example.com"]}
```

This is what comes back, and `PATCH` takes `name`, `password`, `passwordHash`, `quotaBytes`, `suspended`,
`receiving`, `sending`, `reading`, `sendsAs` and `recipientsPerHour`:

```json
{"id": 7, "address": "ada@example.com", "aliases": ["info@example.com"], "name": "Ada Lovelace", "usedBytes": 52428800,
 "quotaBytes": 10737418240, "hasPassword": true, "suspended": false, "receiving": true, "sending": true, "reading": true,
 "createdAt": "2026-12-16T12:00:00Z", "fromDirectory": false, "goneSince": null, "sendsAs": [], "recipientsPerHour": null}
```

- `fromDirectory` tells that the account comes from the database of a control panel
  ([directory.md](directory.md)): what the panel has of it cannot be changed here. `goneSince` is
  when the panel no longer had it: nobody can log in and no mail comes in, and 30 days later it is
  removed.
- `password` has at least 8 characters. The server keeps only a hash of it (Argon2id). With `null`
  nobody can log in.
- `passwordHash`, instead of `password`, is the hash that another mail server has, so an account
  moves with its password: as Dovecot writes it, such as `{BLF-CRYPT}$2y$05$...`, with
  `{SHA512-CRYPT}`, `{SHA256-CRYPT}`, `{MD5-CRYPT}`, `{CRYPT}` or `{ARGON2ID}`, or a hash of
  `crypt(3)` without the part in braces (`$6$...`, `$5$...`, `$1$...`, `$2y$...`). The first time
  somebody logs in with it, the server makes an Argon2id hash of the password. The old hash of 13
  characters, of DES, needs `{CRYPT}` or `{DES-CRYPT}` in front of it. It only looks at the first
  eight characters of a password; after the first login all of them count.
- `quotaBytes` is `null` for no limit. A full account gets no new mail. `usedBytes` is how much it
  has. When it is 80% full, and again at 95%, the server puts a message in its Inbox that says so;
  once it is emptier, it can be told again.
- `receiving`, `sending` and `reading` switch off one thing an account does, for now, while the rest
  goes on; they are true until a `PATCH` makes them false. Without `receiving`, mail for it is
  refused (`550 5.2.1`, in the statistics `in.recipient_refused.closed`), but what it forwards still
  goes on. Without `sending`, it cannot send from a mail program or by JMAP; answers when it is away,
  and what Sieve redirects, still go out. Without `reading`, nobody gets at its mail by IMAP, JMAP or
  ManageSieve. Who is connected is out within a few minutes.
- `suspended` keeps people out without losing their password: nobody can log in or send, and mail
  still comes in. What is in [the queue](#the-queue) still goes out. Who is connected is out within a few minutes. The same goes for a new password.
- `sendsAs` are domains whose every address the account can send as, besides its own: for a login
  of a program that sends for others, such as the websites of a hosting company. `["*"]` is every
  domain, `[]` only its own (the default). Mail goes out with the DKIM signature of the domain in
  From when that is a domain of this server, and without one otherwise. What it sends as others to
  a mailbox on this server, the spam filter of that mailbox looks at, as at mail from outside.
  A `PATCH` gives the whole list.
- `recipientsPerHour` is how many recipients the account can send to in an hour, `0` for no limit,
  instead of `MISIV_RECIPIENTS_PER_HOUR` for everybody (`null`, the default). A message that would
  go over it is refused (`450 4.7.1`), and can go again later.
- `id` is the number the log has for the account.
- An alias that is taken away gets no mail any more, unless it forwards: then it only forwards from
  then on. Remove its forwards as well to be rid of it.

What is removed cannot be brought back. The account is gone at once, so the address is free again,
and the server removes the mail itself in the next minutes. Mail that was sent before still goes out, unless it is taken out of [the queue](#the-queue) first.

## Away and filters

An account can answer by itself while somebody is away, and sort its mail with Sieve scripts. People
do that themselves from a mail program (JMAP, ManageSieve); a control panel does it here, with any
address of the account.

| | |
|---|---|
| `GET /v1/accounts/ada@example.com/vacation` | the answer while away |
| `PUT /v1/accounts/ada@example.com/vacation` | set it, in the place of what it was |
| `DELETE /v1/accounts/ada@example.com/vacation` | switch it off and forget it |

```json
{"enabled": true, "fromDate": "2026-12-24T00:00:00Z", "toDate": "2027-01-02T00:00:00Z", "subject": "Away", "textBody": "Back in January.", "htmlBody": null}
```

It is the VacationResponse of JMAP (RFC 8621, 8): mail from `fromDate` on and before `toDate` gets
it, and `null` is no limit. Without a subject it says `Auto: ` and the subject of the message, and
without a text the server writes one. The same person gets it once a week at most, and lists and
programs never.

| | |
|---|---|
| `GET /v1/accounts/ada@example.com/sieve` | the scripts, `{"scripts": [{"name": "rules", "active": true}]}` |
| `GET /v1/accounts/ada@example.com/sieve/rules` | one, with its `content` |
| `PUT /v1/accounts/ada@example.com/sieve/rules` | `{"content": "require \"fileinto\"; ...", "active": true}`: add it (201) or change it (200) |
| `DELETE /v1/accounts/ada@example.com/sieve/rules` | remove it |

One script is active at most: making one active makes the other not, and `"active": false` leaves
none. Without `active` that stays as it was. A script that the server cannot run is refused, with
what is wrong in it; the [README](https://github.com/gsid-nl/misiv-server#readme) says which extensions there are.

## Forwards

An address can send its mail on to others, here or elsewhere. It can be one of an account, or one
that only forwards.

| | |
|---|---|
| `GET /v1/forwards` | all of them, or with `?domain=example.com` those of one domain |
| `GET /v1/forwards/sales@example.com` | one |
| `PUT /v1/forwards/sales@example.com` | forward to exactly these addresses, at most 100 |
| `DELETE /v1/forwards/sales@example.com` | stop. An address that only forwards is gone then |

```json
{"to": ["ada@example.com", "grace@example.org"], "keep": true}
```

`keep` is for an address of an account: whether that gets the mail too. Without it, it does.

## Spam policies

A domain, and an account, can have a policy for spam: what happens to it, how sure the filter has to
be, and senders that always come in or never do.

| | |
|---|---|
| `GET /v1/domains/example.com/spam` | the policy of a domain, for all its accounts |
| `PUT /v1/domains/example.com/spam` | give it one, in the place of the one it had |
| `DELETE /v1/domains/example.com/spam` | take it away |
| `GET /v1/accounts/ada@example.com/spam` | the policy of an account, by any of its addresses |
| `PUT /v1/accounts/ada@example.com/spam` | give it one |
| `DELETE /v1/accounts/ada@example.com/spam` | take it away |

```json
{"action": "junk", "level": "normal", "allow": ["grace@example.org", "example.net"], "block": ["spam.example"]}
```

- `action` is `junk` (the default): spam goes to Junk; or `refuse`: the sender hears that it is
  refused. A message is refused for all its recipients or for none, so it is only when every account
  that gets it wants that, and it goes on to no other server.
- `level` is how sure the filter of the account has to be: `lenient` (99%), `normal` (the default:
  95% for a filter that the account taught, 99% for the one of everybody) or `strict` (90% and 95%).
- `allow` are senders whose mail never goes to Junk, also not when a blocklist or another filter
  names it. That counts only when SPF or DKIM shows that the address in From sent it, as anybody can
  write any address there. Mail that has to be refused, for DMARC or by a blocklist of servers, still
  is.
- `block` are senders whose mail is refused, by the address of the envelope, as soon as the account
  is named as a recipient. In the statistics that is `in.recipient_refused.blocked`.

A sender is an address, or a domain with the domains under it. Each list has at most 10,000. The
policy of an account goes first; the senders of its domain count too, after its own, and an address
goes before a domain: an account can allow what its domain blocks.

## The queue

A message that goes out stays in the queue until everybody has it or it is sure that they do not get
it. A server that says no for now gets it again after 2, 5, 10, 20 and 40 minutes, an hour, and then
every two hours. After five days the sender hears that it did not arrive.

| | |
|---|---|
| `GET /v1/queue` | the messages that somebody did not get yet, the oldest first |
| `GET /v1/queue/totals` | how many there are, and which accounts and domains have most |
| `GET /v1/queue/123` | one |
| `POST /v1/queue/123/retry` | try it again now |
| `DELETE /v1/queue/123` | take it out, so nobody gets it any more |
| `POST /v1/queue/retry?domain=example.org` | try many again now: the answer is `{"retried": 12}` |
| `DELETE /v1/queue?account=ada@example.com` | take many out: the answer is `{"removed": 12}` |

`?account=` is about what an account sent, by any of its addresses, and `?domain=` about the
recipients. They can be used together, also for the list, and a change of many messages needs one of
them. With `?domain=` the recipients of a message in other domains are left alone. The list has at
most 100 messages at a time.

```json
{"messages": [
  {"id": 123, "account": "ada@example.com", "sender": "ada@example.com", "forwardedFor": null, "sizeBytes": 2048, "createdAt": "2026-12-16T12:00:00Z",
   "deliveries": [
     {"domain": "example.org", "attempts": 3, "nextAttemptAt": "2026-12-16T12:27:00Z",
      "recipients": [{"address": "bob@example.org", "reply": "451 4.7.1 Try again later", "server": "mx.example.org"}]}]}
 ], "next": null}
```

- `id` is the number that the log has for the message.
- `account` is `null` for what the server sends by itself: reports, and mail that an address forwards.
  `forwardedFor` is that address.
- `reply` and `server` are the last answer and who gave it, or `null` when there was none.
- Only those who still wait for the message are in `recipients`.

The totals have the 100 accounts and the 100 domains with most messages. Somebody who sends much more
than usual is often an account that others got into:

```json
{"messages": 5210, "accounts": [{"account": "ada@example.com", "messages": 5190, "oldestAt": "2026-12-16T12:00:00Z"}],
 "domains": [{"domain": "example.org", "messages": 2300, "oldestAt": "2026-12-16T12:00:00Z"}]}
```

To stop such an account, first suspend it, with `PATCH /v1/accounts/ada@example.com` and
`{"suspended": true}`, and then take its messages out of the queue. When the account is removed
instead, what is in the queue still goes out, and cannot be found by account any more.

The sender gets no message about what is taken out. What is on its way at that very moment can still
arrive.

### Failed

Every message, coming in or going out, is first a file in the queue folder (`queue` in
`MISIV_DATA_DIR`), until the role `queue` has it in the database. One that it cannot take in goes to
the folder `failed` in there: after three tries when the error does not go away by itself (the
envelope cannot be read, a blob or account is gone), and after five days with any other error. A
message for accounts that were removed meanwhile goes to the others; only when nobody is left it
fails. Each counts as `queue.failed` in the statistics, and the log says why.

| | |
|---|---|
| `GET /v1/queue/failed` | the messages in the folder `failed` |
| `GET /v1/queue/failed/in-0189a2b3c4d5e6f7-ABCDEFGHJK` | one |
| `POST /v1/queue/failed/in-0189a2b3c4d5e6f7-ABCDEFGHJK/retry` | put it back, so it is tried again |
| `DELETE /v1/queue/failed/in-0189a2b3c4d5e6f7-ABCDEFGHJK` | remove it |

```json
{"messages": [
  {"name": "out-123", "kind": "out", "sizeBytes": 2048, "createdAt": "2026-12-16T12:00:00Z", "failedAt": "2026-12-16T12:01:10Z",
   "reason": "blob 1b7c...: not found", "sender": "ada@example.com", "recipients": ["bob@example.org"]}
 ]}
```

`kind` is `in` for a message that came in and `out` for one to send; `sender` and `recipients` are
those of one to send, and `null` and `[]` for one that came in.

## Statistics

The server counts what it does: the mail that comes in, is sent, delivered, refused or bounced, what
the spam filter says, and who logs in. Every process writes what it counted to the database once a
minute, so the numbers of all servers add up. They are kept per minute for 14 days, for all domains
together, and per day for 400 days, for all domains together and for each domain. Days are in UTC.
Only numbers are kept: no address, person or text.

| | |
|---|---|
| `GET /v1/stats` | each day of the last 30 days, and the totals of them |
| `GET /v1/stats?from=2026-12-01&to=2026-12-31` | of those days, both included, at most 400 |
| `GET /v1/stats?domain=example.com` | of one domain |
| `GET /v1/stats/minutes` | each minute of the last hour, for all domains together |
| `GET /v1/stats/minutes?from=2026-12-31T11:00:00Z&to=2026-12-31T12:00:00Z` | of that time, at most 24 hours |
| `GET /v1/stats/domains?from=2026-12-01&to=2026-12-31` | the totals of each domain over those days, or the last 30 |

```json
{"from": "2026-12-01", "to": "2026-12-31", "domain": null,
 "totals": {"in.messages": 5310, "in.spam": 812, "delivery.remote": 1204},
 "days": [{"day": "2026-12-30", "counts": {"in.messages": 170, "in.spam": 31, "delivery.remote": 42}}]}
```

A day or a minute in which nothing was counted is not in the list, and a number that is 0 is not in
`counts`. The same numbers come from the command `misiv-server stats [DOMAIN]`, for today, the last
7 days and the last 30.

What comes in counts for the domains of its recipients, and what is sent for the domain in From. A
delivery into a mailbox here counts for the domain of the recipient, and one to another server for the
domain of the sender, or of the address that forwards it.

| Name | What is counted |
|---|---|
| `in.connections` | connections of other servers on port 25 |
| `in.messages`, `in.recipients`, `in.bytes` | messages that came in, their recipients and their size |
| `in.encrypted` | messages that came over TLS |
| `in.refused`, `in.refused.REASON` | messages that were refused: `dmarc`, `spam`, `attachment` (one that can harm a computer), `virus`, `loop`, `malformed`, `size`, `full` or `other` |
| `in.deferred`, `in.deferred.REASON` | messages that the sender has to try again later: `dmarc`, `spam`, `error` or `other` |
| `in.broke_off` | messages of which the connection broke off before the end |
| `in.recipient_refused`, `in.recipient_refused.REASON` | recipients that were refused: `unknown`, `relay` (not a domain here), `full`, `closed` (not `receiving`), `loop`, `blocklist`, `blocked` (by [a spam policy](#spam-policies)), `temporary` or `other` |
| `in.spam`, `in.spam.REASON` | messages that went to Junk for everybody, and why: `dmarc`, `blocklist`, `filter` or `attachment` (a zip with a password) |
| `in.ham` | messages that did not |
| `in.own_spam` | recipients whose own filter put a message in Junk |
| `in.scanned`, `in.filter_failed` | messages that the other spam filter looked at, and that came in without it because it did not answer |
| `in.virus_scanned`, `in.virus_failed` | messages that ClamAV looked at, and that came in without it because it did not answer or they were over 25 MB |
| `in.forwarded` | copies that went on to another server |
| `in.spf.RESULT`, `in.dkim.RESULT`, `in.dmarc.RESULT`, `in.arc.RESULT` | what the checks said: `pass`, `fail`, `none` and so on. For DKIM it is `pass` when one signature passes |
| `out.messages`, `out.recipients`, `out.bytes` | messages that accounts sent, in any way, their recipients and their size |
| `out.refused`, `out.refused.REASON` | messages and recipients that the server did not take on port 465 or 587: `sender`, `recipient`, `too_many`, `malformed`, `size` or `other` |
| `out.vacation` | answers sent for somebody who is away |
| `delivery.local`, `delivery.remote`, `delivery.forwarded` | recipients that got a message: in a mailbox here, on another server, or through an address here that only forwards |
| `delivery.encrypted`, `delivery.plain` | how it went to the other server |
| `delivery.deferred` | attempts for a recipient that have to be done again |
| `delivery.bounced`, `delivery.expired` | recipients that will not get it, and of those the ones for whom the server gave up after five days |
| `delivery.reports` | reports that told a sender about it |
| `logins.imap`, `logins.submission`, `logins.jmap` | logins with a right password. For JMAP it is when a client starts |
| `logins.failed`, `logins.blocked` | logins with a wrong password, and of a network that tried too often. The same wrong password again counts once |
| `imap.connections` | connections of mail programs over IMAP |
| `managesieve.connections` | connections of mail programs that change Sieve filters |
| `queue.failed` | messages that the server could not take in, see [Failed](#failed) |
| `learned.spam`, `learned.ham` | messages that people put in Junk or took out of it, from which their filter learns |

## Mail programs

The server keeps which mail programs each account logs in with, per day: the program and its
version, the system it runs on, the protocol, the encryption and whether it came over IPv4 or IPv6.
No IP address is kept. They stay for 400 days, as the statistics do, and go with the account.

A program says what it is with `ID` in IMAP, with `User-Agent` in JMAP (when it starts and asks for
the session), and with `User-Agent` or `X-Mailer` in the first message it sends on port 465 or
587. A login that sends nothing, one over IMAP without `ID` (such as Outlook), and every one over
ManageSieve have an empty `program`. Names that programs give themselves are made readable:
`com.apple.email.maild` is Apple Mail, `Outlook-iOS/2.0` is Outlook for iOS, and a browser is named
by what it is, not by `Mozilla/5.0`.

| | |
|---|---|
| `GET /v1/clients` | the last 30 days, for all domains |
| `GET /v1/clients?from=2026-12-01&to=2026-12-31&domain=example.com` | of those days, of the accounts of one domain |
| `GET /v1/accounts/ada@example.com/clients` | the programs of one account in the last 30 days, or `from` and `to` |

```json
{"from": "2026-12-01", "to": "2026-12-31", "domain": null, "accounts": 212, "logins": 48210,
 "programs": [{"program": "Apple Mail", "accounts": 96, "logins": 30110}, {"program": "", "accounts": 71, "logins": 9020}],
 "versions": [{"program": "Apple Mail", "version": "3901.200.71.2.2", "accounts": 60, "logins": 20400}],
 "systems": [{"os": "iOS", "accounts": 90, "logins": 28800}],
 "systemVersions": [{"os": "iOS", "osVersion": "27.2.1", "accounts": 52, "logins": 15000}],
 "protocols": [{"protocol": "imap", "accounts": 200, "logins": 45000}],
 "security": [{"protocol": "imap", "security": "tls", "accounts": 198, "logins": 44800}],
 "tlsVersions": [{"tlsVersion": "1.3", "accounts": 180, "logins": 40100}],
 "ipVersions": [{"ipVersion": "4", "accounts": 170, "logins": 39000}]}
```

`accounts` is how many accounts logged in with it in that time, and `logins` how often. An account
that used two programs counts for both, so the accounts of a list add up to more than the total.
The most accounts come first. `protocol` is `imap`, `jmap`, `submission` or `managesieve`;
`security` is `tls` (encrypted from the start), `starttls` or `none`. JMAP behind a reverse proxy
on the same machine is `tls` when the proxy says `X-Forwarded-Proto: https`, without a
`tlsVersion`, which the proxy does not pass on. An empty value is not known.

```json
{"address": "ada@example.com", "from": "2026-12-01", "to": "2026-12-31", "clients": [
  {"protocol": "imap", "program": "Thunderbird", "version": "128.5.0", "os": "Linux", "osVersion": "",
   "security": "tls", "tlsVersion": "1.3", "ipVersion": 6, "firstDay": "2026-12-02", "lastDay": "2026-12-31", "logins": 310}
 ]}
```

The one used last comes first.

## Blocked mail

The server keeps the mail that it refused, or put in Junk for everybody, as spam: per day, for which
domain here, why, from which server (its IP address) and from which sender domain (of the envelope
sender, empty for a bounce). That is to find mail that should have come in, and blocklists that are
too strict. It stays for 90 days. A message counts once for each reason and each domain here of its
recipients; a recipient that is not of a domain here makes the domain empty.

| Reason | |
|---|---|
| `refused blocklist LIST` | the server is on a list of `MISIV_BLOCKLISTS` |
| `refused policy` | a [spam policy](#spam-policies) of the recipient blocks the sender |
| `refused dmarc` | the domain in From asks to refuse it |
| `refused spam`, `deferred spam` | the spam filter refused it, or asked to try again later |
| `refused virus`, `refused attachment` | ClamAV found a virus, or an attachment can harm a computer |
| `junk dmarc` | the domain in From asks to quarantine it |
| `junk blocklist LIST` | the server is on a list of `MISIV_JUNK_BLOCKLISTS`, or a domain in the message on one of `MISIV_DOMAIN_BLOCKLISTS` |
| `junk filter`, `junk attachment` | the spam filter, or a zip with a password |

| | |
|---|---|
| `GET /v1/blocked` | the last 30 days |
| `GET /v1/blocked?from=2026-12-01&to=2026-12-31` | of those days, at most 400 (but 90 are kept) |
| `GET /v1/blocked?domain=example.com` | only for a domain here |
| `GET /v1/blocked?sender=bank.example` | only from a sender domain |
| `GET /v1/blocked?ip=192.0.2.1` | only from a server |

```json
{"from": "2026-12-01", "to": "2026-12-31", "domain": null, "ip": null, "sender": null, "total": 5210,
 "reasons": [{"value": "refused blocklist zen.spamhaus.org", "count": 3900, "reasons": ["refused blocklist zen.spamhaus.org"]}],
 "servers": [{"value": "192.0.2.1", "count": 310, "reasons": ["refused blocklist zen.spamhaus.org"]}],
 "senders": [{"value": "spam.example", "count": 280, "reasons": ["junk filter", "refused blocklist zen.spamhaus.org"]}],
 "domains": [{"value": "example.com", "count": 4100, "reasons": ["junk filter", "refused blocklist zen.spamhaus.org"]}],
 "days": [{"day": "2026-12-30", "counts": {"refused blocklist zen.spamhaus.org": 120, "junk filter": 31}}]}
```

The most come first; `servers`, `senders` and `domains` have at most 100. `reasons` of a server,
sender or domain are why its mail was blocked.

## Spam history

Next to those numbers, smtp-in keeps what it judged of each message that came in: from which
server, the sender, From and the subject, what SPF, DKIM, DMARC and ARC said, and what became of
it for each recipient, with why. A server that is refused for a blocklist before a message comes is
in it too, without a subject. As it holds addresses and subjects, it stays only for
`MISIV_SPAM_HISTORY_DAYS`, 7 by default; `0` keeps none.

| | |
|---|---|
| `GET /v1/spam/history` | the newest 100 messages |
| `GET /v1/spam/history?limit=500` | more, at most 500 |
| `GET /v1/spam/history?before=ID` | the page after the one whose `next` was ID |
| `GET /v1/spam/history?domain=example.com` | only for a domain here |
| `GET /v1/spam/history?sender=bank.example` | only from a domain of the envelope sender |
| `GET /v1/spam/history?ip=192.0.2.1` | only from a server |
| `GET /v1/spam/history?outcome=junk` | only those with an outcome: `inbox`, `junk`, `refused` or `deferred` |
| `GET /v1/spam/history?q=invoice` | only with the text in the subject, the sender, From or the Message-ID |
| `GET /v1/spam/history/ID` | one message |

```json
{"domain": null, "ip": null, "sender": null, "outcome": null, "q": null, "next": 1840,
 "counts": {"inbox": 830, "junk": 41, "refused": 2210, "deferred": 3},
 "entries": [{"id": 1841, "at": "2026-12-23T10:29:34.806Z", "logId": "lngiur6vate4q3pj",
   "ip": "192.0.2.1", "helo": "mail.bank.example", "host": "mail.bank.example", "tls": "TLS 1.3",
   "mailFrom": "info@bank.example", "author": "info@bank.example", "authorName": "Bank",
   "subject": "Your account", "messageId": "1@bank.example", "size": 33991,
   "spf": "pass", "dkim": ["bank.example=pass"], "dmarc": "pass", "arc": null,
   "outcome": "junk", "reasons": ["own filter"], "filter": null, "young": "bank.example (3 days)",
   "forwarded": [], "milliseconds": 41,
   "to": [{"address": "ada@example.com", "outcome": "junk", "score": 0.97}]}]}
```

`outcome` is `junk` when the message went to Junk for one recipient or more; `to` says it for each:
`inbox`, `junk`, `forwarded` (an address that only forwards), `refused` or `deferred`. `score` is
how sure the own filter of the recipient was that it is spam (Junk from 0.95, from 0.80 for a
young domain), or null without one. `reasons` are those of package blocked (`blocklist LIST`,
`DMARC`, `filter`, `new domain ...`) and further `own filter`, `trusted network`, `virus`,
`attachment` and the answer of a refusal. `logId` is the id of the message in the log, and
`milliseconds` how long the server took from the end of the message to the answer. `counts` are of
the same messages whatever their outcome, so a page with `outcome` still has the others.

The throughput counts the same messages per outcome over time, with the same `domain`, `ip`,
`sender` and `q`:

| | |
|---|---|
| `GET /v1/spam/throughput` | every 10 minutes of the last 24 hours |
| `GET /v1/spam/throughput?from=2026-12-23T09:00:00Z&to=2026-12-23T10:00:00Z&step=60` | every minute of that hour; `step` is in seconds, whole minutes up to a day, and there are at most 1500 |

```json
{"from": "2026-12-23T09:00:00Z", "to": "2026-12-23T10:01:00Z", "step": 60,
 "domain": null, "ip": null, "sender": null, "q": null,
 "outcomes": {"inbox": [3, 0, 5], "junk": [0, 1, 0], "refused": [12, 9, 14], "deferred": [0, 0, 0]}}
```

`from` and `to` become whole steps, and the last step is the one with `to` in it. Each list has a
number for every step from `from`.

The status says how many of those messages had each outcome in a time, and which servers, sender
domains and domains here had the most, again with `domain`, `ip`, `sender` and `q`:

| | |
|---|---|
| `GET /v1/spam/status` | the last 24 hours |
| `GET /v1/spam/status?from=2026-12-23T09:00:00Z&to=2026-12-23T10:00:00Z` | of that time |

```json
{"from": "2026-12-22T10:00:00Z", "to": "2026-12-23T10:00:00Z", "domain": null, "ip": null, "sender": null, "q": null,
 "counts": {"inbox": 830, "junk": 41, "refused": 2210, "deferred": 3},
 "servers": [{"value": "192.0.2.1", "host": "mail.bank.example", "total": 310, "counts": {"refused": 310}}],
 "senders": [{"value": "spam.example", "total": 280, "counts": {"refused": 270, "junk": 10}}],
 "domains": [{"value": "example.com", "total": 1900, "counts": {"inbox": 610, "junk": 30, "forwarded": 12, "refused": 1248}}]}
```

Each list has the 25 with the most. A server and a sender count messages, by their outcome; a
domain counts its recipients, each with its own outcome. The sender of a bounce is `""`.

## Scan a message, and teach the filter of everybody

The body is a message as it came in, with its headers, up to 25 MB. Lines may end in LF or CRLF.

| | |
|---|---|
| `POST /v1/spam/scan` | judge it as smtp-in would, without SPF |
| `POST /v1/spam/scan?ip=192.0.2.1&helo=mail.example.org&from=ada@example.org&to=grace@example.com` | from that server, which said that helo, with that envelope sender, to that recipient here |
| `POST /v1/spam/learn?spam=true` | the filter of everybody learns that it is spam; `false`: that it is not |

Nothing is delivered and nothing is noted in the history: a scan only says what would happen. With
`to` the policy and the filter of that recipient count too, and `own` is the score of the filter of
its account; `to` has to be a recipient here. Without `ip` there is no SPF and no blocklist of
servers; with it `host` is the name of the server in DNS, `unknown` when it has none that leads back
to it.

```json
{"outcome": "junk", "reasons": ["blocklist bl.spamcop.net", "own filter"], "answer": null, "author": "ada@example.org",
 "spf": {"result": "pass", "domain": "example.org", "helo": false, "reason": null},
 "dkim": [{"domain": "example.org", "result": "pass", "reason": null}],
 "dmarc": {"result": "pass", "domain": "example.org", "forwarded": false},
 "arc": {"result": "none", "reason": null},
 "host": "mail.example.org", "servers": [{"list": "bl.spamcop.net", "reason": null, "refuse": false}],
 "young": "example.org (20 days)", "filter": null,
 "shared": {"judged": true, "score": 0.997, "limit": 0.95, "spam": 4120, "ham": 9300}, "own": 0.997}
```

`outcome` is `inbox`, `junk`, `refused` or `deferred`, `reasons` say why as in the history, and
`answer` is what smtp-in would answer when it refuses or defers. Viruses and attachments are not
looked at. `young` is the youngest domain of the sender and the author with its age, when it was
registered a short while ago; `filter` is what the other filter (`MISIV_SPAM_FILTER`) said.
`shared` has the score of the filter of everybody, the limit it is spam from (lower for a young
domain), and how many messages it learned from: it judges only when it has enough. `own` is the
score that the account of `to` goes by: what its own filter learned, with what the filter of
everybody learned when the account uses that. It is null without `to`, or when neither learned
enough.

Learning answers `{"spam": true, "learned": true}`; `learned` is false when it had learned that of
this message already. Learning the other way changes what it learned.

## Spam settings

`GET /v1/spam/settings` gives the settings for spam as the server goes by them now, also after
they were read again (`systemctl reload`), and what the filters learned. They are changed in the
settings of the server ([configuration](configuration.md)), not here.

```json
{"blocklists": ["zen.spamhaus.org"], "junkBlocklists": ["bl.spamcop.net"], "domainBlocklists": ["dbl.spamhaus.org"],
 "filter": "http://127.0.0.1:11334/", "clamd": "/run/clamav/clamd.ctl", "attachments": "refuse",
 "newDomainDays": 7, "youngDomainDays": 30, "historyDays": 7, "recipientsPerHour": 200, "maxMessageBytes": 52428800,
 "trustedArcSealers": ["google.com"], "trustedNetworks": [],
 "scores": {"spam": 0.95, "sure": 0.99, "young": 0.15},
 "own": {"needs": {"spam": 10, "ham": 20}, "accounts": 213, "taught": 70, "judging": 63},
 "shared": {"needs": {"spam": 100, "ham": 200}, "learned": {"spam": 2656, "ham": 3012}, "judges": true, "sharing": 124, "most": 5000}}
```

`filter` (`MISIV_FILTER_URL`) is given without its password. `scores` are the scores from which a
message is spam: `spam` for a filter that its account taught enough, `sure` for one that did not,
and `young` is how much less that is for a young domain. `own` says what the own filter of an
account needs to judge, and of how many accounts it taught something and it judges. `shared` is the
filter of everybody: what it needs, what it learned, whether it judges, how many accounts taught it,
and how many of a kind it remembers before they count for half.

## DKIM keys

A domain gets an RSA and an Ed25519 key when it is added, and its mail is signed with both.

| | |
|---|---|
| `GET /v1/domains/example.com/dkim` | all keys, each with its DNS record |
| `POST /v1/domains/example.com/dkim` | add one |
| `PATCH /v1/domains/example.com/dkim/SELECTOR` | `{"signs": true}` or `false` |
| `DELETE /v1/domains/example.com/dkim/SELECTOR` | remove it |

To replace a key:

1. Add a new one: `{"algorithm": "rsa"}`, or `ed25519`. Its selector has the month in it, so a second
   one in the same month needs a `selector` in the request. It does not sign yet.
2. Put its `record` in DNS, and wait until every DNS server has it: a day is enough.
3. Have it sign, with `{"signs": true}`, and the old one not, with `{"signs": false}`. The servers do
   that within a minute.
4. Remove the old one a week later, here and in DNS, when all mail with its signature has arrived.

A server with a platform key (`MISIV_DKIM_KEY`) gives a new domain no keys: it signs with that
one, and its DNS records have it, until the domain has a key of its own that signs.

To move a domain here without changing DNS, bring its key along, as PEM:

```json
{"selector": "default", "privateKey": "-----BEGIN PRIVATE KEY-----\n...", "signs": true}
```

Private keys never come out again.

## OpenPGP keys

Who wants to send somebody encrypted mail needs their public key. The server gives it to programs that
ask, such as GnuPG, Thunderbird and Misiv, in the way that they all know (Web Key Directory).

| | |
|---|---|
| `GET /v1/openpgp/ada@example.com` | the key of an address |
| `PUT /v1/openpgp/ada@example.com` | `{"publicKey": "-----BEGIN PGP PUBLIC KEY BLOCK-----\n..."}`: publish it, in the place of the one before |
| `DELETE /v1/openpgp/ada@example.com` | stop publishing it |

```json
{"address": "ada@example.com", "fingerprint": "3a8da971574b5d84f6755c33d82d4fffa06669c4", "publicKey": "-----BEGIN PGP PUBLIC KEY BLOCK-----\n...", "changedAt": "2026-12-16T12:00:00Z"}
```

The key needs a user ID with the address, which has to be one of an account. Other addresses and
photos in the key do not go out. A private key is refused. When an address is removed or goes to
another account, its key is gone.

With the first key of a domain, `GET /v1/domains/example.com/dns` has one more record:
`openpgpkey.example.com`. Without keys here it has not, because programs that find that name look
nowhere else. With the last key, take the record away.

People can do the same for their own addresses, from a mail program: see
[OpenPGP keys](openpgp.md).
