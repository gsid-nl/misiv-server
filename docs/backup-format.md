# The backup format

Version 1. Status: being built (December 2026); it can change until the step that builds it is
done, see [the mail store](mailstore.md).

`misiv-server account:backup ADDRESS DIR` writes a backup of an account in this format, and
`domain:backup DOMAIN DIR` one of every account of a domain. `account:restore DIR [ADDRESS]` puts
an account back from it, on the same server or on another one. The format is meant to be simple
enough for other mail servers and tools to read and write: JSON for what the account is, and the
bytes of the messages in packs of records, each record with the SHA-256 of its bytes.

## A backup of an account

A directory with:

| file | what |
|---|---|
| `account.json` | the account: its addresses, password hash, quota, mailboxes, Sieve scripts, identities, vacation response, forwards and OpenPGP keys |
| `messages.jsonl` | the messages: one JSON object per line |
| `packs/000001.pack` | the bytes of the messages, each blob once |
| `packs/000002.pack` | what a later backup into the same directory added |

A backup into a directory that has one already writes `account.json` and `messages.jsonl` again,
and adds a pack with the blobs that the packs there do not have yet. A blob that the account no
longer has stays in the older packs; a backup into an empty directory has only what is in use.

`account.json` and `messages.jsonl` are written to a temporary name and then renamed, after the
new pack is on the disk: the directory always has a whole backup, the last one or the one before.
The files are only readable by their owner: they have the password hash.

A backup of a domain is a directory with `domain.json` and a directory per account, named after
its primary address (`ada@example.com/`), with a backup of that account.

## account.json

```json
{
  "format": "misiv-backup",
  "version": 1,
  "writtenAt": "2026-12-18T10:00:00Z",
  "writtenBy": "misiv-server 1.0.0",
  "name": "Ada Lovelace",
  "addresses": [
    {"address": "ada@example.com", "primary": true},
    {"address": "info@example.com"}
  ],
  "passwordHash": "$argon2id$v=19$m=65536,t=3,p=4$...",
  "quotaBytes": 10737418240,
  "suspended": false,
  "noReceiving": false,
  "noSending": false,
  "noReading": false,
  "sendsAs": ["example.org"],
  "recipientsPerHour": 5000,
  "mailboxes": [
    {"id": 1, "name": "INBOX", "role": "inbox", "uidValidity": 1734500000, "uidNext": 1520, "subscribed": true},
    {"id": 2, "name": "Projects", "uidValidity": 1734500001, "uidNext": 12, "subscribed": true},
    {"id": 3, "parent": 2, "name": "2026", "uidValidity": 1734500002, "uidNext": 40}
  ],
  "sieveScripts": [
    {"name": "main", "active": true, "content": "require \"fileinto\";\n..."}
  ],
  "identities": [
    {"name": "Ada", "email": "ada@example.com", "textSignature": "Ada", "htmlSignature": ""}
  ],
  "vacation": {"enabled": true, "fromDate": "2026-12-24T00:00:00Z", "subject": "Away", "textBody": "Back on Monday."},
  "forwards": [
    {"address": "ada@example.com", "to": "ada@elsewhere.example", "keepCopy": true}
  ],
  "openpgpKeys": [
    {"address": "ada@example.com", "key": "<the key, base64>"}
  ]
}
```

- `format` and `version` say what this is. A reader refuses a version it does not know.
- `passwordHash` is in PHC format (`$argon2id$...`, `$6$...` for SHA-512 crypt, and the other
  schemes that `import:accounts` takes), or null for an account without a password.
- `quotaBytes` is null for no limit.
- `noReceiving`, `noSending` and `noReading` are what the account cannot do now, as `receiving`,
  `sending` and `reading` of [the administration API](admin-api.md#accounts) say the other way round.
- `sendsAs` and `recipientsPerHour` are as in [the administration API](admin-api.md#accounts), and
  left out when the account has what the server says.
- `mailboxes` have an `id` that is only used in this backup, a `parent` (the `id` of the mailbox
  they are in, or left out at the top), a `name` (one level, in UTF-8), a `role` (`inbox`,
  `drafts`, `sent`, `junk`, `trash`, `archive` or left out), and the `uidValidity` and `uidNext`
  of IMAP. A restore keeps them, so that a client that knew the mailbox does not have to load it
  again.
- `vacation` is the VacationResponse of JMAP: `enabled`, `fromDate`, `toDate`, `subject`,
  `textBody`, `htmlBody`.
- `forwards` send the mail for an address on, `keepCopy` keeps it in the account as well.
- Fields that are empty or false can be left out.

A restore makes the account with the address it is given, or the primary address of the backup.
That account must not exist yet, and its domain must be on the server. The other addresses come
along when their domains are there and no account has them; what it leaves out, it says.

## messages.jsonl

One message per line, in the order they came in:

```json
{"blob": "9f86d08...", "size": 4213, "receivedAt": "2026-12-01T08:15:00.123Z", "flags": ["\\Seen"], "keywords": ["$label1"], "mailboxes": [{"id": 1, "uid": 1517}]}
```

- `blob` is the SHA-256 of the bytes of the message, in hex: where they are in the packs.
- `size` is the number of bytes.
- `receivedAt` is the INTERNALDATE of IMAP, the `receivedAt` of JMAP.
- `flags` are the system flags of IMAP: `\Seen`, `\Answered`, `\Flagged`, `\Draft`. A message
  that has `\Deleted` in IMAP and is not expunged yet is not in a backup: Misiv server takes it out
  of the mailbox at once.
- `keywords` are the other keywords, in lower case.
- `mailboxes` are the mailboxes it is in, with its UID there. A restore makes a message in each of
  them, as IMAP has it.

What is made from the bytes again (the parsed structure, the threads, the words for search) is
not in the backup: a restore makes it again.

## The packs

A pack is a file of records, each the bytes of one blob. Its layout is that of a segment of Misiv
server, version 1, sealed: a header, the records, the list of the records, and a trailer. All
numbers are little endian; CRC-32C is the CRC with the Castagnoli polynomial.

The header, 64 bytes:

| at | bytes | what |
|---|---|---|
| 0 | 8 | `MISIVSEG` |
| 8 | 2 | the version: 1 |
| 10 | 6 | 0 |
| 16 | 8 | the number of the pack |
| 24 | 8 | 0 (a segment has the number of its account here) |
| 32 | 8 | when it was written, in nanoseconds since 1970 |
| 40 | 20 | 0 |
| 60 | 4 | CRC-32C of the 60 bytes before it |

A record, from byte 64 on and each right after the one before it, is a header of 52 bytes and its
data:

| at | bytes | what |
|---|---|---|
| 0 | 4 | `MSR1` |
| 4 | 1 | the kind: 1 a message, 2 an upload |
| 5 | 1 | the compression: 0 none, 1 zstd, 2 zstd in frames |
| 6 | 1 | flags: 0 (1 is a removed record, which a pack does not have) |
| 7 | 1 | 0 |
| 8 | 4 | the length of the data |
| 12 | 4 | the size of the blob: its bytes before compression |
| 16 | 4 | CRC-32C of the data and then of this header with these 4 bytes 0 |
| 20 | 32 | SHA-256 of the bytes of the blob |

The data:

- **0, none:** the bytes of the blob.
- **1, zstd:** one zstd frame (RFC 8878) with the bytes of the blob, without a dictionary.
- **2, zstd in frames:** for a blob of more than 1 MiB. The bytes are cut in pieces of 1 MiB (the
  last one shorter), each a zstd frame, one after the other, and then a table with 4 bytes for
  every piece: the length of its frame, or with the highest bit set, a piece that is kept as it is,
  of that length without the bit.

After the last record comes the list of the records, 40 bytes for each (the offset of its header in
8 bytes and the SHA-256 of its blob), and then the trailer of 32 bytes:

| at | bytes | what |
|---|---|---|
| 0 | 8 | `MISIVEND` |
| 8 | 8 | the number of records |
| 16 | 8 | where the list starts: the end of the last record |
| 24 | 4 | 0 |
| 28 | 4 | CRC-32C of the list and of the 28 bytes of the trailer before this |

A reader can find every blob from the list at the end, or by reading the records from the start;
the SHA-256 in each record lets it check the bytes. A writer needs no more than zstd and CRC-32C:
it can write every record without compression.

## domain.json

```json
{
  "format": "misiv-backup-domain",
  "version": 1,
  "writtenAt": "2026-12-18T10:00:00Z",
  "domain": "example.com",
  "catchAll": "ada@example.com",
  "forwards": [{"address": "sales@example.com", "to": "bob@elsewhere.example"}],
  "accounts": ["ada@example.com", "bob@example.com"]
}
```

`forwards` are those of addresses that are not of an account. The DKIM keys are not in the backup:
a server that gets the domain makes its own, and `domain:dns` shows the records for them.

## Not in version 1

What the spam filter learned of an account, its push subscriptions, and its history for clients
that come back (the UIDs that left a mailbox, for QRESYNC): a client that comes back after a
restore loads the mailbox again.
