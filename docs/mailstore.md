# The mail store

This page says how Misiv server keeps the bytes of messages, and why. Three ways: a file per
message (the default), segments per account (smaller and faster to back up), and the maildirs of
Dovecot as they are (for a server that replaces Dovecot and Postfix). All of it is built, in the
steps at the end of this page.

## Why

Until now every message is a file of its own, named after the SHA-256 of its bytes, in
`<data>/blobs/ab/abcd...`. All accounts that got the same message share the file. Everything that
changes (mailboxes, UIDs, flags, keywords, threads) and every index (subject, sender, the words
for search, the parsed structure) is in the database.

That works, but it has three problems:

- A backup of one account has to find thousands of files all over the disk: on a disk that turns,
  one seek per message.
- Every message costs a file: an inode, a name in a directory, and a commit of the journal of the
  file system when it is synced.
- Object storage (S3, WarrenFS) is slow for many small objects. It is made to write a large object
  once and to read it often.

So the bytes go into segments: large files per account, only ever written at their end, with the
messages compressed. A prototype measured this on a server with two 7200 rpm disks in RAID 1, with
a real mailbox of 15,220 messages (1,738 MB):

| | a file per message | segments |
|---|---|---|
| import of the mailbox | 40.2 s | 15.0 s |
| on the disk | 1,772 MB | 1,077 MB |
| backup of the account, cache empty | 48.7 s | 8.8 s |
| opening 2,000 messages at random, cache empty (p50) | 10.6 ms | 6.2 ms |
| receiving, 1 session (with the queue log below) | 23 per s | 75 per s |
| receiving, 10 sessions | 64 per s | 203 per s |
| receiving, 100 sessions | 203 per s | 351 per s |

Receiving is only faster when the queue folder writes a log as well, instead of a file per message:
segments with the queue folder as it is receive as fast as files do, no faster.

## What is where

- **The database** keeps what it keeps now: everything that changes, and every index. It also gets
  where the bytes of each message are: segment, offset and length.
- **Segments** keep the bytes of messages, exactly as they came in: DKIM signatures, S/MIME and
  OpenPGP, and what IMAP gives for `BODY[]` need every byte. A message is not cut into parts and
  attachments are not kept apart: putting it together again byte for byte is a risk, and it gains
  little. Uploads of JMAP go into the segments of their account too.
- **Sieve scripts** stay in the database.

The ID of a blob stays the SHA-256 of its bytes, so JMAP blob IDs and every table that names a blob
stay as they are. A blob is kept once, in a segment of the account it was first stored for: a
message to ten accounts on the same server is in the segments of one of them, and a backup of the
others reads it from there. That way removing blobs that nothing uses any more stays as it is, per
blob. A blob that was stored for no account goes to the segments of account 0.

## Segments

A segment belongs to one account and is a file in `<data>/store/<xx>/<account>/<segment>.seg`,
where `xx` is the last byte of the number of the account in hex, so that no directory gets too
large. The database knows all segments (table `segments`) and the place of every blob in them
(table `blob_locations`).

A segment starts with a header (`MISIVSEG`, the version of the format, the ID of the segment and
of its account), then records one after the other. A segment that is sealed ends with a footer: the
list of its records, and a checksum. A sealed segment never changes again, except that records
are marked as removed and get a hole punched in them (see below).

A record has a header of 52 bytes and then its data:

| bytes | what |
|---|---|
| 4 | `MSR1` |
| 1 | kind: message, upload |
| 1 | compression: none, zstd, zstd in frames |
| 1 | flags: removed |
| 1 | 0 |
| 4 | length of the data |
| 4 | length of the bytes before compression |
| 4 | CRC-32C of the data and then the header, with this field 0 |
| 32 | SHA-256 of the bytes before compression: the ID of the blob |

The data is the message compressed with zstd, without a dictionary (one made from mail gained
1.6% and cost 600 MB of memory). When compressing does not make it smaller, such as for a message
that is mostly a JPEG, the bytes are kept as they are. A message of more than 1 MiB is compressed
in frames of 1 MiB each, followed by a table with the length of every frame, so that reading a part of
it (IMAP `BODY[]<start.length>`) only unpacks the frames it needs. A frame that does not get
smaller is kept as it is; the table says which.

A record does not depend on where it is: compaction and backup copy it as it is.

With the SHA-256 and the CRC in every record, a segment says everything about itself: it can be
checked, and read back, without the database.

### Writing

Each account has at most one segment that is not sealed, its active segment. Only the server that
made it writes in it. It grows in steps with `fallocate` (1, 2, 4 ... 64 MiB), so that it gets
space in one piece also when many accounts grow at the same time, and a small account does not take
64 MiB. It is sealed when it is 64 MiB, or when it is a week old.

A blob is written at the end of the active segment of its account, and once that is synced, its
place and the new size of the segment go to the database in one transaction. Who writes while
another syncs waits for that sync, and then often finds that it covered its record too, so one sync
is enough for many records (group commit). A small message goes to the database first, as it does
with files, and is moved in batches: one sync per account for the whole batch.

A message from the queue folder is safe in its queue file already, so its record is written without
a sync, and its place goes to the database in the transaction that adds the message: one commit
for both. The role queue syncs all
segments that have such records once per batch, before it removes their queue files, as it does
for the files it adopts. When the machine stops before that sync, the database can know a place
whose bytes never reached the disk; the queue file is still there and is taken in again, and then
the record is read, and written again when it is not whole.

When the server stops halfway, its active segment is cut back to the size the database has when it
is opened again: what came after it is not known to anyone, and the queue or the database still
has it.

Several processes of one server write segments: the two services of the package, and commands such
as `import:maildir`. Each active segment is locked (`flock`) while a process writes in it, so a
second process of the same account takes another one, or makes one. The segment of a process that
stopped is free again, and the next one that writes for the account goes on in it.

### Reading

The place is in the database, and the record is read with `pread`. A segment that is gone when it
is opened was just compacted: the place is read again once.

Looking up a place is a query, which costs more than reading a small message from a file: on a
test machine 65 µs of the 90 µs. A command about many messages, such as a FETCH of the headers of
5000, makes a batch: one query per thousand places, and the segment stays open while the messages
after each other are in it, as mail that came in after each other is. That is 9.5 µs a message. A
place that a compaction changed since is looked up again, one at a time.

### Removing

A blob that nothing uses any more is removed from `blob_locations` by `RemoveUnusedBlobs`, as it
removes files now, and its bytes are counted as dead in its segment.

- A record of 256 KiB or more is marked as removed in its header, and gets a hole punched in its
  data at once (`fallocate` with `FALLOC_FL_PUNCH_HOLE`): its space is free without writing
  anything else. The header stays, so that the records after it can still be found.
- A sealed segment of which 40% or more is dead is compacted: its live records are written to a
  new segment, that one is synced, the places move in one transaction, and the old segment is
  removed.

Mail helps here: almost everything that is removed is young (spam, the trash after 30 days,
newsletters). Records that live through a compaction go to segments of an older generation, which
seldom change again, so that a byte is written about once more on average, not over and over.

Compaction runs in the role worker every 5 minutes, up to 100 segments at a time, in a thread
with the idle priority for the disk (`ioprio_set`). The live records of segments of one account
and generation go into new segments of the next generation (at most 3), each record copied as it is
after a check of its CRC. Once a source segment is copied and the new one synced, one transaction
moves the places of its records and removes its row; then its file goes. A record that was removed
during the copy is dead in the new segment; a reader that opens the old file after it went reads
the place again. A segment of which nothing lives is removed without a copy. A new segment of a
compaction that stopped halfway is sealed at the next run, with what the database knows of it.

Until its hole is punched or its segment is compacted, a removed message is still in the bytes of
the segment, as a file is on a disk until its blocks are used again. Encryption with a key per
account would make removing the key enough; that is for later.

### Checking

A task reads the sealed segments now and then, and checks the CRC of every record. A record that
does not match is reported; once segments are kept in more than one place, it is repaired from
another.

Each sealed segment is checked once every 30 days, 256 MiB per run of the upkeep: the CRC of every
record, and whether each place in the database points to a record with that blob. Once a day the
upkeep also removes files of segments that the database does not know and that are older than an
hour, which a compaction or a new segment that stopped halfway leaves.

### Moving there

A server that kept a file per message (`MISIV_MAIL_STORE=files` or `maildir`) moves to segments
when it starts again with `MISIV_MAIL_STORE=segments`. As long as `<data>/blobs` is there, a message
that is not in a segment yet is read from its file, and removing a message removes its file too.

The worker moves the messages in the background, with the lowest priority for the disk: the
accounts one after another, the messages of an account in the order they came in, as clients mostly
read them. They go into segments of their own, of generation 1: the mail is old already, and these
are never written in as active segments, so new mail does not wait for the move. It reads the
files 64 MiB at a time in the order of their places on the disk (the first block that `FIEMAP`
gives, or the inode), and writes them in the order they came in: on a disk that spins, reading a
maildir in the order of its blocks took 16 s where the order the mail came in took 162 s. Backups,
exports and `import:maildir` read files that way too. Every 500 messages or 64 MiB the segment is
synced, the messages get their places in one transaction, and
then their files go. After the accounts it goes through the 256 directories of `<data>/blobs` for
what is left (uploads, mail being sent, files the database does not know), to an account that has
it or to account 0. When nothing is left, `<data>/blobs` is removed and the server does not look
there any more. `misiv-server store:move` does the same in the foreground. One process moves at a
time: it holds a `flock` on `<data>/blobs`.

A file whose bytes are not what its name says (their SHA-256) is not moved, as a segment only has
what its IDs stand for. It stays where it is and is read from there as before, the log says which,
and `<data>/blobs` stays as well.

From maildirs: the files in `<data>/blobs` are links to the files in the maildirs, so moving removes
only the links. The maildirs stay as they were, are not kept up to date any more (`MISIV_MAILDIR`
goes from the configuration), and can go once the log says that all mail is in segments.

## The queue log

Without it, the queue folder writes a file per message, and syncs it before the sender hears that
the message is safe. With it (`MISIV_QUEUE_LOG=on`, the default), the messages that come in or are
sent are written after each other in a log of 64 MiB files in `queue/log/`, with their envelopes, and one
`fdatasync` makes all of those that are waiting safe at the same time (group commit). A log file is
written full of zeros before it is used, so that writing in it changes nothing but data and
`fdatasync` needs no commit of the journal. A log file of which all messages are done is used
again, not removed, so the zeros are written once.

The role queue reads the records from the log, writes them into the blob store without a sync
(segments, or files), and marks them done once the database and the blob store have them on their
disks: one sync of the blob store for a whole batch. A message of more than 4 MiB still gets a
file of its own, so that it does not hold up the small ones behind it. A message to send that is a
blob already, such as a draft, is a record with only its envelope. JMAP finds a message to send
that is still in the log by its ID, so that a submission is never missing while it waits there.

The format, in `internal/queuedir/log.go`:

- A log file starts with a header of 64 bytes: `MISIVQL1`, a generation that goes up each time
  the file is used again, whether it is free or in use, and a CRC-32C.
- Records follow: a header of 24 bytes (`MQR1`, the generation, the kind, the lengths of the
  envelope and of the message, a CRC-32C of all of it), the envelope as JSON, and the message. A
  record of another generation, or whose CRC is wrong, ends what is read.
- One process writes in a log file at a time, with a lock (`flock`). After each sync it sets the
  attribute `user.misiv.synced` to where its records are safe, and the role queue reads up to
  there; it sets `user.misiv.done` to where all records before were taken in. A file whose writer
  stopped is read up to the first record that is not whole.
- A message in the log that fails for good goes to `queue/failed/` as a file of its own, with the
  name `out-ID` when it is one to send.

## Backup and restore

`account:backup ADDRESS DIR` and `domain:backup DOMAIN DIR` write a backup that is complete:
everything needed to put the account back on any Misiv server, also to move it to another one.

- The records of the blobs of the account, copied from its segments.
- Everything of the account in the database: its addresses, password hash, quota, mailboxes with
  their UIDVALIDITY and UIDNEXT, messages with their UIDs, flags, keywords, dates and threads,
  Sieve scripts, identities, vacation response, forwards.
- Not what is made from the bytes again (the parsed structure, the words for search): that is
  done again on restore.

A backup in a directory that has one already only adds the records it does not have yet, and
writes the database part again. A compaction does not make it copy a segment again, since it
copies records, not segments.

`account:restore DIR [ADDRESS]` puts an account back from such a directory.

The format gets a page of its own, `docs/backup-format.md`, with a version number. That format is
something other mail servers could read and write as well; the format of the segments is not, and
can change between versions of Misiv server.

### Maildir and mbox

Not every tool reads that format, so a backup or export can also be written in the two formats
that almost every mail program and server knows, and read back from them:

- **Maildir** (`account:backup --format maildir ADDRESS DIR`), as Dovecot writes it: a file per
  message, folders as `.Folder`, flags and up to 26 keywords in the names of the files, and
  `dovecot-uidlist`, `dovecot-keywords` and `subscriptions` next to them, so that UIDs, keywords
  and subscriptions stay. Sieve scripts go to `sieve/` with `.dovecot.sieve` pointing to the
  active one, as `import:sieve` reads them. `import:maildir` reads it back. A dot in the name of a
  folder becomes `_`, since maildir uses it between the names of a path. DIR must not have a
  maildir yet.
- **mbox** (`account:backup --format mbox ADDRESS DIR`, the mboxrd kind of RFC 4155): a file per
  folder (`INBOX.mbox`, `Projects/2026.mbox`), lines ending in LF, with the flags in `Status`,
  `X-Status` and `X-Keywords` headers, as Thunderbird and mutt read them. UIDs do not fit in mbox,
  so a client that reads the account again after a restore from mbox loads it again.
  `import:mbox ADDRESS PATH` reads a file into the folder of its name, or every mbox in a
  directory, also a folder of Thunderbird (`Folder` with `Folder.sbd/`, the flags in
  `X-Mozilla-Status` and `X-Mozilla-Keys`). It adds every message again when it runs again.

Neither keeps everything that the backup format keeps (forwards, identities, the password hash),
so a backup to restore an account is in the backup format, and these are for people and tools that
want the mail itself.

## Maildir in place

A server that moves from Dovecot and Postfix can leave the mail where it is, in the maildirs of
Dovecot, with `MISIV_MAIL_STORE=maildir`: Misiv server is then a drop-in replacement, and moving to
segments can come later, when it suits.

- **Where:** `MISIV_MAILDIR` says where the maildir of an account is, such as `/var/vmail/%d/%n`
  (domain, the part before the @). An account can also have a path of its own, which
  `import:accounts` takes from the users file (the `maildir` of PostfixAdmin).
- **How:** Misiv server keeps a file per message as it does with `files`, in `MISIV_DATA_DIR`,
  and every file in a maildir is a hard link to one of those: no message is on the disk twice.
  That needs `MISIV_DATA_DIR` on the same file system as the maildirs, and the maildirs owned by
  the user Misiv server runs as (Linux only lets a user link files of its own); the server checks
  both when it starts, with a link to be sure. To go back to Dovecot, Dovecot runs as that user too.
- **Under systemd:** the package keeps `MISIV_DATA_DIR` in `/var/lib/misiv-server`, its
  `StateDirectory`, and systemd makes that a mount of its own, as it does with every directory in
  `ReadWritePaths`. A link between two such mounts fails, also on one file system (`invalid
  cross-device link`). Then give both services a drop-in that makes one directory with both in it
  writable, such as `/var` for `/var/lib/misiv-server` and `/var/vmail`:

  ```sh
  for unit in misiv-server misiv-queue; do
    mkdir -p /etc/systemd/system/$unit.service.d
    printf '[Service]\nStateDirectory=\nReadWritePaths=/var\n' > /etc/systemd/system/$unit.service.d/maildir.conf
  done
  systemctl daemon-reload && systemctl restart misiv-server
  ```

  Without `StateDirectory`, `/var/lib/misiv-server` must belong to `misiv-server` already, as the
  package leaves it. Once the mail is in segments the drop-in can go.
- **Taking over:** `import:maildir --in-place` reads the folders, UIDs, flags, keywords and
  subscriptions as `import:maildir` does now, but links the files instead of copying them.
- **Writing as Dovecot does:** a new message is linked into `new/` (or into `cur/` once it has
  flags) with a name as Dovecot gives them, flags are in the names of the files in `cur/`, folders
  are `.Folder` directories, and `dovecot-uidlist`, `dovecot-keywords` and
  `subscriptions` stay up to date, under the lock file Dovecot uses. A message in two mailboxes
  (JMAP allows that) is a hard link in each. Dovecot can take over again with the same UIDs, and
  backups that copy the maildirs keep working.
- **What stays in the database:** UIDs, flags, threads, the words for search: the database is
  what counts, and the maildir follows it. A task follows every account from the MODSEQ it got to
  the last time: it links new messages in, renames files whose flags changed, moves files between
  folders, removes expunged ones, and writes `dovecot-uidlist` for the folders it changed. Clients
  of Misiv server do not wait for it; the maildir is behind by a second or so. Keywords past the 26
  that fit in the names of files are only in the database.
- **Lines:** Dovecot keeps messages with LF at the ends of their lines, IMAP gives them with
  CRLF. Such a file stays as it is: it is the blob `<hash>.lf`, where the hash is that of the bytes
  with CRLF, and reading it puts in the CRs, with a mark every 64 KiB for reading a part. A new
  message is written with CRLF, which Dovecot reads as well.
- **Removing:** a file goes only when the database says that its UID left the mailbox
  (`expunged_uids`), also after a restart, when the server looks at every message once: a file of
  another program is never taken for one that was expunged.
- **Changes by others:** another program that writes in the maildir while Misiv server runs is not
  seen at once. Running `import:maildir --in-place` again finds what changed, as a second run of
  `import:maildir` does now. Until the server wrote in the maildir it removes what the folder no
  longer has, also when Dovecot took it out of `dovecot-uidlist`. After that only what
  `dovecot-uidlist` has and the folder not, as the server can be about to link a new message in.
- **Later to segments:** with `MISIV_MAIL_STORE=segments` the worker moves the messages to
  segments, see "Moving there" above. A file of a maildir is the same file as the blob, so the
  bytes of the mail stay on the disk until the maildirs are gone too. With
  `MISIV_MAILDIR_BACKUP=/mailbackup/%d/%n` the worker moves the maildir of each account there once
  all its messages are in segments: first it removes the search index of Dovecot
  (`fts-flatcurve`), then it copies the maildir to `<backup>.partial` on another file system,
  syncs it, gives it its name and removes the maildir. So the room comes free account by account,
  and the move needs room for the largest account, not for all of them. When the backup is there
  already, the file system has too little room, or a message of the account is not in a segment
  yet, the maildir stays and the log says why; a restart tries again. The user of the server must
  be able to write there: on a machine with the package, also with `ReadWritePaths=` for
  `misiv-queue` (`systemctl edit misiv-queue`).

mbox is not offered as a way to keep mail: every removed message means writing the rest of the
file again, and other programs lock it in ways of their own. It is there to import and export.

## Object storage

Sealed segments do not change, which is what S3 and WarrenFS are good at: a few large objects
that are written once. With `MISIV_MAIL_STORE=segments` and `MISIV_S3_ENDPOINT` (or
`MISIV_WARRENFS_URL`), the worker copies every sealed segment of its server there and notes that in
`segments.remote_at`. Active segments and the queue log stay on the local disk: they change, and a
message is only safe once it is synced there.

- **Names:** `segments/<last byte of the account, hex>/<account>/<segment>.seg`, as on the disk.
- **The disk is a cache then:** `MISIV_SEGMENT_CACHE` (default `all`) is how many bytes of copied
  segments keep their file here. The worker removes the files of the oldest ones until the rest
  fits; `0` keeps only the active segments. Old mail is read seldom, so the newest stay.
- **Reading:** a segment without its file here is read from object storage with range requests:
  a small read fetches 256 KiB from where it starts, so the header of a record and a message of
  up to about 256 KiB are one request; a larger message is read in parts as it is read. Neither the
  header nor the footer of the segment is read for that.
- **Removing:** a message that is removed only counts as dead in the database; the copy keeps its
  bytes until the segment is compacted. A compaction reads the live records from wherever the
  segment is, writes a new segment here, and in the transaction that removes the old one notes it
  in `segment_removals`. Its copy goes 10 minutes later, so that a reader that looked up a place
  just before can still read it.
- **Checking:** a segment that is only in object storage is not read back every 30 days (that would
  cost a download of everything); the check asks whether its copy is there. S3 and WarrenFS check
  their own bytes.
- **More servers:** a server reads a segment of another server from object storage, so every
  server can read all mail, while each writes its own segments.

## Order of building

Each step is a commit (or a few) with tests on MariaDB and MySQL, and where it matters a
measurement on a real server. All steps are done (December 2026).

1. `internal/segment`: the format, writing, reading, cutting back on start, checking.
2. The store: the tables `segments` and `blob_locations`, blobs of an account into its segments.
   `MISIV_MAIL_STORE` chooses segments or files, files by default.
3. The role queue writes into segments; the queue folder stays as it is. This came with step 2:
   the role queue sends the bytes with the message to a store that does not take queue files.
   Measured on srv02 this was slower than files (a sync and a transaction per message), so the
   records of queue files are written without a sync now, and synced once per batch.
4. Maildir in place: `MISIV_MAIL_STORE=maildir`, `import:maildir --in-place`.
5. Removing: dead bytes, holes, compaction, the check.
6. Moving the mail there is to segments, from files or from maildirs: a task in the background,
   per account. `import:maildir` writes into segments.
7. `account:backup`, `domain:backup`, `account:restore`, and `docs/backup-format.md`; also as
   maildir and mbox, with `import:mbox`.
8. The queue log.
9. Segments in object storage: S3 (SigV4, path style, no SDK) or WarrenFS, with a cache on the
   local disk.
