# Moving from Postfix and Dovecot

Misiv server takes over the accounts, passwords, aliases, mail and Sieve scripts of a server with
Postfix and Dovecot (or Courier), so that nobody needs a new password and mail programs keep what
they downloaded: the folders keep their UIDs. The old server goes on working until the move, and
the import can run as often as you like before then.

What does not come along: POP3 (Misiv has none), what the spam filter of the old server learned
(the filter of Misiv learns again: at once from the Junk folders, see below), and the search
indexes (Misiv makes its own).

On the same machine, Misiv server can also leave the mail where Dovecot has it, and keep the
maildirs up to date from then on: see [The mail stays where it is](#the-mail-stays-where-it-is).

## 1. Misiv server next to the old one

Install Misiv server on the new machine as in [Installing Misiv server](install.md), up to and with
step 5, but leave the MX records and port 25 with the old server for now. Do not add domains or
accounts yet: the import makes them.

The import commands run as root, which they leave for the user `misiv-server` before they read
anything: put what they read where that user can, such as in `/srv/old-mail` below, owned by it.

## 2. The accounts

`misiv-server import:accounts FILE` reads a passwd-file as Dovecot has it:

```text
ada@example.com:{BLF-CRYPT}$2y$05$...:5000:5000:Ada Lovelace:/var/vmail/example.com/ada::userdb_quota_rule=*:storage=1G
```

Only the address and the password hash are needed; the name comes from the fifth field and the
quota from `userdb_quota_rule` (`storage` in kilobytes without a unit, `bytes` in bytes). The hash
is used as it is: bcrypt (`{BLF-CRYPT}`), SHA-512, SHA-256 and MD5 of crypt(3) (`{SHA512-CRYPT}`,
`{SHA256-CRYPT}`, `{MD5-CRYPT}`, `{CRYPT}`) and `{ARGON2ID}`, or a hash of crypt(3) without the part
in braces. The first time somebody logs in, Misiv makes its own hash of the password. The domains
are made as well.

Very old accounts can have a hash of 13 characters, of DES, which needs `{CRYPT}` or `{DES-CRYPT}`
in front of it. It only looks at the first eight characters of a password. From the first login on,
all characters of the password that was given then count: who has another program with a typing
error after the eighth, which the old server never noticed, has to correct it there.

With accounts in a database, a query makes the file. For PostfixAdmin, with the maildirs in
`/var/vmail`:

```sh
mysql -N postfixadmin -e "SELECT CONCAT(username, ':', password, ':::', name, ':/var/vmail/', maildir,
  '::userdb_quota_rule=*:bytes=', quota) FROM mailbox WHERE active = 1" > users
```

## 3. Aliases and forwards

`misiv-server import:aliases FILE` reads a table in the format of virtual(5) of Postfix:

```text
info@example.com     ada@example.com
sales@example.com    ada@example.com, bob@example.com
ada@example.com      ada@example.com, ada@elsewhere.example
@example.com         ada@example.com
```

An address that goes to one account becomes an alias of it, and the account can send as that
address. Any other address forwards; an account that is one of its own targets keeps a copy.
`@example.com` to one account is the catch-all. A file of Postfix itself is fine; for a table in
a database, again a query. For PostfixAdmin:

```sh
mysql -N postfixadmin -e "SELECT CONCAT(address, ' ', goto) FROM alias WHERE active = 1" > virtual
```

## 4. The mail

Copy the maildirs to the new machine, so that the user `misiv-server` can read them:

```sh
rsync -a --chown=misiv-server: old.example.com:/var/vmail/ /srv/old-mail/
```

Then for each account `misiv-server import:maildir ADDRESS DIR`, with the folder that has `cur/`
and `new/` in it, and `misiv-server import:sieve ADDRESS DIR` for the Sieve scripts of Pigeonhole.
With the passwd-file of step 2 and its home folders:

```sh
while IFS=: read -r user hash uid gid name home rest; do
  dir=/srv/old-mail/${home#/var/vmail/}
  [ -d "$dir/Maildir/cur" ] && dir=$dir/Maildir
  misiv-server import:maildir "$user" "$dir"
  [ -d "$dir/sieve" ] && misiv-server import:sieve "$user" "$dir/sieve"
done < users
```

Every folder gets the UIDVALIDITY and the UIDs of `dovecot-uidlist` (or `courierimapuiddb`), the
flags and keywords of every message, and the subscriptions. Sent, Drafts, Junk, Trash and Archive
become the folders with those roles under the names that mail programs know, also `Sent Messages`,
`Deleted Items` and the like. A message that Dovecot did not give a UID yet is left for the next
round. The Sieve script that `.dovecot.sieve` points to is the active one; a script with
extensions of Dovecot only is skipped, and said.

The spam filter of the account learns from the newest 500 messages in Junk, as if the person had
moved them there, and from mail that was read in the other folders as mail that is no spam. So it
works from the first day, with what the old server put in Junk. The server does that in the
background; `misiv-server spam:learn ADDRESS` does it again for one account, such as after more
came into its Junk.

## 5. Again, until the move

Run steps 2 to 4 again as often as you like. Each round adds what is new on the old server,
changes flags and hashes that changed there, and removes the messages that are gone there. The
import of aliases only adds. Once accounts get mail in Misiv, the import of their mail stops:
the folders are no longer those of Dovecot.

## 6. The move

1. Let Dovecot give every new message its UID: `doveadm mailbox status -A messages '*'`.
2. Stop Postfix and Dovecot on the old server, so nothing changes any more.
3. A last round of steps 2 to 4.
4. Point the MX records, and the names that mail programs use, to the new machine.

Mail that other servers send in the meantime waits at those servers and comes in later.

## The mail stays where it is

With `MISIV_MAIL_STORE=maildir`, Misiv server replaces Postfix and Dovecot on the same machine
and the maildirs stay: every file in them is also the file of a message of Misiv server (a hard
link, so nothing is on the disk twice), and the server keeps them as Dovecot does, a second or so
behind. Dovecot can take over again later, and backups of the maildirs keep working. Moving the
mail to segments can come later, see the end of this section.

What it needs:

- `MISIV_DATA_DIR` on the file system of the maildirs, such as `/var/vmail/misiv` next to
  `/var/vmail/example.com`: a hard link cannot go to another file system.
- The maildirs owned by the user `misiv-server`, as Linux only lets a user link files of its own:
  `chown -R misiv-server: /var/vmail`.
- `MISIV_MAILDIR` as the `mail_location` of Dovecot has it, such as `/var/vmail/%d/%n` (`%d` the
  domain, `%n` the part before the @, `%u` the whole address). It is for new accounts;
  `import:maildir --in-place` gives an account the maildir it imports.

The move:

1. Install Misiv server as in [Installing Misiv server](install.md), with the settings above, but
   do not start it yet: Postfix and Dovecot still have the ports.
2. Let Dovecot give every new message its UID: `doveadm mailbox status -A messages '*'`.
3. Stop Postfix and Dovecot, and `chown -R misiv-server: /var/vmail`.
4. Steps 2 and 3 above for the accounts and aliases.
5. For each account `misiv-server import:maildir --in-place ADDRESS DIR`, as in step 4 above but
   with the maildirs where they are. A message that Dovecot did not give a UID gets one now.
6. Start Misiv server. It goes through every maildir once, and keeps them up to date from then
   on.

What the maildir has: the folders as `.Folder.Child` (a dot in a name becomes `_`), flags and up to
26 keywords in the names of the files (more keywords are only in the database), `dovecot-uidlist`
with the UIDs of the server, `dovecot-keywords` and `subscriptions`. A message that is new on the
server is linked into `cur/`. A file that another program puts in a maildir is left alone; a new
round of `import:maildir --in-place` takes it in. A message of Dovecot whose lines end in LF stays
so on the disk, and the server gives it with CRLF, as Dovecot does. The maildir of a removed
account goes once the worker removed its mail. One that a new account with the same address has
by then stays, and so does one outside the directory where `MISIV_MAILDIR` starts: the log says
where that is, to remove it by hand.

Back to Dovecot: stop Misiv server, give the maildirs back to the user of Dovecot (or let Dovecot
run as `misiv-server`), and let it read them again with `doveadm force-resync -A '*'`.

On to segments, once Misiv server is there to stay: stop it, set `MISIV_MAIL_STORE=segments` and
remove `MISIV_MAILDIR`, and start it again. It reads every message from its file until it moved it,
in the background (`misiv-server store:move` does it at once). The maildirs stay as they were but
are not kept up to date any more: back to Dovecot is no longer possible then. Remove them when the
log says that all mail is in segments.
