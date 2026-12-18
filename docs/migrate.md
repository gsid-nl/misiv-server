# Moving from Postfix and Dovecot

Misiv server takes over the accounts, passwords, aliases, mail and Sieve scripts of a server with
Postfix and Dovecot (or Courier), so that nobody needs a new password and mail programs keep what
they downloaded: the folders keep their UIDs. The old server goes on working until the move, and
the import can run as often as you like before then.

What does not come along: POP3 (Misiv has none), what the spam filter of the old server learned
(the filter of Misiv learns again, also from the Junk folders), and the search indexes (Misiv
makes its own).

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
