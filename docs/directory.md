# Accounts from another database

A control panel such as Vantage CP or ISPConfig keeps the domains, mailboxes and aliases in its
own database, and Postfix and Dovecot read them from there with SQL. Misiv server can do the same:
the configuration says which database it is, which tables, and what each column has. The panel
goes on as it is, and needs neither the admin API nor a script.

Misiv takes over what the panel has into its own database, where the mail, the folders, the Sieve
scripts and the rest of each account are:

- every minute (`MISIV_DIRECTORY_INTERVAL`) all of it;
- at once, for an address that mail comes in for and that Misiv does not have yet, also in a
  domain with a catch-all;
- at once, for somebody who logs in with a password that Misiv does not know: the panel can have a
  new one.

So a new mailbox or a new password in the panel works at once, and the rest within a minute.

Misiv does not write in that database. Use a user that can only read:

```sql
CREATE USER 'misiv'@'localhost' IDENTIFIED BY 'a long password';
GRANT SELECT ON vantage_cp.mail_domain TO 'misiv'@'localhost';
GRANT SELECT ON vantage_cp.mail_user TO 'misiv'@'localhost';
GRANT SELECT ON vantage_cp.mail_alias TO 'misiv'@'localhost';
```

## Settings

`MISIV_DIRECTORY_URL` is the database: `mysql://user:password@host/name` (also for MariaDB, with
`?socket=/run/mysqld/mysqld.sock` for a socket), `postgres://user:password@host/name` (with the
parameters of PostgreSQL, such as `?sslmode=disable`), or `sqlite:///path/to/file`, which is opened
read-only.

For each table there is the name of the table (`..._TABLE`, maybe with that of its database or
schema in front), a condition for the rows (`..._WHERE`, empty for all of them) and a setting for
each field. A field is an SQL expression for a row of the table, so a column, but also
`quota_mb * 1048576` or `disablesmtp = 'y'`. A field that is not set is one the table does not
have: that one stays as it is in Misiv, and can be changed there with the admin API.

| Setting | |
|---|---|
| `MISIV_DIRECTORY_DOMAINS_TABLE`, `_NAME`, `_WHERE` | the domains that Misiv receives mail for. Without this table they are those of the accounts and aliases |
| `MISIV_DIRECTORY_ACCOUNTS_TABLE`, `_WHERE` | the mailboxes; needed |
| `MISIV_DIRECTORY_ACCOUNTS_ADDRESS` | the address, which logs in too; needed |
| `MISIV_DIRECTORY_ACCOUNTS_PASSWORD` | the hash of the password as Dovecot has it: `{BLF-CRYPT}$2y$...`, `{SHA512-CRYPT}$6$...`, `{ARGON2ID}`, `{CRYPT}` for any hash of crypt(3), or one of crypt(3) without a scheme (DES only with `{CRYPT}`). `{PLAIN}` works but is not a good idea. Empty: nobody can log in |
| `MISIV_DIRECTORY_ACCOUNTS_NAME` | the name of the person, for people to read |
| `MISIV_DIRECTORY_ACCOUNTS_QUOTA` | in bytes; 0 or less is no limit |
| `MISIV_DIRECTORY_ACCOUNTS_SUSPENDED` | true: nobody can log in, while mail still comes in |
| `MISIV_DIRECTORY_ACCOUNTS_NO_RECEIVING`, `_NO_SENDING`, `_NO_READING` | true: mail for it is refused; it cannot send; nobody can read its mail (IMAP, JMAP, ManageSieve) |
| `MISIV_DIRECTORY_ACCOUNTS_FORWARD`, `_KEEP` | addresses that its mail goes to as well, and whether it keeps a copy then (true when not set) |
| `MISIV_DIRECTORY_ALIASES_TABLE`, `_WHERE` | addresses that send their mail to others |
| `MISIV_DIRECTORY_ALIASES_ADDRESS` | the address; `@example.com` is the catch-all of that domain |
| `MISIV_DIRECTORY_ALIASES_DESTINATION` | where its mail goes; `@example.org` for `@example.com` makes example.com an alias domain |

True and false can be what the database has for them, a number (0 is false), or `y`, `yes`, `t`,
`true`, `on` and their opposites. A list of addresses has commas, semicolons, spaces or lines
between them.

An alias to one account of Misiv becomes an alias of that account: the account can send as that
address, and log in with it. An alias to more addresses, or to one elsewhere, forwards. An alias
with the address of an account gives that account forwards, and it keeps a copy when it is one of
the destinations itself, as ISPConfig does it. A catch-all can only go to one account, also
through an alias of it.

An alias domain is another name for a domain: with `@example.com` to `@example.org`, x@example.com
is x@example.org, to receive mail, to log in and to send as, unless example.com has x itself. So
the catch-all of example.org gets the mail for addresses that neither has. The domain it is an
alias of is no alias itself.

## What happens with what is there

Domains, accounts and aliases that Misiv already has, with the same names, are taken over as they
are, with their mail. So a server that came from Postfix and Dovecot with `import:accounts` and
`import:maildir` can switch to the panel at any time.

What comes from the panel cannot be changed with the admin API: that answers 409 with
`"error": "directory"`. What does not, can: a DKIM key, a spam policy, an answer while away, Sieve
scripts, and accounts and aliases that are not in the panel. The commands of `misiv-server` do not
check this: what they change in the fields of the panel is back after the next minute.

An account that is no longer in the panel stops at once: nobody can log in and mail for it is
refused. Its mail stays for 30 days; when the account is back within that time, everything is still
there. After that the account and its mail are removed. Use `..._SUSPENDED` for a mailbox that is
switched off in the panel, not `..._WHERE`: a row that `WHERE` leaves out is an account that is gone.
The same holds for a domain: its accounts go with it, so leave a domain that is switched off in the
list, and switch its accounts off instead, as below for Vantage CP.

When the database cannot be read, or gives an error, nothing changes. When more than half of the
accounts (and more than 5) would go at once, nothing changes either: that is more likely a mistake
in the panel or in the settings. The log says so; when it is right, run

```sh
misiv-server directory:sync --force
```

A domain that Misiv makes for the panel gets DKIM keys of its own, which sign at once, while DNS
does not have them yet. A panel that publishes one key for all its domains, as Vantage CP does with
`vcp1`, gives that key to Misiv instead: then every domain without a key of its own that signs uses
it, and a new domain gets no keys.

```sh
MISIV_DKIM_KEY=/etc/misiv-server/dkim-vcp1.pem
MISIV_DKIM_SELECTOR=vcp1
```

`misiv-server directory:sync` takes over the panel at once and shows what changed and what could not
be taken over, such as an address that is not valid or an account in a domain that the panel does
not have. The server logs the latter once a day.

## Vantage CP

```sh
MISIV_DIRECTORY_URL=mysql://misiv:PASSWORD@localhost/vantage_cp?socket=/run/mysqld/mysqld.sock
MISIV_DIRECTORY_DOMAINS_TABLE=mail_domain
MISIV_DIRECTORY_DOMAINS_NAME=domain_name
MISIV_DIRECTORY_ACCOUNTS_TABLE=mail_user
MISIV_DIRECTORY_ACCOUNTS_ADDRESS=email
MISIV_DIRECTORY_ACCOUNTS_PASSWORD=password
MISIV_DIRECTORY_ACCOUNTS_NAME=name
MISIV_DIRECTORY_ACCOUNTS_QUOTA=quota_mb * 1048576
MISIV_DIRECTORY_ACCOUNTS_SUSPENDED=NOT active OR mail_domain_id NOT IN (SELECT id FROM mail_domain WHERE active = 1)
MISIV_DIRECTORY_ACCOUNTS_NO_RECEIVING=disable_deliver OR NOT active OR mail_domain_id NOT IN (SELECT id FROM mail_domain WHERE active = 1)
MISIV_DIRECTORY_ACCOUNTS_NO_SENDING=disable_smtp
MISIV_DIRECTORY_ACCOUNTS_NO_READING=disable_imap
MISIV_DIRECTORY_ACCOUNTS_FORWARD=forward_to
MISIV_DIRECTORY_ACCOUNTS_KEEP=forward_keep_copy
MISIV_DIRECTORY_ALIASES_TABLE=mail_alias
MISIV_DIRECTORY_ALIASES_ADDRESS=source
MISIV_DIRECTORY_ALIASES_DESTINATION=destination
MISIV_DIRECTORY_ALIASES_WHERE=active = 1 AND mail_domain_id IN (SELECT id FROM mail_domain WHERE active = 1)
# The key that rspamd signs with for every domain (a copy, readable for the group misiv-server).
MISIV_DKIM_KEY=/etc/misiv-server/dkim-vcp1.pem
MISIV_DKIM_SELECTOR=vcp1
```

## ISPConfig 3.2

ISPConfig keeps hashes of crypt(3) without a scheme, and `y` and `n` for true and false. Check the
columns of your version: older ones lack `disabledeliver`.

```sh
MISIV_DIRECTORY_URL=mysql://misiv:PASSWORD@localhost/dbispconfig?socket=/run/mysqld/mysqld.sock
MISIV_DIRECTORY_DOMAINS_TABLE=mail_domain
MISIV_DIRECTORY_DOMAINS_NAME=domain
MISIV_DIRECTORY_ACCOUNTS_TABLE=mail_user
MISIV_DIRECTORY_ACCOUNTS_ADDRESS=email
MISIV_DIRECTORY_ACCOUNTS_PASSWORD=IF(password = '', '', CONCAT('{CRYPT}', password))
MISIV_DIRECTORY_ACCOUNTS_NAME=name
MISIV_DIRECTORY_ACCOUNTS_QUOTA=quota
MISIV_DIRECTORY_ACCOUNTS_NO_RECEIVING=postfix = 'n' OR SUBSTRING_INDEX(email, '@', -1) IN (SELECT domain FROM mail_domain WHERE active = 'n')
MISIV_DIRECTORY_ACCOUNTS_NO_SENDING=disablesmtp = 'y'
MISIV_DIRECTORY_ACCOUNTS_NO_READING=disableimap = 'y'
MISIV_DIRECTORY_ACCOUNTS_FORWARD=cc
MISIV_DIRECTORY_ACCOUNTS_KEEP=disabledeliver <> 'y'
MISIV_DIRECTORY_ALIASES_TABLE=mail_forwarding
MISIV_DIRECTORY_ALIASES_ADDRESS=source
MISIV_DIRECTORY_ALIASES_DESTINATION=destination
MISIV_DIRECTORY_ALIASES_WHERE=active = 'y' AND type IN ('alias', 'forward', 'catchall', 'aliasdomain')
```

An alias domain of ISPConfig (`type = 'aliasdomain'`) has `@a.example` to `@b.example`, and is
taken over as an alias domain.

## PostgreSQL and SQLite

The same, with their SQL. A number times a number stays an `integer` in PostgreSQL, and that is
too small for a quota of 2 GB or more: write `quota_mb::bigint * 1048576`. PostgreSQL compares text
with the case of the letters: when the panel keeps addresses with capitals, a new one is taken over
with the next minute instead of at once.
