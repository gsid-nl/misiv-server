# Contributing to Misiv server

Thank you for helping. Issues and pull requests are welcome on
[GitHub](https://github.com/gsid-nl/misiv-server). Report a security problem in private, as
[SECURITY.md](SECURITY.md) tells.

## Before you start

For anything larger than a small fix, open an issue first, with what you want to change and why.

Your first pull request also adds your name to [CONTRIBUTORS.md](CONTRIBUTORS.md). That is how you sign
the [Contributor License Agreement](CLA.md), which is needed because Misiv server has two licenses. You
keep the copyright on your work, and it stays open source. A check on the pull request looks whether
your name is there.

## What fits

- **One program.** No other service to install, unless it is optional.
- **The protocols are our own code:** SMTP, IMAP, JMAP, SPF, DKIM, DMARC, ARC and reading messages. A
  library for one of those does not go in. Other dependencies need a good reason.
- **At least as fast as Postfix and Dovecot.** `bench/run.sh` compares them; run it when you touch how
  mail comes in, goes out or is read.
- **A message is never lost.** The server says yes to one only once it is stored and queued.

## Working on it

You need Go 1.26 and Docker, for the databases:

```sh
git config core.hooksPath scripts/hooks   # once: every commit with Go in it runs scripts/check.sh
scripts/check.sh                          # gofmt, go vet and every test, on MariaDB 11.8
scripts/check.sh --all                    # also MariaDB 10.11, MySQL 8.4, PostgreSQL 17 and the mail in segments
```

- All tests pass on those four databases. The tests with a database run on the machine that makes
  the change, before the commit. CI runs for a pull request: the tests without a database (they
  skip the others) and the package. A version tag only builds, tests and publishes the package.
  Run `--all` before a release.
- A change comes with a test that fails without it.
- Code is formatted with `gofmt`, and each Go file starts with the two lines about the copyright and
  the license that the others have.
- Migrations in `internal/db/migrations` (MariaDB and MySQL) and `internal/db/migrations_postgres`
  are never changed or removed. A change to the tables is a new file with the next number in both.
- Comments, messages and documentation are in plain English. They say why, not what the code says
  already.
- `scripts/build-deb.sh` makes the package. `scripts/test-deb.sh` follows the whole guide of
  [docs/install.md](docs/install.md), and changes the machine it runs on, so use one to throw away.

Keep a pull request to one change, and say in the commit message what changed and why.
