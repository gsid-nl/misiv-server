// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

// Command misiv-server is a mail server.
//
//	misiv-server [--config FILE] [serve]                    run the server
//	misiv-server [--config FILE] migrate                    only bring the database up to date
//	misiv-server [--config FILE] config:check               read the settings, and say what is wrong
//	misiv-server [--config FILE] domain:add DOMAIN          receive mail for a domain
//	misiv-server [--config FILE] domain:dns DOMAIN          show the DNS records of a domain
//	misiv-server [--config FILE] domain:catch-all DOMAIN ADDRESS|none  who gets mail for addresses that do not exist
//	misiv-server [--config FILE] domain:alias DOMAIN OTHER|none  make a domain an alias of another one
//	misiv-server [--config FILE] domain:remove DOMAIN       stop doing that; it has no addresses any more
//	misiv-server [--config FILE] account:add ADDRESS [NAME] make an account; asks for the password
//	misiv-server [--config FILE] account:password ADDRESS   give an account another password; asks for it
//	misiv-server [--config FILE] account:remove ADDRESS     remove an account with all its mail
//	misiv-server [--config FILE] account:send-as ADDRESS DOMAINS|*|none  let an account send as every address of domains
//	misiv-server [--config FILE] account:limit ADDRESS N|default  how many recipients an account can send to in an hour
//	misiv-server [--config FILE] address:add ACCOUNT ALIAS  add an address to the account of another
//	misiv-server [--config FILE] address:remove ALIAS       take an address from its account
//	misiv-server [--config FILE] forward:add ADDRESS TO     send the mail for an address on to another
//	misiv-server [--config FILE] forward:remove ADDRESS TO  stop doing that
//	misiv-server [--config FILE] forward:keep ADDRESS yes|no  keep a copy of it in the mailbox, or not
//	misiv-server [--config FILE] forward:list [DOMAIN]      show what is sent on to where
//	misiv-server [--config FILE] openpgp:add ADDRESS        publish the OpenPGP key on the standard input
//	misiv-server [--config FILE] openpgp:remove ADDRESS     stop doing that
//	misiv-server [--config FILE] queue:list [WHICH]         show what is not delivered yet
//	misiv-server [--config FILE] queue:remove WHICH         take it out of the queue
//	misiv-server [--config FILE] queue:retry WHICH          try it again now
//	misiv-server [--config FILE] key:add NAME               make a key for the administration API
//	misiv-server [--config FILE] key:remove NAME            make a key useless
//	misiv-server [--config FILE] key:list                   show the names of the keys
//	misiv-server [--config FILE] stats [DOMAIN]             show what the server did
//	misiv-server [--config FILE] import:accounts FILE       make the accounts of a passwd-file of Dovecot
//	misiv-server [--config FILE] import:aliases FILE        make the aliases and forwards of a table of Postfix
//	misiv-server [--config FILE] import:maildir [--in-place] ADDRESS DIR copy the mail of a maildir into an account
//	misiv-server [--config FILE] import:sieve ADDRESS DIR   copy the Sieve scripts of Dovecot into an account
//	misiv-server [--config FILE] directory:sync [--force]   take over the domains, accounts and aliases of the directory now
//	misiv-server version
//
// Under the name sendmail it is the command that programs on the machine send mail with.
//
// The configuration is /etc/misiv-server/misiv-server.conf, or the file given with
// --config, and environment variables with the same names, which override it.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/term"

	"github.com/gsid-nl/misiv-server/internal/address"
	"github.com/gsid-nl/misiv-server/internal/admin"
	"github.com/gsid-nl/misiv-server/internal/blob"
	"github.com/gsid-nl/misiv-server/internal/config"
	"github.com/gsid-nl/misiv-server/internal/localmail"
	"github.com/gsid-nl/misiv-server/internal/password"
	"github.com/gsid-nl/misiv-server/internal/segstore"
	"github.com/gsid-nl/misiv-server/internal/server"
	"github.com/gsid-nl/misiv-server/internal/store"
)

// version is set at build time (-ldflags "-X main.version=...").
var version = "dev"

const usage = `misiv-server [--config FILE] COMMAND

  serve                     run the server (the default)
  migrate                   only bring the database up to date
  config:check              read the settings and stop, with what is wrong in them; systemctl reload
                            does this first
  domain:add DOMAIN         receive mail for a domain
  domain:dns DOMAIN         show the DNS records the domain needs
  domain:catch-all DOMAIN ADDRESS|none  give mail for addresses that do not exist to the account of ADDRESS,
                            or refuse it (none, the default)
  domain:alias DOMAIN OTHER|none  make DOMAIN an alias of the domain OTHER: x@DOMAIN is x@OTHER, to receive
                            mail, to log in and to send as, unless DOMAIN has x itself. none: no alias (the default)
  domain:remove DOMAIN      stop receiving mail for a domain; its addresses have to be gone
  account:add ADDRESS [NAME]  make an account; asks for its password
  account:password ADDRESS    give the account another password; asks for it
  account:remove ADDRESS      remove the account with ALL its mail; this cannot be undone
  account:send-as ADDRESS DOMAINS|*|none  let the account send as every address of the domains, separated by
                              commas, besides its own: a login of a program that sends for others, such as the
                              websites of a hosting company. * is every domain, none only its own (the default).
                              What it sends as others to mailboxes here, the spam filter looks at
  account:limit ADDRESS N|default  the account can send to N recipients in an hour, 0 for no limit, instead of
                              MISIV_RECIPIENTS_PER_HOUR (default)
  address:add ACCOUNT ALIAS   add the address ALIAS to the account with the address ACCOUNT
  address:remove ALIAS        take the address ALIAS from the account that has it
  forward:add ADDRESS TO      send the mail for ADDRESS, which can be a new one, on to the address TO
  forward:remove ADDRESS TO   stop doing that
  forward:keep ADDRESS yes|no keep a copy of it in the mailbox of ADDRESS (yes, the default), or not
  forward:list [DOMAIN]       show which addresses send their mail on, and to where
  openpgp:add ADDRESS         give the public OpenPGP key on the standard input to who wants to write to ADDRESS
  openpgp:remove ADDRESS      stop doing that
  queue:list [WHICH]          show the messages that somebody did not get yet. WHICH is the number of one,
                              the address of an account that sends, or the domain of the recipients
  queue:remove WHICH          take those messages out of the queue, so nobody gets them any more
  queue:retry WHICH           try those messages again now
  key:add NAME                make a key for a program that uses the administration API
  key:remove NAME             make that key useless
  key:list                    show the names of the keys, and when they were used
  stats [DOMAIN]              show how much mail came in, was sent, delivered, refused or bounced, and how much
                              was spam: today, in the last 7 days and in the last 30, for all domains or for one
  account:backup ADDRESS DIR  write a backup of the account in DIR, as docs/backup-format.md says: everything to make
                              it again, here or on another server. Again into the same DIR only adds what is new.
                              --format maildir or mbox (before ADDRESS): only the mail, in a format that other
                              programs read; maildir as Dovecot keeps it, mbox a file per folder. In an empty DIR
  domain:backup DOMAIN DIR    the same for every account of DOMAIN, each in DIR/ADDRESS
  account:restore DIR [ADDRESS]  make the account of the backup in DIR again, under ADDRESS instead of its own when
                              given. It must not exist yet
  store:move                  with MISIV_MAIL_STORE=segments: move the mail that was kept as files before (files or
                              maildir) into segments now. The server does this in the background as well
  import:accounts FILE        make the accounts in FILE, a passwd-file of Dovecot (ADDRESS:{SCHEME}HASH, and the
                              quota in userdb_quota_rule), with their passwords. Again: new hashes and quotas
  import:aliases FILE         make the aliases and forwards in FILE, a table of Postfix (ADDRESS TARGET, TARGET...)
  import:maildir ADDRESS DIR  copy the mail in the maildir DIR of another mail server (Dovecot, Courier) into the
                              account of ADDRESS, with its folders, flags and UIDs. Again: what is new, changed or
                              gone there since. Not any more once the account gets mail here.
                              --in-place (before ADDRESS, with MISIV_MAIL_STORE=maildir): leave the mail where it is,
                              and keep DIR up to date as the maildir of the account from now on. Then the spam filter
                              of the account learns from its Junk folder, as with spam:learn
  import:mbox ADDRESS PATH    add the mail of the mbox file PATH to the folder with its name, or of every mbox in the
                              folder PATH (also of Thunderbird). Again: everything again
  spam:learn ADDRESS          have the spam filter of the account learn from the newest 500 messages in its Junk
                              mailbox (as spam) and from mail that was read in the others (as no spam), such as
                              after it came from another mail server. The server does that in the background
  import:sieve ADDRESS DIR    copy the Sieve scripts in DIR (NAME.sieve) into the account of ADDRESS, and make the one
                              active that .dovecot.sieve in DIR or the folder above it points to
  directory:sync [--force]    take over the domains, accounts and aliases of MISIV_DIRECTORY_URL now, as the server
                              does every minute, and show what changed and what could not be taken over.
                              --force: also when more than half of the accounts would go
  version
`

func main() {
	if filepath.Base(os.Args[0]) == "sendmail" {
		os.Exit(sendmail(localmail.Socket, os.Args[1:], os.Stdin, os.Stderr))
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "misiv-server:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, in io.Reader, out io.Writer) error {
	flags := flag.NewFlagSet("misiv-server", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	file := flags.String("config", "", "configuration file")
	if err := flags.Parse(args); errors.Is(err, flag.ErrHelp) {
		fmt.Fprint(out, usage)
		return nil
	} else if err != nil {
		return err
	}
	command, args := "serve", flags.Args()
	if len(args) > 0 {
		command, args = args[0], args[1:]
	}

	// The number of arguments each command takes.
	count, known := map[string][2]int{
		"serve": {0, 0}, "migrate": {0, 0}, "config:check": {0, 0}, "version": {0, 0}, "help": {0, 0},
		"domain:add": {1, 1}, "domain:dns": {1, 1}, "domain:catch-all": {2, 2}, "domain:alias": {2, 2}, "domain:remove": {1, 1},
		"account:add": {1, 2}, "account:password": {1, 1}, "account:remove": {1, 1}, "account:send-as": {2, 2}, "account:limit": {2, 2}, "address:add": {2, 2}, "address:remove": {1, 1},
		"key:add": {1, 1}, "key:remove": {1, 1}, "key:list": {0, 0},
		"openpgp:add": {1, 1}, "openpgp:remove": {1, 1},
		"forward:add": {2, 2}, "forward:remove": {2, 2}, "forward:keep": {2, 2}, "forward:list": {0, 1},
		"queue:list": {0, 1}, "queue:remove": {1, 1}, "queue:retry": {1, 1},
		"stats": {0, 1}, "store:move": {0, 0}, "account:backup": {2, 4}, "import:mbox": {2, 2}, "domain:backup": {2, 2}, "account:restore": {1, 2}, "import:accounts": {1, 1}, "import:aliases": {1, 1}, "import:maildir": {2, 3}, "import:sieve": {2, 2}, "spam:learn": {1, 1}, "directory:sync": {0, 1},
	}[command]
	if !known || len(args) < count[0] || len(args) > count[1] {
		return fmt.Errorf("unknown command or wrong number of arguments\n\n%s", usage)
	}
	switch command {
	case "version":
		fmt.Fprintln(out, version)
		return nil
	case "help":
		fmt.Fprint(out, usage)
		return nil
	}

	c, err := config.Load(*file)
	if err != nil {
		return err
	}
	if command == "config:check" {
		return nil
	}
	level := new(slog.LevelVar)
	level.Set(c.LogLevel)
	log := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: level}))
	if command == "serve" {
		if err := refuseRoot(c.DataDir); err != nil {
			return err
		}
		// systemctl reload: the settings again, instead of the end that SIGHUP is otherwise.
		hup := make(chan os.Signal, 1)
		signal.Notify(hup, syscall.SIGHUP)
		defer signal.Stop(hup)
		return server.Run(ctx, c, version, log, server.Reload{
			Signal: hup, Load: func() (config.Config, error) { return config.Load(*file) }, Level: level,
		})
	}
	if err := becomeOwner(c.DataDir); err != nil {
		return err
	}
	s, err := server.Open(ctx, c, log)
	if err != nil {
		return err
	}
	defer s.Close()
	switch command {
	case "domain:add":
		return addDomain(ctx, s.Store, args[0])
	case "domain:dns":
		return showDNS(ctx, s.Store, c.Hostname, args[0], out)
	case "domain:catch-all":
		domain, err := address.Domain(args[0])
		if err != nil {
			return err
		}
		to := args[1]
		if to == "none" {
			to = ""
		}
		return admin.SetCatchAll(ctx, s.Store, domain, to)
	case "domain:alias":
		domain, err := address.Domain(args[0])
		if err != nil {
			return err
		}
		to := ""
		if args[1] != "none" {
			if to, err = address.Domain(args[1]); err != nil {
				return err
			}
		}
		return s.Store.SetAliasDomain(ctx, domain, to)
	case "domain:remove":
		domain, err := address.Domain(args[0])
		if err != nil {
			return err
		}
		return s.Store.RemoveDomain(ctx, domain)
	case "account:password":
		return changePassword(ctx, s.Store, args[0], in, out)
	case "account:remove":
		return removeAccount(ctx, s.Store, args[0])
	case "account:send-as":
		return setSendsAs(ctx, s.Store, args[0], args[1])
	case "account:limit":
		return setLimit(ctx, s.Store, args[0], args[1])
	case "address:remove":
		return removeAddress(ctx, s.Store, args[0])
	case "key:add":
		key, err := s.Store.AddAPIKey(ctx, args[0])
		if err != nil {
			return err
		}
		fmt.Fprintln(out, key)
		return nil
	case "key:remove":
		return s.Store.RemoveAPIKey(ctx, args[0])
	case "key:list":
		return listKeys(ctx, s.Store, out)
	case "account:add":
		name := ""
		if len(args) == 2 {
			name = args[1]
		}
		return addAccount(ctx, s.Store, args[0], name, in, out)
	case "address:add":
		return addAddress(ctx, s.Store, args[0], args[1])
	case "openpgp:add":
		return addOpenPGPKey(ctx, s.Store, args[0], in, out)
	case "openpgp:remove":
		return removeOpenPGPKey(ctx, s.Store, args[0])
	case "queue:list":
		var f store.WaitingFilter
		if len(args) == 1 {
			if f, err = admin.ParseWaiting(ctx, s.Store, args[0]); err != nil {
				return err
			}
		}
		return listQueue(ctx, s.Store, f, out)
	case "queue:remove", "queue:retry":
		return changeQueue(ctx, command, s.Store, c, args[0], out, log)
	case "forward:add":
		if c.LessorMQURL == "" {
			fmt.Fprintln(out, "MISIV_LESSORMQ_URL is not set, and without it this server cannot send: until it is, mail for this address has to wait at the sender.")
		}
		return changeForward(ctx, s.Store.AddForward, args[0], args[1])
	case "forward:remove":
		return changeForward(ctx, s.Store.RemoveForward, args[0], args[1])
	case "forward:keep":
		return keepForwarded(ctx, s.Store, args[0], args[1])
	case "forward:list":
		domain := ""
		if len(args) == 1 {
			domain = args[0]
		}
		return listForwards(ctx, s.Store, domain, out)
	case "stats":
		domain := ""
		if len(args) == 1 {
			domain = args[0]
		}
		return showStats(ctx, s.Store, domain, out)
	case "account:backup":
		format := ""
		if args[0] == "--format" && len(args) == 4 {
			format, args = args[1], args[2:]
		}
		if len(args) != 2 {
			return fmt.Errorf("account:backup [--format maildir|mbox] ADDRESS DIR\n\n%s", usage)
		}
		return backupAccount(ctx, s, format, args[0], args[1], out)
	case "domain:backup":
		return backupDomain(ctx, s, args[0], args[1], out)
	case "account:restore":
		spooler, err := blob.NewSpooler(filepath.Join(c.DataDir, "spool"))
		if err != nil {
			return err
		}
		as := ""
		if len(args) == 2 {
			as = args[1]
		}
		return restoreAccount(ctx, s, spooler, args[0], as, out)
	case "store:move":
		segments := s.Segments()
		if segments == nil {
			return errors.New("store:move is for MISIV_MAIL_STORE=segments: it moves the mail that was kept as files into segments")
		}
		return moveIntoSegments(ctx, segments, out)
	case "import:maildir":
		inPlace := args[0] == "--in-place"
		if inPlace {
			args = args[1:]
		}
		if len(args) != 2 {
			return fmt.Errorf("import:maildir [--in-place] ADDRESS DIR\n\n%s", usage)
		}
		if inPlace && c.MailStore != "maildir" {
			return errors.New("import:maildir --in-place is for MISIV_MAIL_STORE=maildir, where the server keeps the maildirs up to date")
		}
		spooler, err := blob.NewSpooler(filepath.Join(c.DataDir, "spool"))
		if err != nil {
			return err
		}
		return importMaildir(ctx, s.Store, spooler, args[0], args[1], inPlace, out)
	case "import:mbox":
		spooler, err := blob.NewSpooler(filepath.Join(c.DataDir, "spool"))
		if err != nil {
			return err
		}
		return importMbox(ctx, s, spooler, args[0], args[1], out)
	case "import:accounts":
		return importAccounts(ctx, s.Store, args[0], out)
	case "import:aliases":
		return importAliases(ctx, s.Store, args[0], out)
	case "import:sieve":
		return importSieve(ctx, s.Store, args[0], args[1], out)
	case "directory:sync":
		force := len(args) == 1 && args[0] == "--force"
		if len(args) == 1 && !force {
			return fmt.Errorf("directory:sync [--force]\n\n%s", usage)
		}
		return syncDirectory(ctx, s, force, out)
	case "spam:learn":
		a, err := address.Parse(args[0])
		if err != nil {
			return err
		}
		account, err := s.Store.FindAccount(ctx, a)
		if err != nil {
			return fmt.Errorf("account %s: %w", a, err)
		}
		return learnFromJunk(ctx, s.Store, account, out)
	}
	return nil // migrate: Open did it
}

func addDomain(ctx context.Context, s *store.Store, name string) error {
	domain, err := address.Domain(name)
	if err != nil {
		return err
	}
	return admin.AddDomain(ctx, s, domain)
}

func addAccount(ctx context.Context, s *store.Store, addr, name string, in io.Reader, out io.Writer) error {
	a, err := address.Parse(addr)
	if err != nil {
		return err
	}
	hash, err := newPassword(in, out)
	if err != nil {
		return err
	}
	_, err = s.AddAccount(ctx, store.NewAccount{Address: a, Name: name, PasswordHash: hash})
	return err
}

func changePassword(ctx context.Context, s *store.Store, addr string, in io.Reader, out io.Writer) error {
	a, err := findAccount(ctx, s, addr)
	if err != nil {
		return err
	}
	hash, err := newPassword(in, out)
	if err != nil {
		return err
	}
	return s.UpdateAccount(ctx, a.ID, store.AccountUpdate{PasswordHash: &hash})
}

func findAccount(ctx context.Context, s *store.Store, addr string) (store.Account, error) {
	a, err := address.Parse(addr)
	if err != nil {
		return store.Account{}, err
	}
	return s.Account(ctx, a)
}

func removeAccount(ctx context.Context, s *store.Store, addr string) error {
	a, err := findAccount(ctx, s, addr)
	if err != nil {
		return err
	}
	// Who wants to be rid of an alias must not lose the mailbox.
	if given, err := address.Parse(addr); err != nil || given != a.Address {
		return errors.Join(err, fmt.Errorf("%s is an alias of the account %s: use address:remove, or that address", addr, a.Address))
	}
	return s.RemoveAccount(ctx, a.ID)
}

func setSendsAs(ctx context.Context, s *store.Store, addr, list string) error {
	a, err := findAccount(ctx, s, addr)
	if err != nil {
		return err
	}
	var domains []string
	if list != "none" {
		if domains, err = admin.SendsAs(strings.Split(list, ",")); err != nil {
			return err
		}
	}
	return s.UpdateAccount(ctx, a.ID, store.AccountUpdate{SendsAs: &domains})
}

func setLimit(ctx context.Context, s *store.Store, addr, text string) error {
	a, err := findAccount(ctx, s, addr)
	if err != nil {
		return err
	}
	n := store.DefaultLimit
	if text != "default" {
		if n, err = strconv.Atoi(text); err != nil || n < 0 {
			return fmt.Errorf("%q is not a number of recipients, or default", text)
		}
	}
	return s.UpdateAccount(ctx, a.ID, store.AccountUpdate{RecipientsPerHour: &n})
}

func removeAddress(ctx context.Context, s *store.Store, alias string) error {
	a, err := findAccount(ctx, s, alias)
	if err != nil {
		return err
	}
	given, err := address.Parse(alias)
	if err != nil {
		return err
	}
	return s.RemoveAddress(ctx, a.ID, given)
}

func listKeys(ctx context.Context, s *store.Store, out io.Writer) error {
	list, err := s.APIKeys(ctx)
	if err != nil {
		return err
	}
	for _, key := range list {
		used := "never used"
		if !key.LastUsedAt.IsZero() {
			used = "last used " + key.LastUsedAt.Format(time.DateOnly)
		}
		if _, err := fmt.Fprintf(out, "%s, made %s, %s\n", key.Name, key.CreatedAt.Format(time.DateOnly), used); err != nil {
			return err
		}
	}
	return nil
}

func addAddress(ctx context.Context, s *store.Store, existing, alias string) error {
	of, err := address.Parse(existing)
	if err != nil {
		return err
	}
	a, err := address.Parse(alias)
	if err != nil {
		return err
	}
	account, err := s.FindAccount(ctx, of)
	if err != nil {
		return fmt.Errorf("address %s: %w", of, err)
	}
	return s.AddAddress(ctx, account, a)
}

// newPassword asks for a password and gives its hash.
func newPassword(in io.Reader, out io.Writer) (string, error) {
	pw, err := readPassword(in, out)
	if err == nil {
		err = password.Check(pw)
	}
	if err != nil {
		return "", err
	}
	return password.Hash(pw), nil
}

// readPassword asks for it on a terminal, without showing it, or reads one line.
func readPassword(in io.Reader, out io.Writer) (string, error) {
	if f, ok := in.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		fmt.Fprint(out, "Password: ")
		pw, err := term.ReadPassword(int(f.Fd()))
		fmt.Fprintln(out)
		return string(pw), err
	}
	line, err := bufio.NewReader(in).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

// moveIntoSegments moves the mail that was kept as files into segments, as the worker does.
func moveIntoSegments(ctx context.Context, segments *segstore.Store, out io.Writer) error {
	if segments.Moved() {
		fmt.Fprintln(out, "no mail is kept as files here")
		return nil
	}
	start := time.Now()
	for more := true; more; {
		var err error
		if more, err = segments.Move(ctx); err != nil {
			return err
		}
	}
	if !segments.Moved() {
		return errors.New("not all mail is moved: another process is moving it now, or files are left that could not be moved (the log says which)")
	}
	fmt.Fprintf(out, "all mail is in segments now (%s)\n", time.Since(start).Round(time.Second))
	return nil
}

// syncDirectory takes over the directory now, and shows what it did.
func syncDirectory(ctx context.Context, s *server.Server, force bool, out io.Writer) error {
	d := s.Directory()
	if d == nil {
		return errors.New("MISIV_DIRECTORY_URL is not set: there is no directory to take over")
	}
	r, err := d.Sync(ctx, force)
	for _, skipped := range r.Skipped {
		fmt.Fprintln(out, "not taken over:", skipped)
	}
	fmt.Fprintf(out, "added %d, changed %d, gone %d, removed %d\n", r.Added, r.Changed, r.Gone, r.Removed)
	if errors.Is(err, store.ErrTooManyGone) {
		return fmt.Errorf("%w: nothing was done. If that is right, run directory:sync --force", err)
	}
	return err
}
