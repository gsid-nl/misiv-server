// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

// Command misiv-server is a mail server.
//
//	misiv-server [--config FILE] [serve]                    run the server
//	misiv-server [--config FILE] migrate                    only bring the database up to date
//	misiv-server [--config FILE] domain:add DOMAIN          receive mail for a domain
//	misiv-server [--config FILE] domain:dns DOMAIN          show the DNS records of a domain
//	misiv-server [--config FILE] account:add ADDRESS [NAME] make an account; asks for the password
//	misiv-server [--config FILE] address:add ACCOUNT ALIAS  add an address to the account of another
//	misiv-server [--config FILE] forward:add ADDRESS TO     send the mail for an address on to another
//	misiv-server [--config FILE] forward:remove ADDRESS TO  stop doing that
//	misiv-server [--config FILE] forward:keep ADDRESS yes|no  keep a copy of it in the mailbox, or not
//	misiv-server [--config FILE] forward:list [DOMAIN]      show what is sent on to where
//	misiv-server version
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
	"strings"
	"syscall"
	"unicode/utf8"

	"golang.org/x/term"

	"github.com/gsid-nl/misiv-server/internal/address"
	"github.com/gsid-nl/misiv-server/internal/config"
	"github.com/gsid-nl/misiv-server/internal/password"
	"github.com/gsid-nl/misiv-server/internal/server"
	"github.com/gsid-nl/misiv-server/internal/store"
)

// version is set at build time (-ldflags "-X main.version=...").
var version = "dev"

const usage = `misiv-server [--config FILE] COMMAND

  serve                     run the server (the default)
  migrate                   only bring the database up to date
  domain:add DOMAIN         receive mail for a domain
  domain:dns DOMAIN         show the DNS records the domain needs
  account:add ADDRESS [NAME]  make an account; asks for its password
  address:add ACCOUNT ALIAS   add the address ALIAS to the account with the address ACCOUNT
  forward:add ADDRESS TO      send the mail for ADDRESS, which can be a new one, on to the address TO
  forward:remove ADDRESS TO   stop doing that
  forward:keep ADDRESS yes|no keep a copy of it in the mailbox of ADDRESS (yes, the default), or not
  forward:list [DOMAIN]       show which addresses send their mail on, and to where
  version
`

func main() {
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
		"serve": {0, 0}, "migrate": {0, 0}, "version": {0, 0}, "help": {0, 0},
		"domain:add": {1, 1}, "domain:dns": {1, 1}, "account:add": {1, 2}, "address:add": {2, 2},
		"forward:add": {2, 2}, "forward:remove": {2, 2}, "forward:keep": {2, 2}, "forward:list": {0, 1},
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
	log := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: c.LogLevel}))
	if command == "serve" {
		return server.Run(ctx, c, version, log)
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
	case "account:add":
		name := ""
		if len(args) == 2 {
			name = args[1]
		}
		return addAccount(ctx, s.Store, args[0], name, in, out)
	case "address:add":
		return addAddress(ctx, s.Store, args[0], args[1])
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
	}
	return nil // migrate: Open did it
}

func addDomain(ctx context.Context, s *store.Store, name string) error {
	domain, err := address.Domain(name)
	if err != nil {
		return err
	}
	if err := s.AddDomain(ctx, domain); err != nil {
		return err
	}
	_, err = addKeys(ctx, s, domain)
	return err
}

func addAccount(ctx context.Context, s *store.Store, addr, name string, in io.Reader, out io.Writer) error {
	a, err := address.Parse(addr)
	if err != nil {
		return err
	}
	pw, err := readPassword(in, out)
	if err != nil {
		return err
	}
	if utf8.RuneCountInString(pw) < 8 {
		return errors.New("the password must have at least 8 characters")
	}
	_, err = s.AddAccount(ctx, store.NewAccount{Address: a, Name: name, PasswordHash: password.Hash(pw)})
	return err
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
