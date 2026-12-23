// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/gsid-nl/misiv-server/internal/address"
	"github.com/gsid-nl/misiv-server/internal/bayes"
)

// What a SpamPolicy does with spam, and how sure the filter that learns has to be.
const (
	SpamJunk   = "junk"
	SpamRefuse = "refuse"

	SpamLenient = "lenient"
	SpamNormal  = "normal"
	SpamStrict  = "strict"
)

// mostSenders is how many senders a list of a policy can have.
const mostSenders = 10000

// SpamPolicy is what an account, or every account of a domain, does with spam. The one of an
// account wins over the one of the domain that a message came to; the senders of both count, those
// of the account first.
type SpamPolicy struct {
	// Action is SpamJunk (the default) or SpamRefuse: spam is refused when every account that
	// gets it wants that, as a message is refused for all its recipients or for none.
	Action string `json:"action"`
	// Level is SpamLenient, SpamNormal (the default) or SpamStrict.
	Level string `json:"level"`
	// Allow are senders whose mail never goes to Junk, when it is sure that they wrote it: an
	// address, or a domain with the ones under it. Block are senders whose mail is refused, by the
	// address of the envelope.
	Allow []string `json:"allow"`
	Block []string `json:"block"`
}

// check makes the policy complete and its senders as they are kept.
func (p *SpamPolicy) check() error {
	if p.Action == "" {
		p.Action = SpamJunk
	}
	if p.Level == "" {
		p.Level = SpamNormal
	}
	if p.Action != SpamJunk && p.Action != SpamRefuse {
		return fmt.Errorf("%w: the action is %s or %s", ErrInvalid, SpamJunk, SpamRefuse)
	}
	if p.Level != SpamLenient && p.Level != SpamNormal && p.Level != SpamStrict {
		return fmt.Errorf("%w: the level is %s, %s or %s", ErrInvalid, SpamLenient, SpamNormal, SpamStrict)
	}
	seen := map[string]bool{}
	for _, list := range []*[]string{&p.Allow, &p.Block} {
		if len(*list) > mostSenders {
			return fmt.Errorf("%w: more than %d senders", ErrInvalid, mostSenders)
		}
		clean := make([]string, 0, len(*list))
		for _, s := range *list {
			sender, err := spamSender(s)
			if err != nil {
				return err
			}
			if seen[sender] {
				return fmt.Errorf("%w: %s is in the lists twice", ErrInvalid, sender)
			}
			seen[sender] = true
			clean = append(clean, sender)
		}
		slices.Sort(clean)
		*list = clean
	}
	return nil
}

// spamSender gives a sender of a list as it is kept: an address or a domain, in lower case.
func spamSender(s string) (string, error) {
	s = strings.TrimSpace(s)
	if strings.Contains(s, "@") {
		a, err := address.ParseRemote(s)
		if err != nil {
			return "", fmt.Errorf("%w: %v", ErrInvalid, err)
		}
		return strings.ToLower(a.String()), nil
	}
	domain, err := address.Domain(s)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	return strings.ToLower(domain), nil
}

// DomainSpamPolicy gives the policy of a domain. ErrNotFound is a domain that does not exist, or
// that has none.
func (s *Store) DomainSpamPolicy(ctx context.Context, domain string) (SpamPolicy, error) {
	id, err := s.domainID(ctx, domain)
	if err != nil {
		return SpamPolicy{}, err
	}
	return s.spamPolicy(ctx, "domain_id", id)
}

// SetDomainSpamPolicy gives a domain its policy, in place of the one it had.
func (s *Store) SetDomainSpamPolicy(ctx context.Context, domain string, p SpamPolicy) error {
	id, err := s.domainID(ctx, domain)
	if err != nil {
		return err
	}
	return s.setSpamPolicy(ctx, "domain_id", id, p)
}

// RemoveDomainSpamPolicy takes away the policy of a domain. ErrNotFound is one without.
func (s *Store) RemoveDomainSpamPolicy(ctx context.Context, domain string) error {
	id, err := s.domainID(ctx, domain)
	if err != nil {
		return err
	}
	return s.removeSpamPolicy(ctx, "domain_id", id)
}

// AccountSpamPolicy gives the policy of an account. ErrNotFound is one without.
func (s *Store) AccountSpamPolicy(ctx context.Context, account uint64) (SpamPolicy, error) {
	return s.spamPolicy(ctx, "account_id", account)
}

// SetAccountSpamPolicy gives an account its policy, in place of the one it had.
func (s *Store) SetAccountSpamPolicy(ctx context.Context, account uint64, p SpamPolicy) error {
	return s.setSpamPolicy(ctx, "account_id", account, p)
}

// RemoveAccountSpamPolicy takes away the policy of an account. ErrNotFound is one without.
func (s *Store) RemoveAccountSpamPolicy(ctx context.Context, account uint64) error {
	return s.removeSpamPolicy(ctx, "account_id", account)
}

func (s *Store) domainID(ctx context.Context, domain string) (uint64, error) {
	name, err := address.Domain(domain)
	if err != nil {
		return 0, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	var id uint64
	err = s.db.QueryRowContext(ctx, "SELECT id FROM domains WHERE name = ?", strings.ToLower(name)).Scan(&id)
	if err != nil {
		return 0, fmt.Errorf("domain %s: %w", name, notFound(err))
	}
	return id, nil
}

// column is domain_id or account_id.
func (s *Store) spamPolicy(ctx context.Context, column string, id uint64) (SpamPolicy, error) {
	var p SpamPolicy
	var policy uint64
	err := s.db.QueryRowContext(ctx, "SELECT id, action, level FROM spam_policies WHERE "+column+" = ?", id).Scan(&policy, &p.Action, &p.Level)
	if err != nil {
		return p, notFound(err)
	}
	rows, err := s.db.QueryContext(ctx, "SELECT sender, allow FROM spam_senders WHERE policy_id = ? ORDER BY sender", policy)
	if err != nil {
		return p, err
	}
	p.Allow, p.Block = []string{}, []string{}
	err = scanAll(rows, func() error {
		var sender string
		var allow bool
		err := rows.Scan(&sender, &allow)
		if allow {
			p.Allow = append(p.Allow, sender)
		} else {
			p.Block = append(p.Block, sender)
		}
		return err
	})
	return p, err
}

func (s *Store) setSpamPolicy(ctx context.Context, column string, id uint64, p SpamPolicy) error {
	if err := p.check(); err != nil {
		return err
	}
	return s.transaction(ctx, func(tx *sql.Tx) error {
		if column == "account_id" {
			if err := lockAccount(ctx, tx, id); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO spam_policies ("+column+", action, level) VALUES (?, ?, ?)"+s.dialect.OnDuplicate(column, "action = VALUES(action), level = VALUES(level)"),
			id, p.Action, p.Level); err != nil {
			return err
		}
		var policy uint64
		if err := tx.QueryRowContext(ctx, "SELECT id FROM spam_policies WHERE "+column+" = ?", id).Scan(&policy); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM spam_senders WHERE policy_id = ?", policy); err != nil {
			return err
		}
		var args []any
		for _, sender := range p.Allow {
			args = append(args, policy, sender, true)
		}
		for _, sender := range p.Block {
			args = append(args, policy, sender, false)
		}
		for part := range slices.Chunk(args, 3*chunk) {
			if _, err := tx.ExecContext(ctx, "INSERT INTO spam_senders (policy_id, sender, allow) VALUES "+marks(len(part)/3, "(?, ?, ?)"), part...); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Store) removeSpamPolicy(ctx context.Context, column string, id uint64) error {
	res, err := s.exec(ctx, "DELETE FROM spam_policies WHERE "+column+" = ?", id)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return errors.Join(err, ErrNotFound)
	}
	return nil
}

// spamRules is what holds for an account that gets a message: the policy of the account, or
// else of the domain it came to, and the senders of both.
type spamRules struct {
	action, level string
	// senders are those of the account first, the addresses before the domains.
	senders []listedSender
}

type listedSender struct {
	sender string
	allow  bool
}

// rulesFor gives the rules for an account that gets mail at an address in a domain, or nil when
// neither has a policy.
func (s *Store) rulesFor(ctx context.Context, account, domain uint64) (*spamRules, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT p.account_id IS NOT NULL, p.action, p.level, s.sender, s.allow
		FROM spam_policies p LEFT JOIN spam_senders s ON s.policy_id = p.id
		WHERE p.account_id = ? OR p.domain_id = ?
		ORDER BY p.account_id IS NOT NULL DESC, POSITION('@' IN s.sender) = 0, s.sender`, account, domain)
	if err != nil {
		return nil, err
	}
	var r *spamRules
	err = scanAll(rows, func() error {
		var own bool
		var action, level string
		var sender sql.NullString
		var allow sql.NullBool
		if err := rows.Scan(&own, &action, &level, &sender, &allow); err != nil {
			return err
		}
		if r == nil {
			// The first row is of the account, when it has one.
			r = &spamRules{action: action, level: level}
		}
		if sender.Valid {
			r.senders = append(r.senders, listedSender{sender.String, allow.Bool})
		}
		return nil
	})
	return r, err
}

// says tells whether the rules allow or block a sender: the first that names it counts.
func (r *spamRules) says(a address.Address) (allow, block bool) {
	if r == nil || a.Domain == "" {
		return false, false
	}
	full, domain := strings.ToLower(a.String()), strings.ToLower(a.Domain)
	for _, l := range r.senders {
		if l.sender == full || l.sender == domain || strings.HasSuffix(domain, "."+l.sender) {
			return l.allow, !l.allow
		}
	}
	return false, false
}

// limit is how sure the filter has to be that a message is spam: its own, or the one of everybody
// when the account did not teach its own enough.
func (r *spamRules) limit(own bool) float64 {
	level := SpamNormal
	if r != nil {
		level = r.level
	}
	switch {
	case level == SpamLenient:
		return bayes.Sure
	case level == SpamStrict && own:
		return 0.90
	case level == SpamStrict, own:
		return bayes.Spam
	}
	return bayes.Sure
}

// Block takes the accounts out of the route that refuse mail from a sender, with what they
// forward. It tells whether nobody is left to get it.
func (r *Route) Block(sender address.Address) (nobody bool) {
	for _, account := range slices.Clone(r.Accounts) {
		if _, block := r.rules[account].says(sender); block {
			r.Drop(account)
			r.Forwards = slices.DeleteFunc(slices.Clone(r.Forwards), func(f Forward) bool { return f.Account == account })
		}
	}
	return r.empty()
}

// Allowed gives the accounts that take everything from the author of the message: it never
// goes to their Junk.
func (r *Route) Allowed() []uint64 {
	var list []uint64
	for _, account := range r.Accounts {
		if allow, _ := r.rules[account].says(r.Author); allow {
			list = append(list, account)
		}
	}
	return list
}

// RefusesSpam tells whether everybody in the route refuses spam, given the accounts for which the
// message is spam: then it is refused. Nobody does when it goes on to another server as well.
func (r *Route) RefusesSpam(spam func(account uint64) bool) bool {
	if len(r.Accounts) == 0 || len(r.Forwards) > 0 {
		return false
	}
	for _, account := range r.Accounts {
		if rules := r.rules[account]; rules == nil || rules.action != SpamRefuse || !spam(account) {
			return false
		}
	}
	return true
}
