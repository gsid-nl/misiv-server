// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package jmap

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gsid-nl/misiv-server/internal/message"
	"github.com/gsid-nl/misiv-server/internal/outbox"
	"github.com/gsid-nl/misiv-server/internal/store"
)

const (
	// maxDelayedSend is how many seconds a message can wait before it goes: a month.
	maxDelayedSend = 30 * 24 * 60 * 60
	maxRecipients  = 1000
)

// submissionExtensions are those of SMTP that a client can use in an envelope.
var submissionExtensions = object{"FUTURERELEASE": []string{}, "DSN": []string{}, "SIZE": []string{}, "8BITMIME": []string{}, "SMTPUTF8": []string{}}

var submissionProperties = []string{
	"id", "identityId", "emailId", "threadId", "envelope", "sendAt", "undoStatus", "deliveryStatus", "dsnBlobIds", "mdnBlobIds",
}

// envelope is who a message is from and for, as the servers on the way see it.
type envelope struct {
	MailFrom envelopeAddress   `json:"mailFrom"`
	RcptTo   []envelopeAddress `json:"rcptTo"`
}

type envelopeAddress struct {
	Email      string             `json:"email"`
	Parameters map[string]*string `json:"parameters"`
}

const utcDate = "2006-01-02T15:04:05Z"

func undoStatus(b store.Submission) string {
	switch {
	case b.Canceled:
		return "canceled"
	case b.Final:
		return "final"
	}
	return "pending"
}

func submissionGet(ctx context.Context, c *call) (any, error) {
	var args getArgs
	if err := c.decode(&args); err != nil {
		return nil, err
	}
	properties, err := checkProperties(args.Properties, submissionProperties)
	if err != nil {
		return nil, err
	}
	state, err := c.h.Store.State(ctx, c.user.Account)
	if err != nil {
		return nil, err
	}
	var ids []string
	if args.IDs != nil {
		ids, err = uniqueIDs(*args.IDs)
	} else {
		var all []uint64
		if all, err = c.h.Store.FindSubmissions(ctx, c.user.Account, nil, nil); err == nil {
			ids, err = uniqueIDs(formatIDs(submissionPrefix, all))
		}
	}
	if err != nil {
		return nil, err
	}
	list, err := c.h.Store.Submissions(ctx, c.user.Account, numbers(submissionPrefix, ids))
	if err != nil {
		return nil, err
	}
	byID := map[string]store.Submission{}
	for _, b := range list {
		byID[formatID(submissionPrefix, b.ID)] = b
	}
	for _, n := range numbers(submissionPrefix, ids) {
		if id := formatID(submissionPrefix, n); byID[id].ID == 0 {
			if b, ok := c.waiting(n); ok {
				byID[id] = b
			}
		}
	}
	return c.get(state, ids, func(id string) (object, error) {
		b, ok := byID[id]
		if !ok {
			return nil, nil
		}
		o := make(object, len(properties))
		for _, p := range properties {
			switch p {
			case "id":
				o[p] = id
			case "identityId":
				o[p] = formatID(identityPrefix, b.Identity)
			case "emailId":
				o[p] = formatID(emailPrefix, b.Message)
			case "threadId":
				o[p] = formatID(threadPrefix, b.Thread)
			case "envelope":
				o[p] = json.RawMessage(b.Envelope)
			case "sendAt":
				o[p] = b.SendAt.UTC().Format(utcDate)
			case "undoStatus":
				o[p] = undoStatus(b)
			case "deliveryStatus":
				o[p] = deliveryStatus(b)
			case "dsnBlobIds", "mdnBlobIds":
				// Reports come in as messages of their own.
				o[p] = []string{}
			}
		}
		return o, nil
	})
}

// waiting gives a submission that is still in the queue folder: the role queue did not add it
// yet.
func (c *call) waiting(id uint64) (store.Submission, bool) {
	if c.h.Folder == nil {
		return store.Submission{}, false
	}
	e, ok := c.h.Folder.Waiting(id)
	if !ok || e.Out == nil || e.Out.Submission == nil || e.Out.Account != c.user.Account {
		return store.Submission{}, false
	}
	b := store.Submission{ID: id, NewSubmission: *e.Out.Submission, SendAt: e.Out.SendAt, Final: !e.Out.SendAt.After(time.Now())}
	for _, r := range e.Out.Recipients {
		b.Recipients = append(b.Recipients, store.SubmissionRecipient{Address: r.Address.String()})
	}
	return b, true
}

func deliveryStatus(b store.Submission) any {
	if undoStatus(b) != "final" {
		return nil
	}
	status := object{}
	for _, r := range b.Recipients {
		reply, delivered := r.Reply, "queued"
		switch {
		case r.State == store.Failed:
			delivered = "no"
		case r.State == store.Delivered && r.Local:
			delivered = "yes"
		case r.State == store.Delivered:
			// The next server has it, and does not tell what becomes of it.
			delivered = "unknown"
		case reply == "":
			reply = "250 2.0.0 In the queue"
		}
		status[r.Address] = object{"smtpReply": reply, "delivered": delivered, "displayed": "unknown"}
	}
	return status
}

func submissionChanges(ctx context.Context, c *call) (any, error) {
	result, _, err := c.changes(ctx, store.KindSubmission, submissionPrefix)
	return result, err
}

// submissionFilter is a condition, or the operator AND with a list of those.
type submissionFilter struct {
	Operator   string             `json:"operator"`
	Conditions []submissionFilter `json:"conditions"`

	IdentityIDs *[]string `json:"identityIds"`
	EmailIDs    *[]string `json:"emailIds"`
	ThreadIDs   *[]string `json:"threadIds"`
	UndoStatus  *string   `json:"undoStatus"`
	Before      *string   `json:"before"`
	After       *string   `json:"after"`
}

func (f submissionFilter) conditions() (list []store.SubmissionFilter, err error) {
	switch f.Operator {
	case "AND":
		for _, condition := range f.Conditions {
			more, err := condition.conditions()
			if err != nil {
				return nil, err
			}
			list = append(list, more...)
		}
		return list, nil
	case "OR", "NOT":
		return nil, &methodError{"unsupportedFilter", "sent messages are only found with AND"}
	case "":
	default:
		return nil, invalidArguments("the operator %q is not known", f.Operator)
	}
	ids := func(prefix byte, list *[]string) []uint64 {
		if list == nil {
			return nil
		}
		return append([]uint64{}, numbers(prefix, *list)...)
	}
	condition := store.SubmissionFilter{
		Identities: ids(identityPrefix, f.IdentityIDs), Messages: ids(emailPrefix, f.EmailIDs), Threads: ids(threadPrefix, f.ThreadIDs),
	}
	if f.UndoStatus != nil {
		if condition.Status = *f.UndoStatus; !slices.Contains([]string{"pending", "final", "canceled"}, condition.Status) {
			return nil, invalidArguments("there is no undoStatus %q", condition.Status)
		}
	}
	for _, t := range []struct {
		text *string
		to   *time.Time
	}{{f.Before, &condition.Before}, {f.After, &condition.After}} {
		if t.text != nil {
			if *t.to, err = parseTime(*t.text); err != nil {
				return nil, invalidArguments("%q is not a date", *t.text)
			}
		}
	}
	return []store.SubmissionFilter{condition}, nil
}

func submissionQuery(ctx context.Context, c *call) (any, error) {
	var args queryArgs
	if err := c.decode(&args); err != nil {
		return nil, err
	}
	var conditions []store.SubmissionFilter
	if !isNull(args.Filter) {
		var filter submissionFilter
		d := json.NewDecoder(bytes.NewReader(args.Filter))
		d.DisallowUnknownFields()
		if err := d.Decode(&filter); err != nil {
			return nil, &methodError{"unsupportedFilter", strings.TrimPrefix(err.Error(), "json: ")}
		}
		var err error
		if conditions, err = filter.conditions(); err != nil {
			return nil, err
		}
	}
	var order []store.SubmissionOrder
	for _, s := range args.Sort {
		if err := s.check(); err != nil {
			return nil, err
		}
		// The standard calls it sentAt here, and sendAt everywhere else.
		by, ok := map[string]string{"emailId": "message", "threadId": "thread", "sentAt": "sent", "sendAt": "sent"}[s.Property]
		if !ok {
			return nil, &methodError{"unsupportedSort", "sent messages are sorted by emailId, threadId and sentAt"}
		}
		order = append(order, store.SubmissionOrder{By: by, Descending: s.descending()})
	}
	state, err := c.h.Store.State(ctx, c.user.Account)
	if err != nil {
		return nil, err
	}
	ids, err := c.h.Store.FindSubmissions(ctx, c.user.Account, conditions, order)
	if err != nil {
		return nil, err
	}
	return args.window(c, state, false, formatIDs(submissionPrefix, ids))
}

func submissionSet(ctx context.Context, c *call) (any, error) {
	var args struct {
		setArgs
		OnSuccessUpdateEmail  map[string]map[string]json.RawMessage `json:"onSuccessUpdateEmail"`
		OnSuccessDestroyEmail []string                              `json:"onSuccessDestroyEmail"`
	}
	if err := c.decode(&args); err != nil {
		return nil, err
	}
	if len(args.Create) > 0 && !c.user.MaySend() {
		return nil, &methodError{"forbidden", "This account cannot send mail now."}
	}
	ctx, result, err := c.begin(ctx, len(args.Create)+len(args.Update)+len(args.Destroy), args.IfInState)
	if err != nil {
		return nil, err
	}
	// The emails of those that went well, by the ID a client can name them with.
	emails := map[string]string{}
	var identities []store.Identity
	if len(args.Create) > 0 {
		if identities, err = c.h.Store.Identities(ctx, c.user.Account); err != nil {
			return nil, err
		}
	}
	for _, id := range slices.Sorted(maps.Keys(args.Create)) {
		made, email, failed, err := c.createSubmission(ctx, args.Create[id], identities)
		if err != nil {
			return nil, err
		}
		if c.putCreated(&result.outcome, id, made, failed); failed == nil {
			emails["#"+id], emails[made["id"].(string)] = email, email
		}
	}

	known := map[string]store.Submission{}
	if destroy := c.resolveDestroy(args.Destroy, &result.outcome); len(args.Update)+len(destroy) > 0 {
		var ids []string
		for id := range args.Update {
			found, _ := c.real(id)
			ids = append(ids, found)
		}
		list, err := c.h.Store.Submissions(ctx, c.user.Account, numbers(submissionPrefix, append(ids, destroy...)))
		if err != nil {
			return nil, err
		}
		for _, b := range list {
			known[formatID(submissionPrefix, b.ID)] = b
		}
		for _, id := range slices.Sorted(maps.Keys(args.Update)) {
			found, _ := c.real(id)
			b, ok := known[found]
			failed := &setError{Type: "notFound"}
			if ok {
				if failed, err = c.updateSubmission(ctx, b, args.Update[id]); err != nil {
					return nil, err
				}
			}
			if failed != nil {
				put(&result.NotUpdated, id, failed)
				continue
			}
			put(&result.Updated, id, nil)
			emails[id] = formatID(emailPrefix, b.Message)
		}
		for _, id := range destroy {
			b, ok := known[id]
			err := store.ErrNotFound
			if ok {
				err = c.h.Store.DestroySubmission(ctx, c.user.Account, b.ID)
			}
			switch {
			case isNotFound(err):
				put(&result.NotDestroyed, id, &setError{Type: "notFound"})
			case err != nil:
				return nil, err
			default:
				result.Destroyed = append(result.Destroyed, id)
				emails[id] = formatID(emailPrefix, b.Message)
			}
		}
	}

	update, destroyEmails := map[string]map[string]json.RawMessage{}, []string{}
	for _, id := range slices.Sorted(maps.Keys(args.OnSuccessUpdateEmail)) {
		if email, ok := emails[id]; ok {
			if update[email] == nil {
				update[email] = map[string]json.RawMessage{}
			}
			maps.Copy(update[email], args.OnSuccessUpdateEmail[id])
		}
	}
	for _, id := range args.OnSuccessDestroyEmail {
		if email, ok := emails[id]; ok && !slices.Contains(destroyEmails, email) {
			destroyEmails = append(destroyEmails, email)
		}
	}
	if len(update)+len(destroyEmails) > 0 {
		c.next = append(c.next, invocation{name: "Email/set", args: encode(object{"accountId": c.accountID(), "update": update, "destroy": destroyEmails})})
	}
	return result.end(), nil
}

// updateSubmission takes a message back, which is all that can change.
func (c *call) updateSubmission(ctx context.Context, b store.Submission, properties map[string]json.RawMessage) (*setError, error) {
	for name, value := range properties {
		var status string
		if name != "undoStatus" || json.Unmarshal(value, &status) != nil || status != "canceled" && status != undoStatus(b) {
			return invalidProperty(name, "Only undoStatus can change, to canceled."), nil
		}
		if status != "canceled" {
			continue
		}
		switch err := c.h.Store.CancelSubmission(ctx, c.user.Account, b.ID); {
		case errors.Is(err, store.ErrTooLate):
			return &setError{Type: "cannotUnsend", Description: "The message is sent already."}, nil
		case isNotFound(err):
			return &setError{Type: "notFound"}, nil
		case err != nil:
			return nil, err
		}
	}
	return nil, nil
}

// createSubmission sends a message. It also gives the ID of the email.
func (c *call) createSubmission(ctx context.Context, properties map[string]json.RawMessage, identities []store.Identity) (made object, email string, failed *setError, err error) {
	refuse := func(failed *setError) (object, string, *setError, error) { return nil, "", failed, nil }
	var given struct {
		identity, email string
		envelope        *envelope
	}
	for _, name := range slices.Sorted(maps.Keys(properties)) {
		var err error
		switch value := properties[name]; name {
		case "identityId":
			err = json.Unmarshal(value, &given.identity)
		case "emailId":
			err = json.Unmarshal(value, &given.email)
		case "envelope":
			d := json.NewDecoder(bytes.NewReader(value))
			d.DisallowUnknownFields()
			var both struct {
				MailFrom *envelopeAddress   `json:"mailFrom"`
				RcptTo   *[]envelopeAddress `json:"rcptTo"`
			}
			if err = d.Decode(&both); err != nil || isNull(value) {
				break
			}
			if both.MailFrom == nil || both.RcptTo == nil {
				err = errors.New("it must have mailFrom and rcptTo")
				break
			}
			given.envelope = &envelope{*both.MailFrom, *both.RcptTo}
		default:
			err = errors.New("it cannot be set")
		}
		if err != nil {
			return refuse(invalidProperty(name, "%s", strings.TrimPrefix(err.Error(), "json: ")))
		}
	}
	found, _ := c.real(given.identity)
	number, _ := parseID(identityPrefix, found)
	at := slices.IndexFunc(identities, func(i store.Identity) bool { return i.ID == number })
	if at < 0 {
		return refuse(invalidProperty("identityId", "There is no such identity."))
	}
	email, _ = c.real(given.email)
	messageID, ok := parseID(emailPrefix, email)
	var e store.Email
	if ok {
		emails, err := c.h.Store.Emails(ctx, c.user.Account, []uint64{messageID}, false)
		if err != nil {
			return nil, "", nil, err
		}
		e, ok = emails[messageID]
	}
	if !ok {
		return refuse(invalidProperty("emailId", "There is no such email."))
	}
	file, err := c.h.Store.OpenKnownBlob(ctx, e.Blob.ID)
	if err != nil {
		return nil, "", nil, err
	}
	defer file.Close()

	m := outbox.Message{Account: c.user.Account, UTF8: true, Content: file, Blob: e.Blob}
	to := given.envelope
	if to == nil {
		if to, err = c.envelopeOf(ctx, file, identities[at]); errors.Is(err, message.ErrHeader) {
			return refuse(&setError{Type: "invalidEmail", Description: err.Error()})
		} else if err != nil {
			return nil, "", nil, err
		}
	}
	if failed, err := c.address(ctx, &m, *to); failed != nil || err != nil {
		return nil, "", failed, err
	}
	m.Submission = &store.NewSubmission{Identity: number, Message: messageID, Thread: e.Thread, Envelope: string(encode(to))}

	sent, err := c.h.Outbox.Send(ctx, m)
	switch {
	case errors.Is(err, outbox.ErrSender):
		return refuse(&setError{Type: "forbiddenMailFrom", Description: "The sender is not an address of this account."})
	case errors.Is(err, outbox.ErrFrom):
		return refuse(&setError{Type: "forbiddenFrom", Description: "The address in From is not one of this account."})
	case errors.Is(err, outbox.ErrTooMany):
		return refuse(&setError{Type: "forbiddenToSend", Description: "This account sent to too many recipients in the last hour. Try again later."})
	case errors.Is(err, message.ErrAuthor):
		return refuse(&setError{Type: "invalidEmail", Description: err.Error(), Properties: []string{"from"}})
	case errors.Is(err, message.ErrHeader):
		return refuse(&setError{Type: "invalidEmail", Description: err.Error()})
	case err != nil:
		return nil, "", nil, err
	}
	c.h.Log.Info("message accepted", "id", sent.ID, "account", m.Account, "login", c.user.Address.String(), "from", m.Sender, "recipients", len(m.Recipients),
		"message_id", sent.MessageID, "size", sent.Size)
	b := store.Submission{Final: m.SendAt.IsZero()}
	made = object{
		"id": formatID(submissionPrefix, sent.ID), "threadId": formatID(threadPrefix, e.Thread), "sendAt": sent.SendAt.UTC().Format(utcDate), "undoStatus": undoStatus(b),
		"deliveryStatus": nil, "dsnBlobIds": []string{}, "mdnBlobIds": []string{},
	}
	if given.envelope == nil {
		made["envelope"] = to
	}
	return made, email, nil, nil
}

// envelopeOf makes the envelope of a message from its header, as RFC 8621 (section 7.5) says.
func (c *call) envelopeOf(ctx context.Context, file io.ReaderAt, identity store.Identity) (*envelope, error) {
	header, err := message.ParseHeader(io.NewSectionReader(file, 0, 1<<62))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", message.ErrHeader, err)
	}
	e := &envelope{MailFrom: envelopeAddress{Email: identity.Email}, RcptTo: []envelopeAddress{}}
	for _, name := range []string{"Sender", "From"} {
		fields := header.All(name)
		if len(fields) == 0 {
			continue
		}
		if list := message.ParseAddresses(fields[len(fields)-1].Value()); len(list) > 0 {
			err := c.h.Outbox.MaySendAs(ctx, c.user.Account, list[0].Email)
			if err == nil {
				e.MailFrom.Email = list[0].Email
			} else if !errors.Is(err, outbox.ErrSender) {
				return nil, err
			}
		}
		break
	}
	seen := map[string]bool{}
	for _, name := range []string{"To", "Cc", "Bcc"} {
		for _, f := range header.All(name) {
			for _, a := range message.ParseAddresses(f.Value()) {
				if key := strings.ToLower(a.Email); !seen[key] {
					seen[key] = true
					e.RcptTo = append(e.RcptTo, envelopeAddress{Email: a.Email})
				}
			}
		}
	}
	return e, nil
}

// address puts an envelope on a message.
func (c *call) address(ctx context.Context, m *outbox.Message, e envelope) (*setError, error) {
	m.Sender = e.MailFrom.Email
	for _, name := range slices.Sorted(maps.Keys(e.MailFrom.Parameters)) {
		if err := mailParameter(m, strings.ToUpper(name), e.MailFrom.Parameters[name], time.Now()); err != nil {
			return invalidProperty("envelope", "The parameter %s: %v", name, err), nil
		}
	}
	if len(e.RcptTo) == 0 {
		return &setError{Type: "noRecipients", Description: "The message is for nobody."}, nil
	}
	if len(e.RcptTo) > maxRecipients {
		return &setError{Type: "tooManyRecipients", MaxRecipients: maxRecipients}, nil
	}
	var wrong []string
	for _, to := range e.RcptTo {
		addr, err := c.h.Outbox.Recipient(ctx, to.Email)
		if errors.Is(err, outbox.ErrAddress) || errors.Is(err, outbox.ErrNoUser) {
			wrong = append(wrong, to.Email)
			continue
		}
		if err != nil {
			return nil, err
		}
		r := store.NewRecipient{Address: addr, Notify: store.NotifyFailure}
		for name, value := range to.Parameters {
			if err := recipientParameter(&r, strings.ToUpper(name), value); err != nil {
				return invalidProperty("envelope", "The parameter %s: %v", name, err), nil
			}
		}
		m.Recipients = append(m.Recipients, r)
	}
	if len(wrong) > 0 {
		return &setError{Type: "invalidRecipients", Description: "These addresses are not valid, or do not exist.", InvalidRecipients: wrong}, nil
	}
	return nil, nil
}

var errParameter = errors.New("this value is not valid")

// mailParameter takes a parameter of MAIL FROM.
func mailParameter(m *outbox.Message, name string, value *string, now time.Time) error {
	text := ""
	if value != nil {
		text = *value
	}
	latest := now.Add(maxDelayedSend * time.Second)
	if !m.SendAt.IsZero() && strings.HasPrefix(name, "HOLD") {
		return errors.New("there can be only one time to send")
	}
	switch name {
	case "HOLDFOR":
		seconds, err := strconv.ParseUint(text, 10, 32)
		if err != nil || seconds > maxDelayedSend {
			return fmt.Errorf("it must be a number of seconds up to %d", maxDelayedSend)
		}
		if seconds > 0 {
			m.SendAt = now.Add(time.Duration(seconds) * time.Second)
		}
	case "HOLDUNTIL":
		at, err := parseTime(text)
		if err != nil || at.After(latest) {
			return errors.New("it must be a date within 30 days")
		}
		if at.After(now) {
			m.SendAt = at
		}
	case "RET":
		if !slices.Contains([]string{"FULL", "HDRS"}, strings.ToUpper(text)) {
			return errParameter
		}
		m.HeaderOnly = strings.EqualFold(text, "HDRS")
	case "ENVID":
		if text == "" || len(text) > 100 || strings.ContainsFunc(text, func(r rune) bool { return r < ' ' || r > '~' }) {
			return errParameter
		}
		m.EnvelopeID = text
	case "BODY", "SIZE", "SMTPUTF8":
		// The server sees these in the message itself.
	default:
		return errors.New("the server does not know it")
	}
	return nil
}

// recipientParameter takes a parameter of RCPT TO.
func recipientParameter(r *store.NewRecipient, name string, value *string) error {
	text := ""
	if value != nil {
		text = *value
	}
	switch name {
	case "NOTIFY":
		r.Notify = 0
		if strings.EqualFold(text, "NEVER") {
			return nil
		}
		for word := range strings.SplitSeq(strings.ToUpper(text), ",") {
			n, ok := map[string]store.Notify{"SUCCESS": store.NotifySuccess, "FAILURE": store.NotifyFailure, "DELAY": store.NotifyDelay}[word]
			if !ok {
				return errParameter
			}
			r.Notify |= n
		}
	case "ORCPT":
		kind, address, ok := strings.Cut(text, ";")
		if !ok || !strings.EqualFold(kind, "rfc822") && !strings.EqualFold(kind, "utf-8") || address == "" || len(text) > 500 ||
			strings.ContainsFunc(text, func(r rune) bool { return r < ' ' || r == 0x7f }) {
			return errParameter
		}
		r.Original = text
	default:
		return errors.New("the server does not know it")
	}
	return nil
}
