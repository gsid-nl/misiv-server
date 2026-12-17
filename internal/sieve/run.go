// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package sieve

import (
	"errors"
	"fmt"
	"io"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gsid-nl/misiv-server/internal/message"
)

// Message is the message a script looks at.
type Message struct {
	Header message.Header
	// Content is what Parse makes of it; nil when it has to be read.
	Content *message.Content
	// Bytes are those of the whole message, and BodyStart is where its body starts.
	Bytes     io.ReaderAt
	BodyStart int64
	Size      int64
}

// Envelope is what the server that sent the message said about it. From is empty for a
// message without a sender, such as a bounce.
type Envelope struct {
	From, To, Auth string
}

// Environment is what a script asks of the server and the account.
type Environment interface {
	MailboxExists(name string) bool
	// SpecialUseExists tells whether a mailbox, or any mailbox when it is empty, has all of
	// the uses, such as \Junk.
	SpecialUseExists(mailbox string, uses []string) bool
	MailboxIDExists(id string) bool
	// Duplicate tells whether a message with this key came in during the period.
	Duplicate(key string, period time.Duration) bool
	// Include gives another script of the account (or a global one): ErrNoScript when there
	// is none.
	Include(name string, global bool) (*Script, error)
	// Value is an item of the extension environment, such as host.
	Value(name string) (string, bool)
}

// ErrNoScript: there is no script with that name.
var ErrNoScript = errors.New("no such script")

// Input is what a script runs on.
type Input struct {
	Message  Message
	Envelope Envelope
	Now      time.Time
	// Zone is that of the server, for dates.
	Zone *time.Location
	// Spam is how sure the filter is that it is spam, from 0 to 1; nil when it did not look.
	Spam *float64
	// Virus is the result of the virus test: 0 when there was none, 1 clean, up to 5 when it
	// has a virus (RFC 5235).
	Virus int
	Env   Environment
}

// Result is what a script decided.
type Result struct {
	// Keep: the message goes to the inbox, with KeepFlags (IMAP flags and keywords).
	Keep      bool
	KeepFlags []string
	FileInto  []FileInto
	Redirects []Redirect
	Reject    *Reject
	Vacation  *Vacation
	Notify    []Notify
	// Message is the message as editheader, replace and enclose made it, for keep and
	// fileinto; nil when they did not change it.
	Message *Changed
	// Redirect is what redirect sends: Message, or the message as it was before enclose
	// (RFC 5703, 6). nil: the message as it came.
	Redirect *Changed
	// Duplicates are what the duplicate test has to remember once the message is delivered.
	Duplicates []Duplicate
	// Error is what went wrong while the script ran. Then the message is only kept.
	Error error
}

// FileInto puts the message in a mailbox.
type FileInto struct {
	Mailbox string
	Flags   []string
	// Create: make the mailbox when it is not there.
	Create bool
	// SpecialUse and MailboxID choose the mailbox before Mailbox, when there is one.
	SpecialUse string
	MailboxID  string
}

// Redirect sends the message on to another address.
type Redirect struct {
	Address string
}

// Reject refuses the message with a reason; Extended is ereject, which may refuse it in SMTP.
type Reject struct {
	Reason   string
	Extended bool
}

// Fcc is where a copy of an answer goes (RFC 8580).
type Fcc struct {
	Mailbox    string
	Flags      []string
	Create     bool
	SpecialUse string
	MailboxID  string
}

// Vacation is an answer while somebody is away (RFC 5230).
type Vacation struct {
	Reason    string
	Subject   string
	From      string
	Addresses []string
	// Period is how long a sender gets no second answer.
	Period time.Duration
	// MIME: the reason is a MIME entity, with its own header.
	MIME bool
	// Handle tells one vacation from another; empty when the script gives none.
	Handle string
	Fcc    *Fcc
}

// Notify is a notification (RFC 5435); only mailto is known.
type Notify struct {
	Method     string
	From       string
	Importance string
	Options    []string
	Message    string
	Fcc        *Fcc
}

// Duplicate is a key that the duplicate test looked for, to remember for Period. Refresh: it
// starts its period again, also when it was there.
type Duplicate struct {
	Key     string
	Period  time.Duration
	Refresh bool
}

// MaxRedirects is how many times a script can send a message on at most.
const MaxRedirects = 4

const (
	maxActions   = 32
	maxIncludes  = 10
	maxVariables = 255
	maxValue     = 4096
	// defaultVacation and the others are the periods when a script gives none, and the
	// bounds of what it may give.
	defaultVacation  = 7 * 24 * time.Hour
	minVacation      = 24 * time.Hour
	maxVacation      = 90 * 24 * time.Hour
	defaultDuplicate = 12 * time.Hour
	maxDuplicate     = 7 * 24 * time.Hour
	// maxBody is how much of a part the body test reads.
	maxBody = 1 << 20
)

// errRuntime is an error while a script runs.
type errRuntime struct{ text string }

func (e *errRuntime) Error() string { return e.text }

func runtimeError(format string, args ...any) error {
	return &errRuntime{text: fmt.Sprintf(format, args...)}
}

type control int

const (
	goOn control = iota
	stopAll
	returnHere
	// breakHere ends the foreverypart that breakTo names, or the inner one.
	breakHere
)

type frame struct {
	script  *Script
	vars    map[string]string
	globals map[string]bool
}

type runner struct {
	in        *Input
	res       *Result
	header    message.Header
	edited    bool
	flags     []string
	global    map[string]string
	matched   []string
	implicit  bool
	actions   int
	included  []string
	once      map[string]bool
	keepFlags []string
	kept      bool
	// body is the body that replace or enclose made; nil when it is that of the message.
	newBody *patched
	// current is the message as it is now, once a test or action needed it whole.
	current  *view
	loops    []*loop
	breakTo  string
	enclosed bool
	// system are the fields that replace added, which editheader leaves alone.
	system map[string]bool
}

// Run runs a script on a message.
func (s *Script) Run(in Input) *Result {
	if in.Zone == nil {
		in.Zone = time.UTC
	}
	if in.Now.IsZero() {
		in.Now = time.Now()
	}
	r := &runner{in: &in, res: &Result{}, header: in.Message.Header, global: map[string]string{}, implicit: true, once: map[string]bool{},
		system: map[string]bool{}}
	_, err := r.block(&frame{script: s, vars: map[string]string{}, globals: map[string]bool{}}, s.commands)
	if err == nil {
		err = r.conflicts()
	}
	if err != nil {
		return &Result{Keep: true, Error: err}
	}
	if r.implicit || r.kept {
		r.res.Keep = true
		r.res.KeepFlags = r.keepFlags
		if !r.kept {
			r.res.KeepFlags = r.flags
		}
	}
	r.res.Message = r.changed()
	if !r.enclosed {
		r.res.Redirect = r.res.Message
	}
	return r.res
}

func (r *runner) conflicts() error {
	if r.res.Reject == nil {
		return nil
	}
	if r.kept || len(r.res.FileInto) > 0 || len(r.res.Redirects) > 0 || r.res.Vacation != nil {
		return runtimeError("reject cannot be used with keep, fileinto, redirect or vacation")
	}
	return nil
}

func (r *runner) action() error {
	if r.actions++; r.actions > maxActions {
		return runtimeError("more than %d actions", maxActions)
	}
	return nil
}

func (r *runner) block(f *frame, list []*Command) (control, error) {
	done := false // an if or elsif before ran its block
	for _, cmd := range list {
		switch cmd.Name {
		case "if", "elsif":
			if cmd.Name == "elsif" && done {
				continue
			}
			ok, err := r.test(f, cmd.Tests[0])
			if err != nil {
				return goOn, err
			}
			if done = ok; !ok {
				continue
			}
			if c, err := r.block(f, cmd.Block); c != goOn || err != nil {
				return c, err
			}
			continue
		case "else":
			if !done {
				if c, err := r.block(f, cmd.Block); c != goOn || err != nil {
					return c, err
				}
			}
			continue
		}
		done = false
		c, err := r.command(f, cmd)
		if c != goOn || err != nil {
			return c, err
		}
	}
	return goOn, nil
}

// arg gives the strings of a positional argument, with the variables in them.
func (r *runner) arg(f *frame, a Arg) []string {
	out := make([]string, len(a.Strings))
	for i, s := range a.Strings {
		out[i] = r.expand(f, s)
	}
	return out
}

func (r *runner) one(f *frame, a Arg) string { return r.expand(f, a.Strings[0]) }

func (r *runner) tagString(f *frame, rd *read, name string) string {
	if a, ok := rd.tags[name]; ok {
		return r.one(f, a)
	}
	return ""
}

func (r *runner) tagStrings(f *frame, rd *read, name string) []string {
	if a, ok := rd.tags[name]; ok {
		return r.arg(f, a)
	}
	return nil
}

func (r *runner) command(f *frame, cmd *Command) (control, error) {
	rd := cmd.read
	switch cmd.Name {
	case "require":
	case "stop":
		return stopAll, nil
	case "return":
		return returnHere, nil
	case "keep":
		r.kept = true
		r.keepFlags = r.flagsFor(f, rd)
	case "discard":
		r.implicit = false
	case "redirect":
		to := strings.TrimSpace(r.one(f, rd.args[0]))
		if !strings.Contains(to, "@") || strings.ContainsAny(to, " \t\r\n<>") {
			return goOn, runtimeError("redirect: %q is not an address", to)
		}
		if !slices.ContainsFunc(r.res.Redirects, func(d Redirect) bool { return strings.EqualFold(d.Address, to) }) {
			if len(r.res.Redirects) == MaxRedirects {
				return goOn, runtimeError("more than %d redirects", MaxRedirects)
			}
			if err := r.action(); err != nil {
				return goOn, err
			}
			r.res.Redirects = append(r.res.Redirects, Redirect{Address: to})
		}
		if !rd.has("copy") {
			r.implicit = false
		}
	case "fileinto":
		into := FileInto{
			Mailbox: r.one(f, rd.args[0]), Flags: r.flagsFor(f, rd), Create: rd.has("create"),
			SpecialUse: r.tagString(f, rd, "specialuse"), MailboxID: r.tagString(f, rd, "mailboxid"),
		}
		if i := slices.IndexFunc(r.res.FileInto, func(o FileInto) bool { return o.Mailbox == into.Mailbox }); i >= 0 {
			r.res.FileInto[i] = into
		} else {
			if err := r.action(); err != nil {
				return goOn, err
			}
			r.res.FileInto = append(r.res.FileInto, into)
		}
		if !rd.has("copy") {
			r.implicit = false
		}
	case "reject", "ereject":
		if r.res.Reject != nil {
			return goOn, runtimeError("reject twice")
		}
		r.res.Reject = &Reject{Reason: r.one(f, rd.args[0]), Extended: cmd.Name == "ereject"}
		r.implicit = false
	case "vacation":
		return goOn, r.vacation(f, rd)
	case "setflag", "addflag", "removeflag":
		r.editFlags(f, cmd.Name, rd)
	case "set":
		return goOn, r.set(f, rd)
	case "global":
		for _, name := range rd.args[0].Strings {
			f.globals[strings.ToLower(name)] = true
		}
	case "include":
		return r.include(f, rd)
	case "notify":
		return goOn, r.notify(f, rd)
	case "addheader":
		r.addHeader(f, rd)
	case "deleteheader":
		return goOn, r.deleteHeader(f, rd)
	case "error":
		return goOn, runtimeError("%s", r.one(f, rd.args[0]))
	case "foreverypart":
		return r.forEveryPart(f, cmd)
	case "break":
		r.breakTo = rd.str("name")
		return breakHere, nil
	case "replace":
		return goOn, r.replace(f, rd)
	case "enclose":
		return goOn, r.enclose(f, rd)
	case "extracttext":
		return goOn, r.extractText(f, rd)
	default:
		return goOn, runtimeError("unknown command %s", cmd.Name)
	}
	return goOn, nil
}

// flagsFor gives the flags of keep or fileinto: those of :flags, or the internal variable.
func (r *runner) flagsFor(f *frame, rd *read) []string {
	if a, ok := rd.tags["flags"]; ok {
		return flagList(r.arg(f, a))
	}
	return slices.Clone(r.flags)
}

// flagList splits flags at spaces, without doubles (case does not count).
func flagList(list []string) []string {
	var out []string
	for _, s := range list {
		for flag := range strings.FieldsSeq(s) {
			if !slices.ContainsFunc(out, func(o string) bool { return strings.EqualFold(o, flag) }) {
				out = append(out, flag)
			}
		}
	}
	return out
}

func (r *runner) editFlags(f *frame, name string, rd *read) {
	list := flagList(r.arg(f, rd.args[len(rd.args)-1]))
	current := r.flags
	variable := ""
	if len(rd.args) == 2 {
		variable = rd.args[0].Strings[0]
		current = flagList([]string{r.lookup(f, variable)})
	}
	switch name {
	case "setflag":
		current = list
	case "addflag":
		current = flagList(append(slices.Clone(current), list...))
	case "removeflag":
		current = slices.DeleteFunc(slices.Clone(current), func(c string) bool {
			return slices.ContainsFunc(list, func(o string) bool { return strings.EqualFold(o, c) })
		})
	}
	if variable == "" {
		r.flags = current
	} else {
		r.store(f, variable, strings.Join(current, " "))
	}
}

func (r *runner) set(f *frame, rd *read) error {
	return r.store(f, rd.args[0].Strings[0], modify(rd, r.one(f, rd.args[1])))
}

// modify changes a value as the modifiers of set say.
func modify(rd *read, value string) string {
	// From the highest precedence down (RFC 5229, 4.1).
	switch {
	case rd.has("lower"):
		value = strings.ToLower(value)
	case rd.has("upper"):
		value = strings.ToUpper(value)
	}
	switch {
	case rd.has("lowerfirst") && value != "":
		value = strings.ToLower(value[:1]) + value[1:]
	case rd.has("upperfirst") && value != "":
		value = strings.ToUpper(value[:1]) + value[1:]
	}
	if rd.has("quotewildcard") {
		value = strings.NewReplacer(`\`, `\\`, `*`, `\*`, `?`, `\?`).Replace(value)
	}
	if rd.has("quoteregex") {
		value = quoteRegex(value)
	}
	if rd.has("encodeurl") {
		value = strings.ReplaceAll(url.QueryEscape(value), "+", "%20")
	}
	if rd.has("length") {
		value = strconv.Itoa(len([]rune(value)))
	}
	return value
}

func quoteRegex(s string) string {
	var b strings.Builder
	for _, c := range s {
		if strings.ContainsRune(`\.*+?^$|()[]{}`, c) {
			b.WriteByte('\\')
		}
		b.WriteRune(c)
	}
	return b.String()
}

func (r *runner) store(f *frame, name, value string) error {
	if len(value) > maxValue {
		value = value[:maxValue]
	}
	key := strings.ToLower(name)
	if rest, ok := strings.CutPrefix(key, "global."); ok {
		r.global[rest] = value
		return nil
	}
	if f.globals[key] {
		r.global[key] = value
		return nil
	}
	if _, ok := f.vars[key]; !ok && len(f.vars) >= maxVariables {
		return runtimeError("more than %d variables", maxVariables)
	}
	f.vars[key] = value
	return nil
}

func (r *runner) lookup(f *frame, name string) string {
	key := strings.ToLower(name)
	if n, err := strconv.Atoi(key); err == nil {
		if n < len(r.matched) {
			return r.matched[n]
		}
		return ""
	}
	if rest, ok := strings.CutPrefix(key, "global."); ok {
		return r.global[rest]
	}
	if f.globals[key] {
		return r.global[key]
	}
	return f.vars[key]
}

// expand puts the values of variables in a string (RFC 5229, 3).
func (r *runner) expand(f *frame, s string) string {
	if !f.script.have["variables"] || !strings.Contains(s, "${") {
		return s
	}
	var b strings.Builder
	for {
		start := strings.Index(s, "${")
		if start < 0 {
			b.WriteString(s)
			break
		}
		end := strings.IndexByte(s[start:], '}')
		if end < 0 {
			b.WriteString(s)
			break
		}
		name := s[start+2 : start+end]
		if !variableReference(name) {
			b.WriteString(s[:start+2])
			s = s[start+2:]
			continue
		}
		b.WriteString(s[:start])
		b.WriteString(r.lookup(f, name))
		s = s[start+end+1:]
	}
	out := b.String()
	if len(out) > maxValue {
		out = out[:maxValue]
	}
	return out
}

func variableReference(name string) bool {
	if name == "" {
		return false
	}
	if _, err := strconv.Atoi(name); err == nil {
		return true
	}
	return validVariable(name)
}

func (r *runner) include(f *frame, rd *read) (control, error) {
	name := r.one(f, rd.args[0])
	global := rd.has("global")
	key := strconv.FormatBool(global) + ":" + name
	if rd.has("once") && r.once[key] {
		return goOn, nil
	}
	if slices.Contains(r.included, key) {
		return goOn, runtimeError("include: %s includes itself", name)
	}
	if len(r.included) >= maxIncludes {
		return goOn, runtimeError("include: more than %d deep", maxIncludes)
	}
	if r.in.Env == nil {
		return goOn, runtimeError("include: no scripts")
	}
	script, err := r.in.Env.Include(name, global)
	if errors.Is(err, ErrNoScript) && rd.has("optional") {
		return goOn, nil
	}
	if err != nil {
		return goOn, runtimeError("include %s: %v", name, err)
	}
	r.once[key] = true
	r.included = append(r.included, key)
	c, err := r.block(&frame{script: script, vars: map[string]string{}, globals: map[string]bool{}}, script.commands)
	r.included = r.included[:len(r.included)-1]
	if c == returnHere {
		c = goOn
	}
	return c, err
}

func (r *runner) fcc(f *frame, rd *read) *Fcc {
	if !rd.has("fcc") {
		return nil
	}
	return &Fcc{
		Mailbox: r.tagString(f, rd, "fcc"), Flags: flagList(r.tagStrings(f, rd, "flags")), Create: rd.has("create"),
		SpecialUse: r.tagString(f, rd, "specialuse"), MailboxID: r.tagString(f, rd, "mailboxid"),
	}
}

func (r *runner) vacation(f *frame, rd *read) error {
	if r.res.Vacation != nil {
		return runtimeError("vacation twice")
	}
	v := &Vacation{
		Reason: r.one(f, rd.args[0]), Subject: r.tagString(f, rd, "subject"), From: r.tagString(f, rd, "from"),
		Addresses: r.tagStrings(f, rd, "addresses"), MIME: rd.has("mime"), Handle: r.tagString(f, rd, "handle"),
		Period: defaultVacation, Fcc: r.fcc(f, rd),
	}
	if a, ok := rd.tags["days"]; ok {
		v.Period = max(minVacation, min(maxVacation, time.Duration(a.Number)*24*time.Hour))
	}
	if a, ok := rd.tags["seconds"]; ok {
		v.Period = min(maxVacation, time.Duration(a.Number)*time.Second)
	}
	if err := r.action(); err != nil {
		return err
	}
	r.res.Vacation = v
	return nil
}

func (r *runner) notify(f *frame, rd *read) error {
	method := r.one(f, rd.args[0])
	if !validNotify(method) {
		return runtimeError("notify: %q is not a mailto: address", method)
	}
	n := Notify{
		Method: method, From: r.tagString(f, rd, "from"), Importance: r.tagString(f, rd, "importance"), Options: r.tagStrings(f, rd, "options"),
		Message: r.tagString(f, rd, "message"), Fcc: r.fcc(f, rd),
	}
	if n.Importance == "" {
		n.Importance = "2"
	}
	if slices.ContainsFunc(r.res.Notify, func(o Notify) bool { return o.Method == n.Method }) {
		return nil
	}
	if err := r.action(); err != nil {
		return err
	}
	r.res.Notify = append(r.res.Notify, n)
	return nil
}

// validNotify tells whether a method is a mailto: URI with an address (RFC 5436).
func validNotify(method string) bool {
	u, err := url.Parse(method)
	if err != nil || !strings.EqualFold(u.Scheme, "mailto") {
		return false
	}
	to := u.Opaque
	if to == "" {
		to = u.Query().Get("to")
	}
	to, _ = url.PathUnescape(to)
	for addr := range strings.SplitSeq(to, ",") {
		if !strings.Contains(addr, "@") {
			return false
		}
	}
	return to != ""
}

// protected are the fields that editheader leaves alone (RFC 5293, 6).
func protected(name string) bool {
	return strings.EqualFold(name, "received") || strings.EqualFold(name, "auto-submitted")
}

func (r *runner) addHeader(f *frame, rd *read) {
	name, value := r.one(f, rd.args[0]), r.one(f, rd.args[1])
	if protected(name) || !validFieldName(name) {
		return
	}
	value = strings.Join(strings.Fields(strings.ReplaceAll(value, "\r\n", " ")), " ")
	field := message.Field{Name: name, Raw: []byte(name + ": " + message.FormatText(value) + "\r\n")}
	h := slices.Clone(r.header)
	if rd.has("last") {
		h = append(h, field)
	} else {
		h = append(message.Header{field}, h...)
	}
	r.header, r.edited, r.current = h, true, nil
}

func (r *runner) deleteHeader(f *frame, rd *read) error {
	name := r.one(f, rd.args[0])
	if protected(name) || r.system[strings.ToLower(name)] {
		return nil
	}
	var m *matcher
	if len(rd.args) == 2 {
		var err error
		if m, err = newMatcher(rd, r.arg(f, rd.args[1])); err != nil {
			return err
		}
	}
	var positions []int
	for i, field := range r.header {
		if strings.EqualFold(field.Name, name) {
			positions = append(positions, i)
		}
	}
	if a, ok := rd.tags["index"]; ok {
		n := int(a.Number)
		if n < 1 || n > len(positions) {
			return nil
		}
		if rd.has("last") {
			positions = positions[len(positions)-n : len(positions)-n+1]
		} else {
			positions = positions[n-1 : n]
		}
	}
	remove := map[int]bool{}
	for _, i := range positions {
		if m != nil {
			if ok, _ := m.match([]string{fieldValue(r.header[i])}); !ok {
				continue
			}
		}
		remove[i] = true
	}
	if len(remove) == 0 {
		return nil
	}
	var h message.Header
	for i, field := range r.header {
		if !remove[i] {
			h = append(h, field)
		}
	}
	r.header, r.edited, r.current = h, true, nil
	return nil
}

func fieldValue(f message.Field) string { return message.DecodeWords(f.Value()) }

// values gives the fields of a header with these names, all of them or the one :index
// chooses.
func values(rd *read, header message.Header, names []string) []message.Field {
	var list []message.Field
	for _, name := range names {
		var fields []message.Field
		for _, field := range header {
			if strings.EqualFold(field.Name, strings.TrimSpace(name)) {
				fields = append(fields, field)
			}
		}
		if a, ok := rd.tags["index"]; ok {
			n := int(a.Number)
			if n < 1 || n > len(fields) {
				continue
			}
			if rd.has("last") {
				fields = fields[len(fields)-n : len(fields)-n+1]
			} else {
				fields = fields[n-1 : n]
			}
		}
		list = append(list, fields...)
	}
	return list
}

func (r *runner) test(f *frame, t *Test) (bool, error) {
	rd := t.read
	switch t.Name {
	case "true":
		return true, nil
	case "false":
		return false, nil
	case "not":
		ok, err := r.test(f, t.Tests[0])
		return !ok, err
	case "allof", "anyof":
		all := t.Name == "allof"
		for _, inner := range t.Tests {
			ok, err := r.test(f, inner)
			if err != nil {
				return false, err
			}
			if ok != all {
				return ok, nil
			}
		}
		return all, nil
	case "exists", "header", "address":
		headers, err := r.headers(rd)
		if err != nil {
			return false, err
		}
		names := r.arg(f, rd.args[0])
		for _, h := range headers {
			if ok, err := r.headerTest(f, t.Name, rd, h, names); ok || err != nil {
				return ok, err
			}
		}
		return false, nil
	case "size":
		size := r.in.Message.Size
		if r.edited || r.newBody != nil {
			v, err := r.view()
			if err != nil {
				return false, err
			}
			size = v.size
		}
		limit := int64(rd.args[0].Number)
		if rd.has("over") {
			return size > limit, nil
		}
		return size < limit, nil
	case "envelope":
		var values []string
		part := addressPartOf(rd)
		for _, name := range r.arg(f, rd.args[0]) {
			var addr string
			switch strings.ToLower(name) {
			case "from":
				addr = r.in.Envelope.From
			case "to":
				addr = r.in.Envelope.To
			case "auth":
				if addr = r.in.Envelope.Auth; addr == "" {
					continue
				}
			default:
				continue
			}
			if addr == "" {
				values = append(values, "")
			} else if v, ok := addressPart(addr, part); ok {
				values = append(values, v)
			}
		}
		return r.compare(f, rd, values, rd.args[1])
	case "body":
		values, err := r.body(f, rd)
		if err != nil {
			return false, err
		}
		return r.compare(f, rd, values, rd.args[0])
	case "string":
		values := slices.DeleteFunc(r.arg(f, rd.args[0]), func(s string) bool { return s == "" && rd.has("count") })
		return r.compare(f, rd, values, rd.args[1])
	case "hasflag":
		flags := r.flags
		if len(rd.args) == 2 {
			var list []string
			for _, name := range rd.args[0].Strings {
				list = append(list, r.lookup(f, name))
			}
			flags = flagList(list)
		}
		return r.compare(f, rd, flags, rd.args[len(rd.args)-1])
	case "environment":
		if r.in.Env == nil {
			return false, nil
		}
		value, ok := r.in.Env.Value(strings.ToLower(r.one(f, rd.args[0])))
		if !ok {
			return false, nil
		}
		return r.compare(f, rd, []string{value}, rd.args[1])
	case "mailboxexists":
		for _, name := range r.arg(f, rd.args[0]) {
			if r.in.Env == nil || !r.in.Env.MailboxExists(name) {
				return false, nil
			}
		}
		return true, nil
	case "specialuse_exists":
		mailbox := ""
		if len(rd.args) == 2 {
			mailbox = r.one(f, rd.args[0])
		}
		return r.in.Env != nil && r.in.Env.SpecialUseExists(mailbox, r.arg(f, rd.args[len(rd.args)-1])), nil
	case "mailboxidexists":
		for _, id := range r.arg(f, rd.args[0]) {
			if r.in.Env == nil || !r.in.Env.MailboxIDExists(id) {
				return false, nil
			}
		}
		return true, nil
	case "date":
		var dates []string
		part := strings.ToLower(r.one(f, rd.args[1]))
		zone, err := r.zone(f, rd)
		if err != nil {
			return false, err
		}
		for _, field := range values(rd, r.header, []string{r.one(f, rd.args[0])}) {
			at, ok := message.ParseDate(field.Value())
			if !ok {
				continue
			}
			if !rd.has("originalzone") {
				at = at.In(zone)
			}
			dates = append(dates, datePart(at, part))
		}
		return r.compare(f, rd, dates, rd.args[2])
	case "currentdate":
		zone, err := r.zone(f, rd)
		if err != nil {
			return false, err
		}
		return r.compare(f, rd, []string{datePart(r.in.Now.In(zone), strings.ToLower(r.one(f, rd.args[0])))}, rd.args[1])
	case "ihave":
		for _, e := range rd.args[0].Strings {
			if !f.script.known[strings.ToLower(e)] {
				return false, nil
			}
		}
		return true, nil
	case "duplicate":
		return r.duplicate(f, rd), nil
	case "valid_notify_method":
		for _, m := range r.arg(f, rd.args[0]) {
			if !validNotify(m) {
				return false, nil
			}
		}
		return true, nil
	case "notify_method_capability":
		if !validNotify(r.one(f, rd.args[0])) || !strings.EqualFold(r.one(f, rd.args[1]), "online") {
			return false, nil
		}
		return r.compare(f, rd, []string{"maybe"}, rd.args[2])
	case "spamtest":
		value := "0"
		if r.in.Spam != nil {
			if rd.has("percent") {
				value = strconv.Itoa(int(*r.in.Spam*100 + 0.5))
			} else {
				value = strconv.Itoa(1 + int(*r.in.Spam*9+0.5))
			}
		}
		return r.compare(f, rd, []string{value}, rd.args[0])
	case "virustest":
		return r.compare(f, rd, []string{strconv.Itoa(r.in.Virus)}, rd.args[0])
	}
	return false, runtimeError("unknown test %s", t.Name)
}

// headerTest runs exists, header or address on one header.
func (r *runner) headerTest(f *frame, name string, rd *read, h message.Header, names []string) (bool, error) {
	switch name {
	case "exists":
		for _, name := range names {
			if len(values(rd, h, []string{name})) == 0 {
				return false, nil
			}
		}
		return true, nil
	case "header":
		fields := values(rd, h, names)
		if rd.has("type") || rd.has("subtype") || rd.has("contenttype") || rd.has("param") {
			return r.compare(f, rd, r.mimeValues(f, rd, fields), rd.args[1])
		}
		var list []string
		for _, field := range fields {
			list = append(list, fieldValue(field))
		}
		return r.compare(f, rd, list, rd.args[1])
	}
	var list []string
	part := addressPartOf(rd)
	for _, field := range values(rd, h, names) {
		for _, a := range message.ParseAddresses(field.Value()) {
			if v, ok := addressPart(a.Email, part); ok {
				list = append(list, v)
			}
		}
	}
	return r.compare(f, rd, list, rd.args[1])
}

func (r *runner) zone(f *frame, rd *read) (*time.Location, error) {
	if z := r.tagString(f, rd, "zone"); z != "" {
		loc, ok := parseZone(z)
		if !ok {
			return nil, runtimeError("%q is not a time zone such as +0100", z)
		}
		return loc, nil
	}
	return r.in.Zone, nil
}

// compare matches values with keys, as the test says, and keeps the match variables.
func (r *runner) compare(f *frame, rd *read, values []string, keys Arg) (bool, error) {
	m, err := newMatcher(rd, r.arg(f, keys))
	if err != nil {
		return false, err
	}
	ok, vars := m.match(values)
	if ok && vars != nil && f.script.have["variables"] {
		r.matched = vars
	}
	return ok, nil
}

func addressPartOf(rd *read) string {
	for _, part := range []string{"localpart", "domain", "user", "detail"} {
		if rd.has(part) {
			return part
		}
	}
	return "all"
}

// addressPart gives a part of an address. The detail of one without a + is nothing at all.
func addressPart(addr, part string) (string, bool) {
	at := strings.LastIndexByte(addr, '@')
	local, domain := addr, ""
	if at >= 0 {
		local, domain = addr[:at], addr[at+1:]
	}
	switch part {
	case "localpart":
		return local, true
	case "domain":
		return domain, true
	case "user":
		user, _, _ := strings.Cut(local, "+")
		return user, true
	case "detail":
		_, detail, ok := strings.Cut(local, "+")
		return detail, ok
	}
	return addr, true
}

func (r *runner) duplicate(f *frame, rd *read) bool {
	var id string
	switch {
	case rd.has("uniqueid"):
		id = r.tagString(f, rd, "uniqueid")
	case rd.has("header"):
		if fields := values(&read{}, r.header, []string{r.tagString(f, rd, "header")}); len(fields) > 0 {
			id = fieldValue(fields[0])
		}
	default:
		if fields := values(&read{}, r.header, []string{"message-id"}); len(fields) > 0 {
			id = strings.TrimSpace(fields[0].Value())
		}
	}
	if id == "" || r.in.Env == nil {
		return false
	}
	period := defaultDuplicate
	if a, ok := rd.tags["seconds"]; ok {
		period = min(maxDuplicate, time.Duration(a.Number)*time.Second)
	}
	key := r.tagString(f, rd, "handle") + "\x00" + id
	seen := r.in.Env.Duplicate(key, period)
	r.res.Duplicates = append(r.res.Duplicates, Duplicate{Key: key, Period: period, Refresh: !seen || rd.has("last")})
	return seen
}

// body gives what the body test looks at.
func (r *runner) body(f *frame, rd *read) ([]string, error) {
	if r.in.Message.Bytes == nil && r.newBody == nil {
		return nil, nil
	}
	m, err := r.view()
	if err != nil {
		return nil, err
	}
	if rd.has("raw") {
		section, err := message.Section(m.r, m.bodyStart, min(m.size, m.bodyStart+maxBody))
		if err != nil {
			return nil, err
		}
		raw, err := io.ReadAll(section)
		return []string{string(raw)}, err
	}
	types := []string{"text"}
	text := true
	if a, ok := rd.tags["content"]; ok {
		types, text = r.arg(f, a), false
	}
	var out []string
	var walk func(p *message.Part) error
	walk = func(p *message.Part) error {
		if p == nil {
			return nil
		}
		for _, inner := range p.Parts {
			if err := walk(inner); err != nil {
				return err
			}
		}
		if p.Message != nil {
			return walk(p.Message.Body)
		}
		if p.Multipart() || !contentMatches(p.Type, types) {
			return nil
		}
		value, err := p.Text(m.r, maxBody)
		if err != nil {
			return err
		}
		if text && p.Type == "text/html" {
			value = message.HTMLText(strings.NewReader(value))
		}
		out = append(out, value)
		return nil
	}
	return out, walk(m.content.Body)
}

// contentMatches tells whether a type is one of the types of :content: "" is any, "text" is
// any text/, and "text/plain" only that one.
func contentMatches(contentType string, types []string) bool {
	main, _, _ := strings.Cut(contentType, "/")
	for _, t := range types {
		t = strings.ToLower(strings.TrimSpace(t))
		if t == "" || t == contentType || !strings.Contains(t, "/") && t == main {
			return true
		}
	}
	return false
}
