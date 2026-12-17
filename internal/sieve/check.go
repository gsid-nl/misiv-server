// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package sieve

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Extensions are those this package knows, as require names them.
var Extensions = []string{
	"body", "comparator-i;ascii-numeric", "comparator-i;unicode-casemap", "copy", "date", "duplicate", "editheader", "enclose",
	"encoded-character", "enotify", "envelope", "environment", "ereject", "extracttext", "fcc", "fileinto", "foreverypart", "ihave",
	"imap4flags", "include", "index", "mailbox", "mailboxid", "mime", "regex", "reject", "relational", "replace", "spamtest",
	"spamtestplus", "special-use", "subaddress", "vacation", "vacation-seconds", "variables", "virustest",
}

type kind int

const (
	kNone    kind = iota
	kString       // one string
	kStrings      // a string or a list of them
	kNumber
)

type tag struct {
	param kind
	ext   string
	// group: tags of one group exclude each other.
	group string
}

type spec struct {
	ext  string
	tags map[string]tag
	args []kind
	// lead and tail are how many of the first or the last arguments may be left out.
	lead, tail int
	// tests: 0 none, 1 one, 2 a list.
	tests int
	block bool
}

// read is what the arguments of a command or test say.
type read struct {
	tags map[string]Arg
	args []Arg
}

func (r *read) has(name string) bool { _, ok := r.tags[name]; return ok }

func (r *read) str(name string) string {
	if a, ok := r.tags[name]; ok && len(a.Strings) > 0 {
		return a.Strings[0]
	}
	return ""
}

func merge(sets ...map[string]tag) map[string]tag {
	all := map[string]tag{}
	for _, set := range sets {
		for k, v := range set {
			all[k] = v
		}
	}
	return all
}

var (
	comparatorTags = map[string]tag{"comparator": {param: kString, group: "comparator"}}
	matchTags      = map[string]tag{
		"is": {group: "match"}, "contains": {group: "match"}, "matches": {group: "match"}, "regex": {ext: "regex", group: "match"},
		"value": {param: kString, ext: "relational", group: "match"}, "count": {param: kString, ext: "relational", group: "match"},
	}
	addressTags = map[string]tag{
		"all": {group: "part"}, "localpart": {group: "part"}, "domain": {group: "part"},
		"user": {ext: "subaddress", group: "part"}, "detail": {ext: "subaddress", group: "part"},
	}
	indexTags   = map[string]tag{"index": {param: kNumber, ext: "index"}, "last": {ext: "index"}}
	compareTags = merge(comparatorTags, matchTags)
	fccTags     = map[string]tag{
		"fcc": {param: kString, ext: "fcc"}, "flags": {param: kStrings, ext: "imap4flags"}, "create": {ext: "mailbox"},
		"specialuse": {param: kString, ext: "special-use"}, "mailboxid": {param: kString, ext: "mailboxid"},
	}
)

var (
	// mimeTags are those of RFC 5703 that look at the parts of a message, and mimeOptions what
	// header looks at in a field.
	mimeTags    = map[string]tag{"mime": {ext: "mime"}, "anychild": {ext: "mime"}}
	mimeOptions = map[string]tag{
		"type": {ext: "mime", group: "mimeopt"}, "subtype": {ext: "mime", group: "mimeopt"}, "contenttype": {ext: "mime", group: "mimeopt"},
		"param": {param: kStrings, ext: "mime", group: "mimeopt"},
	}
)

var commands = map[string]spec{
	"require":  {args: []kind{kStrings}},
	"if":       {tests: 1, block: true},
	"elsif":    {tests: 1, block: true},
	"else":     {block: true},
	"stop":     {},
	"keep":     {tags: map[string]tag{"flags": {param: kStrings, ext: "imap4flags"}}},
	"discard":  {},
	"redirect": {tags: map[string]tag{"copy": {ext: "copy"}}, args: []kind{kString}},
	"fileinto": {ext: "fileinto", args: []kind{kString}, tags: map[string]tag{
		"copy": {ext: "copy"}, "flags": {param: kStrings, ext: "imap4flags"}, "create": {ext: "mailbox"},
		"specialuse": {param: kString, ext: "special-use"}, "mailboxid": {param: kString, ext: "mailboxid"},
	}},
	"reject":  {ext: "reject", args: []kind{kString}},
	"ereject": {ext: "ereject", args: []kind{kString}},
	"vacation": {ext: "vacation", args: []kind{kString}, tags: merge(fccTags, map[string]tag{
		"days": {param: kNumber, group: "period"}, "seconds": {param: kNumber, ext: "vacation-seconds", group: "period"},
		"subject": {param: kString}, "from": {param: kString}, "addresses": {param: kStrings}, "mime": {}, "handle": {param: kString},
	})},
	"setflag":    {ext: "imap4flags", args: []kind{kString, kStrings}, lead: 1},
	"addflag":    {ext: "imap4flags", args: []kind{kString, kStrings}, lead: 1},
	"removeflag": {ext: "imap4flags", args: []kind{kString, kStrings}, lead: 1},
	"set": {ext: "variables", args: []kind{kString, kString}, tags: map[string]tag{
		"lower": {group: "case"}, "upper": {group: "case"}, "lowerfirst": {group: "first"}, "upperfirst": {group: "first"},
		"quotewildcard": {}, "quoteregex": {ext: "regex"}, "length": {}, "encodeurl": {ext: "enotify"},
	}},
	"include": {ext: "include", args: []kind{kString}, tags: map[string]tag{
		"personal": {group: "location"}, "global": {group: "location"}, "once": {}, "optional": {},
	}},
	"return": {ext: "include"},
	"global": {ext: "include", args: []kind{kStrings}},
	"notify": {ext: "enotify", args: []kind{kString}, tags: merge(fccTags, map[string]tag{
		"from": {param: kString}, "importance": {param: kString}, "options": {param: kStrings}, "message": {param: kString},
	})},
	"addheader":    {ext: "editheader", args: []kind{kString, kString}, tags: map[string]tag{"last": {}}},
	"deleteheader": {ext: "editheader", args: []kind{kString, kStrings}, tail: 1, tags: merge(compareTags, map[string]tag{"index": {param: kNumber}, "last": {}})},
	"error":        {ext: "ihave", args: []kind{kString}},
	"foreverypart": {ext: "foreverypart", tags: map[string]tag{"name": {param: kString}}, block: true},
	"break":        {ext: "foreverypart", tags: map[string]tag{"name": {param: kString}}},
	"replace": {ext: "replace", args: []kind{kString}, tags: map[string]tag{
		"mime": {}, "subject": {param: kString}, "from": {param: kString},
	}},
	"enclose": {ext: "enclose", args: []kind{kString}, tags: map[string]tag{"subject": {param: kString}, "headers": {param: kStrings}}},
	"extracttext": {ext: "extracttext", args: []kind{kString}, tags: map[string]tag{
		"lower": {group: "case"}, "upper": {group: "case"}, "lowerfirst": {group: "first"}, "upperfirst": {group: "first"},
		"quotewildcard": {}, "quoteregex": {ext: "regex"}, "length": {}, "encodeurl": {ext: "enotify"}, "first": {param: kNumber},
	}},
}

var tests = map[string]spec{
	"address":       {tags: merge(compareTags, addressTags, indexTags, mimeTags), args: []kind{kStrings, kStrings}},
	"allof":         {tests: 2},
	"anyof":         {tests: 2},
	"not":           {tests: 1},
	"envelope":      {ext: "envelope", tags: merge(compareTags, addressTags), args: []kind{kStrings, kStrings}},
	"exists":        {tags: mimeTags, args: []kind{kStrings}},
	"false":         {},
	"true":          {},
	"header":        {tags: merge(compareTags, indexTags, mimeTags, mimeOptions), args: []kind{kStrings, kStrings}},
	"size":          {tags: map[string]tag{"over": {group: "size"}, "under": {group: "size"}}, args: []kind{kNumber}},
	"body":          {ext: "body", tags: merge(compareTags, map[string]tag{"raw": {group: "transform"}, "content": {param: kStrings, group: "transform"}, "text": {group: "transform"}}), args: []kind{kStrings}},
	"string":        {ext: "variables", tags: compareTags, args: []kind{kStrings, kStrings}},
	"hasflag":       {ext: "imap4flags", tags: compareTags, args: []kind{kStrings, kStrings}, lead: 1},
	"environment":   {ext: "environment", tags: compareTags, args: []kind{kString, kStrings}},
	"mailboxexists": {ext: "mailbox", args: []kind{kStrings}},
	"date": {ext: "date", tags: merge(compareTags, indexTags, map[string]tag{"zone": {param: kString, group: "zone"}, "originalzone": {group: "zone"}}),
		args: []kind{kString, kString, kStrings}},
	"currentdate": {ext: "date", tags: merge(compareTags, map[string]tag{"zone": {param: kString}}), args: []kind{kString, kStrings}},
	"ihave":       {ext: "ihave", args: []kind{kStrings}},
	"duplicate": {ext: "duplicate", tags: map[string]tag{
		"handle": {param: kString}, "header": {param: kString, group: "id"}, "uniqueid": {param: kString, group: "id"},
		"seconds": {param: kNumber}, "last": {},
	}},
	"valid_notify_method":      {ext: "enotify", args: []kind{kStrings}},
	"notify_method_capability": {ext: "enotify", tags: compareTags, args: []kind{kString, kString, kStrings}},
	"spamtest":                 {ext: "spamtest", tags: merge(compareTags, map[string]tag{"percent": {ext: "spamtestplus"}}), args: []kind{kString}},
	"virustest":                {ext: "virustest", tags: compareTags, args: []kind{kString}},
	"specialuse_exists":        {ext: "special-use", args: []kind{kString, kStrings}, lead: 1},
	"mailboxidexists":          {ext: "mailboxid", args: []kind{kStrings}},
}

var (
	comparators = map[string]string{"i;octet": "", "i;ascii-casemap": "", "i;ascii-numeric": "comparator-i;ascii-numeric", "i;unicode-casemap": "comparator-i;unicode-casemap"}
	relations   = []string{"gt", "ge", "lt", "le", "eq", "ne"}
	dateParts   = []string{"year", "month", "day", "date", "julian", "hour", "minute", "second", "time", "iso8601", "std11", "zone", "weekday"}
)

// readArgs sorts the arguments into tags and the rest, as the spec says.
func readArgs(name string, line int, s spec, args []Arg, have map[string]bool) (*read, error) {
	r := &read{tags: map[string]Arg{}}
	groups := map[string]string{}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a.Tag == "" {
			r.args = append(r.args, a)
			continue
		}
		if len(r.args) > 0 {
			return nil, errorAt(a.Line, "%s: the tag :%s comes after the other arguments", name, a.Tag)
		}
		t, ok := s.tags[a.Tag]
		if !ok || t.ext != "" && !have[t.ext] {
			if ok {
				return nil, errorAt(a.Line, "%s: :%s needs require %q", name, a.Tag, t.ext)
			}
			return nil, errorAt(a.Line, "%s does not know :%s", name, a.Tag)
		}
		if _, twice := r.tags[a.Tag]; twice {
			return nil, errorAt(a.Line, "%s: :%s twice", name, a.Tag)
		}
		if t.group != "" {
			if other, ok := groups[t.group]; ok {
				return nil, errorAt(a.Line, "%s: :%s and :%s together", name, other, a.Tag)
			}
			groups[t.group] = a.Tag
		}
		key := a.Tag
		if t.param != kNone {
			i++
			if i == len(args) || !fits(t.param, args[i]) {
				return nil, errorAt(a.Line, "%s: :%s needs %s", name, a.Tag, describe(t.param))
			}
			a = args[i]
		}
		r.tags[key] = a
	}
	n := len(s.args)
	if len(r.args) < n-s.lead-s.tail || len(r.args) > n {
		return nil, errorAt(line, "%s takes %s, not %d", name, count(s), len(r.args))
	}
	kinds := s.args
	if len(r.args) < n {
		if s.lead > 0 {
			kinds = kinds[n-len(r.args):]
		} else {
			kinds = kinds[:len(r.args)]
		}
	}
	for i, a := range r.args {
		if !fits(kinds[i], a) {
			return nil, errorAt(a.Line, "%s: argument %d is %s, not %s", name, i+1, a.kind(), describe(kinds[i]))
		}
	}
	return r, nil
}

func fits(k kind, a Arg) bool {
	switch k {
	case kString:
		return a.Strings != nil && len(a.Strings) == 1
	case kStrings:
		return a.Strings != nil
	case kNumber:
		return a.IsNumber
	}
	return false
}

func describe(k kind) string {
	switch k {
	case kString:
		return "a string"
	case kStrings:
		return "a string or a list of strings"
	}
	return "a number"
}

func count(s spec) string {
	n, least := len(s.args), len(s.args)-s.lead-s.tail
	switch {
	case n == 0:
		return "no arguments"
	case least == n && n == 1:
		return "one argument"
	case least == n:
		return strconv.Itoa(n) + " arguments"
	}
	return strconv.Itoa(least) + " to " + strconv.Itoa(n) + " arguments"
}

// checker checks a script.
type checker struct {
	have map[string]bool
	// known are the extensions of this server.
	known map[string]bool
	// loops are the names of the foreverypart loops around a command, the inner one last.
	loops []string
}

func (c *checker) commands(list []*Command, top bool) error {
	var previous string
	started := false
	for _, cmd := range list {
		s, ok := commands[cmd.Name]
		if !ok {
			return errorAt(cmd.Line, "unknown command %s", cmd.Name)
		}
		if cmd.Name == "require" {
			if !top || started {
				return errorAt(cmd.Line, "require must come before the other commands")
			}
		} else {
			started = true
		}
		if s.ext != "" && !c.have[s.ext] && !(cmd.Name == "global" && c.have["variables"] && c.have["include"]) {
			return errorAt(cmd.Line, "%s needs require %q", cmd.Name, s.ext)
		}
		if (cmd.Name == "elsif" || cmd.Name == "else") && previous != "if" && previous != "elsif" {
			return errorAt(cmd.Line, "%s without if", cmd.Name)
		}
		previous = cmd.Name
		r, err := readArgs(cmd.Name, cmd.Line, s, cmd.Args, c.have)
		if err != nil {
			return err
		}
		cmd.read = r
		if err := c.testCount(cmd.Name, cmd.Line, s, cmd.Tests); err != nil {
			return err
		}
		if s.block != (cmd.Block != nil) {
			if s.block {
				return errorAt(cmd.Line, "%s needs a block", cmd.Name)
			}
			return errorAt(cmd.Line, "%s has no block", cmd.Name)
		}
		if err := c.command(cmd); err != nil {
			return err
		}
		for _, t := range cmd.Tests {
			if err := c.test(t); err != nil {
				return err
			}
		}
		// The block of "if ihave" with an extension this server does not have never runs, and
		// may use it.
		if cmd.Block != nil && !c.unknownIhave(cmd) {
			if cmd.Name == "foreverypart" {
				c.loops = append(c.loops, r.str("name"))
			}
			err := c.commands(cmd.Block, false)
			if cmd.Name == "foreverypart" {
				c.loops = c.loops[:len(c.loops)-1]
			}
			if err != nil {
				return err
			}
		}
	}
	return nil
}

func (c *checker) unknownIhave(cmd *Command) bool {
	if len(cmd.Tests) != 1 || cmd.Tests[0].Name != "ihave" || len(cmd.Tests[0].Args) != 1 {
		return false
	}
	return slices.ContainsFunc(cmd.Tests[0].Args[0].Strings, func(e string) bool { return !c.known[e] })
}

func (c *checker) testCount(name string, line int, s spec, list []*Test) error {
	switch {
	case s.tests == 0 && list != nil:
		return errorAt(line, "%s takes no test", name)
	case s.tests == 1 && len(list) != 1:
		return errorAt(line, "%s takes one test", name)
	case s.tests == 2 && list == nil:
		return errorAt(line, "%s takes a list of tests", name)
	}
	return nil
}

func (c *checker) test(t *Test) error {
	s, ok := tests[t.Name]
	if !ok {
		return errorAt(t.Line, "unknown test %s", t.Name)
	}
	if s.ext != "" && !c.have[s.ext] {
		return errorAt(t.Line, "%s needs require %q", t.Name, s.ext)
	}
	r, err := readArgs(t.Name, t.Line, s, t.Args, c.have)
	if err != nil {
		return err
	}
	t.read = r
	if err := c.testCount(t.Name, t.Line, s, t.Tests); err != nil {
		return err
	}
	if err := c.compare(t.Name, t.Line, r); err != nil {
		return err
	}
	switch t.Name {
	case "size":
		if !r.has("over") && !r.has("under") {
			return errorAt(t.Line, "size needs :over or :under")
		}
	case "date", "currentdate":
		part := strings.ToLower(r.args[len(r.args)-2].Strings[0])
		if !slices.Contains(dateParts, part) && !hasVariables(part, c.have) {
			return errorAt(t.Line, "%s: unknown date part %q", t.Name, part)
		}
		if zone := r.str("zone"); zone != "" && !hasVariables(zone, c.have) {
			if _, ok := parseZone(zone); !ok {
				return errorAt(t.Line, "%s: %q is not a time zone such as +0100", t.Name, zone)
			}
		}
	}
	if r.has("anychild") && !r.has("mime") {
		return errorAt(t.Line, "%s: :anychild needs :mime", t.Name)
	}
	for _, option := range []string{"type", "subtype", "contenttype", "param"} {
		if r.has(option) && !r.has("mime") {
			return errorAt(t.Line, "%s: :%s needs :mime", t.Name, option)
		}
	}
	if r.has("last") && !r.has("index") && t.Name != "duplicate" {
		return errorAt(t.Line, "%s: :last needs :index", t.Name)
	}
	for _, inner := range t.Tests {
		if err := c.test(inner); err != nil {
			return err
		}
	}
	return nil
}

// compare checks the comparator and the match type of a test.
func (c *checker) compare(name string, line int, r *read) error {
	if cmp := r.str("comparator"); cmp != "" {
		ext, ok := comparators[strings.ToLower(cmp)]
		if !ok {
			return errorAt(line, "%s: unknown comparator %q", name, cmp)
		}
		if ext != "" && !c.have[ext] {
			return errorAt(line, "%s: the comparator %q needs require %q", name, cmp, ext)
		}
	}
	if strings.EqualFold(r.str("comparator"), "i;ascii-numeric") && (r.has("contains") || r.has("matches") || r.has("regex")) {
		return errorAt(line, "%s: i;ascii-numeric only compares, with :is, :value or :count", name)
	}
	for _, rel := range []string{"value", "count"} {
		if op := r.str(rel); r.has(rel) && !slices.Contains(relations, strings.ToLower(op)) {
			return errorAt(line, "%s: %q is not one of gt, ge, lt, le, eq and ne", name, op)
		}
	}
	if r.has("regex") && len(r.args) > 0 {
		for _, key := range r.args[len(r.args)-1].Strings {
			if hasVariables(key, c.have) {
				continue
			}
			if _, err := regexp.Compile(key); err != nil {
				return errorAt(line, "%s: the regular expression %q: %v", name, key, err)
			}
		}
	}
	return nil
}

func (c *checker) command(cmd *Command) error {
	r := cmd.read
	switch cmd.Name {
	case "set":
		if name := r.args[0].Strings[0]; !validVariable(name) {
			return errorAt(cmd.Line, "set: %q is not a name for a variable", name)
		}
	case "global":
		for _, name := range r.args[0].Strings {
			if !validVariable(name) || strings.Contains(name, ".") {
				return errorAt(cmd.Line, "global: %q is not a name for a variable", name)
			}
		}
	case "setflag", "addflag", "removeflag":
		if len(r.args) == 2 && !validVariable(r.args[0].Strings[0]) {
			return errorAt(cmd.Line, "%s: %q is not a name for a variable", cmd.Name, r.args[0].Strings[0])
		}
	case "break":
		if len(c.loops) == 0 {
			return errorAt(cmd.Line, "break is not in a foreverypart")
		}
		if name := r.str("name"); r.has("name") && !slices.Contains(c.loops, name) {
			return errorAt(cmd.Line, "break: no foreverypart around it has the name %q", name)
		}
	case "extracttext":
		if !c.have["variables"] {
			return errorAt(cmd.Line, "extracttext needs require %q", "variables")
		}
		if len(c.loops) == 0 {
			return errorAt(cmd.Line, "extracttext is not in a foreverypart")
		}
		if name := r.args[0].Strings[0]; !validVariable(name) {
			return errorAt(cmd.Line, "extracttext: %q is not a name for a variable", name)
		}
	case "include":
		if name := r.args[0].Strings[0]; strings.ContainsAny(name, "/\x00") || name == "" || name == "." || name == ".." {
			return errorAt(cmd.Line, "include: %q is not the name of a script", name)
		}
	case "deleteheader":
		if r.has("last") && !r.has("index") {
			return errorAt(cmd.Line, "deleteheader: :last needs :index")
		}
		if err := c.compare(cmd.Name, cmd.Line, r); err != nil {
			return err
		}
		fallthrough
	case "addheader":
		if name := r.args[0].Strings[0]; !validFieldName(name) && !hasVariables(name, c.have) {
			return errorAt(cmd.Line, "%s: %q is not the name of a header field", cmd.Name, name)
		}
	}
	return nil
}

// validVariable tells whether a name can be set: an identifier, with dots for a namespace.
func validVariable(name string) bool {
	if name == "" {
		return false
	}
	for part := range strings.SplitSeq(name, ".") {
		if part == "" || !identifierStart(part[0]) {
			return false
		}
		for i := range len(part) {
			if !identifierChar(part[i]) {
				return false
			}
		}
	}
	return true
}

func validFieldName(name string) bool {
	if name == "" || !utf8.ValidString(name) {
		return false
	}
	for i := range len(name) {
		if name[i] <= ' ' || name[i] >= 127 || name[i] == ':' {
			return false
		}
	}
	return true
}

func hasVariables(s string, have map[string]bool) bool {
	return have["variables"] && strings.Contains(s, "${")
}
