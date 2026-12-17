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
	"mime"
	"net/http"
	"runtime/debug"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/gsid-nl/misiv-server/internal/auth"
	"github.com/gsid-nl/misiv-server/internal/store"
)

// methods are what a client can call, with the capability it has to ask for.
var methods map[string]method

type method struct {
	capability string
	run        func(ctx context.Context, c *call) (any, error)
}

func init() {
	methods = map[string]method{
		"Core/echo":            {coreCapability, func(_ context.Context, c *call) (any, error) { return c.args, nil }},
		"Mailbox/get":          {mailCapability, mailboxGet},
		"Mailbox/changes":      {mailCapability, mailboxChanges},
		"Mailbox/set":          {mailCapability, mailboxSet},
		"Mailbox/query":        {mailCapability, mailboxQuery},
		"Mailbox/queryChanges": {mailCapability, mailboxQueryChanges},
		"Thread/get":           {mailCapability, threadGet},
		"Thread/changes":       {mailCapability, threadChanges},
		"Email/get":            {mailCapability, emailGet},
		"Email/changes":        {mailCapability, emailChanges},
		"Email/query":          {mailCapability, emailQuery},
		"Email/queryChanges":   {mailCapability, emailQueryChanges},
		"Email/set":            {mailCapability, emailSet},
		"Email/import":         {mailCapability, emailImport},
		"Email/parse":          {mailCapability, emailParse},
		"Email/copy":           {mailCapability, copyFrom},
		"Blob/copy":            {coreCapability, copyFrom},
		"SearchSnippet/get":    {mailCapability, snippetGet},

		"PushSubscription/get": {coreCapability, pushGet},
		"PushSubscription/set": {coreCapability, pushSet},

		"Identity/get":                 {submissionCapability, identityGet},
		"Identity/changes":             {submissionCapability, identityChanges},
		"Identity/set":                 {submissionCapability, identitySet},
		"EmailSubmission/get":          {submissionCapability, submissionGet},
		"EmailSubmission/changes":      {submissionCapability, submissionChanges},
		"EmailSubmission/query":        {submissionCapability, submissionQuery},
		"EmailSubmission/queryChanges": {submissionCapability, noQueryChanges},
		"EmailSubmission/set":          {submissionCapability, submissionSet},

		"VacationResponse/get": {vacationCapability, vacationGet},
		"VacationResponse/set": {vacationCapability, vacationSet},

		"SieveScript/get":          {sieveCapability, sieveGet},
		"SieveScript/changes":      {sieveCapability, sieveChanges},
		"SieveScript/query":        {sieveCapability, sieveQuery},
		"SieveScript/queryChanges": {sieveCapability, noQueryChanges},
		"SieveScript/set":          {sieveCapability, sieveSet},
		"SieveScript/validate":     {sieveCapability, sieveValidate},
	}
}

// methodError is the answer to a call that failed. The other calls go on.
type methodError struct {
	Type        string `json:"type"`
	Description string `json:"description,omitempty"`
}

func (e *methodError) Error() string { return e.Type + ": " + e.Description }

func invalidArguments(format string, args ...any) error {
	return &methodError{"invalidArguments", fmt.Sprintf(format, args...)}
}

// invocation is a call or the answer to one: [name, arguments, id].
type invocation struct {
	name string
	args json.RawMessage
	id   string
	// implied is true for a call that the server adds itself.
	implied bool
}

func (i *invocation) UnmarshalJSON(b []byte) error {
	var parts []json.RawMessage
	if err := json.Unmarshal(b, &parts); err != nil {
		return err
	}
	if len(parts) != 3 || !bytes.HasPrefix(parts[1], []byte("{")) {
		return errors.New("a method call is an array of a name, an object and an ID")
	}
	i.args = parts[1]
	return errors.Join(json.Unmarshal(parts[0], &i.name), json.Unmarshal(parts[2], &i.id))
}

// request is all calls that came in together.
type request struct {
	h         *Handler
	user      auth.User
	using     map[string]bool
	responses []invocation
	// created has the ID of each object that was made, by the ID the client gave it.
	created map[string]string
}

// call is one of them.
type call struct {
	*request
	name string
	args json.RawMessage
	// next are the calls that follow from this one.
	next []invocation
}

func (h *Handler) serveAPI(w http.ResponseWriter, r *http.Request, user auth.User) {
	leave, ok := h.enter(user.Account, "maxConcurrentRequests", maxConcurrentRequests)
	if !ok {
		h.limitReached(w, http.StatusTooManyRequests, "maxConcurrentRequests")
		return
	}
	defer leave()
	if t, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || t != "application/json" {
		h.problem(w, http.StatusBadRequest, problem{Type: errorURN + "notJSON", Detail: "The Content-Type must be application/json."})
		return
	}
	body, err := io.ReadAll(io.LimitReader(slowBody{w, r}, maxSizeRequest+1))
	if err != nil {
		h.problem(w, http.StatusBadRequest, problem{Type: errorURN + "notJSON", Detail: "The request could not be read."})
		return
	}
	if len(body) > maxSizeRequest {
		h.limitReached(w, http.StatusBadRequest, "maxSizeRequest")
		return
	}
	if !json.Valid(body) || !utf8.Valid(body) {
		h.problem(w, http.StatusBadRequest, problem{Type: errorURN + "notJSON", Detail: "The request is not JSON in UTF-8."})
		return
	}
	var parsed struct {
		Using       []string          `json:"using"`
		MethodCalls []invocation      `json:"methodCalls"`
		CreatedIDs  map[string]string `json:"createdIds"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil || parsed.Using == nil || parsed.MethodCalls == nil {
		h.problem(w, http.StatusBadRequest, problem{Type: errorURN + "notRequest", Detail: "The request must have using and methodCalls, as in RFC 8620."})
		return
	}
	if len(parsed.MethodCalls) > maxCallsInRequest {
		h.limitReached(w, http.StatusBadRequest, "maxCallsInRequest")
		return
	}
	q := &request{h: h, user: user, using: map[string]bool{}, created: map[string]string{}}
	state := h.sessionState(r, user)
	for _, capability := range parsed.Using {
		if !h.has(capability) {
			h.problem(w, http.StatusBadRequest, problem{Type: errorURN + "unknownCapability", Detail: "The server does not have " + strconv.Quote(capability) + "."})
			return
		}
		q.using[capability] = true
	}
	for id, real := range parsed.CreatedIDs {
		q.created[id] = real
	}
	for _, i := range parsed.MethodCalls {
		q.run(r.Context(), i)
	}

	out := bytes.NewBufferString(`{"methodResponses":[`)
	for i, response := range q.responses {
		if i > 0 {
			out.WriteByte(',')
		}
		out.WriteByte('[')
		out.Write(encode(response.name))
		out.WriteByte(',')
		out.Write(response.args)
		out.WriteByte(',')
		out.Write(encode(response.id))
		out.WriteByte(']')
	}
	out.WriteByte(']')
	if parsed.CreatedIDs != nil {
		out.WriteString(`,"createdIds":`)
		out.Write(encode(q.created))
	}
	out.WriteString(`,"sessionState":`)
	out.Write(encode(state))
	out.WriteByte('}')
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, r, out.Bytes())
}

// encode is for values that can always be JSON.
func encode(v any) []byte {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	if err := e.Encode(v); err != nil {
		panic(err)
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n"))
}

// run does one call and adds its answer to the responses.
func (q *request) run(ctx context.Context, i invocation) {
	defer func() {
		if p := recover(); p != nil {
			q.h.Log.Error("method failed", "method", i.name, "account", q.user.Account, "error", p, "stack", string(debug.Stack()))
			q.respond("error", &methodError{Type: "serverFail"}, i.id)
		}
	}()
	m, known := methods[i.name]
	if !known || !i.implied && !q.using[m.capability] {
		q.respond("error", &methodError{Type: "unknownMethod"}, i.id)
		return
	}
	var result any
	c := &call{request: q, name: i.name}
	args, err := q.resolve(i.args)
	if err == nil {
		c.args = args
		result, err = m.run(ctx, c)
	}
	var failure *methodError
	if err != nil && !errors.As(err, &failure) {
		if ctx.Err() == nil {
			q.h.Log.Error("method failed", "method", i.name, "account", q.user.Account, "error", err)
		}
		failure = &methodError{Type: "serverFail", Description: "Something went wrong on the server."}
	}
	if failure != nil {
		q.respond("error", failure, i.id)
		return
	}
	q.respond(i.name, result, i.id)
	for _, next := range c.next {
		next.id, next.implied = i.id, true
		q.run(ctx, next)
	}
}

func (q *request) respond(name string, result any, id string) {
	q.responses = append(q.responses, invocation{name: name, args: encode(result), id: id})
}

// accountArgs is in the arguments of every method that is about an account.
type accountArgs struct {
	AccountID *string `json:"accountId"`
}

func (a accountArgs) account() *string { return a.AccountID }

// read reads the arguments of a call.
func (c *call) read(args any) error {
	d := json.NewDecoder(bytes.NewReader(c.args))
	d.DisallowUnknownFields()
	if err := d.Decode(args); err != nil {
		var known *methodError
		if errors.As(err, &known) {
			return known
		}
		return invalidArguments("%s", strings.TrimPrefix(err.Error(), "json: "))
	}
	return nil
}

// decode is read for a method that is about an account. Someone who logs in has one account.
func (c *call) decode(args interface{ account() *string }) error {
	if err := c.read(args); err != nil {
		return err
	}
	id := args.account()
	if id == nil {
		return invalidArguments("accountId is missing")
	}
	if *id != c.accountID() {
		return &methodError{Type: "accountNotFound"}
	}
	return nil
}

func (q *request) accountID() string { return formatID(accountPrefix, q.user.Account) }

// resolve puts the results of earlier calls in the arguments: "#ids" names one for "ids".
func (q *request) resolve(args json.RawMessage) (json.RawMessage, error) {
	if !bytes.Contains(args, []byte(`"#`)) {
		return args, nil
	}
	var all map[string]json.RawMessage
	if err := json.Unmarshal(args, &all); err != nil {
		return nil, err
	}
	found := false
	for key, value := range all {
		name, isReference := strings.CutPrefix(key, "#")
		if !isReference {
			continue
		}
		found = true
		if _, both := all[name]; both {
			return nil, invalidArguments("both %s and %s are given", name, key)
		}
		var reference struct{ ResultOf, Name, Path string }
		if err := json.Unmarshal(value, &reference); err != nil {
			return nil, invalidArguments("%s is not a reference to a result", key)
		}
		result, err := q.lookUp(reference.ResultOf, reference.Name, reference.Path)
		if err != nil {
			return nil, &methodError{"invalidResultReference", err.Error()}
		}
		delete(all, key)
		all[name] = result
	}
	if !found {
		return args, nil
	}
	return encode(all), nil
}

func (q *request) lookUp(id, name, path string) (json.RawMessage, error) {
	for _, response := range q.responses {
		if response.id != id {
			continue
		}
		if response.name != name {
			return nil, fmt.Errorf("the result of %q is of %s", id, response.name)
		}
		d := json.NewDecoder(bytes.NewReader(response.args))
		d.UseNumber()
		var value any
		if err := d.Decode(&value); err != nil {
			return nil, err
		}
		if path != "" && !strings.HasPrefix(path, "/") {
			return nil, fmt.Errorf("the path %q does not start with a /", path)
		}
		value, err := pointer(value, strings.Split(path, "/")[1:])
		if err != nil {
			return nil, fmt.Errorf("the path %q: %w", path, err)
		}
		return encode(value), nil
	}
	return nil, fmt.Errorf("there is no result of %q", id)
}

var unescapePointer = strings.NewReplacer("~1", "/", "~0", "~")

// pointer follows a JSON pointer (RFC 6901), in which * is every item of an array.
func pointer(value any, path []string) (any, error) {
	if len(path) == 0 {
		return value, nil
	}
	switch v := value.(type) {
	case map[string]any:
		if next, ok := v[unescapePointer.Replace(path[0])]; ok {
			return pointer(next, path[1:])
		}
	case []any:
		if path[0] == "*" {
			all := []any{}
			for _, item := range v {
				got, err := pointer(item, path[1:])
				if err != nil {
					return nil, err
				}
				if list, ok := got.([]any); ok {
					all = append(all, list...)
				} else {
					all = append(all, got)
				}
			}
			return all, nil
		}
		if i, err := strconv.Atoi(path[0]); err == nil && i >= 0 && i < len(v) && strconv.Itoa(i) == path[0] {
			return pointer(v[i], path[1:])
		}
	}
	return nil, fmt.Errorf("there is no %q", path[0])
}

// getArgs are the arguments of every /get.
type getArgs struct {
	accountArgs
	IDs        *[]string `json:"ids"`
	Properties *[]string `json:"properties"`
}

// uniqueIDs gives the IDs without the ones that are there twice, or an error when there are
// too many.
func uniqueIDs(ids []string) ([]string, error) {
	if len(ids) > maxObjectsInGet {
		return nil, &methodError{Type: "requestTooLarge", Description: fmt.Sprintf("At most %d at a time.", maxObjectsInGet)}
	}
	seen := make(map[string]bool, len(ids))
	list := make([]string, 0, len(ids))
	for _, id := range ids {
		if !seen[id] {
			seen[id] = true
			list = append(list, id)
		}
	}
	return list, nil
}

// getResult is the answer to every /get.
type getResult struct {
	AccountID string   `json:"accountId"`
	State     string   `json:"state"`
	List      []object `json:"list"`
	NotFound  []string `json:"notFound"`
}

// get makes the answer from the objects that were found, in the order that was asked for.
func (c *call) get(state store.State, ids []string, found func(id string) (object, error)) (getResult, error) {
	result := getResult{AccountID: c.accountID(), State: state.String(), List: []object{}, NotFound: []string{}}
	for _, id := range ids {
		o, err := found(id)
		if err != nil {
			return result, err
		}
		if o == nil {
			result.NotFound = append(result.NotFound, id)
		} else {
			result.List = append(result.List, o)
		}
	}
	return result, nil
}

// checkProperties gives the properties to show: the ones asked for and the ID, which is
// always there.
func checkProperties(asked *[]string, all []string) ([]string, error) {
	if asked == nil {
		return all, nil
	}
	known := make(map[string]bool, len(all))
	for _, p := range all {
		known[p] = true
	}
	list := []string{"id"}
	for _, p := range *asked {
		if !known[p] {
			return nil, invalidArguments("there is no property %q", p)
		}
		if p != "id" {
			list = append(list, p)
		}
	}
	return list, nil
}

// changesResult is the answer to every /changes.
type changesResult struct {
	AccountID      string   `json:"accountId"`
	OldState       string   `json:"oldState"`
	NewState       string   `json:"newState"`
	HasMoreChanges bool     `json:"hasMoreChanges"`
	Created        []string `json:"created"`
	Updated        []string `json:"updated"`
	Destroyed      []string `json:"destroyed"`
}

func (c *call) changes(ctx context.Context, kind store.Kind, prefix byte) (result changesResult, countsOnly bool, err error) {
	var args struct {
		accountArgs
		SinceState *string `json:"sinceState"`
		MaxChanges *int    `json:"maxChanges"`
	}
	if err := c.decode(&args); err != nil {
		return result, false, err
	}
	if args.SinceState == nil || args.MaxChanges != nil && *args.MaxChanges <= 0 {
		return result, false, invalidArguments("sinceState must be there, and maxChanges above 0")
	}
	limit := maxObjectsInGet
	if args.MaxChanges != nil {
		limit = min(limit, *args.MaxChanges)
	}
	since, err := store.ParseState(*args.SinceState)
	var found store.Changes
	if err == nil {
		found, err = c.h.Store.Changes(ctx, c.user.Account, kind, since, limit)
	}
	if errors.Is(err, store.ErrInvalid) {
		return result, false, &methodError{Type: "cannotCalculateChanges"}
	}
	return changesResult{
		AccountID: c.accountID(), OldState: *args.SinceState, NewState: found.State.String(), HasMoreChanges: found.More,
		Created: formatIDs(prefix, found.Created), Updated: formatIDs(prefix, found.Updated), Destroyed: formatIDs(prefix, found.Destroyed),
	}, found.CountsOnly, err
}

// noQueryChanges is for what a client has to ask for again.
func noQueryChanges(_ context.Context, c *call) (any, error) {
	return nil, &methodError{Type: "cannotCalculateChanges"}
}

// queryChangesArgs are the arguments of every /queryChanges.
type queryChangesArgs struct {
	accountArgs
	Filter          json.RawMessage `json:"filter"`
	Sort            []comparator    `json:"sort"`
	SinceQueryState *string         `json:"sinceQueryState"`
	MaxChanges      *int            `json:"maxChanges"`
	UpToID          *string         `json:"upToId"`
	CalculateTotal  bool            `json:"calculateTotal"`
}

// since gives the state a client has, and how many changes it wants at most.
func (args queryChangesArgs) since() (since store.State, limit int, err error) {
	if args.SinceQueryState == nil || args.MaxChanges != nil && *args.MaxChanges <= 0 {
		return since, 0, invalidArguments("sinceQueryState must be there, and maxChanges above 0")
	}
	if since, err = store.ParseState(*args.SinceQueryState); err != nil {
		return since, 0, args.failed(err)
	}
	limit = store.MaxQueryChanges
	if args.MaxChanges != nil {
		limit = min(limit, *args.MaxChanges)
	}
	return since, limit, nil
}

// failed gives the error for a client. After most of them it does the query again.
func (args queryChangesArgs) failed(err error) error {
	switch {
	case errors.Is(err, store.ErrManyChanges) && args.MaxChanges != nil && *args.MaxChanges <= store.MaxQueryChanges:
		return &methodError{Type: "tooManyChanges"}
	case errors.Is(err, store.ErrManyChanges), errors.Is(err, store.ErrInvalid), errors.Is(err, store.ErrBusy):
		return &methodError{Type: "cannotCalculateChanges"}
	}
	return err
}

// queryChangesResult is the answer to every /queryChanges.
type queryChangesResult struct {
	AccountID     string      `json:"accountId"`
	OldQueryState string      `json:"oldQueryState"`
	NewQueryState string      `json:"newQueryState"`
	Total         *int        `json:"total,omitempty"`
	Removed       []string    `json:"removed"`
	Added         []addedItem `json:"added"`
}

type addedItem struct {
	ID    string `json:"id"`
	Index int    `json:"index"`
}

func (args queryChangesArgs) result(c *call, prefix byte, found store.QueryChanges) queryChangesResult {
	result := queryChangesResult{
		AccountID: c.accountID(), OldQueryState: *args.SinceQueryState, NewQueryState: found.State.String(),
		Removed: formatIDs(prefix, found.Removed), Added: make([]addedItem, len(found.Added)),
	}
	for i, a := range found.Added {
		result.Added[i] = addedItem{formatID(prefix, a.ID), a.Index}
	}
	if args.CalculateTotal {
		result.Total = &found.Total
	}
	return result
}

// queryArgs are the arguments of every /query.
type queryArgs struct {
	accountArgs
	Filter         json.RawMessage `json:"filter"`
	Sort           []comparator    `json:"sort"`
	Position       int             `json:"position"`
	Anchor         *string         `json:"anchor"`
	AnchorOffset   int             `json:"anchorOffset"`
	Limit          *int            `json:"limit"`
	CalculateTotal bool            `json:"calculateTotal"`
}

type comparator struct {
	Property    string `json:"property"`
	IsAscending *bool  `json:"isAscending"`
	Collation   string `json:"collation"`
	Keyword     string `json:"keyword"`
}

// collation is how the database compares texts, as far as JMAP has a name for it.
const collation = "i;unicode-casemap"

func (c comparator) check() error {
	if c.Collation != "" && c.Collation != collation {
		return &methodError{"unsupportedSort", "the collation " + c.Collation + " is not known"}
	}
	return nil
}

func (c comparator) descending() bool { return c.IsAscending != nil && !*c.IsAscending }

// queryResult is the answer to every /query.
type queryResult struct {
	AccountID           string   `json:"accountId"`
	QueryState          string   `json:"queryState"`
	CanCalculateChanges bool     `json:"canCalculateChanges"`
	Position            int      `json:"position"`
	IDs                 []string `json:"ids"`
	Total               *int     `json:"total,omitempty"`
	// Limit is only there when it is less than what was asked for.
	Limit *int `json:"limit,omitempty"`
}

// setState puts the state in a result. When it was not steady the account has changes after the
// state that are in the result already, and then changes in the result can not be calculated.
func (r *queryResult) setState(state store.State, steady bool) {
	if r.CanCalculateChanges = steady; !steady {
		// With this QueryChanges refuses it, also for a client that asks for them nevertheless.
		state.Until = max(1, state.ModSeq)
	}
	r.QueryState = state.String()
}

// isNull tells whether an optional JSON value is not there.
func isNull(b json.RawMessage) bool { return len(b) == 0 || string(b) == "null" }
