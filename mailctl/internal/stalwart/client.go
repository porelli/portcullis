// Package stalwart is mailctl's thin JMAP envelope for Stalwart's
// management objects (`x:<Object>/get|set|query`, plan ruling M12: no
// maintained Go client exists for them). One method call per request,
// `using` = JMAP core + urn:stalwart:jmap. Errors never carry a secret:
// request bodies (which may hold passwords or keys) are never echoed.
package stalwart

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"sort"
	"strings"
	"sync/atomic"
	"time"
)

// Using is every request's capability list (Task 2: x: methods work with
// core alone, both are sent).
var Using = []string{"urn:ietf:params:jmap:core", "urn:stalwart:jmap"}

// Auth authenticates a request: the API key (Bearer) or the recovery
// admin (Basic).
type Auth interface{ apply(*http.Request) }

type bearer string

func (b bearer) apply(r *http.Request) { r.Header.Set("Authorization", "Bearer "+string(b)) }

type basic struct{ user, pass string }

func (b basic) apply(r *http.Request) { r.SetBasicAuth(b.user, b.pass) }

// Bearer authenticates with Stalwart's API key.
func Bearer(apiKey string) Auth { return bearer(apiKey) }

// Basic authenticates with a user and password (the recovery admin).
func Basic(user, pass string) Auth { return basic{user, pass} }

// Client talks to the management listener.
type Client struct {
	url       string
	auth      Auth
	hc        *http.Client
	accountID string
	// notConnected sees every ErrNotConnected error (OnNotConnected).
	notConnected func(error)
}

// As returns a client whose calls name accountID (`accountId`: the
// account an ApiKey or AppPassword belongs to).
func (c *Client) As(accountID string) *Client {
	cp := *c
	cp.accountID = accountID
	return &cp
}

// OnNotConnected returns a client that also hands every ErrNotConnected
// error to f (the checks: a new call can't miss it, whatever the caller
// does with the error).
func (c *Client) OnNotConnected(f func(error)) *Client {
	cp := *c
	cp.notConnected = f
	return &cp
}

// ErrNotConnected: the call never got a connection to Stalwart (refused,
// no route, the name not resolving yet, a connect timeout or a deadline
// that ran out while connecting): Stalwart wasn't reachable. A context
// already over when the call starts isn't. An error once
// a connection is open (a timeout included) never wraps it: that answer
// came from a running Stalwart.
var ErrNotConnected = errors.New("stalwart: not connected")

// notConnectedError keeps the transport error's text and wraps both it and
// ErrNotConnected.
type notConnectedError struct{ err error }

func (e notConnectedError) Error() string   { return e.err.Error() }
func (e notConnectedError) Unwrap() []error { return []error{ErrNotConnected, e.err} }

// New returns a client for the management listener at url (no trailing /jmap).
func New(url string, auth Auth) *Client {
	return &Client{url: url, auth: auth, hc: &http.Client{
		Timeout: 60 * time.Second,
		// The listener never redirects; following one could send the
		// credentials elsewhere.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

// MethodError is a method-level JMAP error (`["error", {type, description}, id]`).
type MethodError struct {
	Type        string `json:"type"`
	Description string `json:"description"`
}

func (e *MethodError) Error() string {
	if e.Description == "" {
		return "stalwart: " + e.Type
	}
	return "stalwart: " + e.Type + ": " + e.Description
}

// HTTPError is a non-200 answer (401 bad credentials, 404 refused by the
// access rule, ...). The body is never kept.
type HTTPError struct{ Status int }

func (e *HTTPError) Error() string { return fmt.Sprintf("stalwart: HTTP %d", e.Status) }

// IsUnauthorized reports a 401 (credentials refused).
func IsUnauthorized(err error) bool {
	var h *HTTPError
	return errors.As(err, &h) && h.Status == http.StatusUnauthorized
}

type request struct {
	Using       []string `json:"using"`
	MethodCalls [][3]any `json:"methodCalls"`
}

type response struct {
	MethodResponses []json.RawMessage `json:"methodResponses"`
}

// maxResponse bounds an answer (a full MemoryLookupKey list is ~0.5 MB).
const maxResponse = 64 << 20

// Call sends one method call and decodes its arguments into out (nil =
// discard). A `["error", …]` answer is a *MethodError.
func (c *Client) Call(ctx context.Context, method string, args any, out any) error {
	if args == nil {
		args = map[string]any{}
	}
	if c.accountID != "" {
		if m, ok := args.(map[string]any); ok {
			m["accountId"] = c.accountID
		}
	}
	body, err := json.Marshal(request{Using: Using, MethodCalls: [][3]any{{method, args, "0"}}})
	if err != nil {
		return fmt.Errorf("stalwart: encoding %s: %w", method, err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url+"/jmap", bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("stalwart: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	c.auth.apply(req)
	// connected: the latest connection asked for was obtained (new or
	// reused; a redial after a stale reused one starts over).
	var connected atomic.Bool
	req = req.WithContext(httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GetConn: func(string) { connected.Store(false) },
		GotConn: func(httptrace.GotConnInfo) { connected.Store(true) },
	}))
	// A context already over before the call never tried Stalwart: not
	// a sign it's unreachable.
	expired := ctx.Err() != nil
	resp, err := c.hc.Do(req)
	if err != nil {
		err = fmt.Errorf("stalwart: %s: %w", method, errors.Unwrap(err))
		if !connected.Load() && !expired {
			err = notConnectedError{err}
			if c.notConnected != nil {
				c.notConnected(err)
			}
		}
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
		return &HTTPError{Status: resp.StatusCode}
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err != nil {
		return fmt.Errorf("stalwart: reading %s: %w", method, err)
	}
	if len(raw) > maxResponse {
		return fmt.Errorf("stalwart: %s: answer larger than %d bytes", method, maxResponse)
	}
	var r response
	if err := json.Unmarshal(raw, &r); err != nil {
		return fmt.Errorf("stalwart: %s: not a JMAP response", method)
	}
	if len(r.MethodResponses) != 1 {
		return fmt.Errorf("stalwart: %s: %d method responses, want 1", method, len(r.MethodResponses))
	}
	var inv []json.RawMessage
	if err := json.Unmarshal(r.MethodResponses[0], &inv); err != nil || len(inv) != 3 {
		return fmt.Errorf("stalwart: %s: malformed invocation", method)
	}
	var name string
	if err := json.Unmarshal(inv[0], &name); err != nil {
		return fmt.Errorf("stalwart: %s: malformed invocation", method)
	}
	if name == "error" {
		me := &MethodError{}
		if err := json.Unmarshal(inv[1], me); err != nil || me.Type == "" {
			return fmt.Errorf("stalwart: %s: malformed error", method)
		}
		return me
	}
	if name != method {
		return fmt.Errorf("stalwart: asked %s, got %s", method, name)
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(inv[1], out); err != nil {
		return fmt.Errorf("stalwart: decoding %s: %w", method, err)
	}
	return nil
}

// SetError is one refused create / update / destroy.
type SetError struct {
	Type             string   `json:"type"`
	Description      string   `json:"description,omitempty"`
	Properties       []string `json:"properties,omitempty"`
	ValidationErrors []struct {
		Type     string `json:"type"`
		Property string `json:"property"`
	} `json:"validationErrors,omitempty"`
}

func (e SetError) Error() string {
	s := e.Type
	if e.Description != "" {
		s += ": " + e.Description
	}
	if len(e.Properties) > 0 {
		s += " (" + strings.Join(e.Properties, ", ") + ")"
	}
	for _, v := range e.ValidationErrors {
		s += " [" + v.Property + ": " + v.Type + "]"
	}
	return s
}

// SetResult is a /set answer. Created maps the request's creation ids to
// the server's answer (at least `id`; an AppPassword also has `secret`).
type SetResult struct {
	Created      map[string]map[string]json.RawMessage `json:"created"`
	Updated      map[string]json.RawMessage            `json:"updated"`
	Destroyed    []string                              `json:"destroyed"`
	NotCreated   map[string]SetError                   `json:"notCreated"`
	NotUpdated   map[string]SetError                   `json:"notUpdated"`
	NotDestroyed map[string]SetError                   `json:"notDestroyed"`
}

// Failed reports every refusal as one error ("" ids sorted by kind), or nil.
func (r SetResult) Failed() error {
	var msgs []string
	for id, e := range r.NotCreated {
		msgs = append(msgs, fmt.Sprintf("create %s: %s", id, e))
	}
	for id, e := range r.NotUpdated {
		msgs = append(msgs, fmt.Sprintf("update %s: %s", id, e))
	}
	for id, e := range r.NotDestroyed {
		msgs = append(msgs, fmt.Sprintf("destroy %s: %s", id, e))
	}
	if len(msgs) == 0 {
		return nil
	}
	sort.Strings(msgs)
	return fmt.Errorf("stalwart: %v", msgs)
}

// CreatedID is the server id of a creation, or "".
func (r SetResult) CreatedID(creationID string) string {
	var id string
	if c, ok := r.Created[creationID]; ok {
		_ = json.Unmarshal(c["id"], &id)
	}
	return id
}

// Set creates, updates and destroys objects of one type (object without
// the "x:" prefix, e.g. "Domain"). Refusals are in the result, not err.
func (c *Client) Set(ctx context.Context, object string, create map[string]any, update map[string]map[string]any, destroy []string) (SetResult, error) {
	args := map[string]any{}
	if len(create) > 0 {
		args["create"] = create
	}
	if len(update) > 0 {
		args["update"] = update
	}
	if len(destroy) > 0 {
		args["destroy"] = destroy
	}
	var r SetResult
	err := c.Call(ctx, "x:"+object+"/set", args, &r)
	return r, err
}

// QueryPage is the page size of Query (Stalwart v1.1.0 honours
// position + limit and answers total with calculateTotal; verified on
// 1500 objects in pages of 400 and 500).
var QueryPage = 500

// Query returns every id matching filter (nil = all), page by page,
// verified against the server's total. Fail closed: a missing total, a
// page that repeats ids, a short read or a total that moves is an error,
// never a partial list (callers decide "none left" or "remove the rest"
// from it).
func (c *Client) Query(ctx context.Context, object string, filter any) ([]string, error) {
	var all []string
	seen := map[string]bool{}
	total := -1
	for page := 0; page < 100000; page++ {
		args := map[string]any{"position": len(all), "limit": QueryPage, "calculateTotal": true}
		if filter != nil {
			args["filter"] = filter
		}
		var r struct {
			IDs   []string `json:"ids"`
			Total *int     `json:"total"`
		}
		if err := c.Call(ctx, "x:"+object+"/query", args, &r); err != nil {
			return nil, err
		}
		if r.Total == nil || *r.Total < 0 {
			return nil, fmt.Errorf("stalwart: x:%s/query: no total in the answer", object)
		}
		if total >= 0 && *r.Total != total {
			return nil, fmt.Errorf("stalwart: x:%s/query: the total moved from %d to %d while paging", object, total, *r.Total)
		}
		total = *r.Total
		for _, id := range r.IDs {
			if seen[id] {
				return nil, fmt.Errorf("stalwart: x:%s/query: id %q repeated across pages", object, id)
			}
			seen[id] = true
			all = append(all, id)
		}
		if len(all) > total {
			return nil, fmt.Errorf("stalwart: x:%s/query: %d ids read, more than the total %d", object, len(all), total)
		}
		if len(all) == total {
			return all, nil
		}
		if len(r.IDs) == 0 {
			return nil, fmt.Errorf("stalwart: x:%s/query: short read: %d of %d ids", object, len(all), total)
		}
	}
	return nil, fmt.Errorf("stalwart: x:%s/query: too many pages", object)
}

// QueryFirst reads only the first max ids and the total (a count that
// needn't page through everything). A missing total is an error.
func (c *Client) QueryFirst(ctx context.Context, object string, filter any, max int) ([]string, int, error) {
	args := map[string]any{"position": 0, "limit": max, "calculateTotal": true}
	if filter != nil {
		args["filter"] = filter
	}
	var r struct {
		IDs   []string `json:"ids"`
		Total *int     `json:"total"`
	}
	if err := c.Call(ctx, "x:"+object+"/query", args, &r); err != nil {
		return nil, 0, err
	}
	if r.Total == nil || *r.Total < len(r.IDs) {
		return nil, 0, fmt.Errorf("stalwart: x:%s/query: no total (or less than the ids) in the answer", object)
	}
	if len(r.IDs) > max {
		r.IDs = r.IDs[:max]
	}
	return r.IDs, *r.Total, nil
}

// getChunk bounds the ids of one /get.
const getChunk = 256

// Get reads objects into out, a pointer to a slice; ids nil = every
// object (a singleton's id is "singleton"); props nil = every property.
func (c *Client) Get(ctx context.Context, object string, ids []string, props []string, out any) error {
	var lists []json.RawMessage
	fetch := func(chunk []string) error {
		args := map[string]any{"ids": chunk}
		if props != nil {
			args["properties"] = props
		}
		var r struct {
			List json.RawMessage `json:"list"`
		}
		if err := c.Call(ctx, "x:"+object+"/get", args, &r); err != nil {
			return err
		}
		lists = append(lists, r.List)
		return nil
	}
	if ids == nil {
		if err := fetch(nil); err != nil {
			return err
		}
	}
	for i := 0; i < len(ids); i += getChunk {
		if err := fetch(ids[i:min(i+getChunk, len(ids))]); err != nil {
			return err
		}
	}
	return joinLists(lists, out)
}

func joinLists(lists []json.RawMessage, out any) error {
	var items []json.RawMessage
	for _, l := range lists {
		if len(l) == 0 || string(l) == "null" {
			continue
		}
		var part []json.RawMessage
		if err := json.Unmarshal(l, &part); err != nil {
			return fmt.Errorf("stalwart: /get list: %w", err)
		}
		items = append(items, part...)
	}
	if items == nil {
		items = []json.RawMessage{}
	}
	b, _ := json.Marshal(items)
	return json.Unmarshal(b, out)
}

// Action runs one x:Action (ReloadSettings, InvalidateCaches, ...).
func (c *Client) Action(ctx context.Context, variant string) error {
	r, err := c.Set(ctx, "Action", map[string]any{"a": map[string]any{"@type": variant}}, nil, nil)
	if err != nil {
		return err
	}
	if err := r.Failed(); err != nil {
		return err
	}
	if r.CreatedID("a") == "" {
		return fmt.Errorf("stalwart: action %s: no id in the answer", variant)
	}
	return nil
}
