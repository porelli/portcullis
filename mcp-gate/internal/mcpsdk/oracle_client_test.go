package mcpsdk

// oracle_client_test.go: mcp-gate's oracle for the go-sdk v1.9.1 client
// side the Rust mcpsdk ports in Task 15 (client.rs, streamable_client.rs):
// a real mcp.Client with the gate's options over a real
// StreamableClientTransport, against a recording raw fake server (TCP,
// HTTP/1.1 written by hand) that answers every request from a script.
//
// Two client configurations, as the gate builds them:
//
//   - "bridge" (internal/bridge/upstream.go): capabilities elicitation.form
//     + elicitation.url only, the multi round-trip middleware off, a
//     ToolListChangedHandler, the receiving middleware refusing sampling and
//     roots with -32601 "declined by Portcullis", redirects never followed
//     (CheckRedirect = ErrUseLastResponse), MaxEventSize from the case;
//   - "people" (internal/portcullis/proxy.go): no capability, no handler,
//     MaxRetries -1, the 2026-07-28 protocol.
//
// The fake server keeps two queues: every GET is answered from the case's
// "get" list in arrival order, every other request from its "post" list.
// Each request is recorded as its exact bytes (head and body, the Host
// header's port masked as {port}). A response is a status, headers and
// parts: data (one part: Content-Length framing; several: chunked, one
// chunk each), a wait for the n-th POST, a pause, an abort (the connection
// closed mid-body) or a hang (open until the client goes).
//
//   - streamable_client.json.gz: per case the connect outcome, every op's
//     result (jsonMarshal of the result, as the server would answer it) or
//     error text (and its jsonrpc code), the elicitation requests the
//     handler saw, the middleware's refusals, the list-changed count, the
//     close error and both request transcripts.
//
// Every case runs several times; an outcome that varies fails the
// generator (D3: none here depends on Go's map order or on timing).
//
// Ruling MG2; replayed by mcp-gate/tests/mcpsdk_client.rs.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type scPart struct {
	Data      string `json:"data,omitempty"`
	WaitPosts int    `json:"wait_posts,omitempty"`
	SleepMs   int    `json:"sleep_ms,omitempty"`
	Abort     bool   `json:"abort,omitempty"`
	Hang      bool   `json:"hang,omitempty"`
}

type scResp struct {
	Status  int         `json:"status"`
	Headers [][2]string `json:"headers,omitempty"`
	Parts   []scPart    `json:"parts,omitempty"`
}

type scOp struct {
	Op         string            `json:"op"`
	Name       string            `json:"name,omitempty"`
	Cursor     string            `json:"cursor,omitempty"`
	Args       string            `json:"args,omitempty"`
	URI        string            `json:"uri,omitempty"`
	PromptArgs map[string]string `json:"prompt_args,omitempty"`
	N          int               `json:"n,omitempty"`
	TimeoutMs  int               `json:"timeout_ms,omitempty"`

	Result *string `json:"result,omitempty"`
	Err    *string `json:"err,omitempty"`
	Code   int64   `json:"code,omitempty"`
}

type scElicit struct {
	Action  string `json:"action"`
	Content string `json:"content,omitempty"`
	Err     string `json:"err,omitempty"`
}

type scCase struct {
	Name     string     `json:"name"`
	Config   string     `json:"config"`
	Version  string     `json:"version"`
	MaxEvent int        `json:"max_event,omitempty"`
	Post     []scResp   `json:"post"`
	Get      []scResp   `json:"get"`
	Ops      []*scOp    `json:"ops"`
	Elicit   []scElicit `json:"elicit,omitempty"`
	// D3: outcomes jsonrpc2 races on (conn.go:283 Notify's
	// shuttingDown, :344 Call's retired call): "connect_err" or
	// "ops.<i>", whose error text may also be "connection closed: " +
	// the recorded text, whichever of readIncoming and the writer gets
	// there first. The generator sees one; both are Go's.
	RaceClosed []string `json:"race_closed,omitempty"`

	Connect      string   `json:"connect"`
	ConnectErr   *string  `json:"connect_err,omitempty"`
	Posts        []string `json:"posts"`
	Gets         []string `json:"gets"`
	Elicitations []string `json:"elicitations"`
	Events       []string `json:"events"`
	ListChanged  int      `json:"list_changed"`
	CloseErr     string   `json:"close_err"`
}

// ------------------------------------------------------------ fake server

type scServer struct {
	c     *scCase
	ln    net.Listener
	port  string
	mu    sync.Mutex
	cond  *sync.Cond
	posts []string
	gets  []string
	done  chan struct{}
	wg    sync.WaitGroup
	conns []net.Conn
	fail  string
}

func newSCServer(t *testing.T, c *scCase) *scServer {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &scServer{c: c, ln: ln, done: make(chan struct{})}
	s.cond = sync.NewCond(&s.mu)
	_, s.port, _ = net.SplitHostPort(ln.Addr().String())
	s.wg.Add(1)
	go s.accept()
	return s
}

func (s *scServer) accept() {
	defer s.wg.Done()
	for {
		nc, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		s.conns = append(s.conns, nc)
		s.mu.Unlock()
		s.wg.Add(1)
		go s.serve(nc)
	}
}

func (s *scServer) stop() {
	close(s.done)
	s.ln.Close()
	s.mu.Lock()
	for _, c := range s.conns {
		c.Close()
	}
	s.cond.Broadcast()
	s.mu.Unlock()
	s.wg.Wait()
}

// readRequest reads one request's exact bytes: the head up to its blank
// line, then a Content-Length body.
func scReadRequest(br *bufio.Reader) (method string, raw []byte, err error) {
	var head bytes.Buffer
	n := -1
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return "", nil, err
		}
		head.WriteString(line)
		if line == "\r\n" {
			break
		}
		if n < 0 {
			method, _, _ = strings.Cut(line, " ")
			n = 0
			continue
		}
		k, v, _ := strings.Cut(strings.TrimRight(line, "\r\n"), ":")
		if strings.EqualFold(k, "Content-Length") {
			n, _ = strconv.Atoi(strings.TrimSpace(v))
		}
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(br, body); err != nil {
		return "", nil, err
	}
	head.Write(body)
	return method, head.Bytes(), nil
}

func (s *scServer) serve(nc net.Conn) {
	defer s.wg.Done()
	defer nc.Close()
	br := bufio.NewReader(nc)
	for {
		method, raw, err := scReadRequest(br)
		if err != nil {
			return
		}
		rec := strings.ReplaceAll(string(raw), "127.0.0.1:"+s.port, "127.0.0.1:{port}")
		s.mu.Lock()
		var r scResp
		var ok bool
		if method == "GET" {
			if len(s.gets) < len(s.c.Get) {
				r, ok = s.c.Get[len(s.gets)], true
			}
			s.gets = append(s.gets, rec)
		} else {
			if len(s.posts) < len(s.c.Post) {
				r, ok = s.c.Post[len(s.posts)], true
			}
			s.posts = append(s.posts, rec)
		}
		if !ok && method == "DELETE" {
			// The close's DELETE past the script: 200.
			r, ok = scResp{Status: 200}, true
		}
		if !ok && s.fail == "" {
			s.fail = "unscripted request: " + rec
		}
		s.cond.Broadcast()
		s.mu.Unlock()
		if !ok {
			r = scResp{Status: 599}
		}
		if !s.answer(nc, br, r) {
			return
		}
	}
}

func (s *scServer) waitPosts(n int) bool {
	deadline := time.Now().Add(10 * time.Second)
	s.mu.Lock()
	defer s.mu.Unlock()
	for len(s.posts) < n {
		select {
		case <-s.done:
			return false
		default:
		}
		if time.Now().After(deadline) {
			return false
		}
		go func() { time.Sleep(10 * time.Millisecond); s.cond.Broadcast() }()
		s.cond.Wait()
	}
	return true
}

func (s *scServer) waitGets(n int) bool {
	deadline := time.Now().Add(10 * time.Second)
	s.mu.Lock()
	defer s.mu.Unlock()
	for len(s.gets) < n {
		if time.Now().After(deadline) {
			return false
		}
		go func() { time.Sleep(10 * time.Millisecond); s.cond.Broadcast() }()
		s.cond.Wait()
	}
	return true
}

// answer writes r; false = the connection is done.
func (s *scServer) answer(nc net.Conn, br *bufio.Reader, r scResp) bool {
	var b strings.Builder
	fmt.Fprintf(&b, "HTTP/1.1 %d %s\r\n", r.Status, http.StatusText(r.Status))
	for _, h := range r.Headers {
		fmt.Fprintf(&b, "%s: %s\r\n", h[0], h[1])
	}
	single := len(r.Parts) == 0 || (len(r.Parts) == 1 && r.Parts[0].Data != "")
	if single {
		data := ""
		if len(r.Parts) == 1 {
			data = r.Parts[0].Data
		}
		fmt.Fprintf(&b, "Content-Length: %d\r\n\r\n%s", len(data), data)
		_, err := io.WriteString(nc, b.String())
		return err == nil
	}
	b.WriteString("Transfer-Encoding: chunked\r\n\r\n")
	if _, err := io.WriteString(nc, b.String()); err != nil {
		return false
	}
	for _, p := range r.Parts {
		switch {
		case p.Data != "":
			if _, err := fmt.Fprintf(nc, "%x\r\n%s\r\n", len(p.Data), p.Data); err != nil {
				return false
			}
		case p.WaitPosts > 0:
			if !s.waitPosts(p.WaitPosts) {
				return false
			}
		case p.SleepMs > 0:
			time.Sleep(time.Duration(p.SleepMs) * time.Millisecond)
		case p.Abort:
			return false
		case p.Hang:
			// Open until the client goes (or the case ends).
			_, _ = io.Copy(io.Discard, br)
			return false
		}
	}
	_, err := io.WriteString(nc, "0\r\n\r\n")
	return err == nil
}

// ------------------------------------------------------------ the client

type scRun struct {
	mu        sync.Mutex
	elicits   []string
	events    []string
	changed   int
	elicitIdx int
}

func scMarshal(v any) string {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return "marshal error: " + err.Error()
	}
	return strings.TrimRight(buf.String(), "\n")
}

func scOutcome(op *scOp, v any, err error) {
	if err != nil {
		s := err.Error()
		op.Err = &s
		var we *jsonrpc.Error
		if errors.As(err, &we) {
			op.Code = we.Code
		}
		return
	}
	s := scMarshal(v)
	op.Result = &s
}

func runSC(t *testing.T, c0 *scCase) *scCase {
	c := *c0
	c.Ops = []*scOp{}
	for _, o := range c0.Ops {
		x := *o
		c.Ops = append(c.Ops, &x)
	}
	srv := newSCServer(t, &c)
	run := &scRun{}
	url := "http://127.0.0.1:" + srv.port + "/mcp"
	httpc := &http.Client{
		Transport:     &http.Transport{DisableCompression: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	tr := &mcp.StreamableClientTransport{Endpoint: url, HTTPClient: httpc, MaxEventSize: c.MaxEvent}
	var client *mcp.Client
	impl := &mcp.Implementation{Name: "portcullis-mcp-gate", Version: "1"}
	if c.Config == "people" {
		client = mcp.NewClient(impl, &mcp.ClientOptions{
			Capabilities:   &mcp.ClientCapabilities{},
			MultiRoundTrip: &mcp.MultiRoundTripOptions{Disabled: true},
		})
		tr.MaxRetries = -1
	} else {
		client = mcp.NewClient(impl, &mcp.ClientOptions{
			Capabilities: &mcp.ClientCapabilities{Elicitation: &mcp.ElicitationCapabilities{
				Form: &mcp.FormElicitationCapabilities{}, URL: &mcp.URLElicitationCapabilities{},
			}},
			ElicitationHandler: func(_ context.Context, req *mcp.ElicitRequest) (*mcp.ElicitResult, error) {
				run.mu.Lock()
				defer run.mu.Unlock()
				run.elicits = append(run.elicits, scMarshal(req.Params))
				if run.elicitIdx >= len(c.Elicit) {
					return &mcp.ElicitResult{Action: "decline"}, nil
				}
				a := c.Elicit[run.elicitIdx]
				run.elicitIdx++
				if a.Err != "" {
					return nil, errors.New(a.Err)
				}
				r := &mcp.ElicitResult{Action: a.Action}
				if a.Content != "" {
					if err := json.Unmarshal([]byte(a.Content), &r.Content); err != nil {
						return nil, err
					}
				}
				return r, nil
			},
			MultiRoundTrip: &mcp.MultiRoundTripOptions{Disabled: true},
			ToolListChangedHandler: func(context.Context, *mcp.ToolListChangedRequest) {
				run.mu.Lock()
				run.changed++
				run.mu.Unlock()
			},
		})
		client.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
			return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
				switch method {
				case "sampling/createMessage":
					run.mu.Lock()
					run.events = append(run.events, "deny:sampling")
					run.mu.Unlock()
					return nil, &jsonrpc.Error{Code: jsonrpc.CodeMethodNotFound, Message: "declined by Portcullis"}
				case "roots/list":
					run.mu.Lock()
					run.events = append(run.events, "deny:roots")
					run.mu.Unlock()
					return nil, &jsonrpc.Error{Code: jsonrpc.CodeMethodNotFound, Message: "declined by Portcullis"}
				}
				return next(ctx, method, req)
			}
		})
	}
	cctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	cs, err := client.Connect(cctx, tr, &mcp.ClientSessionOptions{ProtocolVersion: c.Version})
	cancel()
	closed := false
	if err != nil {
		s := err.Error()
		c.ConnectErr = &s
		closed = true
	} else {
		c.Connect = scMarshal(cs.InitializeResult())
	}
	for _, op := range c.Ops {
		if closed && op.Op != "wait_posts" && op.Op != "wait_gets" && op.Op != "sleep" {
			t.Fatalf("%s: op %s after close (connect: %v; posts %q)", c.Name, op.Op, c.ConnectErr, srv.posts)
		}
		ctx := context.Background()
		var stop context.CancelFunc = func() {}
		if op.TimeoutMs > 0 {
			ctx, stop = context.WithTimeout(ctx, time.Duration(op.TimeoutMs)*time.Millisecond)
		}
		switch op.Op {
		case "list_tools":
			r, err := cs.ListTools(ctx, &mcp.ListToolsParams{Cursor: op.Cursor})
			scOutcome(op, r, err)
		case "call_tool":
			p := &mcp.CallToolParams{Name: op.Name}
			if op.Args != "" {
				p.Arguments = json.RawMessage(op.Args)
			}
			r, err := cs.CallTool(ctx, p)
			scOutcome(op, r, err)
		case "list_resources":
			r, err := cs.ListResources(ctx, &mcp.ListResourcesParams{Cursor: op.Cursor})
			scOutcome(op, r, err)
		case "list_resource_templates":
			r, err := cs.ListResourceTemplates(ctx, &mcp.ListResourceTemplatesParams{Cursor: op.Cursor})
			scOutcome(op, r, err)
		case "read_resource":
			r, err := cs.ReadResource(ctx, &mcp.ReadResourceParams{URI: op.URI})
			scOutcome(op, r, err)
		case "list_prompts":
			r, err := cs.ListPrompts(ctx, &mcp.ListPromptsParams{Cursor: op.Cursor})
			scOutcome(op, r, err)
		case "get_prompt":
			r, err := cs.GetPrompt(ctx, &mcp.GetPromptParams{Name: op.Name, Arguments: op.PromptArgs})
			scOutcome(op, r, err)
		case "wait_posts":
			if !srv.waitPosts(op.N) {
				t.Fatalf("%s: never saw %d posts", c.Name, op.N)
			}
		case "wait_gets":
			if !srv.waitGets(op.N) {
				t.Fatalf("%s: never saw %d gets", c.Name, op.N)
			}
		case "sleep":
			time.Sleep(time.Duration(op.N) * time.Millisecond)
		case "close":
			if err := cs.Close(); err != nil {
				c.CloseErr = err.Error()
			}
			closed = true
		default:
			t.Fatalf("%s: unknown op %q", c.Name, op.Op)
		}
		stop()
		if op.Err != nil {
			// A failed op may have broken the connection: let its teardown
			// (the close, the reader's EOF) finish before the next op, so
			// the next op's refusal doesn't depend on timing.
			time.Sleep(50 * time.Millisecond)
		}
	}
	if !closed {
		if err := cs.Close(); err != nil {
			c.CloseErr = err.Error()
		}
	}
	// Let the client's last writes land (a cancelled notification goes out
	// off the caller's path).
	time.Sleep(50 * time.Millisecond)
	srv.stop()
	if srv.fail != "" {
		t.Fatalf("%s: %s", c.Name, srv.fail)
	}
	c.Posts, c.Gets = srv.posts, srv.gets
	run.mu.Lock()
	c.Elicitations, c.Events, c.ListChanged = run.elicits, run.events, run.changed
	run.mu.Unlock()
	if c.Posts == nil {
		c.Posts = []string{}
	}
	if c.Gets == nil {
		c.Gets = []string{}
	}
	if c.Elicitations == nil {
		c.Elicitations = []string{}
	}
	if c.Events == nil {
		c.Events = []string{}
	}
	return &c
}

// ------------------------------------------------------------ the scripts

const (
	scV1 = "2025-11-25"
	scV0 = "2025-06-18"
	scV2 = "2026-07-28"
)

func scJSON(body string, extra ...[2]string) scResp {
	return scResp{Status: 200, Headers: append([][2]string{{"Content-Type", "application/json"}}, extra...), Parts: []scPart{{Data: body}}}
}

func scSSE(parts ...scPart) scResp {
	return scResp{Status: 200, Headers: [][2]string{{"Content-Type", "text/event-stream"}}, Parts: parts}
}

func scStatus(code int, extra ...[2]string) scResp {
	return scResp{Status: code, Headers: extra}
}

func scData(s string) scPart { return scPart{Data: s} }

func scEv(data string) scPart { return scPart{Data: "data: " + data + "\n\n"} }

func scEvID(id, retry, data string) scPart {
	s := "id: " + id + "\n"
	if retry != "" {
		s += "retry: " + retry + "\n"
	}
	if data != "" {
		s += "data: " + data + "\n"
	}
	return scPart{Data: s + "\n"}
}

func scRes(id any, result string) string {
	return fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"result":%s}`, scID(id), result)
}

func scErr(id any, code int, msg string) string {
	return fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"error":{"code":%d,"message":%q}}`, scID(id), code, msg)
}

func scReq(id any, method, params string) string {
	return fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"method":%q,"params":%s}`, scID(id), method, params)
}

func scNote(method, params string) string {
	return fmt.Sprintf(`{"jsonrpc":"2.0","method":%q,"params":%s}`, method, params)
}

func scID(id any) string {
	if s, ok := id.(string); ok {
		return strconv.Quote(s)
	}
	return fmt.Sprint(id)
}

var scSID = [2]string{"Mcp-Session-Id", "s1"}

func scInit(version, caps string) string { return scInitID(1, version, caps) }

func scInitID(id int, version, caps string) string {
	return scRes(id, fmt.Sprintf(`{"capabilities":%s,"protocolVersion":%q,"serverInfo":{"name":"up","version":"1"}}`, caps, version))
}

// scLegacy is a legacy handshake (initialize with a session id, the
// standalone GET as given, initialized), then the posts.
func scLegacy(name, version, caps string, get scResp, posts ...scResp) *scCase {
	return &scCase{
		Name:    name,
		Config:  "bridge",
		Version: version,
		Post:    append([]scResp{scJSON(scInit(version, caps), scSID), scStatus(202)}, posts...),
		Get:     []scResp{get},
	}
}

func scOps(c *scCase, ops ...*scOp) *scCase {
	c.Ops = ops
	return c
}

func op(name string) *scOp { return &scOp{Op: name} }

func opCall(name, args string) *scOp { return &scOp{Op: "call_tool", Name: name, Args: args} }

const (
	scTools   = `{"tools":[{"name":"t1","inputSchema":{"type":"object"},"annotations":{"destructiveHint":true}},{"name":"t2","inputSchema":{"type":"object"}}],"nextCursor":"c2"}`
	scText    = `{"content":[{"type":"text","text":"ok <&>"}]}`
	scDisc    = `{"supportedVersions":["2026-07-28"],"capabilities":{"tools":{}},"_meta":{"io.modelcontextprotocol/serverInfo":{"name":"up","version":"2"}}}`
	scEliForm = `{"mode":"form","message":"sure?","requestedSchema":{"type":"object","properties":{"ok":{"type":"boolean","default":false}}}}`
	scEliURL  = `{"mode":"url","message":"open","url":"https://up.example/x","elicitationId":"e9"}`
)

func scScripts() []*scCase {
	get405 := scStatus(405)
	caps := `{"tools":{"listChanged":true}}`
	var cs []*scCase
	add := func(c *scCase) { cs = append(cs, c) }

	// The plain path: JSON answers, every list, a call, a read, a prompt,
	// close = DELETE.
	add(scOps(scLegacy("legacy_basic", scV1, caps, get405,
		scJSON(scRes(2, scTools)),
		scJSON(scRes(3, scText)),
		scJSON(scRes(4, `{"resources":[{"uri":"u://a","name":"a"}]}`)),
		scJSON(scRes(5, `{"resourceTemplates":[{"uriTemplate":"u://{x}","name":"x"}]}`)),
		scJSON(scRes(6, `{"contents":[{"uri":"u://a","text":"hi"}]}`)),
		scJSON(scRes(7, `{"prompts":[{"name":"p"}]}`)),
		scJSON(scRes(8, `{"messages":[{"role":"user","content":{"type":"text","text":"m"}}]}`)),
		scStatus(200),
	), op("list_tools"), opCall("t1", `{"b":1,"a":"x"}`), op("list_resources"), op("list_resource_templates"),
		&scOp{Op: "read_resource", URI: "u://a"}, op("list_prompts"),
		&scOp{Op: "get_prompt", Name: "p", PromptArgs: map[string]string{"z": "1", "a": "2"}}, op("close")))

	add(scOps(scLegacy("legacy_2025_06_18", scV0, `{}`, get405,
		scJSON(scRes(2, `{"tools":[]}`)), scStatus(204)),
		&scOp{Op: "list_tools", Cursor: "c1"}, op("close")))

	// The client decodes results with go-sdk's internal JSON (segmentio,
	// exact keys): "Tools" is not "tools".
	add(scOps(scLegacy("result_keys_exact", scV1, caps, get405,
		scJSON(scRes(2, `{"Tools":[{"name":"x"}],"NextCursor":"n","tools":[{"Name":"y","name":"z"}]}`)),
		scJSON(scRes(3, `{"Content":[{"type":"text","text":"a"}],"isError":true}`)),
		scJSON(scRes(4, `{"Resources":[{"uri":"u"}]}`)),
	), op("list_tools"), opCall("t", ""), op("list_resources")))

	// A tool with a bad x-mcp-header annotation is dropped; a null tool too.
	add(scOps(scLegacy("tools_filtered", scV1, caps, get405,
		scJSON(scRes(2, `{"tools":[null,{"name":"bad","inputSchema":{"type":"object","properties":{"a":{"type":"object","x-mcp-header":"A"}}}},{"name":"good","inputSchema":{"type":"object","properties":{"a":{"type":"string","x-mcp-header":"A"}}}}]}`)),
	), op("list_tools")))

	// Initialize refusals.
	add(scOps(&scCase{Name: "init_unsupported_version", Config: "bridge", Version: scV1,
		Post: []scResp{scJSON(scInit("2099-01-01", `{}`), scSID), scStatus(200)}}))
	add(scOps(&scCase{Name: "init_rpc_error", Config: "bridge", Version: scV1,
		Post: []scResp{scJSON(scErr(1, -32602, "no <thanks>"))}}))
	for _, code := range []int{400, 401, 403, 404, 429, 500, 502, 503, 504} {
		add(scOps(&scCase{Name: fmt.Sprintf("init_http_%d", code), Config: "bridge", Version: scV1,
			Post: []scResp{scStatus(code)}}))
	}
	add(scOps(&scCase{Name: "init_http_400_rpc_body", Config: "bridge", Version: scV1,
		Post: []scResp{{Status: 400, Headers: [][2]string{{"Content-Type", "application/json"}}, Parts: []scPart{{Data: scErr(1, -32600, "bad")}}}}}))
	add(scOps(&scCase{Name: "init_redirect_not_followed", Config: "bridge", Version: scV1,
		Post: []scResp{scStatus(302, [2]string{"Location", "http://127.0.0.1:1/elsewhere"})}}))
	add(scOps(&scCase{Name: "init_redirect_307", Config: "bridge", Version: scV1,
		Post: []scResp{scStatus(307, [2]string{"Location", "/mcp2"})}}))
	add(scOps(&scCase{Name: "init_content_type", Config: "bridge", Version: scV1,
		Post: []scResp{{Status: 200, Headers: [][2]string{{"Content-Type", "text/plain"}}, Parts: []scPart{{Data: "hi"}}}}}))
	add(scOps(&scCase{Name: "init_bad_json", Config: "bridge", Version: scV1,
		Post: []scResp{scJSON(`{"jsonrpc":"2.0","id":1,"result":`)}}))
	add(scOps(&scCase{Name: "init_batch_answer", Config: "bridge", Version: scV1,
		Post: []scResp{scJSON(`[` + scInit(scV1, `{}`) + `]`)}}))
	add(scOps(&scCase{Name: "init_no_session", Config: "bridge", Version: scV1,
		Post: []scResp{scJSON(scInit(scV1, `{}`)), scStatus(202), scJSON(scRes(2, `{"tools":[]}`))},
		Get:  []scResp{get405}}, op("list_tools"), op("close")))

	// The standalone GET: ignored when not an event stream or a 4xx,
	// refused (the connection fails) on a 5xx event stream.
	add(scOps(scLegacy("get_404_ignored", scV1, caps, scStatus(404), scJSON(scRes(2, `{"tools":[]}`))), op("list_tools")))
	add(scOps(scLegacy("get_200_not_sse", scV1, caps, scJSON(`{}`), scJSON(scRes(2, `{"tools":[]}`))), op("list_tools")))
	add(scOps(scLegacy("get_sse_500_fails", scV1, caps,
		scResp{Status: 500, Headers: [][2]string{{"Content-Type", "text/event-stream"}}})))
	cs[len(cs)-1].RaceClosed = []string{"connect_err"}
	// The standalone stream delivers list_changed and a server ping, and is
	// reconnected (Last-Event-ID) when it ends.
	add(scOps(scLegacy("get_stream_notifications", scV1, caps,
		scSSE(scPart{WaitPosts: 2}, scEvID("g1", "5", scNote("notifications/tools/list_changed", `{}`)),
			scEv(scReq("p1", "ping", `{}`)), scPart{WaitPosts: 3}),
		scStatus(202)),
		op("wait_gets"), &scOp{Op: "wait_posts", N: 3}))
	cs[len(cs)-1].Get = append(cs[len(cs)-1].Get, scSSE(scEvID("g2", "", scNote("notifications/tools/list_changed", `{}`)), scPart{Hang: true}))
	cs[len(cs)-1].Ops = []*scOp{{Op: "wait_gets", N: 2}, {Op: "wait_posts", N: 3}, {Op: "sleep", N: 100}}
	cs[len(cs)-1].Post = append(cs[len(cs)-1].Post, scStatus(200))

	// A POST answered as an event stream: a progress notification, then the
	// result; an unknown event name is skipped; the priming event (no data).
	add(scOps(scLegacy("post_sse", scV1, caps, get405,
		scSSE(scEvID("1", "", ""), scEv(scNote("notifications/progress", `{"progressToken":1,"progress":1}`)),
			scPart{Data: "event: other\ndata: x\n\n"}, scEv(scRes(2, scText)))),
		opCall("t", "")))

	// Reconnects: the stream ends (cleanly or cut) after an event id; the
	// client GETs again with Last-Event-ID after the server's retry delay.
	for _, abort := range []bool{false, true} {
		name := "reconnect_with_last_event_id"
		if abort {
			name = "reconnect_after_abort"
		}
		parts := []scPart{scEvID("e7", "5", scNote("notifications/progress", `{"progressToken":1,"progress":1}`))}
		if abort {
			parts = append(parts, scPart{Abort: true})
		}
		c := scLegacy(name, scV1, caps, get405, scSSE(parts...))
		c.Get = append(c.Get, scSSE(scEvID("e8", "", scRes(2, scText))))
		add(scOps(c, opCall("t", "")))
	}
	// No progress: the same id every time, 5 retries then the connection
	// fails.
	{
		c := scLegacy("reconnect_no_progress", scV1, caps, get405, scSSE(scEvID("e1", "1", "")))
		for i := 0; i < 6; i++ {
			c.Get = append(c.Get, scSSE(scEvID("e1", "1", "")))
		}
		add(scOps(c, opCall("t", ""), opCall("t", "")))
	}
	// Progress every time: go-sdk reconnects without a count cap (R15:
	// Rust fails after 100 reconnects of one stream). The call's stream
	// ends 101 times with a new id before the result; the standalone
	// stream 101 times before it hangs.
	{
		c := scLegacy("reconnect_progress_over_cap", scV1, caps, get405, scSSE(scEvID("e0", "1", "")))
		for i := 1; i <= 100; i++ {
			c.Get = append(c.Get, scSSE(scEvID(fmt.Sprintf("e%d", i), "1", "")))
		}
		c.Get = append(c.Get, scSSE(scEvID("e101", "1", scRes(2, scText))))
		add(scOps(c, opCall("t", "")))
	}
	{
		c := scLegacy("standalone_progress_over_cap", scV1, caps, scSSE(scEvID("g0", "1", "")),
			scJSON(scRes(2, `{"tools":[]}`)))
		for i := 1; i <= 100; i++ {
			c.Get = append(c.Get, scSSE(scEvID(fmt.Sprintf("g%d", i), "1", "")))
		}
		c.Get = append(c.Get, scSSE(scPart{Hang: true}))
		add(scOps(c, &scOp{Op: "wait_gets", N: 101}, &scOp{Op: "sleep", N: 100}, op("list_tools")))
	}
	// A reconnect refused (404 with a session: the session is gone).
	{
		c := scLegacy("reconnect_404", scV1, caps, get405, scSSE(scEvID("e1", "1", "")))
		c.Get = append(c.Get, scStatus(404))
		add(scOps(c, opCall("t", "")))
	}
	// People: MaxRetries -1, so no reconnect at all.
	add(scOps(&scCase{Name: "people_no_reconnect", Config: "people", Version: scV2,
		Post: []scResp{scJSON(scRes(1, scDisc)), scSSE(scEvID("e1", "1", ""))}}, opCall("t", "")))

	// The stream ends without an id and without the answer.
	add(scOps(scLegacy("stream_ends_without_answer", scV1, caps, get405,
		scSSE(scEv(scNote("notifications/progress", `{"progressToken":1,"progress":1}`))),
		scJSON(scRes(3, `{"tools":[]}`))),
		opCall("t", ""), op("list_tools")))

	// Malformed frames: an event past MaxEventSize, data that isn't
	// JSON-RPC, a body that isn't.
	{
		c := scLegacy("max_event_size_enforced", scV1, caps, get405,
			scSSE(scEv(`{"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":1,"progress":1,"message":"`+strings.Repeat("x", 300)+`"}}`)))
		c.MaxEvent = 256
		add(scOps(c, opCall("t", ""), op("list_tools")))
	}
	add(scOps(scLegacy("event_bad_json", scV1, caps, get405, scSSE(scEv(`{"jsonrpc":"2.0","id":2,"result":`))),
		opCall("t", ""), op("list_tools")))
	add(scOps(scLegacy("event_bad_version", scV1, caps, get405, scSSE(scEv(`{"jsonrpc":"1.0","id":2,"result":{}}`))),
		opCall("t", "")))
	add(scOps(scLegacy("json_body_bad", scV1, caps, get405, scJSON(`nope`)), opCall("t", ""), op("list_tools")))
	add(scOps(scLegacy("json_answer_rpc_error", scV1, caps, get405,
		scJSON(`{"jsonrpc":"2.0","id":2,"error":{"code":-32602,"message":"bad <args>","data":{"x":1}}}`),
		scJSON(scRes(3, `{"tools":[]}`))),
		opCall("t", ""), op("list_tools")))
	add(scOps(scLegacy("answer_unknown_id_then_right", scV1, caps, get405,
		scSSE(scEv(scRes(99, `{}`)), scEv(scRes(2, scText)))), opCall("t", "")))
	add(scOps(scLegacy("answer_wrong_type", scV1, caps, get405,
		scJSON(scRes(2, `{"tools":5}`)), scJSON(scRes(3, `{"content":[{"type":"nope"}]}`)), scJSON(scRes(4, `{"contents":[{"uri":"u"}]}`))),
		op("list_tools"), opCall("t", ""), &scOp{Op: "read_resource", URI: "u"}))

	// HTTP refusals of a call: transient (the connection lives), a JSON-RPC
	// body (rejected), a redirect (not followed: the connection fails), a
	// 404 with a session (gone: no DELETE), a content type.
	for _, code := range []int{429, 500, 503} {
		add(scOps(scLegacy(fmt.Sprintf("call_http_%d_transient", code), scV1, caps, get405,
			scStatus(code), scJSON(scRes(3, `{"tools":[]}`)), scStatus(200)),
			opCall("t", ""), op("list_tools")))
	}
	add(scOps(scLegacy("call_http_400_rpc_body", scV1, caps, get405,
		scResp{Status: 400, Headers: [][2]string{{"Content-Type", "application/json"}}, Parts: []scPart{{Data: scErr(2, -32602, "nope")}}},
		scJSON(scRes(3, `{"tools":[]}`)), scStatus(200)),
		opCall("t", ""), op("list_tools")))
	add(scOps(scLegacy("no_redirect", scV1, caps, get405,
		scStatus(301, [2]string{"Location", "http://127.0.0.1:1/x"}), scStatus(200)),
		opCall("t", ""), op("list_tools")))
	cs[len(cs)-1].RaceClosed = []string{"ops.0"}
	add(scOps(scLegacy("call_http_404_session_gone", scV1, caps, get405, scStatus(404)),
		opCall("t", ""), op("list_tools")))
	cs[len(cs)-1].RaceClosed = []string{"ops.0"}
	add(scOps(scLegacy("call_http_401", scV1, caps, get405, scStatus(401), scStatus(200)),
		opCall("t", ""), op("list_tools")))
	cs[len(cs)-1].RaceClosed = []string{"ops.0"}
	add(scOps(scLegacy("call_content_type", scV1, caps, get405,
		scResp{Status: 200, Headers: [][2]string{{"Content-Type", "text/html"}}, Parts: []scPart{{Data: "<p>"}}}, scStatus(200)),
		opCall("t", ""), op("list_tools")))
	add(scOps(scLegacy("session_id_mismatch", scV1, caps, get405,
		scJSON(scRes(2, `{"tools":[]}`), [2]string{"Mcp-Session-Id", "other"}), scStatus(200)),
		op("list_tools"), op("list_tools")))
	add(scOps(scLegacy("notify_answered_200", scV1, caps, get405, scJSON(scRes(2, `{"tools":[]}`))), op("list_tools")))
	cs[len(cs)-1].Post[1] = scJSON(`{}`)

	// Server requests on a POST's stream: elicitation (form, URL, refused
	// schemas, an answer that doesn't match), sampling and roots declined
	// (-32601 → "method not found"), ping, an unknown method, a
	// notification with an id.
	eli := func(name string, answers []scElicit, reqs ...string) {
		parts := []scPart{}
		for i, r := range reqs {
			parts = append(parts, scEv(r), scPart{WaitPosts: 3 + i + 1})
		}
		parts = append(parts, scEv(scRes(2, scText)))
		posts := []scResp{scSSE(parts...)}
		for range reqs {
			posts = append(posts, scStatus(202))
		}
		posts = append(posts, scStatus(200))
		c := scLegacy(name, scV1, caps, get405, posts...)
		c.Elicit = answers
		add(scOps(c, opCall("t", "")))
	}
	eli("elicit_form_accept", []scElicit{{Action: "accept", Content: `{"ok":true}`}}, scReq("s1", "elicitation/create", scEliForm))
	eli("elicit_form_defaults", []scElicit{{Action: "accept", Content: `{}`}}, scReq("s1", "elicitation/create", scEliForm))
	eli("elicit_form_mismatch", []scElicit{{Action: "accept", Content: `{"ok":"yes"}`}}, scReq("s1", "elicitation/create", scEliForm))
	eli("elicit_url", []scElicit{{Action: "accept"}}, scReq(7, "elicitation/create", scEliURL))
	eli("elicit_decline_and_error", []scElicit{{Action: "decline"}, {Err: "handler failed"}},
		scReq(7, "elicitation/create", scEliURL), scReq(8, "elicitation/create", scEliURL))
	eli("elicit_bad_params", nil,
		scReq(1, "elicitation/create", `{"mode":"form","message":"m","url":"https://x"}`),
		scReq(2, "elicitation/create", `{"mode":"url","message":"m"}`),
		scReq(3, "elicitation/create", `{"mode":"url","message":"m","url":"u","requestedSchema":{"type":"object"}}`),
		scReq(4, "elicitation/create", `{"mode":"other","message":"m"}`),
		scReq(5, "elicitation/create", `{"message":"m","requestedSchema":{"type":"string"}}`),
		scReq(6, "elicitation/create", `{"message":"m","requestedSchema":{"type":"object","properties":{"a":{"type":"array"}}}}`),
		scReq(7, "elicitation/create", `null`),
		scReq(8, "elicitation/create", `{"message":5}`))
	// Schemas go-sdk's precheck accepts but outside R13's subset: Go
	// calls the handler, Rust refuses before it.
	// A $ref property is refused by both (go-sdk sees no type).
	for _, s := range []struct{ name, schema, root string }{
		{"go_accepts_items_enum", `{"type":"array","items":{"type":"string","enum":["x","y"]}}`, ``},
		{"go_accepts_items_anyof", `{"type":"array","items":{"anyOf":[{"const":"x","title":"X"}]}}`, ``},
		{"go_accepts_pattern", `{"type":"string","pattern":"^x"}`, ``},
		{"go_accepts_unknown_keyword", `{"type":"string","x-unknown":1}`, ``},
		{"go_accepts_root_keyword", `{"type":"string"}`, `,"additionalProperties":false`},
		{"ref_both_refuse", `{"$ref":"#/$defs/s"}`, `,"$defs":{"s":{"type":"string"}}`},
	} {
		eli("elicit_r13_"+s.name, []scElicit{{Action: "decline"}},
			scReq("s1", "elicitation/create", `{"mode":"form","message":"m","requestedSchema":{"type":"object","properties":{"a":`+s.schema+`}`+s.root+`}}`))
	}
	eli("sampling_and_roots_declined_32601", nil,
		scReq("a", "sampling/createMessage", `{"messages":[{"role":"user","content":{"type":"text","text":"hi"}}],"maxTokens":5}`),
		scReq("b", "roots/list", `{}`),
		scReq("c", "sampling/createMessage", `{"messages":"bad"}`),
		scReq("d", "roots/list", `null`))
	eli("server_ping_and_unknown", nil,
		scReq(1, "ping", `{}`),
		scReq(2, "nope/nope", `{}`),
		scReq(3, "notifications/progress", `{"progressToken":1,"progress":1}`),
		scReq(4, "ping", `[]`))
	// completion/complete from the server: go-sdk's client sends it back
	// to the server (ClientSession.Complete) and answers with that result.
	add(scOps(scLegacy("server_completion_forwarded", scV1, caps, get405,
		scSSE(scEv(scReq("x", "completion/complete", `{"ref":{"type":"ref/prompt","name":"p"},"argument":{"name":"a","value":"v"}}`)),
			scPart{WaitPosts: 4}, scEv(scRes(2, scText))),
		scJSON(scRes(3, `{"completion":{"values":["a"],"total":1}}`)),
		scStatus(202), scStatus(200)),
		// The sleep lets the answer to "x" go out before Close (a write
		// after Close began is refused).
		opCall("t", ""), &scOp{Op: "sleep", N: 100}))
	// A notification on the stream needs no answer; a notification method
	// the client doesn't know is dropped.
	add(scOps(scLegacy("server_notifications", scV1, caps, get405,
		scSSE(scEv(scNote("notifications/message", `{"level":"info","data":"x"}`)),
			scEv(scNote("notifications/whatever", `{}`)),
			scEv(scNote("notifications/tools/list_changed", `{}`)),
			scEv(scNote("notifications/resources/updated", `null`)),
			scEv(scRes(2, scText)))),
		opCall("t", ""), &scOp{Op: "sleep", N: 50}))

	// Cancellation: the caller's deadline passes while the stream is open;
	// notifications/cancelled goes out.
	add(scOps(scLegacy("call_cancelled", scV1, caps, get405,
		scSSE(scPart{Hang: true}), scStatus(202), scStatus(200)),
		&scOp{Op: "call_tool", Name: "t", TimeoutMs: 150}, &scOp{Op: "wait_posts", N: 4}))

	// DELETE on close: with the session id and the version; nothing after.
	add(scOps(scLegacy("delete_on_close", scV1, caps, get405, scStatus(200)), op("close")))
	add(scOps(scLegacy("delete_on_close_refused", scV1, caps, get405, scStatus(500)), op("close")))

	// 2026-07-28: discover, the per-request _meta, the standard headers,
	// list caching by ttlMs, Mcp-Param headers from the cached tools/list,
	// the -32020 refresh and retry.
	v2 := func(name string, disc string, posts ...scResp) *scCase {
		return &scCase{Name: name, Config: "bridge", Version: scV2, Post: append([]scResp{scJSON(scRes(1, disc))}, posts...)}
	}
	hdrTools := `{"ttlMs":60000,"tools":[{"name":"h","inputSchema":{"type":"object","properties":{"region":{"type":"string","x-mcp-header":"Region"},"n":{"type":"integer","x-mcp-header":"N"},"f":{"type":"boolean","x-mcp-header":"F"},"o":{"type":"object","properties":{"deep":{"type":"string","x-mcp-header":"Deep"}}}}}}]}`
	add(scOps(v2("v2_basic", scDisc,
		scJSON(scRes(2, hdrTools)),
		scJSON(scRes(3, scText)),
		scJSON(scRes(4, `{"contents":[{"uri":"u://é","text":"x"}],"ttlMs":60000}`)),
		scJSON(scRes(5, `{"messages":[]}`)),
		scJSON(scRes(6, `{"prompts":[],"ttlMs":0}`)),
		scJSON(scRes(7, `{"prompts":[]}`)),
	), op("list_tools"), op("list_tools"), opCall("h", `{"region":"eu west","n":5,"f":true,"o":{"deep":"ü"},"x":1}`),
		&scOp{Op: "read_resource", URI: "u://é"}, &scOp{Op: "read_resource", URI: "u://é"},
		&scOp{Op: "get_prompt", Name: "p"}, op("list_prompts"), op("list_prompts"), op("close")))
	add(scOps(v2("v2_header_mismatch_retry", scDisc,
		scJSON(scRes(2, `{"ttlMs":60000,"tools":[{"name":"h","inputSchema":{"type":"object","properties":{"a":{"type":"string","x-mcp-header":"A"}}}}]}`)),
		scJSON(scErr(3, -32020, "header mismatch")),
		scJSON(scRes(4, `{"tools":[{"name":"h","inputSchema":{"type":"object","properties":{"a":{"type":"string","x-mcp-header":"B"}}}}]}`)),
		scJSON(scRes(5, scText)),
	), op("list_tools"), opCall("h", `{"a":"v"}`)))
	add(scOps(v2("v2_header_mismatch_same", scDisc,
		scJSON(scErr(2, -32020, "header mismatch")),
		scJSON(scRes(3, `{"tools":[{"name":"h","inputSchema":{"type":"object"}}]}`)),
	), opCall("h", `{"a":"v"}`)))
	// The -32020 refresh pages tools/list until an empty cursor: go-sdk
	// has no page cap and no repeat check (R15: Rust stops after 100
	// pages, or at a cursor it already asked for).
	overCap := []scResp{scJSON(scErr(2, -32020, "header mismatch"))}
	for i := 1; i <= 100; i++ {
		overCap = append(overCap, scJSON(scRes(2+i, fmt.Sprintf(`{"tools":[],"nextCursor":"c%d"}`, i))))
	}
	overCap = append(overCap,
		scJSON(scRes(103, `{"tools":[{"name":"h","inputSchema":{"type":"object","properties":{"a":{"type":"string","x-mcp-header":"A"}}}}]}`)),
		scJSON(scRes(104, scText)), scJSON(scRes(105, scText)))
	// A second call to h: go-sdk's refresh cached page 101, so it sends
	// Mcp-Param-A; Rust's refresh stopped at 100 pages with pages left, so
	// its cache is lost again and the call is refused (R15).
	add(scOps(v2("v2_refresh_over_cap", scDisc, overCap...), opCall("h", `{"a":"v"}`), opCall("h", `{"a":"v"}`)))
	// After a cut refresh, a reset (list_changed, or a later -32020
	// refresh) doesn't vouch for the cache again (fix round 6, C3): go-sdk's
	// refresh may still be paging and caching pages Rust never fetched.
	// "list_changed": the companion's notification lands while go-sdk asks
	// for page 101 (its answer is the notification, then the page 200 ms
	// later), so go-sdk invalidates first and then caches page 101: the
	// later call to h carries Mcp-Param-A. The server answers in request
	// order, so Rust's next request after its cut (the list_prompts) gets
	// that stream: the notification reaches both (the page's "prompts"
	// key gives that list_prompts go-sdk's own result). Rust refuses the
	// call.
	cutNote := append([]scResp{}, overCap[:101]...)
	cutNote = append(cutNote,
		scSSE(scEv(scNote("notifications/tools/list_changed", `{}`)), scPart{SleepMs: 200},
			scEv(scRes(103, `{"prompts":[],"tools":[{"name":"h","inputSchema":{"type":"object","properties":{"a":{"type":"string","x-mcp-header":"A"}}}}]}`))),
		scJSON(scRes(104, scText)), scJSON(scRes(105, `{"prompts":[]}`)), scJSON(scRes(106, scText)))
	add(scOps(v2("v2_refresh_cut_list_changed", scDisc, cutNote...), opCall("h", `{"a":"v"}`), op("list_prompts"), opCall("h", `{"a":"v"}`)))
	// "second_refresh": page "" holds g; after the cut, a call to g is
	// answered -32020, and its refresh (go-sdk's and, before round 6,
	// Rust's) invalidates and finds g on page "" again. go-sdk sends the
	// call to g and then h; Rust refuses both with nothing sent.
	cutTwice := []scResp{scJSON(scErr(2, -32020, "header mismatch")),
		scJSON(scRes(3, `{"tools":[{"name":"g","inputSchema":{"type":"object"}}],"nextCursor":"c1"}`))}
	for i := 2; i <= 100; i++ {
		cutTwice = append(cutTwice, scJSON(scRes(2+i, fmt.Sprintf(`{"tools":[],"nextCursor":"c%d"}`, i))))
	}
	cutTwice = append(cutTwice,
		scJSON(scRes(103, `{"tools":[{"name":"h","inputSchema":{"type":"object","properties":{"a":{"type":"string","x-mcp-header":"A"}}}}]}`)),
		scJSON(scRes(104, scText)), scJSON(scErr(105, -32020, "header mismatch")),
		scJSON(scRes(106, `{"tools":[{"name":"g","inputSchema":{"type":"object"}}]}`)), scJSON(scRes(107, scText)))
	add(scOps(v2("v2_refresh_cut_second_refresh", scDisc, cutTwice...), opCall("h", `{"a":"v"}`), opCall("g", `{}`), opCall("h", `{"a":"v"}`)))
	add(scOps(v2("v2_refresh_cursor_repeats", scDisc,
		scJSON(scErr(2, -32020, "header mismatch")),
		scJSON(scRes(3, `{"tools":[],"nextCursor":"a"}`)),
		scJSON(scRes(4, `{"tools":[],"nextCursor":"a"}`)),
		scJSON(scRes(5, `{"tools":[],"nextCursor":"a"}`)),
		scJSON(scErr(6, -32603, "enough")),
	), opCall("h", `{"a":"v"}`)))
	// The tools cache past 100 pages (R15: Rust drops the oldest page and
	// then refuses what may need it). 101 cached pages, each with one
	// tool and its x-mcp-header binding; go-sdk keeps them all, so the
	// call to t0 carries Mcp-Param-A and a list of page "" is a cache hit.
	// Each is done twice: the person's retry (refused again in Rust, with
	// nothing sent).
	for _, last := range []string{"call", "list"} {
		var posts []scResp
		var ops []*scOp
		for i := 0; i <= 100; i++ {
			cur := ""
			if i > 0 {
				cur = fmt.Sprintf("c%d", i)
			}
			posts = append(posts, scJSON(scRes(2+i, fmt.Sprintf(
				`{"ttlMs":60000,"tools":[{"name":"t%d","inputSchema":{"type":"object","properties":{"a":{"type":"string","x-mcp-header":"A"}}}}],"nextCursor":"c%d"}`, i, i+1))))
			ops = append(ops, &scOp{Op: "list_tools", Cursor: cur})
		}
		if last == "call" {
			posts = append(posts, scJSON(scRes(103, scText)), scJSON(scRes(104, scText)))
			ops = append(ops, opCall("t0", `{"a":"v"}`), opCall("t0", `{"a":"v"}`))
		} else {
			ops = append(ops, op("list_tools"), op("list_tools"))
		}
		add(scOps(v2("v2_tools_cache_over_cap_"+last, scDisc, posts...), ops...))
	}
	// While lost, Rust refuses every tools/list it can't answer from its
	// cache, also those go-sdk sends (R15, deny-side): "next" lists the
	// never-fetched page c101 after the 101 pages (go-sdk sends it); "ttl0"
	// has pages without ttlMs, the common case, so go-sdk's get drops page
	// "" and lists it again (cache.go get) where Rust refuses. "hit" lists
	// c100, a page both caches still hold: go-sdk answers it from its cache
	// and Rust refuses it with nothing sent (fix round 6: once diverged,
	// every list is refused, cache hits too).
	for _, kind := range []string{"next", "ttl0", "hit"} {
		ttl := `"ttlMs":60000,`
		if kind == "ttl0" {
			ttl = ""
		}
		var posts []scResp
		var ops []*scOp
		for i := 0; i <= 100; i++ {
			cur := ""
			if i > 0 {
				cur = fmt.Sprintf("c%d", i)
			}
			posts = append(posts, scJSON(scRes(2+i, fmt.Sprintf(
				`{%s"tools":[{"name":"t%d","inputSchema":{"type":"object","properties":{"a":{"type":"string","x-mcp-header":"A"}}}}],"nextCursor":"c%d"}`, ttl, i, i+1))))
			ops = append(ops, &scOp{Op: "list_tools", Cursor: cur})
		}
		switch kind {
		case "next":
			posts = append(posts, scJSON(scRes(103, `{"tools":[]}`)))
			ops = append(ops, &scOp{Op: "list_tools", Cursor: "c101"})
		case "ttl0":
			posts = append(posts, scJSON(scRes(103, `{"tools":[]}`)))
			ops = append(ops, op("list_tools"))
		default:
			ops = append(ops, &scOp{Op: "list_tools", Cursor: "c100"})
		}
		add(scOps(v2("v2_tools_cache_lost_list_"+kind, scDisc, posts...), ops...))
	}
	add(scOps(v2("v2_discover_unsupported_fallback", `{"supportedVersions":["2025-11-25"]}`,
		scJSON(scInitID(2, scV1, caps), scSID), scStatus(202), scJSON(scRes(3, `{"tools":[]}`)), scStatus(200)), op("list_tools")))
	cs[len(cs)-1].Get = []scResp{get405}
	add(scOps(v2("v2_discover_error_fallback", ``,
		scJSON(scInitID(2, scV1, caps), scSID), scStatus(202), scStatus(200))))
	cs[len(cs)-1].Post[0] = scJSON(scErr(1, -32601, "no"))
	cs[len(cs)-1].Get = []scResp{get405}
	add(scOps(v2("v2_discover_http_404_fallback", ``,
		scJSON(scInitID(2, scV1, caps), scSID), scStatus(202), scStatus(200))))
	cs[len(cs)-1].Post[0] = scStatus(404)
	cs[len(cs)-1].Get = []scResp{get405}
	add(scOps(v2("v2_discover_renegotiate", ``,
		scJSON(scRes(2, scDisc)), scJSON(scRes(3, `{"tools":[]}`))), op("list_tools")))
	cs[len(cs)-1].Post[0] = scJSON(`{"jsonrpc":"2.0","id":1,"error":{"code":-32022,"message":"unsupported","data":{"supported":["2026-07-28","2025-11-25"]}}}`)
	// -32022's data and the serverInfo _meta decode with go-sdk's
	// internal/json (exact keys): "SUPPORTED" and "NAME" are ignored.
	add(scOps(v2("v2_discover_renegotiate_folded_key", ``,
		scJSON(scInitID(2, scV1, caps), scSID), scStatus(202), scJSON(scRes(3, `{"tools":[]}`)), scStatus(200)), op("list_tools")))
	cs[len(cs)-1].Post[0] = scJSON(`{"jsonrpc":"2.0","id":1,"error":{"code":-32022,"message":"unsupported","data":{"SUPPORTED":["2026-07-28"]}}}`)
	cs[len(cs)-1].Get = []scResp{get405}
	add(scOps(v2("v2_server_info_folded_keys",
		`{"supportedVersions":["2026-07-28"],"capabilities":{"tools":{}},"_meta":{"io.modelcontextprotocol/serverInfo":{"NAME":"up","Version":"2","name":"n"}}}`,
		scJSON(scRes(2, `{"tools":[]}`))), op("list_tools")))
	// The listen for tools/list_changed (the bridge has a handler): its
	// acknowledgment, a change, then the stream ends.
	add(scOps(v2("v2_listen_tools_changed", `{"supportedVersions":["2026-07-28"],"capabilities":{"tools":{"listChanged":true}}}`,
		scSSE(scEv(scNote("notifications/subscriptions/acknowledged", `{}`)),
			scEv(scNote("notifications/tools/list_changed", `{}`)),
			scEv(scRes(2, `{}`))),
		scJSON(scRes(3, `{"tools":[]}`))),
		&scOp{Op: "wait_posts", N: 2}, &scOp{Op: "sleep", N: 50}, op("list_tools")))

	// People: no capability, the stateless protocol.
	add(scOps(&scCase{Name: "people_basic", Config: "people", Version: scV2,
		Post: []scResp{scJSON(scRes(1, scDisc)), scJSON(scRes(2, scText)), scJSON(scRes(3, `{"tools":[]}`))}},
		opCall("my_apps", ""), op("list_tools")))
	add(scOps(&scCase{Name: "people_transient", Config: "people", Version: scV2,
		Post: []scResp{scJSON(scRes(1, scDisc)), scStatus(503), scJSON(scRes(3, scText))}},
		opCall("my_apps", ""), opCall("my_apps", "")))
	return cs
}

// scRaces adds the D3 race marks the outcome itself shows: a failed
// write of a call fails the connection (streamable Write's c.fail), and
// readIncoming may retire that call first with "connection closed: "
// (conn.go:344, :578). Only a cause that went through failConnection
// races: checkResponse's non-2xx status (streamable.go:2582), not a
// JSON-RPC body's ErrRejected, an unsupported content type or a session
// id mismatch, which Write returns without failing the connection. That
// is a connect error from the initialize call whose cause is an HTTP
// status text (or ErrSessionMissing's), and an op whose own write failed
// that way (`calling "<m>": sending "<m>": <status text>`) when a later
// op reads "connection closed: calling …: " + that op's cause.
//
// Either side of the race may be the one a run lands on, so the marks
// are taken from the text with or without its "connection closed: "
// prefix, and every marked outcome (the hand marks too) is recorded
// bare. scRaces runs on every run of a case before the runs are
// compared: a case varies only in what the race can't explain.
func scRaces(c *scCase) {
	c.RaceClosed = append([]string(nil), c.RaceClosed...)
	has := map[string]bool{}
	for _, r := range c.RaceClosed {
		has[r] = true
	}
	mark := func(r string) {
		if !has[r] {
			has[r] = true
			c.RaceClosed = append(c.RaceClosed, r)
		}
	}
	const closedPrefix = "connection closed: "
	bare := func(s string) string { return strings.TrimPrefix(s, closedPrefix) }
	// split parts `calling "<method>": <cause>`.
	split := func(s string) (method, cause string, ok bool) {
		rest, ok := strings.CutPrefix(s, `calling "`)
		if !ok {
			return "", "", false
		}
		return strings.Cut(rest, `": `)
	}
	// checkResponse's own texts, the ones Write returns after
	// failConnection: an HTTP status text, or ErrSessionMissing's 404.
	// Every other failure of a call (a bad JSON body or SSE event, a
	// stream's retries) comes from the reader after Write returned, so
	// the call is always retired "connection closed: " and doesn't race.
	failed := func(text string) bool {
		if strings.HasPrefix(text, "failed to connect (session ID: ") && strings.HasSuffix(text, "): session not found") {
			return true
		}
		for code := 100; code < 600; code++ {
			if st := http.StatusText(code); st != "" && st == text {
				return true
			}
		}
		return false
	}
	const initSend = `calling "initialize": sending "initialize": `
	if c.ConnectErr != nil && strings.HasPrefix(bare(*c.ConnectErr), initSend) {
		if text := strings.TrimPrefix(bare(*c.ConnectErr), initSend); failed(text) {
			mark("connect_err")
		}
	}
	for i, o := range c.Ops {
		if o.Err == nil {
			continue
		}
		m, own, ok := split(bare(*o.Err))
		if !ok {
			continue
		}
		if text, ok := strings.CutPrefix(own, `sending "`+m+`": `); !ok || !failed(text) {
			continue
		}
		for _, later := range c.Ops[i+1:] {
			if later.Err == nil {
				continue
			}
			rest, ok := strings.CutPrefix(*later.Err, closedPrefix)
			if !ok {
				continue
			}
			if _, got, ok := split(rest); ok && got == own {
				mark(fmt.Sprintf("ops.%d", i))
				break
			}
		}
	}
	for _, r := range c.RaceClosed {
		if r == "connect_err" {
			if c.ConnectErr != nil {
				s := bare(*c.ConnectErr)
				c.ConnectErr = &s
			}
			continue
		}
		var i int
		if _, err := fmt.Sscanf(r, "ops.%d", &i); err == nil && i < len(c.Ops) && c.Ops[i].Err != nil {
			s := bare(*c.Ops[i].Err)
			c.Ops[i].Err = &s
		}
	}
}

func TestOracleClient(t *testing.T) {
	oracleSeed(t)
	cases := scScripts()
	var out []*scCase
	for _, c := range cases {
		start := time.Now()
		first := runSC(t, c)
		scRaces(first)
		if testing.Verbose() {
			t.Logf("client case %s (%v)", c.Name, time.Since(start).Round(time.Millisecond))
		}
		want := scMarshal(first)
		for run := 0; run < 3; run++ {
			again := runSC(t, c)
			scRaces(again)
			if got := scMarshal(again); got != want {
				t.Fatalf("%s varies between runs:\n%s\n%s", c.Name, want, got)
			}
		}
		out = append(out, first)
	}
	writeVectors(t, "streamable_client.json.gz", map[string]any{"cases": out})
}

// TestOracleClientRaceSides checks the generator itself (no oracle
// environment needed): scRaces gives the same record whichever side of
// jsonrpc2's race a run lands on, and leaves the outcomes that don't
// race alone (fix round 4's flake, CI run 51991853232).
func TestOracleClientRaceSides(t *testing.T) {
	s := func(v string) *string { return &v }
	mk := func(marks []string, conn *string, ops ...*string) *scCase {
		c := &scCase{Name: "x", ConnectErr: conn, RaceClosed: marks}
		for _, e := range ops {
			c.Ops = append(c.Ops, &scOp{Op: "call_tool", Err: e})
		}
		return c
	}
	const cc = "connection closed: "
	both := func(name string, marks []string, conn string, ops ...string) {
		t.Helper()
		var a, b *scCase
		if conn != "" {
			a, b = mk(marks, s(conn)), mk(marks, s(cc+conn))
		} else {
			var oa, ob []*string
			for i, o := range ops {
				oa = append(oa, s(o))
				if i == 0 {
					o = cc + o
				}
				ob = append(ob, s(o))
			}
			a, b = mk(marks, nil, oa...), mk(marks, nil, ob...)
		}
		scRaces(a)
		scRaces(b)
		if scMarshal(a) != scMarshal(b) {
			t.Errorf("%s: the two sides give different records:\n%s\n%s", name, scMarshal(a), scMarshal(b))
		}
		if len(a.RaceClosed) == 0 {
			t.Errorf("%s: not marked", name)
		}
		if a.ConnectErr != nil && strings.HasPrefix(*a.ConnectErr, cc) || len(a.Ops) > 0 && strings.HasPrefix(*a.Ops[0].Err, cc) {
			t.Errorf("%s: not recorded bare: %s", name, scMarshal(a))
		}
	}
	both("init 307", nil, `calling "initialize": sending "initialize": Temporary Redirect`)
	both("init 401", nil, `calling "initialize": sending "initialize": Unauthorized`)
	both("get_sse_500 hand mark", []string{"connect_err"}, `rejected by transport: standalone SSE stream: Internal Server Error`)
	both("op 301", nil, "", `calling "tools/call": sending "tools/call": Moved Permanently`,
		cc+`calling "tools/list": sending "tools/call": Moved Permanently`)
	both("op 404 session gone", nil, "", `calling "tools/call": sending "tools/call": failed to connect (session ID: s1): session not found`,
		cc+`calling "tools/list": sending "tools/call": failed to connect (session ID: s1): session not found`)
	// Not races: never marked, never rewritten (a run on the other text
	// would still fail the generator).
	for name, c := range map[string]*scCase{
		"init rpc body":       mk(nil, s(`calling "initialize": sending "initialize": bad: rejected by transport: Bad Request`)),
		"init content type":   mk(nil, s(`calling "initialize": sending "initialize": unsupported content type "text/plain"`)),
		"init prefixed other": mk(nil, s(cc+`calling "initialize": sending "initialize": unsupported content type "text/plain"`)),
		"call content type": mk(nil, nil, s(`calling "tools/call": sending "tools/call": unsupported content type "text/html"`),
			s(cc+`calling "tools/list": EOF`)),
		"session id mismatch": mk(nil, nil, s(`calling "tools/list": mismatching session IDs "s1" and "other"`),
			s(cc+`calling "tools/list": EOF`)),
		"bad json body (reader side)": mk(nil, nil, s(cc+`calling "tools/call": sending "tools/call": failed to decode response: x`),
			s(cc+`calling "tools/list": sending "tools/call": failed to decode response: x`)),
		"later op of a race": mk(nil, nil, s(cc+`calling "tools/list": sending "tools/call": Moved Permanently`),
			s(cc+`calling "tools/list": sending "tools/call": Moved Permanently`)),
	} {
		before := scMarshal(c)
		scRaces(c)
		if len(c.RaceClosed) != 0 || scMarshal(c) != before {
			t.Errorf("%s: not a race, but marked: %s", name, scMarshal(c))
		}
	}
}
