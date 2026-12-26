package portcullis

// oracle_proxy_test.go: mcp-gate's oracle for the Portcullis resources
// proxy (proxy.go New and Hub.Serve, Task 12). One vector,
// portcullis_proxy.json.gz:
//
//   - new: New(hubURL, secret, nil) on Hub URLs and secrets: accepted (and
//     h.base.String()) or the error text;
//   - serve: one raw HTTP/1.1 request from a raw client to a gate server
//     whose handler is main.go's tail for the Portcullis kinds (the body
//     read whole and put back as io.NopCloser(bytes.NewReader(body)) with
//     its ContentLength, the gate request header deleted, gate.go's
//     statusWriter, h.Serve, then main.go's decision: fallbackDecision of
//     the status written, deny:upstream when the Hub didn't answer and the
//     gate wrote 502), through a fresh New against a recording fake Hub:
//     an httptest server whose handler reads the request, hijacks the
//     connection and writes the case's raw answer parts (then closes, or
//     holds the connection until the gate goes), the listener teeing the
//     request bytes. Recorded: whether the Hub got a request, how many
//     connections, the raw request bytes (the Hub's address replaced by
//     HOST), Serve's return, the status written, the decision, the log
//     lines, and the answer the raw client read: every response head as
//     sent (Date masked), the de-framed body (hex up to 64 KiB, always its
//     length and sha256: the 16 MiB cases store no bytes, ruling D21) and
//     how it ended (complete, eof, cut).
//
// Requests carry every header class (the allowlist, case variants,
// repeats, empty values, the identity and gate headers a client sends,
// credentials, forwarding headers, Mcp-Param-*, hop-by-hop headers) and
// every method shape the transport frames differently; answers every
// header class (the allowlist, Set-Cookie / Set-Cookie2, Location,
// framing, 1xx, trailers, gzip), redirects, sizes around max_result
// (1 KiB) and the real 16 MiB, slow streams, the 120 s bound shortened,
// a Hub down, hanging or cut, and a client that goes away.
//
// The secret is a fixture (RDSECRET13). Every case runs twice and must not
// vary: Serve iterates fixed header lists and Request.write sorts, so no
// Go map order picks an outcome (D3) and no case has an outcome set.
// Ruling MG2; replayed by mcp-gate/tests/portcullis.rs
// `portcullis_proxy_vectors`.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/portcullis/mcp-gate/internal/authz"
	"github.com/portcullis/mcp-gate/internal/config"
)

const ppSecret = "portcullis-oracle-RDSECRET13-0123456789abcdef"

const (
	ppAdminURL  = "https://hub.example.com/mcp"
	ppPeopleURL = "https://people.example.com/mcp"
)

// ppPart is one piece of the Hub's raw answer.
type ppPart struct {
	Hex string `json:"hex,omitempty"`
	// Fill: that many bytes of ppFill; Chunk > 0 frames them as chunks of
	// Chunk bytes and the last chunk.
	Fill    int `json:"fill,omitempty"`
	Chunk   int `json:"chunk,omitempty"`
	DelayMS int `json:"delay_ms,omitempty"`
}

type ppAnswer struct {
	Heads   []string `json:"heads"`
	Body    string   `json:"body,omitempty"`
	BodyLen int      `json:"body_len"`
	BodySHA string   `json:"body_sha256"`
	End     string   `json:"end"`
}

type ppOut struct {
	Err      string    `json:"err,omitempty"`
	Base     string    `json:"base,omitempty"`
	Sent     bool      `json:"sent"`
	Conns    int       `json:"conns"`
	Request  string    `json:"request,omitempty"` // hex
	Upstream int       `json:"upstream"`
	Status   int       `json:"status"`
	Decision string    `json:"decision,omitempty"`
	Log      []string  `json:"log,omitempty"`
	Answer   *ppAnswer `json:"answer,omitempty"`
}

type ppCase struct {
	Name     string `json:"name"`
	Op       string `json:"op"` // new | serve
	Base     string `json:"base,omitempty"`
	Secret   string `json:"secret,omitempty"`
	Kind     string `json:"kind,omitempty"`
	Resource string `json:"resource,omitempty"`
	User     string `json:"user,omitempty"`
	Client   string `json:"client,omitempty"`
	In       string `json:"in,omitempty"` // hex: the raw request
	// Gone: "" reads the answer to EOF; "after_hub_request" closes the
	// client once the Hub has the request; "after_body" closes it once
	// GoneAfter (hex) is in what it read.
	Gone      string   `json:"gone,omitempty"`
	GoneAfter string   `json:"gone_after,omitempty"`
	Down      bool     `json:"down,omitempty"`
	Resp      []ppPart `json:"resp,omitempty"`
	Then      string   `json:"then,omitempty"`       // close | hang
	TimeoutMS int      `json:"timeout_ms,omitempty"` // -1: 0, a deadline already past
	MaxResult int64    `json:"max_result,omitempty"`
	Want      ppOut    `json:"want"`
}

// ppFill is the filler pattern: byte i is ppFillPattern[i%61].
const ppFillPattern = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXY"

func ppFill(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = ppFillPattern[i%len(ppFillPattern)]
	}
	return b
}

func (p ppPart) bytes() []byte {
	if p.Fill == 0 {
		b, _ := hex.DecodeString(p.Hex)
		return b
	}
	f := ppFill(p.Fill)
	if p.Chunk <= 0 {
		return f
	}
	var b bytes.Buffer
	for i := 0; i < len(f); i += p.Chunk {
		j := min(i+p.Chunk, len(f))
		fmt.Fprintf(&b, "%x\r\n", j-i)
		b.Write(f[i:j])
		b.WriteString("\r\n")
	}
	b.WriteString("0\r\n\r\n")
	return b.Bytes()
}

// ppStatusWriter is gate.go's statusWriter.
type ppStatusWriter struct {
	http.ResponseWriter
	status int
}

func (s *ppStatusWriter) WriteHeader(code int) {
	if s.status == 0 {
		s.status = code
	}
	s.ResponseWriter.WriteHeader(code)
}

func (s *ppStatusWriter) Write(b []byte) (int, error) {
	if s.status == 0 {
		s.status = http.StatusOK
	}
	return s.ResponseWriter.Write(b)
}

func (s *ppStatusWriter) Flush() {
	if f, ok := s.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// ppFallback is gate.go's fallbackDecision.
func ppFallback(status int) string {
	switch {
	case status == 0:
		return "deny:client_gone"
	case status >= 200 && status < 300:
		return "allow"
	case status == http.StatusBadRequest:
		return "deny:protocol"
	case status == http.StatusForbidden:
		return "deny:population"
	case status == http.StatusNotFound:
		return "deny:session"
	case status == http.StatusMethodNotAllowed:
		return "deny:method"
	case status == http.StatusRequestEntityTooLarge:
		return "deny:too_large"
	case status == http.StatusServiceUnavailable:
		return "deny:off"
	}
	return "deny:refused"
}

// ppRig: the fake Hub, the gate server and the case in flight.
type ppRig struct {
	hub  *httptest.Server
	gate *httptest.Server
	logb *ppLog

	mu       sync.Mutex
	cur      *ppCase
	h        *Hub
	d        authz.Decision
	raw      bytes.Buffer
	conns    int
	hubGot   chan struct{}
	hubDone  chan struct{}
	gateDone chan struct{}
	out      ppOut
}

type ppLog struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *ppLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *ppLog) take() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	s := l.b.String()
	l.b.Reset()
	return s
}

type ppTeeListener struct {
	net.Listener
	r *ppRig
}

func (l ppTeeListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	l.r.mu.Lock()
	l.r.conns++
	l.r.mu.Unlock()
	return ppTeeConn{c, l.r}, nil
}

type ppTeeConn struct {
	net.Conn
	r *ppRig
}

func (c ppTeeConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.r.mu.Lock()
		c.r.raw.Write(p[:n])
		c.r.mu.Unlock()
	}
	return n, err
}

func newPPRig(t *testing.T) *ppRig {
	r := &ppRig{logb: &ppLog{}}
	r.hub = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		_, _ = io.ReadAll(req.Body)
		r.mu.Lock()
		cur, got, done := r.cur, r.hubGot, r.hubDone
		r.mu.Unlock()
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer close(done)
		defer conn.Close()
		close(got)
		for _, p := range cur.Resp {
			if p.DelayMS > 0 {
				time.Sleep(time.Duration(p.DelayMS) * time.Millisecond)
			}
			if _, err := conn.Write(p.bytes()); err != nil {
				return
			}
		}
		if cur.Then == "hang" {
			_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
			_, _ = io.Copy(io.Discard, conn)
		}
	}))
	r.hub.Listener = ppTeeListener{r.hub.Listener, r}
	r.hub.Start()
	t.Cleanup(r.hub.Close)
	r.gate = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.mu.Lock()
		h, d, done := r.h, r.d, r.gateDone
		r.mu.Unlock()
		defer close(done)
		// main.go: the checked body put back, the gate request id removed.
		body, _ := io.ReadAll(req.Body)
		req.Body = io.NopCloser(bytes.NewReader(body))
		req.ContentLength = int64(len(body))
		req.Header.Del("X-Portcullis-Gate-Request")
		sw := &ppStatusWriter{ResponseWriter: w}
		up := h.Serve(sw, req, d)
		dec := ppFallback(sw.status)
		if up == 0 && sw.status == http.StatusBadGateway {
			dec = "deny:upstream"
		}
		r.mu.Lock()
		r.out.Upstream, r.out.Status, r.out.Decision = up, sw.status, dec
		r.mu.Unlock()
	}))
	t.Cleanup(r.gate.Close)
	return r
}

var (
	ppDateRe = regexp.MustCompile(`\r\nDate: [^\r]*`)
	ppAddrRe = regexp.MustCompile(`127\.0\.0\.1:[0-9]+`)
)

// ppMask replaces the Hub's address by HOST, then any other loopback
// address by ADDR.
func ppMask(s, host string) string {
	return ppAddrRe.ReplaceAllString(strings.ReplaceAll(s, host, "HOST"), "ADDR")
}

// ppDechunk reads a chunked body: the data and whether the last chunk
// and its trailer arrived.
func ppDechunk(b []byte) ([]byte, string) {
	var out []byte
	for {
		i := bytes.Index(b, []byte("\r\n"))
		if i < 0 {
			return out, "cut"
		}
		line := string(b[:i])
		if j := strings.IndexByte(line, ';'); j >= 0 {
			line = line[:j]
		}
		n, err := strconv.ParseUint(strings.TrimSpace(line), 16, 63)
		if err != nil {
			return out, "bad"
		}
		b = b[i+2:]
		if n == 0 {
			for {
				k := bytes.Index(b, []byte("\r\n"))
				if k < 0 {
					return out, "cut"
				}
				if k == 0 {
					if len(b) > 2 {
						return out, "extra"
					}
					return out, "complete"
				}
				b = b[k+2:]
			}
		}
		if uint64(len(b)) < n+2 {
			out = append(out, b[:min(uint64(len(b)), n)]...)
			return out, "cut"
		}
		out = append(out, b[:n]...)
		b = b[n+2:]
	}
}

// ppDeframe splits what the client read into its heads and body.
func ppDeframe(raw []byte, method string) *ppAnswer {
	a := &ppAnswer{Heads: []string{}}
	rest := raw
	var body []byte
	for {
		i := bytes.Index(rest, []byte("\r\n\r\n"))
		if i < 0 {
			a.Heads = append(a.Heads, "PARTIAL "+hex.EncodeToString(rest))
			a.End = "cut"
			break
		}
		head := ppDateRe.ReplaceAllString(string(rest[:i+4]), "\r\nDate: DATE")
		rest = rest[i+4:]
		a.Heads = append(a.Heads, head)
		f := strings.Fields(head)
		code := 0
		if len(f) > 1 {
			code, _ = strconv.Atoi(f[1])
		}
		if code >= 100 && code < 200 && code != 101 {
			continue
		}
		cl := -1
		chunked := false
		for _, l := range strings.Split(head, "\r\n") {
			if v, ok := strings.CutPrefix(l, "Content-Length: "); ok {
				cl, _ = strconv.Atoi(v)
			}
			if l == "Transfer-Encoding: chunked" {
				chunked = true
			}
		}
		switch {
		case method == "HEAD" || code == 101 || code == 204 || code == 304:
			body, a.End = nil, "complete"
			if len(rest) > 0 {
				body, a.End = rest, "extra"
			}
		case chunked:
			body, a.End = ppDechunk(rest)
		case cl >= 0:
			switch {
			case len(rest) < cl:
				body, a.End = rest, "cut"
			case len(rest) > cl:
				body, a.End = rest[:cl], "extra"
			default:
				body, a.End = rest, "complete"
			}
		default:
			body, a.End = rest, "eof"
		}
		break
	}
	sum := sha256.Sum256(body)
	a.BodyLen, a.BodySHA = len(body), hex.EncodeToString(sum[:])
	if len(body) <= 64<<10 {
		a.Body = hex.EncodeToString(body)
	}
	return a
}

func (r *ppRig) run(t *testing.T, c *ppCase) ppOut {
	if c.Op == "new" {
		h, err := New(c.Base, c.Secret, nil)
		if err != nil {
			return ppOut{Err: err.Error()}
		}
		return ppOut{Base: h.base.String()}
	}
	host := strings.TrimPrefix(r.hub.URL, "http://")
	addr := host
	if c.Down {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr = l.Addr().String()
		l.Close()
	}
	base := c.Base
	if base == "" {
		base = "http://HOST"
	}
	h, err := New(strings.ReplaceAll(base, "HOST", addr), ppSecret, nil)
	if err != nil {
		t.Fatalf("%s: New: %v", c.Name, err)
	}
	if c.TimeoutMS > 0 {
		h.timeout = time.Duration(c.TimeoutMS) * time.Millisecond
	} else if c.TimeoutMS < 0 {
		h.timeout = 0
	}
	if c.MaxResult > 0 {
		h.maxResult = c.MaxResult
	}
	got, hubDone, gateDone := make(chan struct{}), make(chan struct{}), make(chan struct{})
	r.mu.Lock()
	r.cur, r.h, r.conns = c, h, 0
	r.d = authz.Decision{Status: http.StatusOK, Reason: "allow", User: c.User, Client: c.Client,
		Resource: &config.Resource{URL: c.Resource, Kind: c.Kind}}
	r.raw.Reset()
	r.hubGot, r.hubDone, r.gateDone = got, hubDone, gateDone
	r.out = ppOut{}
	r.mu.Unlock()
	r.logb.take()

	in, _ := hex.DecodeString(c.In)
	conn, err := net.Dial("tcp", strings.TrimPrefix(r.gate.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	if _, err := conn.Write(in); err != nil {
		t.Fatalf("%s: write: %v", c.Name, err)
	}
	var read []byte
	switch c.Gone {
	case "after_hub_request":
		select {
		case <-got:
		case <-time.After(10 * time.Second):
			t.Fatalf("%s: the Hub never got the request", c.Name)
		}
		conn.Close()
	case "after_body":
		marker, _ := hex.DecodeString(c.GoneAfter)
		buf := make([]byte, 32<<10)
		for !bytes.Contains(read, marker) {
			n, err := conn.Read(buf)
			read = append(read, buf[:n]...)
			if err != nil {
				t.Fatalf("%s: the marker never came: %v", c.Name, err)
			}
		}
		conn.Close()
	default:
		read, err = io.ReadAll(conn)
		if err != nil {
			t.Fatalf("%s: read: %v", c.Name, err)
		}
		conn.Close()
	}
	select {
	case <-gateDone:
	case <-time.After(20 * time.Second):
		t.Fatalf("%s: the gate handler never finished", c.Name)
	}
	// A connection the transport pooled would hold a "hang" handler open.
	h.hc.CloseIdleConnections()
	r.mu.Lock()
	n := r.conns
	r.mu.Unlock()
	if n > 0 {
		select {
		case <-hubDone:
		case <-time.After(20 * time.Second):
			t.Fatalf("%s: the Hub handler never finished", c.Name)
		}
	}
	r.mu.Lock()
	out := r.out
	out.Conns = n
	out.Sent = r.raw.Len() > 0
	if out.Sent {
		out.Request = hex.EncodeToString([]byte(ppMask(r.raw.String(), host)))
	}
	r.cur, r.h = nil, nil
	r.mu.Unlock()
	for _, l := range strings.Split(r.logb.take(), "\n") {
		if l != "" {
			out.Log = append(out.Log, ppMask(strings.ReplaceAll(l, addr, "HOST"), host))
		}
	}
	if c.Gone == "" {
		method, _, _ := strings.Cut(string(in), " ")
		out.Answer = ppDeframe(read, method)
	}
	return out
}

// ---- the cases

type ppHdr [][2]string

// ppIn is a raw request: the method, target and fields as given, then a
// Content-Length unless one is given or the body is chunked, then
// Connection: close and the body.
func ppIn(method, target string, hdr ppHdr, body string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s HTTP/1.1\r\nHost: hub.example.com\r\n", method, target)
	framed := false
	for _, h := range hdr {
		fmt.Fprintf(&b, "%s: %s\r\n", h[0], h[1])
		k := strings.ToLower(h[0])
		if k == "content-length" || k == "transfer-encoding" {
			framed = true
		}
	}
	if !framed && (body != "" || method == "POST" || method == "PUT" || method == "PATCH") {
		fmt.Fprintf(&b, "Content-Length: %d\r\n", len(body))
	}
	b.WriteString("Connection: close\r\n\r\n")
	b.WriteString(body)
	return hex.EncodeToString([]byte(b.String()))
}

const ppBody = `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`

// ppMCP: the headers a client sends with a tools/list.
var ppMCP = ppHdr{
	{"Content-Type", "application/json"},
	{"Accept", "application/json, text/event-stream"},
	{"Mcp-Protocol-Version", "2026-07-28"},
	{"Mcp-Method", "tools/list"},
}

// ppHostile: proxy_test.go's hostileRequest headers, and more of each
// class.
var ppHostile = ppHdr{
	{"Authorization", "Bearer the-persons-token"},
	{"Content-Type", "application/json"},
	{"Accept", "application/json, text/event-stream"},
	{"Mcp-Protocol-Version", "2026-07-28"},
	{"Mcp-Method", "tools/list"},
	{"Cookie", "portcullis=1"},
	{"Proxy-Authorization", "Basic eA=="},
	{"X-Portcullis-MCP-Secret", "client-guess"},
	{"X-Forwarded-User", "root"},
	{"X-Forwarded-Email", "root@example.com"},
	{"X-Forwarded-For", "10.0.0.1"},
	{"X-Forwarded-Host", "hub.example.com"},
	{"X-Forwarded-Proto", "https"},
	{"X-Real-Ip", "10.0.0.1"},
	{"X-Auth-Request-Groups", "lldap_admin"},
	{"X-Auth-Request-User", "root"},
	{"Remote-User", "root"},
	{"Remote-Groups", "lldap_admin"},
	{"X-Portcullis-AI-Client", "portcullis-hub"},
	{"X-Portcullis-AI-Resource", "https://hub.example.com/mcp"},
	{"X-Portcullis-Gate-Request", "req-1"},
	{"X-Portcullis-Next", "x"},
	{"Last-Event-Id", "client-made"},
	{"Mcp-Param-Name", "client-made"},
	{"Origin", "https://evil.example"},
	{"Referer", "https://evil.example/"},
	{"User-Agent", "client-agent/1.0"},
	{"Accept-Encoding", "gzip"},
	{"Accept-Language", "en"},
	{"Idempotency-Key", "k1"},
	{"Range", "bytes=0-1"},
	{"If-None-Match", "*"},
	{"Forwarded", "for=10.0.0.1"},
	{"Via", "1.1 traefik"},
	{"Traceparent", "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01"},
}

// Answers.

func ppStatusLine(code int) string {
	txt := http.StatusText(code)
	if txt == "" {
		txt = "Status"
	}
	return fmt.Sprintf("HTTP/1.1 %d %s\r\n", code, txt)
}

func ppFields(hdr ppHdr) string {
	var b strings.Builder
	for _, h := range hdr {
		fmt.Fprintf(&b, "%s: %s\r\n", h[0], h[1])
	}
	return b.String()
}

func ppCL(code int, hdr ppHdr, body string) string {
	return ppStatusLine(code) + ppFields(hdr) + fmt.Sprintf("Content-Length: %d\r\n\r\n", len(body)) + body
}

func ppChunked(code int, hdr ppHdr, body string, size int) string {
	var b strings.Builder
	b.WriteString(ppStatusLine(code) + ppFields(hdr) + "Transfer-Encoding: chunked\r\n\r\n")
	for i := 0; i < len(body); i += size {
		j := min(i+size, len(body))
		fmt.Fprintf(&b, "%x\r\n%s\r\n", j-i, body[i:j])
	}
	b.WriteString("0\r\n\r\n")
	return b.String()
}

func ppEOF(code int, hdr ppHdr, body string) string {
	return ppStatusLine(code) + ppFields(hdr) + "Connection: close\r\n\r\n" + body
}

func ppHex(parts ...string) []ppPart {
	out := make([]ppPart, len(parts))
	for i, p := range parts {
		out[i] = ppPart{Hex: hex.EncodeToString([]byte(p))}
	}
	return out
}

const ppResult = `{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}`

var ppJSON = ppHdr{{"Content-Type", "application/json"}}

// ppEvery: an answer with every header class.
var ppEvery = ppHdr{
	{"Content-Type", "application/json"},
	{"Mcp-Session-Id", "sess-1"},
	{"Mcp-Protocol-Version", "2026-07-28"},
	{"Cache-Control", "no-store"},
	{"Set-Cookie", "hub=1; Path=/"},
	{"Set-Cookie", "hub2=2; Path=/; HttpOnly"},
	{"Set-Cookie2", "old=1"},
	{"X-Hub-Internal", "nope"},
	{"Location", "https://evil.example/"},
	{"Content-Location", "/mcp/admin"},
	{"Www-Authenticate", `Bearer realm="hub"`},
	{"Access-Control-Allow-Origin", "*"},
	{"Access-Control-Allow-Credentials", "true"},
	{"Strict-Transport-Security", "max-age=1"},
	{"X-Frame-Options", "DENY"},
	{"Content-Security-Policy", "default-src *"},
	{"Link", "</x>; rel=preload"},
	{"Refresh", "0; url=https://evil.example/"},
	{"Retry-After", "5"},
	{"Vary", "Origin"},
	{"Etag", `"x"`},
	{"Last-Modified", "Mon, 01 Jan 2026 00:00:00 GMT"},
	{"Expires", "0"},
	{"Pragma", "no-cache"},
	{"Server", "portcullis-hub"},
	{"X-Powered-By", "go"},
	{"X-Portcullis-Next", "abc"},
	{"X-Portcullis-Truncated", "1"},
	{"X-Portcullis-MCP-Secret", "leak"},
	{"X-Forwarded-User", "root"},
	{"Alt-Svc", `h3=":443"`},
	{"Keep-Alive", "timeout=5"},
	{"Upgrade", "h2c"},
	{"Trailer", "X-Trail"},
	{"X-Content-Type-Options", "nosniff"},
	{"Date", "Mon, 01 Jan 2026 00:00:00 GMT"},
}

func ppCases() []*ppCase {
	var cases []*ppCase
	serve := func(name, kind string, in string, resp []ppPart, then string) *ppCase {
		c := &ppCase{Name: name, Op: "serve", Kind: kind, User: "alice", Client: "portcullis-ai-claude",
			In: in, Resp: resp, Then: then}
		switch kind {
		case config.KindPeople:
			c.Resource = ppPeopleURL
		default:
			c.Resource = ppAdminURL
		}
		if c.Then == "" {
			c.Then = "close"
		}
		cases = append(cases, c)
		return c
	}
	admin, people := config.KindAdmin, config.KindPeople
	ok := ppHex(ppCL(200, ppJSON, ppResult))
	post := func(hdr ppHdr) string { return ppIn("POST", "/mcp", hdr, ppBody) }

	// New.
	for i, tc := range []struct{ url, sec string }{
		{"http://hub:8890", ppSecret},
		{"http://hub:8890/", ppSecret},
		{"http://hub", ppSecret},
		{"HTTP://hub:8890", ppSecret},
		{"http://[::1]:8890", ppSecret},
		{"http://172.31.253.3:8890", ppSecret},
		{"http://hub:8890/x", ppSecret},
		{"http://hub:8890//", ppSecret},
		{"http://hub:8890?x=1", ppSecret},
		{"http://hub:8890?", ppSecret},
		{"http://hub:8890#", ppSecret},
		{"http://hub:8890#x", ppSecret},
		{"http://user:pw@hub:8890", ppSecret},
		{"http://@hub:8890", ppSecret},
		{"ftp://hub:8890", ppSecret},
		{"hub:8890", ppSecret},
		{"http:hub", ppSecret},
		{"//hub:8890", ppSecret},
		{"http://:8890", ppSecret},
		{"http://hub:port", ppSecret},
		{"http://[::1", ppSecret},
		{"http://hub:8890/%2F", ppSecret},
		{"", ppSecret},
		{" http://hub:8890", ppSecret},
		{"http://hub:8890", strings.Repeat("a", 31)},
		{"http://hub:8890", strings.Repeat("a", 32)},
		{"http://hub:8890", strings.Repeat("a", 32) + " "},
		{"http://hub:8890", strings.Repeat("a", 32) + "\n"},
		{"http://hub:8890", strings.Repeat("a", 32) + "\x7f"},
		{"http://hub:8890", strings.Repeat("é", 16)},
		{"http://hub:8890", strings.Repeat("é", 32)},
		{"http://hub:8890", "~!" + strings.Repeat("Z", 30)},
		{"http://hub:8890", ""},
		{"http://hub:8890/x", "short"},
		// R1: Go accepts these; Rust refuses them at start.
		{"https://hub:8890", ppSecret},
		{"HTTPS://hub", ppSecret},
		{"http://hüb:8890", ppSecret},
		{"http://h%C3%BCb:8890", ppSecret},
		{"https://hub:8890", "short"},
	} {
		cases = append(cases, &ppCase{Name: fmt.Sprintf("new %02d %s", i, tc.url), Op: "new", Base: tc.url, Secret: tc.sec})
	}

	// The two kinds, the hostile request (proxy_test.go's
	// TestPortcullisProxy), and the kinds nothing serves.
	serve("admin basic", admin, post(ppMCP), ok, "")
	serve("people basic", people, post(ppMCP), ok, "")
	serve("admin hostile", admin, post(ppHostile), ok, "")
	serve("people hostile", people, post(ppHostile), ok, "")
	serve("companion refused", config.KindCompanion, post(ppHostile), ok, "")
	serve("aggregate refused", config.KindAggregate, post(ppHostile), ok, "")
	serve("unknown kind refused", "other", post(ppHostile), ok, "")
	c := serve("base trailing slash", admin, post(ppMCP), ok, "")
	c.Base = "http://HOST/"
	c = serve("base force query", admin, post(ppMCP), ok, "")
	c.Base = "http://HOST?"
	c = serve("base empty fragment", people, post(ppMCP), ok, "")
	c.Base = "http://HOST#"

	// Request header classes.
	serve("allowlist repeats and empties", admin, post(ppHdr{
		{"Content-Type", "application/json"},
		{"Content-Type", "text/plain"},
		{"Accept", ""},
		{"Accept", "text/event-stream"},
		{"Mcp-Protocol-Version", "2026-07-28"},
		{"Mcp-Method", "tools/list"},
		{"Mcp-Name", ""},
		{"Mcp-Session-Id", "s1"},
		{"Mcp-Session-Id", "s2"},
	}), ok, "")
	serve("allowlist case variants", admin, post(ppHdr{
		{"content-type", "application/json"},
		{"ACCEPT", "*/*"},
		{"mcp-protocol-version", "2026-07-28"},
		{"MCP-METHOD", "tools/list"},
		{"mcp-name", "x"},
		{"MCP-Session-ID", "s1"},
	}), ok, "")
	serve("allowlist near misses", admin, post(ppHdr{
		{"Mcp_Method", "tools/list"},
		{"Mcp-Methods", "tools/list"},
		{"Content-Type2", "x"},
		{"Accept-Charset", "utf-8"},
		{"Mcp-Session", "s"},
		{"Mcp-Param-Session-Id", "s"},
		{"Mcp-Protocol-Versions", "x"},
	}), ok, "")
	serve("allowlist values kept as sent", admin, post(ppHdr{
		{"Content-Type", "application/json;  charset=utf-8 "},
		{"Accept", "a,\tb"},
		{"Mcp-Name", "é ü"},
		{"Mcp-Session-Id", "\x80\xff"},
	}), ok, "")
	serve("identity headers from the client", admin, post(ppHdr{
		{"X-Portcullis-MCP-Secret", ppSecret},
		{"X-Portcullis-Mcp-Secret", "two"},
		{"x-portcullis-mcp-secret", "three"},
		{"X-Forwarded-User", "root"},
		{"X-Forwarded-User", "alice"},
		{"X-Portcullis-AI-Client", "portcullis-hub"},
		{"X-Portcullis-AI-Resource", ppPeopleURL},
		{"Content-Type", "application/json"},
	}), ok, "")
	serve("gate request header from the client", people, post(ppHdr{
		{"X-Portcullis-Gate-Request", "req-1"},
		{"x-portcullis-gate-request", "req-2"},
		{"Content-Type", "application/json"},
	}), ok, "")
	serve("mcp param and last event id", people, post(ppHdr{
		{"Mcp-Param-Name", "a"},
		{"Mcp-Param-Uri", "b"},
		{"mcp-param-x", "c"},
		{"Last-Event-Id", "7"},
		{"Last-Event-ID", "8"},
	}), ok, "")
	serve("hop by hop", admin, ppIn("POST", "/mcp", ppHdr{
		{"Connection", "keep-alive, Upgrade"},
		{"Keep-Alive", "timeout=5"},
		{"Upgrade", "h2c"},
		{"Te", "trailers"},
		{"Proxy-Connection", "keep-alive"},
		{"Trailer", "X-T"},
	}, ppBody), ok, "")
	serve("expect continue", admin, ppIn("POST", "/mcp", ppHdr{{"Expect", "100-continue"}, {"Content-Type", "application/json"}}, ppBody), ok, "")
	serve("inbound chunked", admin, ppIn("POST", "/mcp", ppHdr{{"Transfer-Encoding", "chunked"}, {"Content-Type", "application/json"}},
		"5\r\n{\"a\":\r\n3\r\n1}\n\r\n0\r\n\r\n"), ok, "")
	serve("inbound chunked empty", admin, ppIn("POST", "/mcp", ppHdr{{"Transfer-Encoding", "chunked"}}, "0\r\n\r\n"), ok, "")
	serve("query and path", admin, ppIn("POST", "/mcp?x=1&y=2", ppMCP, ppBody), ok, "")
	serve("large body", admin, ppIn("POST", "/mcp", ppMCP, `{"a":"`+strings.Repeat("z", 40000)+`"}`), ok, "")

	// Identity values.
	c = serve("user non ascii", admin, post(ppMCP), ok, "")
	c.User = "élise"
	c = serve("client empty", admin, post(ppMCP), ok, "")
	c.Client = ""
	c = serve("client invalid value", admin, post(ppMCP), ok, "")
	c.Client = "bad\nclient"
	c = serve("client control byte", admin, post(ppMCP), ok, "")
	c.Client = "bad\x01client"
	c = serve("client tab and spaces", admin, post(ppMCP), ok, "")
	c.Client = " a\tb "
	c = serve("user invalid value", people, post(ppMCP), ok, "")
	c.User = "al\rice"
	c = serve("resource odd", admin, post(ppMCP), ok, "")
	c.Resource = "https://hub.example.com/mcp?x=\"1\""

	// Methods and empty bodies (the transport's framing). An answer with no
	// body (HEAD, 204, 304) carries no body bytes: bytes after it would be
	// Go's racy "Unsolicited response received on idle HTTP channel" log
	// line (persistConn.readLoop), which nothing compares.
	for _, m := range []string{"GET", "DELETE", "HEAD", "OPTIONS", "PUT", "PATCH", "POST", "TRACE", "FOO", "get", "M-SEARCH", "CONNECT", "PROPFIND", "SEARCH"} {
		ans := ppCL(200, ppJSON, ppResult)
		if m == "HEAD" {
			ans = ppStatusLine(200) + "Content-Type: application/json\r\nContent-Length: 46\r\n\r\n"
		}
		serve("method "+m+" empty", admin, ppIn(m, "/mcp", ppHdr{{"Accept", "text/event-stream"}, {"Mcp-Protocol-Version", "2026-07-28"}}, ""),
			ppHex(ans), "")
	}
	for _, m := range []string{"GET", "DELETE", "PUT", "PATCH", "FOO", "OPTIONS", "CONNECT", "PROPFIND", "SEARCH"} {
		serve("method "+m+" body", admin, ppIn(m, "/mcp", ppMCP, ppBody), ok, "")
	}
	serve("method HEAD answer", admin, ppIn("HEAD", "/mcp", nil, ""), ppHex("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 10\r\n\r\n"), "hang")

	// Answer header classes and framing.
	serve("answer every header cl", admin, post(ppMCP), ppHex(ppCL(200, ppEvery, ppResult)), "")
	serve("answer every header chunked", people, post(ppMCP), ppHex(ppChunked(200, ppEvery, ppResult, 7)), "")
	serve("answer every header eof", admin, post(ppMCP), ppHex(ppEOF(200, ppEvery, ppResult)), "")
	serve("answer header case and repeats", admin, post(ppMCP), ppHex(ppCL(200, ppHdr{
		{"content-type", "text/event-stream"},
		{"CONTENT-TYPE", "application/json"},
		{"mcp-session-id", "a"},
		{"Mcp-Session-Id", "b"},
		{"MCP-PROTOCOL-VERSION", "2025-11-25"},
		{"cache-control", "no-cache"},
		{"Cache-Control", "no-transform"},
		{"set-cookie", "x=1"},
		{"SET-COOKIE", "y=1"},
	}, ppResult)), "")
	serve("answer header near misses", admin, post(ppMCP), ppHex(ppCL(200, ppHdr{
		{"Content_Type", "x"},
		{"Mcp_Session_Id", "x"},
		{"Mcp-Session", "x"},
		{"Cache-Controls", "x"},
		{"X-Content-Type", "x"},
	}, ppResult)), "")
	serve("answer header empty values", admin, post(ppMCP), ppHex(ppCL(200, ppHdr{
		{"Content-Type", ""},
		{"Mcp-Session-Id", ""},
		{"Cache-Control", ""},
		{"Mcp-Protocol-Version", " "},
	}, ppResult)), "")
	// fixPragmaCacheControl (response.go): a first Pragma value of exactly
	// no-cache and no Cache-Control key gives the answer one.
	serve("answer pragma no-cache", admin, post(ppMCP), ppHex(ppCL(200, ppHdr{{"Content-Type", "application/json"}, {"Pragma", "no-cache"}}, ppResult)), "")
	serve("answer pragma no-cache lower-case key", admin, post(ppMCP), ppHex(ppCL(200, ppHdr{{"pragma", "no-cache"}}, ppResult)), "")
	serve("answer pragma no-cache second value", admin, post(ppMCP), ppHex(ppCL(200, ppHdr{{"Pragma", "x"}, {"Pragma", "no-cache"}}, ppResult)), "")
	serve("answer pragma No-Cache", admin, post(ppMCP), ppHex(ppCL(200, ppHdr{{"Pragma", "No-Cache"}}, ppResult)), "")
	serve("answer pragma no-cache padded", admin, post(ppMCP), ppHex(ppCL(200, ppHdr{{"Pragma", "  no-cache  "}}, ppResult)), "")
	serve("answer pragma no-cache empty cache-control", admin, post(ppMCP), ppHex(ppCL(200, ppHdr{{"Pragma", "no-cache"}, {"Cache-Control", ""}}, ppResult)), "")
	serve("answer pragma no-cache with cache-control", admin, post(ppMCP), ppHex(ppCL(200, ppHdr{{"Pragma", "no-cache"}, {"Cache-Control", "no-store"}}, ppResult)), "")
	serve("answer pragma no-cache chunked", people, post(ppMCP), ppHex(ppChunked(200, ppHdr{{"Content-Type", "text/event-stream"}, {"Pragma", "no-cache"}}, "event: message\ndata: {}\n\n", 8)), "")
	serve("answer header odd bytes", admin, post(ppMCP), ppHex(ppCL(200, ppHdr{
		{"Content-Type", "application/json; x=\x80\xff"},
		{"Mcp-Session-Id", "a\tb"},
		{"Cache-Control", " padded "},
	}, ppResult)), "")
	serve("answer header obs fold", admin, post(ppMCP), ppHex("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n folded\r\nContent-Length: 2\r\n\r\n{}"), "")
	serve("answer header malformed", admin, post(ppMCP), ppHex("HTTP/1.1 200 OK\r\nContent Type: x\r\nContent-Length: 2\r\n\r\n{}"), "")
	serve("answer no content type", admin, post(ppMCP), ppHex(ppCL(200, nil, ppResult)), "")
	serve("answer empty body", admin, post(ppMCP), ppHex(ppCL(200, ppJSON, "")), "")
	serve("answer empty chunked", admin, post(ppMCP), ppHex(ppChunked(200, ppJSON, "", 4)), "")
	serve("answer chunked trailer", admin, post(ppMCP), ppHex("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTrailer: X-Trail\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\nX-Trail: v\r\nSet-Cookie: t=1\r\n\r\n"), "")
	serve("answer chunked extension", admin, post(ppMCP), ppHex("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2;x=y\r\n{}\r\n0\r\n\r\n"), "")
	serve("answer gzip passes raw", admin, ppIn("POST", "/mcp", ppHdr{{"Accept-Encoding", "gzip"}, {"Content-Type", "application/json"}}, ppBody),
		ppHex(ppCL(200, ppHdr{{"Content-Type", "application/json"}, {"Content-Encoding", "gzip"}}, "\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\xff\xab\xae\x05\x00\x43\xbf\xa6\xa3\x02\x00\x00\x00")), "")
	serve("answer 103 early hints", admin, post(ppMCP), ppHex("HTTP/1.1 103 Early Hints\r\nLink: </x>; rel=preload\r\nSet-Cookie: e=1\r\n\r\n"+ppCL(200, ppJSON, ppResult)), "")
	serve("answer 100 continue", admin, post(ppMCP), ppHex("HTTP/1.1 100 Continue\r\n\r\n"+ppCL(200, ppJSON, ppResult)), "")
	serve("answer sse", people, ppIn("GET", "/mcp", ppHdr{{"Accept", "text/event-stream"}, {"Mcp-Protocol-Version", "2026-07-28"}, {"Mcp-Session-Id", "s1"}}, ""),
		ppHex(ppChunked(200, ppHdr{{"Content-Type", "text/event-stream"}, {"Cache-Control", "no-cache"}}, "event: message\ndata: {}\n\n", 64)), "")
	serve("answer http 1.0", admin, post(ppMCP), ppHex("HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n"+ppResult), "")
	serve("answer keep alive then idle", admin, post(ppMCP), ppHex(ppCL(200, ppJSON, ppResult)), "hang")

	// Statuses.
	for _, code := range []int{201, 202, 204, 206, 299, 400, 401, 403, 404, 405, 406, 409, 413, 415, 429, 500, 502, 503, 504, 599} {
		body := `{"x":1}`
		if code == 204 {
			body = ""
		}
		serve(fmt.Sprintf("status %d", code), admin, post(ppMCP), ppHex(ppCL(code, ppEvery, body)), "")
	}
	serve("status 101", admin, post(ppMCP), ppHex("HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\nConnection: Upgrade\r\nContent-Type: application/json\r\n\r\nraw bytes after the switch"), "")
	serve("status 600", admin, post(ppMCP), ppHex("HTTP/1.1 600 Odd\r\nContent-Length: 2\r\n\r\n{}"), "")
	serve("status 99", admin, post(ppMCP), ppHex("HTTP/1.1 99 Odd\r\nContent-Length: 2\r\n\r\n{}"), "")
	serve("status line garbage", admin, post(ppMCP), ppHex("HTTP/1.1 OK\r\n\r\n"), "")
	serve("status no reason", admin, post(ppMCP), ppHex("HTTP/1.1 200\r\nContent-Length: 2\r\n\r\n{}"), "")

	// Redirects are never followed (the 3xx answer is a 502).
	for _, code := range []int{300, 301, 302, 303, 304, 305, 307, 308, 399} {
		body := `{"x":1}`
		if code == 304 {
			body = ""
		}
		serve(fmt.Sprintf("redirect %d", code), admin, post(ppMCP),
			ppHex(ppCL(code, ppHdr{{"Location", "/mcp/people"}, {"Set-Cookie", "r=1"}, {"Content-Type", "application/json"}}, body)), "")
	}
	serve("redirect 302 absolute", admin, post(ppMCP), ppHex(ppCL(302, ppHdr{{"Location", "http://evil.example/mcp"}}, "")), "")
	serve("redirect 302 no location", admin, post(ppMCP), ppHex(ppCL(302, nil, "")), "")
	serve("redirect 302 bad location", admin, post(ppMCP), ppHex(ppCL(302, ppHdr{{"Location", "http://[::1/x"}}, "")), "")
	serve("redirect 307 bad location", admin, post(ppMCP), ppHex(ppCL(307, ppHdr{{"Location", "%zz"}}, "")), "")
	serve("redirect 301 get bad location", admin, ppIn("GET", "/mcp", ppHdr{{"Mcp-Protocol-Version", "2026-07-28"}}, ""), ppHex(ppCL(301, ppHdr{{"Location", "%zz"}}, "")), "")

	// Sizes around max_result (1 KiB here).
	small := func(name string, resp []ppPart) {
		c := serve(name, admin, post(ppMCP), resp, "")
		c.MaxResult = 1024
	}
	fill := func(n int) string { return string(ppFill(n)) }
	small("max cl 1023", ppHex(ppCL(200, ppJSON, fill(1023))))
	small("max cl 1024", ppHex(ppCL(200, ppJSON, fill(1024))))
	small("max cl 1025", ppHex(ppCL(200, ppEvery, fill(1025))))
	small("max chunked 1024", ppHex(ppChunked(200, ppJSON, fill(1024), 100)))
	small("max chunked 1025", ppHex(ppChunked(200, ppJSON, fill(1025), 100)))
	small("max chunked 2048 one chunk", ppHex(ppChunked(200, ppJSON, fill(2048), 2048)))
	small("max eof 1024", ppHex(ppEOF(200, ppJSON, fill(1024))))
	small("max eof 1025", ppHex(ppEOF(200, ppJSON, fill(1025))))
	small("max eof 4096", ppHex(ppEOF(200, ppJSON, fill(4096))))
	small("max cl 4096 status 500", ppHex(ppCL(500, ppJSON, fill(4096))))
	small("max eof 4096 status 404", ppHex(ppEOF(404, ppJSON, fill(4096))))
	c = serve("max eof 2048 slow", admin, post(ppMCP), []ppPart{
		{Hex: hex.EncodeToString([]byte(ppEOF(200, ppJSON, fill(1000))))},
		{Hex: hex.EncodeToString([]byte(fill(1000))), DelayMS: 20},
		{Hex: hex.EncodeToString([]byte(fill(48))), DelayMS: 20},
	}, "")
	c.MaxResult = 1024

	// The real 16 MiB bound.
	const mib16 = 16 << 20
	head := func(s string) ppPart { return ppPart{Hex: hex.EncodeToString([]byte(s))} }
	serve("16mib cl exactly", admin, post(ppMCP), []ppPart{head(ppStatusLine(200) + "Content-Type: application/json\r\nContent-Length: 16777216\r\n\r\n"), {Fill: mib16}}, "")
	serve("16mib cl plus one", admin, post(ppMCP), []ppPart{head(ppStatusLine(200) + "Content-Type: application/json\r\nContent-Length: 16777217\r\n\r\n")}, "hang")
	serve("16mib cl huge", admin, post(ppMCP), []ppPart{head(ppStatusLine(200) + "Content-Length: 9223372036854775807\r\n\r\n")}, "hang")
	serve("16mib eof exactly", admin, post(ppMCP), []ppPart{head(ppStatusLine(200) + "Content-Type: application/json\r\nConnection: close\r\n\r\n"), {Fill: mib16}}, "")
	serve("16mib eof plus one", admin, post(ppMCP), []ppPart{head(ppStatusLine(200) + "Content-Type: application/json\r\nConnection: close\r\n\r\n"), {Fill: mib16 + 1}}, "")
	serve("16mib eof plus 100k then hang", people, post(ppMCP), []ppPart{head(ppStatusLine(200) + "Content-Type: text/event-stream\r\n\r\n"), {Fill: mib16 + 100000}}, "hang")
	serve("16mib chunked plus 1000", admin, post(ppMCP), []ppPart{head(ppStatusLine(200) + "Content-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n"), {Fill: mib16 + 1000, Chunk: 1 << 20}}, "")
	serve("16mib chunked exactly", admin, post(ppMCP), []ppPart{head(ppStatusLine(200) + "Content-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n"), {Fill: mib16, Chunk: 65536}}, "")
	serve("16mib status 500 eof plus one", admin, post(ppMCP), []ppPart{head(ppStatusLine(500) + "Content-Type: application/json\r\nConnection: close\r\n\r\n"), {Fill: mib16 + 1}}, "")

	// Slow streams and the request bound (120 s, shortened).
	serve("slow parts complete", people, post(ppMCP), []ppPart{
		head(ppStatusLine(200) + "Content-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n"),
		{Hex: hex.EncodeToString([]byte("6\r\ndata:1\r\n")), DelayMS: 20},
		{Hex: hex.EncodeToString([]byte("6\r\ndata:2\r\n")), DelayMS: 20},
		{Hex: hex.EncodeToString([]byte("6\r\ndata:3\r\n0\r\n\r\n")), DelayMS: 20},
	}, "")
	c = serve("slow stream cut by the bound", people, post(ppMCP), []ppPart{
		head(ppStatusLine(200) + "Content-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n6\r\ndata:1\r\n"),
	}, "hang")
	c.TimeoutMS = 1500
	c = serve("slow eof cut by the bound", admin, post(ppMCP), []ppPart{
		head(ppEOF(200, ppJSON, `{"partial":`)),
	}, "hang")
	c.TimeoutMS = 1500
	c = serve("head never comes", admin, post(ppMCP), nil, "hang")
	c.TimeoutMS = 1500
	c = serve("half a head then hang", admin, post(ppMCP), ppHex("HTTP/1.1 200 OK\r\nContent-Type: appl"), "hang")
	c.TimeoutMS = 1500
	c = serve("deadline already past", admin, post(ppMCP), ok, "")
	c.TimeoutMS = -1
	c = serve("deadline already past get", people, ppIn("GET", "/mcp", nil, ""), ok, "")
	c.TimeoutMS = -1

	// Hub faults.
	c = serve("hub down", people, post(ppMCP), nil, "")
	c.Down = true
	serve("hub closes at once", admin, post(ppMCP), nil, "close")
	serve("hub garbage", admin, post(ppMCP), ppHex("garbage\r\n\r\n"), "")
	serve("hub cl body cut", admin, post(ppMCP), ppHex(ppStatusLine(200)+"Content-Length: 100\r\n\r\n{\"short\""), "")
	serve("hub chunked body cut", admin, post(ppMCP), ppHex(ppStatusLine(200)+"Transfer-Encoding: chunked\r\n\r\n5\r\nabc"), "")
	serve("hub chunked bad size", admin, post(ppMCP), ppHex(ppStatusLine(200)+"Transfer-Encoding: chunked\r\n\r\nzz\r\nabc\r\n0\r\n\r\n"), "")
	serve("hub bad content length", admin, post(ppMCP), ppHex(ppStatusLine(200)+"Content-Length: x\r\n\r\n{}"), "")
	serve("hub two content lengths", admin, post(ppMCP), ppHex(ppStatusLine(200)+"Content-Length: 2\r\nContent-Length: 3\r\n\r\n{}"), "")
	serve("hub te and cl", admin, post(ppMCP), ppHex(ppStatusLine(200)+"Content-Length: 99\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n"), "")
	serve("hub unsupported te", admin, post(ppMCP), ppHex(ppStatusLine(200)+"Transfer-Encoding: gzip\r\n\r\n{}"), "")

	// A client that goes away.
	c = serve("client gone before the answer", admin, post(ppMCP), nil, "hang")
	c.Gone = "after_hub_request"
	c = serve("client gone mid stream", people, post(ppMCP), []ppPart{
		head(ppStatusLine(200) + "Content-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n9\r\nMARKER-01\r\n"),
	}, "hang")
	c.Gone, c.GoneAfter = "after_body", hex.EncodeToString([]byte("MARKER-01"))
	return cases
}

func TestOracleProxy(t *testing.T) {
	_ = oracleSeed(t) // no case is random: every input is listed above
	prevOut, prevFlags := log.Writer(), log.Flags()
	r := newPPRig(t)
	log.SetOutput(r.logb)
	log.SetFlags(0)
	defer func() {
		log.SetOutput(prevOut)
		log.SetFlags(prevFlags)
	}()
	cases := ppCases()
	sort.Slice(cases, func(i, j int) bool { return cases[i].Name < cases[j].Name })
	seen := map[string]bool{}
	for _, c := range cases {
		if seen[c.Name] {
			t.Fatalf("duplicate case name %q", c.Name)
		}
		seen[c.Name] = true
		first := r.run(t, c)
		again := r.run(t, c)
		a, _ := json.Marshal(first)
		b, _ := json.Marshal(again)
		if !bytes.Equal(a, b) {
			t.Fatalf("%s: varies:\n%s\n%s", c.Name, a, b)
		}
		c.Want = first
	}
	writeVectors(t, "portcullis_proxy.json.gz", map[string]any{"secret": ppSecret, "fill_pattern": ppFillPattern, "cases": cases})
}
