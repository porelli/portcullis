package hubapi

// oracle_hubapi_test.go: mcp-gate's oracle for the Hub internal API client
// (client.go, Task 11). One vector, hubapi_answers.json.gz:
//
//   - new: New(baseURL, secret) on base URLs and secrets: accepted (and
//     c.base.String()) or the error text;
//   - mint / create / consume: Mint, CreateConfirmation and
//     ConsumeConfirmation, each through a fresh New client against one
//     httptest server whose handler reads the request, hijacks the
//     connection and writes the case's raw answer bytes (then closes, or
//     holds the connection until the client goes). Every answer status,
//     body and framing shape goes through Go's real transport and the
//     strict decoders: the raw request bytes the server read (the
//     listener tees them; the Host's port replaced by HOST), whether a
//     request was sent at all, err.Error(), the sentinel errors.Is
//     matches, and the answer's values.
//
// The secret is a fixture (RDSECRET10). Every case runs twice and must not
// vary: nothing in client.go depends on Go's map order (D3), so no case
// has an outcome set. Ruling MG2; replayed by mcp-gate/tests/hubapi.rs
// `hubapi_answer_vectors`.

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

const haSecret = "hubapi-oracle-RDSECRET10-0123456789abcdef"

type haTime struct {
	Unix   int64 `json:"unix"`
	Nsec   int   `json:"nsec"`
	Offset int   `json:"offset"`
}

type haOut struct {
	Err     string  `json:"err"`
	Kind    string  `json:"kind"`
	Sent    bool    `json:"sent"`
	Request string  `json:"request,omitempty"` // hex
	Base    string  `json:"base,omitempty"`
	ID      string  `json:"id,omitempty"`
	AppURL  string  `json:"app_url,omitempty"`
	URL     string  `json:"url,omitempty"`
	State   string  `json:"state,omitempty"`
	Exp     *haTime `json:"exp,omitempty"`
}

type haCase struct {
	Name      string            `json:"name"`
	Op        string            `json:"op"`
	Base      string            `json:"base,omitempty"`
	Secret    string            `json:"secret,omitempty"`
	Req       map[string]string `json:"req,omitempty"`
	Resp      []string          `json:"resp,omitempty"` // hex parts, 10 ms apart
	Then      string            `json:"then,omitempty"` // close | hang
	TimeoutMS int               `json:"timeout_ms,omitempty"`
	CallerMS  int               `json:"caller_ms,omitempty"`
	Want      haOut             `json:"want"`
}

// haServer is the scripted Hub: one case at a time.
type haServer struct {
	srv  *httptest.Server
	mu   sync.Mutex
	cur  *haCase
	raw  bytes.Buffer
	n    int
	done chan struct{}
}

type haTeeListener struct {
	net.Listener
	s *haServer
}

func (l haTeeListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	l.s.mu.Lock()
	l.s.n++
	l.s.mu.Unlock()
	return haTeeConn{c, l.s}, nil
}

type haTeeConn struct {
	net.Conn
	s *haServer
}

func (c haTeeConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.s.mu.Lock()
		c.s.raw.Write(p[:n])
		c.s.mu.Unlock()
	}
	return n, err
}

func newHaServer(t *testing.T) *haServer {
	s := &haServer{}
	s.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		s.mu.Lock()
		cur, done := s.cur, s.done
		s.mu.Unlock()
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer func() {
			if done != nil {
				close(done)
			}
		}()
		defer conn.Close()
		for i, p := range cur.Resp {
			if i > 0 {
				time.Sleep(10 * time.Millisecond)
			}
			b, _ := hex.DecodeString(p)
			if _, err := conn.Write(b); err != nil {
				return
			}
		}
		if cur.Then == "hang" {
			_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
			_, _ = io.Copy(io.Discard, conn)
		}
	}))
	s.srv.Listener = haTeeListener{s.srv.Listener, s}
	s.srv.Start()
	t.Cleanup(s.srv.Close)
	return s
}

func haKind(err error) string {
	for _, k := range []struct {
		e    error
		name string
	}{
		{ErrUnavailable, "unavailable"}, {ErrNoAccount, "no_account"}, {ErrMintFailed, "mint_failed"},
		{ErrNotAllowed, "not_allowed"}, {ErrUnknownResource, "unknown_resource"},
		{ErrNotConfirmable, "not_confirmable"}, {ErrTooMany, "too_many"}, {errBadRequest, "bad_request"},
	} {
		if errors.Is(err, k.e) {
			return k.name
		}
	}
	if err != nil {
		return "other"
	}
	return ""
}

// run drives one case through a fresh client.
func (s *haServer) run(t *testing.T, c *haCase) haOut {
	host := strings.TrimPrefix(s.srv.URL, "http://")
	if c.Op == "new" {
		cl, err := New(c.Base, c.Secret)
		if err != nil {
			return haOut{Err: err.Error()}
		}
		return haOut{Base: cl.base.String()}
	}
	base := c.Base
	if base == "" {
		base = "http://HOST"
	}
	cl, err := New(strings.ReplaceAll(base, "HOST", host), haSecret)
	if err != nil {
		t.Fatalf("%s: New: %v", c.Name, err)
	}
	if c.TimeoutMS > 0 {
		cl.timeout = time.Duration(c.TimeoutMS) * time.Millisecond
	}
	ctx := context.Background()
	if c.CallerMS != 0 {
		// A negative caller_ms is a deadline already past.
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Duration(c.CallerMS)*time.Millisecond)
		defer cancel()
	}
	done := make(chan struct{})
	s.mu.Lock()
	s.cur, s.done, s.n = c, done, 0
	s.raw.Reset()
	s.mu.Unlock()
	var out haOut
	switch c.Op {
	case "mint":
		a, err := cl.Mint(ctx, c.Req["resource"], c.Req["user"])
		out.Kind = haKind(err)
		if err != nil {
			out.Err = err.Error()
		}
		if a != nil {
			out.ID, out.AppURL = a.ID, a.AppURL
		}
	case "create":
		r := ConfirmRequest{User: c.Req["user"], Client: c.Req["client"], Resource: c.Req["resource"], Tool: c.Req["tool"],
			ArgsSHA256: c.Req["args_sha256"], ArgsPreview: c.Req["args_preview"], Reason: c.Req["reason"]}
		a, err := cl.CreateConfirmation(ctx, r)
		out.Kind = haKind(err)
		if err != nil {
			out.Err = err.Error()
		}
		if a != nil {
			_, off := a.ExpiresAt.Zone()
			out.ID, out.URL = a.ID, a.URL
			out.Exp = &haTime{Unix: a.ExpiresAt.Unix(), Nsec: a.ExpiresAt.Nanosecond(), Offset: off}
		}
	case "consume":
		id, st, err := cl.ConsumeConfirmation(ctx, ConsumeRequest{User: c.Req["user"], Resource: c.Req["resource"], Tool: c.Req["tool"], ArgsSHA256: c.Req["args_sha256"]})
		out.Kind = haKind(err)
		if err != nil {
			out.Err = err.Error()
		}
		out.ID, out.State = id, st
	default:
		t.Fatalf("op %q", c.Op)
	}
	// A connection the client pooled would hold a "hang" handler open.
	cl.http.CloseIdleConnections()
	s.mu.Lock()
	n := s.n
	s.mu.Unlock()
	if n > 0 {
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Fatalf("%s: the handler never finished", c.Name)
		}
	}
	s.mu.Lock()
	out.Sent = n > 0
	if n > 0 {
		out.Request = hex.EncodeToString(bytes.ReplaceAll(s.raw.Bytes(), []byte(host), []byte("HOST")))
	}
	s.cur, s.done = nil, nil
	s.mu.Unlock()
	return out
}

// Answer builders: raw HTTP/1.1 responses.

func haStatusLine(code int) string {
	txt := http.StatusText(code)
	if txt == "" {
		txt = "Status"
	}
	return fmt.Sprintf("HTTP/1.1 %d %s\r\n", code, txt)
}

func haCL(code int, body string) string {
	return haStatusLine(code) + "Content-Type: application/json\r\n" + fmt.Sprintf("Content-Length: %d\r\n\r\n", len(body)) + body
}

func haChunked(code int, body string, size int) string {
	var b strings.Builder
	b.WriteString(haStatusLine(code) + "Content-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n")
	for i := 0; i < len(body); i += size {
		j := min(i+size, len(body))
		fmt.Fprintf(&b, "%x\r\n%s\r\n", j-i, body[i:j])
	}
	b.WriteString("0\r\n\r\n")
	return b.String()
}

func haEOF(code int, body string) string {
	return haStatusLine(code) + "Content-Type: application/json\r\nConnection: close\r\n\r\n" + body
}

func haHex(parts ...string) []string {
	out := make([]string, len(parts))
	for i, p := range parts {
		out[i] = hex.EncodeToString([]byte(p))
	}
	return out
}

const haGitea = "https://gitea.example.com/mcp"
const haCid = "7Q2MK7WXABCDEFGHIJKLMNOPQR"
const haExp = "2026-11-05T10:26:02Z"

func haMintReq() map[string]string { return map[string]string{"resource": haGitea, "user": "alice"} }

func haConfirmReq() map[string]string {
	return map[string]string{"user": "alice", "client": "portcullis-ai-claude", "resource": haGitea, "tool": "delete_repo",
		"args_sha256": strings.Repeat("a1", 32), "args_preview": `{"repo":"x"}`, "reason": "confirm"}
}

func haConsumeReq() map[string]string {
	return map[string]string{"user": "alice", "resource": haGitea, "tool": "delete_repo", "args_sha256": strings.Repeat("0f", 32)}
}

func haReq(op string) map[string]string {
	switch op {
	case "mint":
		return haMintReq()
	case "create":
		return haConfirmReq()
	}
	return haConsumeReq()
}

func haCreated(id, u, exp string) string {
	return `{"id":"` + id + `","url":"` + u + `","expires_at":"` + exp + `"}`
}

// haJSONStr is a JSON string literal holding raw bytes b: printable
// ASCII as is (quote and backslash escaped), anything else \u00XX.
func haJSONStrEsc(b byte) string {
	switch {
	case b == '"' || b == '\\':
		return `\` + string(b)
	case b >= 0x20 && b < 0x7f:
		return string(b)
	}
	return fmt.Sprintf(`\u%04x`, b)
}

func haGzip(s string) string {
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	_, _ = w.Write([]byte(s))
	_ = w.Close()
	return b.String()
}

func haCases(rng *rand.Rand) []*haCase {
	var cases []*haCase
	add := func(name, op string, resp []string, then string) *haCase {
		c := &haCase{Name: name, Op: op, Req: haReq(op), Resp: resp, Then: then}
		if then == "" {
			c.Then = "close"
		}
		cases = append(cases, c)
		return c
	}
	body := func(name, op string, code int, b string) { add(name, op, haHex(haCL(code, b)), "") }

	// New.
	for i, tc := range []struct{ url, sec string }{
		{"http://hub:8890", strings.Repeat("a", 31)},
		{"http://hub:8890", strings.Repeat("a", 32)},
		{"http://hub:8890", strings.Repeat("a", 32) + "\n"},
		{"http://hub:8890", strings.Repeat("a", 32) + "\x00"},
		{"http://hub:8890", strings.Repeat("a", 32) + " "},
		{"http://hub:8890", strings.Repeat("a", 32) + "\x7f"},
		{"http://hub:8890", strings.Repeat("é", 32)},
		{"http://hub:8890", "~!" + strings.Repeat("Z", 30)},
		{"http://hub:8890", ""},
		{"http://hub:8890/x", haSecret},
		{"http://hub:8890?x=1", haSecret},
		{"ftp://hub:8890", haSecret},
		{"http://user:pw@hub:8890", haSecret},
		{"http://@hub:8890", haSecret},
		{"hub:8890", haSecret},
		{"http://hub:8890", haSecret},
		{"http://hub:8890/", haSecret},
		{"http://hub", haSecret},
		{"HTTP://hub:8890", haSecret},
		{"Http://Hub:8890", haSecret},
		{"http://hub:8890?", haSecret},
		{"http://hub:8890/?", haSecret},
		{"http://hub:8890#", haSecret},
		{"http://hub:8890#x", haSecret},
		{"http://hub:8890//", haSecret},
		{"http://hub:8890/%2F", haSecret},
		{"http://hub:8890%2F", haSecret},
		{"http://:8890", haSecret},
		{"http://hub:port", haSecret},
		{"http://hub:", haSecret},
		{"http://[::1]:8890", haSecret},
		{"http://[::1", haSecret},
		{"http://172.31.253.3:8890", haSecret},
		{"http:hub", haSecret},
		{"http:/hub", haSecret},
		{"//hub:8890", haSecret},
		{"", haSecret},
		{" http://hub", haSecret},
		{"http://hub\n", haSecret},
		{"http://h b", haSecret},
		{"http://hüb:8890", haSecret},
		{"http://hub%41:8890", haSecret},
		{"http:///", haSecret},
		{"https://hub:8890", haSecret},
		{"https://hub", haSecret},
		// R1: Go unescapes a non-ASCII byte in the host (%41 is refused).
		{"http://h%C3%BCb:8890", haSecret},
		{"https://hüb:8890", haSecret},
	} {
		cases = append(cases, &haCase{Name: fmt.Sprintf("new %02d %s", i, tc.url), Op: "new", Base: tc.url, Secret: tc.sec})
	}

	// Request targets of accepted base URLs.
	for _, b := range []string{"http://HOST/", "http://HOST?", "http://HOST/?", "http://HOST#", "HTTP://HOST"} {
		c := add("base "+b, "mint", haHex(haCL(200, `{"id":"7"}`)), "")
		c.Base = b
	}
	down := add("hub down", "mint", nil, "")
	down.Base = "http://127.0.0.1:1"

	// Every status, empty and with a body.
	for _, op := range []string{"mint", "create", "consume"} {
		for code := 200; code <= 599; code++ {
			body(fmt.Sprintf("%s status %d empty", op, code), op, code, "")
		}
		for _, code := range []int{200, 201, 400, 401, 403, 404, 409, 429, 500, 502, 503} {
			for _, b := range []string{`{"id":"7"}`, `{"id":"` + haCid + `"}`, `{"code":"no_account","app_url":"https://gitea.example.com"}`,
				`{"code":"mint_failed"}`, `{"code":"too_many"}`, `{"state":"pending"}`, `{"state":"declined"}`,
				haCreated(haCid, "https://people.example.com/confirm/"+haCid, haExp), `null`, `garbage`} {
				body(fmt.Sprintf("%s status %d %s", op, code, b), op, code, b)
			}
		}
		for _, code := range []int{100, 102, 103, 199} {
			add(fmt.Sprintf("%s interim %d", op, code), op, haHex(haStatusLine(code)+"\r\n"+haCL(200, `{"id":"7"}`)), "")
		}
		add(op+" 101", op, haHex(haStatusLine(101)+"Upgrade: x\r\nConnection: Upgrade\r\n\r\n{}"), "")
		add(op+" interim only", op, haHex(haStatusLine(100)+"\r\n"), "")
		// Redirects are never followed; a 301–308 Location is parsed.
		for _, code := range []int{300, 301, 302, 303, 304, 307, 308} {
			for _, loc := range []string{"", "/internal/credentials", "http://127.0.0.1:1/x", "%zz", "http://[::1"} {
				h := haStatusLine(code)
				if loc != "" {
					h += "Location: " + loc + "\r\n"
				}
				add(fmt.Sprintf("%s redirect %d %q", op, code, loc), op, haHex(h+"Content-Length: 10\r\n\r\n{\"id\":\"7\"}"), "")
			}
		}
	}

	// Mint: the Go test's table and more.
	for i, tc := range []struct {
		code int
		body string
	}{
		{200, `{"id":"7"}`}, {409, `{"code":"no_account","app_url":"https://gitea.example.com"}`},
		{403, ``}, {404, ``}, {502, `{"code":"mint_failed"}`}, {502, `{"code":"other"}`}, {502, ``},
		{500, `{"id":"7"}`}, {503, ``}, {201, `{"id":"7"}`}, {204, ``}, {409, `{"code":"pending"}`},
		{409, `{"code":"no_account"}`}, {409, `{"code":"no_account","app_url":"javascript:alert(1)"}`},
		{200, `{"id":""}`}, {200, `{"id":"7","credential":"x"}`}, {200, `{"id":"7"} {}`}, {200, `{"id":"7"`},
		{200, `{"id":7}`}, {200, `{"id":"has space"}`}, {200, `{"ID":"7"}`}, {200, `{"id":"7","id":"8"}`},
		{200, `null`}, {200, `{"id":"` + strings.Repeat("a", 70000) + `"}`},
	} {
		body(fmt.Sprintf("mint go %02d %d %.40s", i, tc.code, tc.body), "mint", tc.code, tc.body)
	}
	for _, b := range []string{
		` {"id":"7"}`, "\t\r\n{\"id\":\"7\"}\n\r\t ", "\ufeff{\"id\":\"7\"}", `{"id":"7"}x`, `{"id":"7"}]`, `{"id":"7"}}`,
		`{"id":"7"}null`, `{"id":"7"}{"id":"7"}`, `{"id":"7"}  ,`, `{ "id" : "7" }`, `{"id":"7",}`, `{,"id":"7"}`,
		`{"Id":"7"}`, `{"iD":"7"}`, `{"\u0069d":"7"}`, `{"i\u0064":"\u0037"}`, `{"id ":"7"}`, `{" id":"7"}`,
		`{"id":"7","id":"7"}`, `{"id":"7","\u0069d":"7"}`, `{"id":"7","ID":"7"}`, `{"id":null}`, `{"id":true}`,
		`{"id":["7"]}`, `{"id":{"x":"7"}}`, `{"id":7.0}`, `{"id":"\ud800"}`, `{"id":"\ud83d\ude00"}`, `{"id":"7\u0000"}`,
		"{\"id\":\"7\xff\"}", "{\"\xff\":\"7\"}", "{\"id\":\"7\",\"\xff\":1}", "{\"\xfe\":1,\"\xff\":2}", `{}`, `[]`, `"7"`, `7`, ``, ` `,
		`{"id":"7","x":[[[[[[[[[[[[[[[[1]]]]]]]]]]]]]]]}`, `{"id":"` + strings.Repeat("a", 128) + `"}`,
		`{"id":"` + strings.Repeat("a", 129) + `"}`, `{"id":"a.b_c:d-e"}`, `{"id":"7"` + strings.Repeat(" ", 100) + `}`,
		`{"id":"\/"}`, `{"id":"\u002e"}`, `{"id":"7\n"}`, `{"id":"7"}` + "\x00", `{"id":"7"} /`, `{"id":"7"}` + "\n\n",
		`{"id":"7","id":7}`, `{"id":7,"id":"7"}`, `{"id":"7"` + "\n" + `}`, `{"id":"7"}` + "\xef\xbb\xbf",
	} {
		body("mint 200 "+b, "mint", 200, b)
	}
	for b := 0; b < 256; b++ {
		body(fmt.Sprintf("mint id byte %02x raw", b), "mint", 200, `{"id":"a`+string([]byte{byte(b)})+`b"}`)
		body(fmt.Sprintf("mint id byte %02x esc", b), "mint", 200, `{"id":"a`+haJSONStrEsc(byte(b))+`b"}`)
	}
	// The 64 KiB bound, with whitespace padding.
	for _, n := range []int{65535, 65536, 65537, 65538, 70000} {
		pad := n - len(`{"id":"7"}`)
		b := `{"id":"7"}` + strings.Repeat(" ", pad)
		body(fmt.Sprintf("mint size %d trailing", n), "mint", 200, b)
		body(fmt.Sprintf("mint size %d leading", n), "mint", 200, strings.Repeat(" ", pad)+`{"id":"7"}`)
		add(fmt.Sprintf("mint size %d chunked", n), "mint", haHex(haChunked(200, b, 4096)), "")
		add(fmt.Sprintf("mint size %d eof", n), "mint", haHex(haEOF(200, b)), "")
		add(fmt.Sprintf("mint size %d hang after", n), "mint", haHex(haStatusLine(200)+"Transfer-Encoding: chunked\r\n\r\n"+fmt.Sprintf("%x\r\n%s\r\n", n, b)), "hang").TimeoutMS = 300
	}
	// 409 app_url shapes.
	for _, u := range []string{
		"https://gitea.example.com", "https://x", "http://x", "https://", "https:", "https://u@x", "https://@x", "https://:443",
		"HTTPS://x", "hTTps://x/y?q=1#f", "https://[::1]", "https://[::1", "https://%zz", "https://x/%zz", "javascript:alert(1)",
		" https://x", "https://x ", "https://x\t", "https://x/" + strings.Repeat("a", 2048-len("https://x/")),
		"https://x/" + strings.Repeat("a", 2049-len("https://x/")), "https:///x", "https:x", "//x", "", "https://x:99999",
		"https://x:port", "https://ü.example", "https://x%41", "https://x\\y", "https://x/\u00e9",
	} {
		body("mint 409 app_url "+u, "mint", 409, `{"code":"no_account","app_url":"`+strings.ReplaceAll(strings.ReplaceAll(u, `\`, `\\`), "\t", `\t`)+`"}`)
	}
	for _, b := range []string{
		`{"app_url":"https://x","code":"no_account"}`, `{"code":"No_account","app_url":"https://x"}`, `{"code":null,"app_url":"https://x"}`,
		`{"code":"no_account","app_url":null}`, `{"code":"no_account","app_url":"https://x","x":1}`, `{"code":"no_account","APP_URL":"https://x"}`,
		`{"code":"no_account","app_url":"https://x","code":"no_account"}`, `{"code":"no_account","app_url":"https://x"}x`,
		`{"code":"no\u005faccount","app_url":"https:\/\/x"}`,
	} {
		body("mint 409 "+b, "mint", 409, b)
	}
	for _, b := range []string{`{"code":"Mint_failed"}`, `{"code":"mint_failed","x":1}`, `{"code":"mint_failed"}{}`, `{"code":null}`,
		`{"Code":"mint_failed"}`, `{"code":"mint_failed","code":"mint_failed"}`, `{"code":"mint\u005ffailed"}`, ` {"code":"mint_failed"} `} {
		body("mint 502 "+b, "mint", 502, b)
	}
	// Framings.
	ok := `{"id":"7"}`
	for _, sz := range []int{1, 3, 9} {
		add(fmt.Sprintf("mint chunked %d", sz), "mint", haHex(haChunked(200, ok, sz)), "")
	}
	for name, parts := range map[string][]string{
		"eof":                 {haEOF(200, ok)},
		"split head body":     {haStatusLine(200) + "Content-Length: 10\r\n\r\n", ok},
		"split body":          {haStatusLine(200) + "Content-Length: 10\r\n\r\n{\"id\"", `:"7"}`},
		"cl short":            {haStatusLine(200) + "Content-Length: 5\r\n\r\n" + ok},
		"cl long":             {haStatusLine(200) + "Content-Length: 20\r\n\r\n" + ok},
		"cl zero":             {haStatusLine(200) + "Content-Length: 0\r\n\r\n" + ok},
		"cl dup same":         {haStatusLine(200) + "Content-Length: 10\r\nContent-Length: 10\r\n\r\n" + ok},
		"cl dup differ":       {haStatusLine(200) + "Content-Length: 10\r\nContent-Length: 11\r\n\r\n" + ok},
		"cl negative":         {haStatusLine(200) + "Content-Length: -1\r\n\r\n" + ok},
		"cl plus":             {haStatusLine(200) + "Content-Length: +10\r\n\r\n" + ok},
		"cl space":            {haStatusLine(200) + "Content-Length:  10 \r\n\r\n" + ok},
		"cl and chunked":      {haStatusLine(200) + "Content-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\na\r\n" + ok + "\r\n0\r\n\r\n"},
		"te gzip chunked":     {haStatusLine(200) + "Transfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n"},
		"te identity":         {haStatusLine(200) + "Transfer-Encoding: identity\r\n\r\n" + ok},
		"te chunked upper":    {haStatusLine(200) + "Transfer-Encoding: Chunked\r\n\r\na\r\n" + ok + "\r\n0\r\n\r\n"},
		"chunked trailer":     {haStatusLine(200) + "Transfer-Encoding: chunked\r\n\r\na\r\n" + ok + "\r\n0\r\nX-T: 1\r\n\r\n"},
		"chunked ext":         {haStatusLine(200) + "Transfer-Encoding: chunked\r\n\r\na;x=y\r\n" + ok + "\r\n0\r\n\r\n"},
		"chunked bad size":    {haStatusLine(200) + "Transfer-Encoding: chunked\r\n\r\nzz\r\n" + ok + "\r\n0\r\n\r\n"},
		"chunked cut":         {haStatusLine(200) + "Transfer-Encoding: chunked\r\n\r\na\r\n" + ok},
		"chunked no crlf":     {haStatusLine(200) + "Transfer-Encoding: chunked\r\n\r\na\r\n" + ok + "XX0\r\n\r\n"},
		"chunked lf only":     {haStatusLine(200) + "Transfer-Encoding: chunked\r\n\r\na\n" + ok + "\n0\n\n"},
		"gzip encoded":        {haStatusLine(200) + "Content-Encoding: gzip\r\n" + fmt.Sprintf("Content-Length: %d\r\n\r\n", len(haGzip(ok))) + haGzip(ok)},
		"gzip label plain":    {haStatusLine(200) + "Content-Encoding: gzip\r\nContent-Length: 10\r\n\r\n" + ok},
		"http10":              {"HTTP/1.0 200 OK\r\n\r\n" + ok},
		"http10 cl":           {"HTTP/1.0 200 OK\r\nContent-Length: 10\r\n\r\n" + ok},
		"http2 line":          {"HTTP/2 200 OK\r\nContent-Length: 10\r\n\r\n" + ok},
		"status no text":      {"HTTP/1.1 200\r\nContent-Length: 10\r\n\r\n" + ok},
		"status other text":   {"HTTP/1.1 200 Fine\r\nContent-Length: 10\r\n\r\n" + ok},
		"status 3 digits bad": {"HTTP/1.1 20x OK\r\nContent-Length: 10\r\n\r\n" + ok},
		"status 1000":         {"HTTP/1.1 1000 OK\r\nContent-Length: 10\r\n\r\n" + ok},
		"status 099":          {"HTTP/1.1 099 OK\r\nContent-Length: 10\r\n\r\n" + ok},
		"garbage":             {"garbage\r\n\r\n"},
		"empty":               {""},
		"lf only head":        {"HTTP/1.1 200 OK\nContent-Length: 10\n\n" + ok},
		"header no colon":     {haStatusLine(200) + "Bad\r\nContent-Length: 10\r\n\r\n" + ok},
		"header space name":   {haStatusLine(200) + "Bad Name: x\r\nContent-Length: 10\r\n\r\n" + ok},
		"header obs fold":     {haStatusLine(200) + "X-A: a\r\n b\r\nContent-Length: 10\r\n\r\n" + ok},
		"header leading ws":   {haStatusLine(200) + " X-A: a\r\nContent-Length: 10\r\n\r\n" + ok},
		"set cookie":          {haStatusLine(200) + "Set-Cookie: a=b\r\nContent-Length: 10\r\n\r\n" + ok},
		"connection close":    {haStatusLine(200) + "Connection: close\r\nContent-Length: 10\r\n\r\n" + ok},
		"big header":          {haStatusLine(200) + "X-Big: " + strings.Repeat("b", 100000) + "\r\nContent-Length: 10\r\n\r\n" + ok},
		"head only":           {haStatusLine(200) + "Content-Length: 10\r\n"},
		"partial status":      {"HTTP/1.1 20"},
		"no cl keepalive":     {haStatusLine(200) + "\r\n" + ok},
		"204 with body":       {haStatusLine(204) + "Content-Length: 10\r\n\r\n" + ok},
		"304 with body":       {haStatusLine(304) + "Content-Length: 10\r\n\r\n" + ok},
	} {
		add("mint framing "+name, "mint", haHex(parts...), "")
	}
	// Timeouts: the client's own (short in the test) and the caller's.
	for name, parts := range map[string][]string{
		"hang before head":   nil,
		"hang in head":       {haStatusLine(200) + "Content-Length: 10\r\n"},
		"hang in body":       {haStatusLine(200) + "Content-Length: 20\r\n\r\n" + ok},
		"hang chunked":       {haStatusLine(200) + "Transfer-Encoding: chunked\r\n\r\na\r\n" + ok + "\r\n"},
		"hang eof body":      {haEOF(200, ok)},
		"hang after cl body": {haCL(200, ok)},
		"hang after 403":     {haCL(403, "")},
		"hang interim":       {haStatusLine(100) + "\r\n"},
	} {
		c := add("mint timeout "+name, "mint", haHex(parts...), "hang")
		if parts == nil {
			c.Resp = nil
		}
		c.TimeoutMS = 150
		c2 := add("mint caller deadline "+name, "mint", c.Resp, "hang")
		c2.TimeoutMS, c2.CallerMS = 10000, 150
	}
	// Requests the gate must never send.
	for name, mut := range map[string]func(m map[string]string){
		"resource empty": func(m map[string]string) { m["resource"] = "" },
		"resource http":  func(m map[string]string) { m["resource"] = "http://gitea.example.com/mcp" },
		"resource user":  func(m map[string]string) { m["resource"] = "https://u@gitea.example.com/mcp" },
		"resource nohost": func(m map[string]string) {
			m["resource"] = "https:///mcp"
		},
		"resource 2048":  func(m map[string]string) { m["resource"] = "https://x/" + strings.Repeat("a", 2048-10) },
		"resource 2049":  func(m map[string]string) { m["resource"] = "https://x/" + strings.Repeat("a", 2049-10) },
		"resource bad":   func(m map[string]string) { m["resource"] = "https://%zz/mcp" },
		"resource upper": func(m map[string]string) { m["resource"] = "HTTPS://gitea.example.com/mcp" },
		"user empty":     func(m map[string]string) { m["user"] = "" },
		"user 64":        func(m map[string]string) { m["user"] = strings.Repeat("u", 64) },
		"user 65":        func(m map[string]string) { m["user"] = strings.Repeat("u", 65) },
		"user space":     func(m map[string]string) { m["user"] = "al ice" },
		"user del":       func(m map[string]string) { m["user"] = "al\x7fice" },
		"user utf8":      func(m map[string]string) { m["user"] = "alicé" },
		"user tilde":     func(m map[string]string) { m["user"] = "~!\"<>&" },
	} {
		c := add("mint req "+name, "mint", haHex(haCL(200, ok)), "")
		mut(c.Req)
	}

	// Create.
	cu := "https://people.example.com/confirm/" + haCid
	for i, tc := range []struct {
		code int
		body string
	}{
		{201, haCreated(haCid, cu, haExp)}, {403, ``}, {404, ``}, {400, ``}, {429, `{"code":"too_many"}`}, {429, `{}`},
		{200, haCreated(haCid, cu, haExp)},
		{201, haCreated(haCid, "https://people.example.com/confirm/OTHER", haExp)},
		{201, haCreated(haCid, "http://people.example.com/confirm/"+haCid, haExp)},
		{201, haCreated(haCid, "https://u@people.example.com/confirm/"+haCid, haExp)},
		{201, haCreated(haCid, cu+"?x", haExp)},
		{201, haCreated("short", "https://people.example.com/confirm/short", haExp)},
		{201, haCreated(haCid, cu, "soon")},
		{201, `{"id":"` + haCid + `","url":"` + cu + `"}`}, {500, ``},
	} {
		body(fmt.Sprintf("create go %02d %d %.60s", i, tc.code, tc.body), "create", tc.code, tc.body)
	}
	dashed := "7Q2M-K7WX-ABCD-EFGH-IJKL-MNOP-QR"
	for _, id := range []string{
		dashed, "7q2mk7wxabcdefghijklmnopqr", "7Q2MK7WXABCDEFGHIJKLMNOPQ", "7Q2MK7WXABCDEFGHIJKLMNOPQRS", "7Q2MK-7WXABCDEFGHIJKLMNOPQR",
		"7Q2-MK7WXABCDEFGHIJKLMNOPQR", "-7Q2MK7WXABCDEFGHIJKLMNOPQR", "7Q2MK7WXABCDEFGHIJKLMNOPQR-", "7Q2M--K7WXABCDEFGHIJKLMNOPQR",
		"7Q2M-K-7-W-X-A-B-C-D-E-F-G-H-I-J-K-L-M-N-O-P-QR", "7Q2MK7WXABCDEFGHIJKLMNOP01", "7Q2MK7WXABCDEFGHIJKLMNOP89",
		"7Q2MK7WXABCDEFGHIJKLMNOPQ=", "ABCDEFGHIJKLMNOPQRSTUVWXYZ", "22222222222222222222222222", "7Q2M K7WXABCDEFGHIJKLMNOPQR",
		"7Q2MK7WXABCDEFGHIJKLMNOPQ\u00e9", "", "7Q2M-K7WX-ABCD-EFGH-IJKL-MNOP-QR-", "7Q2MK7WXAB-CDEFGHIJKLMNOPQR",
		"7Q2MK7WXABCDEFGHIJKLMNOPQR" + strings.Repeat("-A", 1), "7Q2M-" + strings.Repeat("A", 22),
	} {
		body("create id "+id, "create", 201, haCreated(id, "https://people.example.com/confirm/"+id, haExp))
	}
	for b := 0; b < 256; b++ {
		esc := haCid[:10] + haJSONStrEsc(byte(b)) + haCid[11:]
		body(fmt.Sprintf("create id byte %02x", b), "create", 201, `{"id":"`+esc+`","url":"https://people.example.com/confirm/`+esc+`","expires_at":"`+haExp+`"}`)
	}
	for _, u := range []string{
		cu, "https://people.example.com:443/confirm/" + haCid, "https://people.example.com:/confirm/" + haCid,
		"HTTPS://people.example.com/confirm/" + haCid, "https://@people.example.com/confirm/" + haCid,
		"https://u:p@people.example.com/confirm/" + haCid, cu + "?", cu + "?x=1", cu + "#", cu + "#f",
		"https://people.example.com/confirm/%37Q2MK7WXABCDEFGHIJKLMNOPQR", "https://people.example.com/%63onfirm/" + haCid,
		"https://people.example.com/confirm%2F" + haCid, "https:///confirm/" + haCid, "https:people.example.com/confirm/" + haCid,
		"https://people.example.com/confirm/" + haCid + "/", "https://people.example.com//confirm/" + haCid,
		"https://people.example.com/Confirm/" + haCid, "https://people.example.com/confirm/" + strings.ToLower(haCid),
		"https://[::1]/confirm/" + haCid, "https://[::1]:8443/confirm/" + haCid, "https://peo%70le.example.com/confirm/" + haCid,
		"https://people.example.com./confirm/" + haCid, "https://PEOPLE.example.com/confirm/" + haCid,
		"https://ü.example.com/confirm/" + haCid, "https://people.example.com/confirm/" + haCid + "%20",
		"https://people.example.com/./confirm/" + haCid, "https://people.example.com/confirm/../confirm/" + haCid,
		"https://evil.example/confirm/" + haCid, "//people.example.com/confirm/" + haCid, "/confirm/" + haCid, "",
		"https://people.example.com/confirm/" + haCid + "\u0000", "https://people.example.com\\@evil/confirm/" + haCid,
		"https://people.example.com:x/confirm/" + haCid, "https://%zz/confirm/" + haCid,
	} {
		body("create url "+u, "create", 201, `{"id":"`+haCid+`","url":"`+strings.ReplaceAll(strings.ReplaceAll(u, `\`, `\\`), "\u0000", `\u0000`)+`","expires_at":"`+haExp+`"}`)
	}
	for _, u := range []string{"https://people.example.com/confirm/" + dashed, "https://people.example.com/confirm/7Q2M%2DK7WX-ABCD-EFGH-IJKL-MNOP-QR"} {
		body("create dashed url "+u, "create", 201, haCreated(dashed, u, haExp))
	}
	for _, e := range []string{
		haExp, "2026-11-05T10:26:02.123456789Z", "2026-11-05T10:26:02.1234567891Z", "2026-11-05T10:26:02.Z",
		"2026-11-05T10:26:02,5Z", "2026-11-05T10:26:02+02:00", "2026-11-05T10:26:02-00:00", "2026-11-05T10:26:02+23:59",
		"2026-11-05T10:26:02+24:00", "2026-11-05T10:26:02+0200", "2026-11-05t10:26:02z", "2026-11-05 10:26:02Z",
		"2026-11-05T23:59:60Z", "2026-11-05T24:00:00Z", "2026-02-29T00:00:00Z", "2028-02-29T00:00:00Z", "0000-01-01T00:00:00Z",
		"0001-01-01T00:00:00Z", "9999-12-31T23:59:59.999999999Z", "10000-01-01T00:00:00Z", "2026-1-05T10:26:02Z",
		" 2026-11-05T10:26:02Z", "2026-11-05T10:26:02Z ", "", "2026-11-05T10:26:02", "2026-11-05", "2026-13-05T10:26:02Z",
		"2026-11-31T10:26:02Z", "2026-11-05T10:60:02Z", "2026-11-05T10:26:02+02:60", "2026-11-05T10:26:02.000Z",
		"1969-12-31T23:59:59.5Z", "2026-11-05T10:26:02\u0000Z",
	} {
		body("create exp "+e, "create", 201, `{"id":"`+haCid+`","url":"`+cu+`","expires_at":"`+strings.ReplaceAll(e, "\u0000", `\u0000`)+`"}`)
	}
	for _, b := range []string{
		`{"url":"` + cu + `","expires_at":"` + haExp + `","id":"` + haCid + `"}`,
		`{"id":"` + haCid + `","url":"` + cu + `","expires_at":"` + haExp + `","x":1}`,
		`{"id":"` + haCid + `","url":"` + cu + `","expires_at":null}`,
		`{"id":"` + haCid + `","url":"` + cu + `","expires_at":1}`,
		`{"id":"` + haCid + `","url":null,"expires_at":"` + haExp + `"}`,
		`{"id":"` + haCid + `","URL":"` + cu + `","expires_at":"` + haExp + `"}`,
		`{"id":"` + haCid + `","url":"` + cu + `","expires_at":"` + haExp + `","id":"` + haCid + `"}`,
		`{"id":"` + haCid + `","url":"https:\/\/people.example.com\/confirm\/` + haCid + `","expires_at":"` + haExp + `"}`,
		haCreated(haCid, cu, haExp) + " ", haCreated(haCid, cu, haExp) + "x", `{}`, `null`,
	} {
		body("create 201 "+b, "create", 201, b)
	}
	for _, b := range []string{`{"code":"Too_many"}`, `{"code":"too_many","x":1}`, `{"code":null}`, `null`, `{"code":"too_many"} x`, `{"code":"too\u005fmany"}`} {
		body("create 429 "+b, "create", 429, b)
	}
	for _, b := range []string{`{"code":"not_confirmable"}`, `garbage`, `null`} {
		body("create 400 "+b, "create", 400, b)
	}
	for name, mut := range map[string]func(m map[string]string){
		"reason":       func(m map[string]string) { m["reason"] = "other" },
		"reason upper": func(m map[string]string) { m["reason"] = "Confirm" },
		"destructive":  func(m map[string]string) { m["reason"] = "destructive" },
		"digest upper": func(m map[string]string) { m["args_sha256"] = strings.Repeat("A1", 32) },
		"digest short": func(m map[string]string) { m["args_sha256"] = "ab" },
		"digest 63":    func(m map[string]string) { m["args_sha256"] = strings.Repeat("a", 63) },
		"digest 65":    func(m map[string]string) { m["args_sha256"] = strings.Repeat("a", 65) },
		"digest g":     func(m map[string]string) { m["args_sha256"] = strings.Repeat("a", 63) + "g" },
		"preview 4096": func(m map[string]string) { m["args_preview"] = strings.Repeat("x", 4096) },
		"preview 4097": func(m map[string]string) { m["args_preview"] = strings.Repeat("x", 4097) },
		"preview mb 4096": func(m map[string]string) {
			m["args_preview"] = strings.Repeat("x", 4094) + "é"
		},
		"preview mb 4097": func(m map[string]string) { m["args_preview"] = strings.Repeat("x", 4095) + "é" },
		"preview empty":   func(m map[string]string) { m["args_preview"] = "" },
		"preview escapes": func(m map[string]string) {
			m["args_preview"] = "<script>&amp;\u2028\u2029\"\\\x01\t\n\r\x7f😀\ufffd"
		},
		"client escapes": func(m map[string]string) { m["client"] = "<a&b>\u2028\x00" },
		"client empty":   func(m map[string]string) { m["client"] = "" },
		"client 256":     func(m map[string]string) { m["client"] = strings.Repeat("c", 256) },
		"client 257":     func(m map[string]string) { m["client"] = strings.Repeat("c", 257) },
		"user":           func(m map[string]string) { m["user"] = "" },
		"user 65":        func(m map[string]string) { m["user"] = strings.Repeat("u", 65) },
		"tool":           func(m map[string]string) { m["tool"] = "" },
		"tool 128":       func(m map[string]string) { m["tool"] = strings.Repeat("t", 128) },
		"tool 129":       func(m map[string]string) { m["tool"] = strings.Repeat("t", 129) },
		"tool space":     func(m map[string]string) { m["tool"] = "delete repo" },
		"tool punct":     func(m map[string]string) { m["tool"] = "a<b>&\"c" },
		"resource":       func(m map[string]string) { m["resource"] = "" },
		"resource http":  func(m map[string]string) { m["resource"] = "http://gitea.example.com/mcp" },
		"resource query": func(m map[string]string) { m["resource"] = "https://gitea.example.com/mcp?a=<b>" },
	} {
		c := add("create req "+name, "create", haHex(haCL(201, haCreated(haCid, cu, haExp))), "")
		mut(c.Req)
	}
	for name, parts := range map[string][]string{"hang before head": nil, "hang in body": {haStatusLine(201) + "Content-Length: 200\r\n\r\n{"}} {
		c := add("create timeout "+name, "create", haHex(parts...), "hang")
		if parts == nil {
			c.Resp = nil
		}
		c.TimeoutMS = 150
	}

	// Consume.
	for _, tc := range []struct {
		code int
		body string
	}{
		{200, `{"id":"` + haCid + `"}`}, {404, ``}, {409, `{"state":"pending"}`}, {409, `{"state":"declined"}`},
		{409, `{"state":"approved"}`}, {409, `{}`}, {200, `{"id":""}`}, {200, `{}`}, {201, `{"id":"` + haCid + `"}`},
		{403, ``}, {500, ``}, {502, ``},
	} {
		body(fmt.Sprintf("consume go %d %s", tc.code, tc.body), "consume", tc.code, tc.body)
	}
	for _, b := range []string{
		`{"state":"Pending"}`, `{"state":"consumed"}`, `{"state":"none"}`, `{"state":null}`, `{"state":"pending","x":1}`,
		`{"state":"pending","state":"declined"}`, `{"State":"pending"}`, `{"state":"pend\u0069ng"}`, `{"state":"pending"}x`,
		` {"state":"declined"} `, `{"state":["pending"]}`, `{"state":"pending "}`, `{"id":"` + haCid + `"}`, `null`, ``,
	} {
		body("consume 409 "+b, "consume", 409, b)
	}
	for _, b := range []string{
		`{"id":"` + dashed + `"}`, `{"id":"7q2mk7wxabcdefghijklmnopqr"}`, `{"id":"7Q2MK7WXABCDEFGHIJKLMNOPQ"}`, `{"id":null}`,
		`{"id":"` + haCid + `","state":"consumed"}`, `{"ID":"` + haCid + `"}`, `{"id":"` + haCid + `","id":"` + haCid + `"}`,
		`{"id":"` + haCid + `"} {}`, `{"id":"` + haCid + `"`, `{"id":"\u0037Q2MK7WXABCDEFGHIJKLMNOPQR"}`, `null`, `{"id":7}`,
		`{"id":"7Q2M-K7WXABCDEFGHIJKLMNOPQR"}`, `{"id":"7Q2-MK7WXABCDEFGHIJKLMNOPQR"}`, `{"state":"consumed"}`,
	} {
		body("consume 200 "+b, "consume", 200, b)
	}
	for b := 0; b < 256; b++ {
		esc := haCid[:5] + haJSONStrEsc(byte(b)) + haCid[6:]
		body(fmt.Sprintf("consume id byte %02x", b), "consume", 200, `{"id":"`+esc+`"}`)
	}
	for _, b := range []string{`{"state":"pending"}`, `garbage`} {
		body("consume 404 "+b, "consume", 404, b)
	}
	for name, mut := range map[string]func(m map[string]string){
		"digest":   func(m map[string]string) { m["args_sha256"] = "x" },
		"digest A": func(m map[string]string) { m["args_sha256"] = strings.Repeat("A", 64) },
		"user":     func(m map[string]string) { m["user"] = "" },
		"tool":     func(m map[string]string) { m["tool"] = strings.Repeat("t", 129) },
		"resource": func(m map[string]string) { m["resource"] = "http://x" },
	} {
		c := add("consume req "+name, "consume", haHex(haCL(200, `{"id":"`+haCid+`"}`)), "")
		mut(c.Req)
	}
	for name, parts := range map[string][]string{"hang before head": nil, "hang in body": {haStatusLine(200) + "Content-Length: 200\r\n\r\n{"}} {
		c := add("consume timeout "+name, "consume", haHex(parts...), "hang")
		if parts == nil {
			c.Resp = nil
		}
		c.TimeoutMS = 150
	}
	// Consume framing faults: the answer cut short, then the close.
	for name, part := range map[string]string{
		"404 short cl":     haStatusLine(404) + "Content-Length: 10\r\n\r\nabc",
		"409 short cl":     haStatusLine(409) + "Content-Type: application/json\r\nContent-Length: 40\r\n\r\n{\"state\":\"pending\"}",
		"200 chunked cut":  haStatusLine(200) + "Transfer-Encoding: chunked\r\n\r\n2a\r\n{\"id\":\"" + haCid[:10],
		"200 chunked open": haStatusLine(200) + "Transfer-Encoding: chunked\r\n\r\n" + fmt.Sprintf("%x\r\n{\"id\":\"%s\"}\r\n", len(haCid)+9, haCid),
		"200 cut body":     haStatusLine(200) + "Content-Length: 40\r\n\r\n{\"id\":\"" + haCid,
		"200 cut head":     haStatusLine(200) + "Content-Length: 40\r\n",
	} {
		add("consume frame "+name, "consume", haHex(part), "")
	}
	// A caller ctx already done: nothing is dialed or written
	// (Transport.roundTrip's ctx check before the request goes out).
	for _, tc := range []struct{ op, resp string }{
		{"mint", haCL(200, ok)},
		{"create", haCL(201, haCreated(haCid, cu, haExp))},
		{"consume", haCL(200, `{"id":"`+haCid+`"}`)},
	} {
		add(tc.op+" caller expired", tc.op, haHex(tc.resp), "").CallerMS = -1
	}

	// Seeded mutations of each success answer: flipped, dropped and
	// inserted bytes.
	for _, base := range []struct {
		op, body string
		code     int
	}{
		{"mint", `{"id":"7"}`, 200}, {"mint", `{"code":"no_account","app_url":"https://gitea.example.com"}`, 409},
		{"mint", `{"code":"mint_failed"}`, 502}, {"create", haCreated(haCid, cu, haExp), 201},
		{"create", `{"code":"too_many"}`, 429}, {"consume", `{"id":"` + haCid + `"}`, 200}, {"consume", `{"state":"pending"}`, 409},
	} {
		for i := 0; i < 60; i++ {
			b := []byte(base.body)
			for k := 0; k < 1+rng.IntN(3); k++ {
				if len(b) == 0 {
					break
				}
				p := rng.IntN(len(b))
				switch rng.IntN(3) {
				case 0:
					b[p] = byte(rng.IntN(256))
				case 1:
					b = append(b[:p:p], b[p+1:]...)
				default:
					b = append(b[:p:p], append([]byte{` "\\{}:,0azAZ7-`[rng.IntN(15)]}, b[p:]...)...)
				}
			}
			body(fmt.Sprintf("%s %d seeded %d", base.op, base.code, i), base.op, base.code, string(b))
		}
	}

	// Task 20 fix round (CI run 52155347613, hubapi_answers): each op's
	// success answer with a CR at a header line's edge. textproto's
	// private trim strips SP and HT only, so Go refuses every one
	// (transport); a CR inside a key or value is refused by both, the
	// clean and OWS-only shapes are read.
	for _, ok := range []struct {
		op, body string
		code     int
	}{
		{"mint", `{"id":"7"}`, 200},
		{"create", haCreated(haCid, cu, haExp), 201},
		{"consume", `{"id":"` + haCid + `"}`, 200},
	} {
		st := haStatusLine(ok.code)
		cl := fmt.Sprintf("Content-Length: %d", len(ok.body))
		lf := strings.ReplaceAll(st, "\r\n", "\n")
		for _, v := range []struct{ name, head string }{
			{"lead cr key", st + "\rX: y\r\n" + cl + "\r\n\r\n"},
			{"lead cr cl key", st + "X: y\r\n\r" + cl + "\r\n\r\n"},
			{"trail cr value", st + "X: 1\r\r\n" + cl + "\r\n\r\n"},
			{"trail cr cl", st + cl + "\r\r\n\r\n"},
			{"trail cr te", st + "Transfer-Encoding: chunked\r\r\n\r\n"},
			{"fold trail cr", st + "X: a\r\n b\r\r\n" + cl + "\r\n\r\n"},
			{"fold lead cr", st + "X: a\r\n \rb\r\n" + cl + "\r\n\r\n"},
			{"lf only lead cr key", lf + "\rX: y\n" + cl + "\n\n"},
			{"lf only trail cr", lf + "X: 1\r\r\n" + cl + "\n\n"},
			{"ok clean", st + "X: y\r\n" + cl + "\r\n\r\n"},
			{"ok ows edges", st + "X: \t y \t\r\n" + cl + " \t\r\n\r\n"},
			{"mid cr key", st + "X-Pr\robe: y\r\n" + cl + "\r\n\r\n"},
			{"mid cr value", st + "X: a\rb\r\n" + cl + "\r\n\r\n"},
		} {
			b := ok.body
			if strings.Contains(v.head, "chunked") {
				b = fmt.Sprintf("%x\r\n%s\r\n0\r\n\r\n", len(ok.body), ok.body)
			}
			add(fmt.Sprintf("%s %d head %s", ok.op, ok.code, v.name), ok.op, haHex(v.head+b), "")
		}
	}
	return cases
}

func TestOracleHubAPI(t *testing.T) {
	seed := oracleSeed(t)
	rng := rand.New(rand.NewPCG(seed, 0x68756261706931))
	cases := haCases(rng)
	// The case tables above are partly maps: a stable order by name.
	sort.Slice(cases, func(i, j int) bool { return cases[i].Name < cases[j].Name })
	s := newHaServer(t)
	seen := map[string]bool{}
	for _, c := range cases {
		if seen[c.Name] {
			t.Fatalf("duplicate case name %q", c.Name)
		}
		seen[c.Name] = true
		first := s.run(t, c)
		again := s.run(t, c)
		a, _ := json.Marshal(first)
		b, _ := json.Marshal(again)
		if !bytes.Equal(a, b) {
			t.Fatalf("%s: varies: %+v vs %+v", c.Name, first, again)
		}
		c.Want = first
	}
	writeVectors(t, "hubapi_answers.json.gz", map[string]any{"secret": haSecret, "cases": cases})
}
