package main

// The gocompat HTTP/1 server as wg configures it (G-W1, G-W2): Go 1.27's
// net/http server, set up exactly as each wg server is, answering a raw
// request corpus on real loopback connections. Written to
// rust-shared/gocompat/tests/vectors/http_server_wg.json (owner wg) and
// replayed by rust-shared/gocompat/tests/http_server_wg.rs. The vectors
// pin Go 1.27.4's net/http (gocompat's port): generate and check them
// with GOTOOLCHAIN=go1.27.4 — 1.27.0's server answers differently
// (requestBodyLimitHit, HTTP/1.0 keep-alive with keep-alives off).
//
// The servers (their settings, cited):
//   - link: internal/link/connect.go:49-55 (Link.serve): ReadHeaderTimeout
//     10 s, MaxHeaderBytes 16 KiB, ErrorLog discarding;
//   - status: statusport.go:34-41 (newStatusServer: ReadHeaderTimeout 5 s,
//     ReadTimeout 10 s, WriteTimeout 30 s, MaxHeaderBytes 16 KiB,
//     SetKeepAlivesEnabled(false)) on statusport.go:53's
//     newBoundedListener(ln, statusMaxConns, statusDeadline) (4 slots,
//     each connection's deadlines clamped to 30 s after its accept);
//   - status_short: the same with a 1.5 s per-connection deadline (the
//     clamp observable within a test; statusport_test.go shortens
//     statusDeadline the same way);
//   - people80: internal/people/people.go:221 (Role.Serve's :80 server):
//     ReadHeaderTimeout 10 s, IdleTimeout 30 s.
//
// Each case gets its own server (the cases run in parallel; the status
// listener's 4 slots would otherwise couple them). Every server runs the
// same probe handler (probeWG), mirrored by the Rust test:
//   - CONNECT with Host "hijack.test:1": Hijack, write "HTTP/1.1 200
//     Connection established\r\n\r\n", then copy brw.Reader (what the
//     server read past the request, then the socket) back until EOF, and
//     close (link's splice, connect.go:239-262, with an echo for the
//     worker);
//   - any other CONNECT: link's reject (connect.go:63-67): Connection:
//     close and http.Error(403);
//   - RequestURI "/panic": a panic (the server's recovery and its log);
//   - otherwise: io.ReadAll(r.Body), then a text/plain line naming the
//     method, URI, Host, Content-Length, the body and whether reading it
//     failed.
//
// The client writes each step's bytes after its delay (half-closing when
// the step says so) and reads everything until EOF, a reset, or the case's
// wait after the last step ("open"). Out = the bytes read, each valid Date
// line replaced by "Date: *". Secs = whole seconds from the dial to the end
// (-1 when open): it tells a header timeout from the per-connection
// deadline. Logged = the standard log got a line naming the client's
// address (the panic line; link's ErrorLog discards it).

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/portcullis/wg/internal/oracle"
)

type wgHTTPStep struct {
	DelayMS int    `json:"delay_ms"`
	Data    string `json:"data"` // hex
	Shut    bool   `json:"shut"`
}

type wgHTTPCase struct {
	Name   string       `json:"name"`
	Server string       `json:"server"`
	Steps  []wgHTTPStep `json:"steps"`
	WaitMS int          `json:"wait_ms"`
	Out    string       `json:"out"` // hex
	End    string       `json:"end"` // eof | reset | open
	Secs   int          `json:"secs"`
	Logged bool         `json:"logged"`
}

// probeWG is the probe handler (see the file comment).
func probeWG(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect && r.Host == "hijack.test:1" {
		conn, brw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			panic(err)
		}
		defer conn.Close()
		if _, err := conn.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n")); err != nil {
			return
		}
		_, _ = io.Copy(conn, brw.Reader)
		return
	}
	if r.Method == http.MethodConnect {
		w.Header().Set("Connection", "close")
		http.Error(w, http.StatusText(http.StatusForbidden), http.StatusForbidden)
		return
	}
	if r.RequestURI == "/panic" {
		panic("probe panic")
	}
	body, err := io.ReadAll(r.Body)
	berr := 0
	if err != nil {
		berr = 1
	}
	w.Header().Set("Content-Type", "text/plain")
	fmt.Fprintf(w, "m %x u %x h %x cl %d body %d %x err %d\n",
		r.Method, r.RequestURI, r.Host, r.ContentLength, len(body), body, berr)
}

// wgHTTPServe starts the named server on a fresh loopback listener.
func wgHTTPServe(t *testing.T, server string) (addr string, stop func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	h := http.HandlerFunc(probeWG)
	var srv *http.Server
	var l net.Listener = ln
	switch server {
	case "link":
		srv = &http.Server{
			Handler:           h,
			ReadHeaderTimeout: 10 * time.Second,
			MaxHeaderBytes:    16 << 10,
			ErrorLog:          log.New(io.Discard, "", 0),
		}
	case "status", "status_short":
		srv = newStatusServer("")
		srv.Handler = h
		d := statusDeadline
		if server == "status_short" {
			d = 1500 * time.Millisecond
		}
		l = newBoundedListener(ln, statusMaxConns, func() time.Duration { return d })
	case "people80":
		srv = &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second}
	default:
		t.Fatalf("unknown server %q", server)
	}
	go func() { _ = srv.Serve(l) }()
	return ln.Addr().String(), func() { srv.Close() }
}

var wgDateLine = regexp.MustCompile(`Date: (Mon|Tue|Wed|Thu|Fri|Sat|Sun), [0-3][0-9] (Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) [0-9]{4} [0-2][0-9]:[0-5][0-9]:[0-6][0-9] GMT\r\n`)

// wgHTTPRun runs one case's client against addr: out, end, secs, and the
// client's own address (for the log check).
func wgHTTPRun(t *testing.T, addr string, c *wgHTTPCase) (local string) {
	t.Helper()
	start := time.Now()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	local = conn.LocalAddr().String()
	total := 0
	for _, s := range c.Steps {
		total += s.DelayMS
	}
	conn.SetReadDeadline(start.Add(time.Duration(total+c.WaitMS) * time.Millisecond))
	go func() {
		for _, s := range c.Steps {
			time.Sleep(time.Duration(s.DelayMS) * time.Millisecond)
			data, _ := hex.DecodeString(s.Data)
			if len(data) > 0 {
				if _, err := conn.Write(data); err != nil {
					return
				}
			}
			if s.Shut {
				conn.(*net.TCPConn).CloseWrite()
			}
		}
	}()
	var out bytes.Buffer
	buf := make([]byte, 32<<10)
	for {
		n, err := conn.Read(buf)
		out.Write(buf[:n])
		if err == nil {
			continue
		}
		var ne net.Error
		switch {
		case errors.Is(err, io.EOF):
			c.End = "eof"
		case errors.Is(err, syscall.ECONNRESET):
			c.End = "reset"
		case errors.As(err, &ne) && ne.Timeout():
			c.End = "open"
		default:
			t.Fatalf("%s: read: %v", c.Name, err)
		}
		break
	}
	c.Secs = -1
	if c.End != "open" {
		c.Secs = int(time.Since(start) / time.Second)
	}
	c.Out = hex.EncodeToString(wgDateLine.ReplaceAll(out.Bytes(), []byte("Date: *\r\n")))
	return local
}

// wgHTTPCorpus: the raw-request corpus (per server).
func wgHTTPCorpus() []wgHTTPCase {
	step := func(delay int, data string, shut bool) wgHTTPStep {
		return wgHTTPStep{DelayMS: delay, Data: hex.EncodeToString([]byte(data)), Shut: shut}
	}
	one := func(data string) []wgHTTPStep { return []wgHTTPStep{step(0, data, false)} }
	const get = "GET /a HTTP/1.1\r\nHost: x\r\n\r\n"
	// pad makes a request head of exactly n bytes with one long header.
	pad := func(n int) string {
		head := "GET /p HTTP/1.1\r\nHost: x\r\nX-Pad: "
		return head + strings.Repeat("a", n-len(head)-4) + "\r\n\r\n"
	}
	// padLines: a head of exactly n bytes in 100-byte header lines.
	padLines := func(n int) string {
		head := "GET /p HTTP/1.1\r\nHost: x\r\n"
		var b strings.Builder
		b.WriteString(head)
		left := n - len(head) - 2
		for i := 0; left > 0; i++ {
			k := fmt.Sprintf("X-L%03d: ", i)
			l := 100
			if left < l+len(k)+12 {
				l = left
			}
			b.WriteString(k + strings.Repeat("b", l-len(k)-2) + "\r\n")
			left -= l
		}
		b.WriteString("\r\n")
		return b.String()
	}
	type proto struct {
		name  string
		steps []wgHTTPStep
		wait  int
	}
	common := []proto{
		{"get", one(get), 1000},
		{"get_pipelined2", one(get + "GET /b HTTP/1.1\r\nHost: x\r\n\r\n"), 1000},
		{"get_then_second", []wgHTTPStep{step(0, get, false), step(300, "GET /b HTTP/1.1\r\nHost: x\r\n\r\n", false)}, 1000},
		{"get_close", one("GET /a HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"), 1000},
		{"http10_keepalive", one("GET /a HTTP/1.0\r\nConnection: keep-alive\r\n\r\n"), 1000},
		{"http10_plain", one("GET /a HTTP/1.0\r\n\r\n"), 1000},
		{"post_body", one("POST /f HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\nhello"), 1000},
		{"post_chunked", one("POST /f HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n"), 1000},
		{"idle_then_get", []wgHTTPStep{step(0, get, false), step(1500, "GET /b HTTP/1.1\r\nHost: x\r\n\r\n", false)}, 1000},
		{"connect_hijack_pipelined", []wgHTTPStep{
			step(0, "CONNECT hijack.test:1 HTTP/1.1\r\nHost: hijack.test:1\r\n\r\nPIPELINED-BYTES", false),
			step(200, "MORE", true)}, 1000},
		{"connect_hijack_split", []wgHTTPStep{
			step(0, "CONNECT hijack.test:1 HTTP/1.1\r\nHost: hijack.test:1\r\n\r\n", false),
			step(200, "LATER", false), step(100, "", true)}, 1000},
		{"connect_hijack_nohost", []wgHTTPStep{step(0, "CONNECT hijack.test:1 HTTP/1.1\r\n\r\nX", true)}, 1000},
		{"connect_hijack_http10", []wgHTTPStep{step(0, "CONNECT hijack.test:1 HTTP/1.0\r\n\r\nabc", false), step(100, "", true)}, 1000},
		{"connect_hijack_body", []wgHTTPStep{step(0, "CONNECT hijack.test:1 HTTP/1.1\r\nHost: hijack.test:1\r\nContent-Length: 5\r\n\r\nHELLOafter", true)}, 1000},
		{"connect_hijack_other_host_header", []wgHTTPStep{step(0, "CONNECT hijack.test:1 HTTP/1.1\r\nHost: other.test:1\r\n\r\nz", true)}, 1000},
		{"connect_reject", one("CONNECT other.test:443 HTTP/1.1\r\nHost: other.test:443\r\n\r\n"), 1000},
		{"connect_reject_pipelined", one("CONNECT other.test:443 HTTP/1.1\r\nHost: other.test:443\r\n\r\n" + get), 1000},
		{"connect_path", one("CONNECT /path HTTP/1.1\r\nHost: x\r\n\r\n"), 1000},
		{"connect_absolute", one("CONNECT http://hijack.test:1/ HTTP/1.1\r\nHost: hijack.test:1\r\n\r\n"), 1000},
		{"connect_noport", one("CONNECT hijack.test HTTP/1.1\r\nHost: hijack.test\r\n\r\n"), 1000},
		{"connect_star", one("CONNECT * HTTP/1.1\r\nHost: x\r\n\r\n"), 1000},
		{"connect_lower", one("connect hijack.test:1 HTTP/1.1\r\nHost: hijack.test:1\r\n\r\n"), 1000},
		{"connect_empty_target", one("CONNECT  HTTP/1.1\r\n\r\n"), 1000},
		{"connect_http2", one("CONNECT hijack.test:1 HTTP/2.0\r\nHost: hijack.test:1\r\n\r\n"), 1000},
		{"connect_two_hosts", one("CONNECT hijack.test:1 HTTP/1.1\r\nHost: hijack.test:1\r\nHost: hijack.test:1\r\n\r\n"), 1000},
		{"slow_writer", []wgHTTPStep{step(0, "GET /s HT", false), step(200, "TP/1.1\r\nHo", false),
			step(200, "st: x\r\n", false), step(200, "\r\n", false)}, 1000},
		{"stall_request_line", one("GE"), 12000},
		{"stall_header", one("GET / HTTP/1.1\r\nHost: x\r\n"), 12000},
		{"read_timeout_body", one("POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\n\r\nab"), 12500},
		{"panic", one("GET /panic HTTP/1.1\r\nHost: x\r\n\r\n"), 1000},
	}
	for _, n := range []int{16384, 20479, 20480, 20481, 24576} {
		common = append(common, proto{fmt.Sprintf("pad_%d", n), one(pad(n)), 1500})
	}
	for _, n := range []int{20480, 20481} {
		common = append(common, proto{fmt.Sprintf("pad_lines_%d", n), one(padLines(n)), 1500})
	}
	var out []wgHTTPCase
	for _, server := range []string{"link", "status", "people80"} {
		for _, p := range common {
			out = append(out, wgHTTPCase{Name: server + "/" + p.name, Server: server, Steps: p.steps, WaitMS: p.wait})
		}
	}
	short := []proto{
		{"get", one(get), 1000},
		{"stall_header", one("GET / HTTP/1.1\r\nHost: x\r\n"), 4000},
		{"slow_over_deadline", []wgHTTPStep{step(0, "GET /s HTTP/1.1\r\n", false), step(1000, "Host: x\r\n", false),
			step(1000, "\r\n", false)}, 2000},
		{"read_timeout_body", one("POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\n\r\nab"), 4000},
	}
	for _, p := range short {
		out = append(out, wgHTTPCase{Name: "status_short/" + p.name, Server: "status_short", Steps: p.steps, WaitMS: p.wait})
	}
	return out
}

// lockedBuffer: the standard log's output while the cases run.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func generateHTTPServerWG(t *testing.T, ctx *oracle.Context) {
	logs := &lockedBuffer{}
	log.SetOutput(logs)
	defer log.SetOutput(os.Stderr)
	cases := wgHTTPCorpus()
	locals := make([]string, len(cases))
	var wg sync.WaitGroup
	for i := range cases {
		wg.Add(1)
		go func() {
			defer wg.Done()
			addr, stop := wgHTTPServe(t, cases[i].Server)
			defer stop()
			locals[i] = wgHTTPRun(t, addr, &cases[i])
		}()
	}
	wg.Wait()
	// The panic lines are logged as the server recovers (before it closes
	// the connection, which the client saw).
	text := logs.String()
	for i := range cases {
		cases[i].Logged = strings.Contains(text, " "+locals[i]+":") || strings.Contains(text, " "+locals[i]+"\n")
	}
	ctx.WriteVectors(t, "gocompat/http_server_wg", map[string]any{
		"go":    goMinor(),
		"cases": cases,
	})
}
