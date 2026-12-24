package people

// oracle_test.go: the in-package oracle of the people role for the Rust
// port (wg/src/people.rs). It writes three vector files under
// wg/tests/vectors (oracle.InPackage; the frame in wg/oracle_test.go lists
// them in oracleInPackage), replayed by wg/tests/people.rs:
//
// people_redirect: RedirectHandler behind a real http.Server with Serve's
// :80 settings (people.go: ReadHeaderTimeout 10 s, IdleTimeout 30 s) on a
// fresh loopback listener per case, answering a raw request corpus: Host
// headers with "/", "\", "@" and " ", ports, IPv6 literals, zones, empty
// and malformed hosts; absolute-form request lines (the URL's host wins,
// userinfo, opaque URLs); RequestURI escapes (%2F, bad escapes, raw
// bytes, "#", "?" alone); methods, CONNECT, OPTIONS *, HTTP/1.0 without a
// Host, pipelining and bodies. The server's own mechanics (timeouts,
// limits) are gocompat's http_server_wg "people80" vectors; these pin the
// handler on it. The client writes the request, half-closes when the case
// says so, and reads until EOF, a reset, or wait_ms ("open"). Out = the
// bytes read, each Date line replaced by "Date: *".
//
// people_apply: Role.SetDoc / Tick / Status on a real tunnel.Stack with a
// fixed key, over documents parsed at pt0 and a moved clock: the status
// (ok, error) and the configured peers (sorted, comma-joined) after every
// step. It pins the failure texts, the peer set's changes and what
// SyncPeers does with two built-in peers whose key strings differ only
// by CR / LF (vpndoc accepts them: its duplicate check compares the
// strings, ParseKey skips CR and LF, so they are the same 32 bytes).
//
// people_serve: Role.Serve's listener-failure texts (each of 443, 80,
// 53/tcp, 53/udp taken on the stack first; afterwards, which of the four
// ports the failed Serve left free), the return after ctx ends, and what
// it does when the stack is closed under it (returned within 1 s or not,
// the "people: ..." lines the standard log got, sorted, then the return
// once ctx ends).

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/portcullis/wg/internal/edge"
	"github.com/portcullis/wg/internal/oracle"
	"github.com/portcullis/wg/internal/tunnel"
	"github.com/portcullis/wg/internal/vpndoc"
)

func TestOracle(t *testing.T) {
	ctx := oracle.InPackage(t, filepath.Join("..", ".."))
	t.Run("people_redirect", func(t *testing.T) { generateRedirect(t, ctx) })
	t.Run("people_apply", func(t *testing.T) { generateApply(t, ctx) })
	t.Run("people_serve", func(t *testing.T) { generateServe(t, ctx) })
	if len(ctx.Written) != 3 {
		t.Fatalf("oracle: wrote %d vector files, want 3", len(ctx.Written))
	}
}

// --- people_redirect ---

const redirectWait = 800 * time.Millisecond

var dateLine = regexp.MustCompile(`Date: (Mon|Tue|Wed|Thu|Fri|Sat|Sun), [0-3][0-9] (Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) [0-9]{4} [0-2][0-9]:[0-5][0-9]:[0-6][0-9] GMT\r\n`)

type redirectCase struct {
	Name    string `json:"name"`
	Request string `json:"request"` // hex
	Shut    bool   `json:"shut"`
	WaitMS  int    `json:"wait_ms"`
	Out     string `json:"out"` // hex
	End     string `json:"end"` // eof | reset | open
}

func redirectCorpus() []redirectCase {
	var out []redirectCase
	seen := map[string]bool{}
	add := func(name, req string, shut bool) {
		if seen[name] {
			panic("duplicate case " + name)
		}
		seen[name] = true
		out = append(out, redirectCase{Name: name, Request: hex.EncodeToString([]byte(req)), Shut: shut, WaitMS: int(redirectWait / time.Millisecond)})
	}
	hosts := []struct{ name, host string }{
		{"plain", "app.example.org"},
		{"port80", "app.example.org:80"},
		{"port8443", "app.example.org:8443"},
		{"empty_port", "app.example.org:"},
		{"named_port", "app.example.org:http"},
		{"only_port", ":80"},
		{"only_colon", ":"},
		{"upper", "APP.EXAMPLE.ORG"},
		{"trailing_dot", "app.example.org."},
		{"ipv4", "10.213.0.1"},
		{"ipv4_port", "10.213.0.1:80"},
		{"ipv6_brackets", "[2001:db8::1]"},
		{"ipv6_port", "[2001:db8::1]:80"},
		{"ipv6_empty_port", "[2001:db8::1]:"},
		{"ipv6_open", "[2001:db8::1"},
		{"ipv6_close", "2001:db8::1]"},
		{"ipv6_bare", "2001:db8::1"},
		{"ipv6_loopback_bare", "::1"},
		{"ipv6_mapped", "[::ffff:10.0.0.1]:80"},
		{"ipv6_zone", "[fe80::1%25eth0]:80"},
		{"ipv6_two_ports", "[::1]:80:90"},
		{"two_colons", "a:b:c"},
		{"bracket_inside", "x[:1"},
		{"bracket_close_first", "]x:1"},
		{"slash", "a/b"},
		{"slash_port", "a/b:80"},
		{"backslash", `a\b`},
		{"at", "a@b"},
		{"at_port", "user@app.example.org:80"},
		{"space_inner", "a b"},
		{"space_port", "a b:80"},
		{"space_around", "  app.example.org  "},
		{"tab_after", "app.example.org\t"},
		{"path_in_host", "app.example.org/evil"},
		{"percent", "%41pp"},
		{"star", "*"},
		{"underscore", "_"},
		{"comma", "a,b"},
		{"semicolon", "a;b"},
		{"quote", "a'b"},
		{"dquote", `a"b`},
		{"braces", "a{b}"},
		{"utf8", "\xc3\xa9.example"},
		{"high_byte", "\xff"},
		{"empty", ""},
	}
	for _, h := range hosts {
		add("host_"+h.name, "GET /p/q?z=1 HTTP/1.1\r\nHost: "+h.host+"\r\n\r\n", false)
	}
	for _, h := range []struct{ name, host string }{
		{"plain", "app.example.org"}, {"empty", ""}, {"slash", "a/b"}, {"at", "a@b"}, {"ipv6_port", "[2001:db8::1]:80"},
	} {
		add("http10_host_"+h.name, "GET /p HTTP/1.0\r\nHost: "+h.host+"\r\n\r\n", false)
	}
	targets := []struct{ name, target string }{
		{"root", "/"},
		{"path_query", "/x/y?z=1"},
		{"escaped_space", "/a%20b"},
		{"escaped_slash", "/%2F"},
		{"escaped_slash_lower", "/a%2fb"},
		{"bad_escape", "/%zz"},
		{"bad_escape_query", "/a?b=%zz"},
		{"question_alone", "/?"},
		{"question_hash", "/?#"},
		{"hash", "/#frag"},
		{"hash_query", "/a?b#c"},
		{"raw_utf8", "/\xc3\xbc"},
		{"raw_high", "/\xff"},
		{"del", "/\x7f"},
		{"double_slash", "//evil.example/"},
		{"triple_slash", "///x"},
		{"dotdot", "/.."},
		{"dots", "/./a/../b"},
		{"semicolon", "/a;b=c"},
		{"plus", "/a+b?c+d"},
		{"brackets", "/[x]"},
		{"backslash", `/a\b`},
		{"at", "/@evil.example"},
		{"query_only", "?x"},
		{"no_slash", "p"},
		{"star", "*"},
		{"abs", "http://evil.example/x"},
		{"abs_port", "http://evil.example:8080/x"},
		{"abs_no_path", "http://evil.example"},
		{"abs_query_only", "http://evil.example?x"},
		{"abs_https", "https://evil.example/x?y"},
		{"abs_userinfo", "http://u:p@evil.example/x"},
		{"abs_user_only", "http://u@evil.example/x"},
		{"abs_ipv6", "http://[2001:db8::2]:80/x"},
		{"abs_ipv6_zone", "http://[fe80::1%25eth0]/x"},
		{"abs_escaped_host", "http://a%2Fb/"},
		{"abs_escaped_host_ok", "http://%41pp.example/"},
		{"abs_upper", "HTTP://EVIL.EXAMPLE/x"},
		{"abs_empty_host", "http:///x"},
		{"abs_empty", "http://"},
		{"abs_dotdot", "http://evil.example/%2e%2e/"},
		{"abs_backslash_host", `http://a\b/`},
		{"abs_space_host", "http://a%20b/"},
		{"opaque", "http:opaque"},
		{"opaque_at", "http:a@b"},
		{"opaque_slashes", "http:/x"},
		{"mailto", "mailto:a@b"},
		{"ftp", "ftp://evil.example/x"},
		{"scheme_only", "x:"},
	}
	for _, tg := range targets {
		add("target_"+tg.name, "GET "+tg.target+" HTTP/1.1\r\nHost: app.example.org\r\n\r\n", false)
	}
	add("target_abs_no_host_header", "GET http://evil.example/x HTTP/1.1\r\n\r\n", false)
	add("target_abs_empty_host_no_header", "GET http:///x HTTP/1.1\r\n\r\n", false)
	add("target_abs_http10_no_host", "GET http://evil.example/x HTTP/1.0\r\n\r\n", false)
	for _, m := range []string{"HEAD", "POST", "PUT", "DELETE", "PATCH", "TRACE", "FOO", "get"} {
		add("method_"+m, m+" /m HTTP/1.1\r\nHost: app.example.org\r\n\r\n", false)
	}
	add("post_body", "POST /m HTTP/1.1\r\nHost: app.example.org\r\nContent-Length: 5\r\n\r\nhello", false)
	add("post_short_body", "POST /m HTTP/1.1\r\nHost: app.example.org\r\nContent-Length: 5\r\n\r\nhe", true)
	add("post_chunked", "POST /m HTTP/1.1\r\nHost: app.example.org\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n", false)
	add("post_expect", "POST /m HTTP/1.1\r\nHost: app.example.org\r\nContent-Length: 5\r\nExpect: 100-continue\r\n\r\n", false)
	add("connect_authority", "CONNECT app.example.org:443 HTTP/1.1\r\nHost: app.example.org:443\r\n\r\n", false)
	add("connect_path", "CONNECT /x HTTP/1.1\r\nHost: app.example.org\r\n\r\n", false)
	add("options_star", "OPTIONS * HTTP/1.1\r\nHost: app.example.org\r\n\r\n", false)
	add("options_root", "OPTIONS / HTTP/1.1\r\nHost: app.example.org\r\n\r\n", false)
	add("http10_no_host", "GET /p HTTP/1.0\r\n\r\n", false)
	add("http10_keepalive", "GET /p HTTP/1.0\r\nHost: app.example.org\r\nConnection: keep-alive\r\n\r\n", false)
	add("http11_no_host", "GET /p HTTP/1.1\r\n\r\n", false)
	add("http11_two_hosts", "GET /p HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n", false)
	add("http11_close", "GET /p HTTP/1.1\r\nHost: app.example.org\r\nConnection: close\r\n\r\n", false)
	add("http11_shut", "GET /p HTTP/1.1\r\nHost: app.example.org\r\n\r\n", true)
	add("http2_version", "GET /p HTTP/2.0\r\nHost: app.example.org\r\n\r\n", false)
	add("http09", "GET /p\r\n\r\n", false)
	add("garbage", "GARBAGE\r\n\r\n", false)
	add("pipelined", "GET /a HTTP/1.1\r\nHost: one.example\r\n\r\nGET /b HTTP/1.1\r\nHost: two.example:80\r\n\r\n", false)
	add("pipelined_no_host_second", "GET /a HTTP/1.1\r\nHost: one.example\r\n\r\nGET /b HTTP/1.1\r\nHost: \r\n\r\n", false)
	add("pipelined_then_close", "GET /a HTTP/1.1\r\nHost: one.example\r\n\r\nGET /b HTTP/1.1\r\nHost: two.example\r\nConnection: close\r\n\r\nGET /c HTTP/1.1\r\nHost: three.example\r\n\r\n", false)
	add("space_in_target", "GET /a b HTTP/1.1\r\nHost: app.example.org\r\n\r\n", false)
	add("lf_only", "GET /p HTTP/1.1\nHost: app.example.org\n\n", false)
	add("header_folded_host", "GET /p HTTP/1.1\r\nHost: app.example.org\r\n x\r\n\r\n", false)
	add("stall_nothing", "", false)
	add("stall_head", "GET /p HTTP/1.1\r\nHost: app.example.org\r\n", false)
	return out
}

func redirectRun(t *testing.T, c *redirectCase) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: RedirectHandler(), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	req, _ := hex.DecodeString(c.Request)
	if len(req) > 0 {
		if _, err := conn.Write(req); err != nil {
			t.Fatal(err)
		}
	}
	if c.Shut {
		_ = conn.(*net.TCPConn).CloseWrite()
	}
	_ = conn.SetReadDeadline(time.Now().Add(time.Duration(c.WaitMS) * time.Millisecond))
	var out bytes.Buffer
	buf := make([]byte, 64<<10)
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
	c.Out = hex.EncodeToString(dateLine.ReplaceAll(out.Bytes(), []byte("Date: *\r\n")))
}

func generateRedirect(t *testing.T, ctx *oracle.Context) {
	cases := redirectCorpus()
	t.Run("cases", func(t *testing.T) {
		for i := range cases {
			t.Run(cases[i].Name, func(t *testing.T) {
				t.Parallel()
				redirectRun(t, &cases[i])
			})
		}
	})
	if t.Failed() {
		return
	}
	ctx.WriteVectors(t, "people_redirect", map[string]any{"cases": cases})
}

// --- people_apply ---

// fixedKey is a clamped private key made from one byte pattern.
func fixedKey(b byte) [32]byte {
	var k [32]byte
	for i := range k {
		k[i] = b + byte(i)
	}
	k[0] &= 248
	k[31] = (k[31] & 127) | 64
	return k
}

type applyStep struct {
	Op    string `json:"op"`            // set | tick | status
	Doc   string `json:"doc,omitempty"` // set: the document ("" = nil)
	Err   string `json:"err,omitempty"` // set with no document: the error ("" = nil)
	AtMS  int64  `json:"at_ms"`         // the clock, ms after pt0
	OK    bool   `json:"ok"`            // Status() after the step
	Error string `json:"error"`         // Status() after the step
	Peers string `json:"peers"`         // configured peers after the step
}

type applyCase struct {
	Name  string      `json:"name"`
	Steps []applyStep `json:"steps"`
}

func generateApply(t *testing.T, ctx *oracle.Context) {
	serverPriv := fixedKey(1)
	server := tunnel.KeyString(tunnel.PublicKeyOf(serverPriv))
	foreign := tunnel.KeyString(tunnel.PublicKeyOf(fixedKey(2)))
	k1 := tunnel.KeyString(tunnel.PublicKeyOf(fixedKey(3)))
	k2 := tunnel.KeyString(tunnel.PublicKeyOf(fixedKey(4)))
	k3 := tunnel.KeyString(tunnel.PublicKeyOf(fixedKey(5)))
	crlf := func(k string) string { return k[:20] + `\r\n` + k[20:] }
	lf := func(k string) string { return k[:10] + `\n` + k[10:] }
	peer := func(ip, key, id, expires string) string {
		return `{"ip":"10.213.0.` + ip + `","public_key":"` + key + `","device_id":"` + id + `","expires":` + expires + `}`
	}
	docVU := func(vu, serverKey, subnet string, peers ...string) string {
		return `{"version":2,"valid_until":"` + vu + `","builtin":{"subnet":"` + subnet + `","server_public_key":"` + serverKey +
			`","domains":[],"peers":[` + strings.Join(peers, ",") + `]},"providers":[{"id":"builtin","source":"builtin","ranges":["` + subnet +
			`"],"edge_port":0,"gateway_ip":"","stale":false}],"devices":[]}`
	}
	doc := func(serverKey string, peers ...string) string {
		return docVU("2026-11-13T11:00:00Z", serverKey, "10.213.0.0/22", peers...)
	}
	noBuiltin := `{"version":2,"valid_until":"2026-11-13T11:00:00Z","builtin":null,"providers":[],"devices":[]}`
	null := "null"
	set := func(d string, at int64) applyStep { return applyStep{Op: "set", Doc: d, AtMS: at} }
	setErr := func(e string, at int64) applyStep { return applyStep{Op: "set", Err: e, AtMS: at} }
	tick := func(at int64) applyStep { return applyStep{Op: "tick", AtMS: at} }
	status := func() applyStep { return applyStep{Op: "status"} }
	cases := []applyCase{
		{"initial", []applyStep{status()}},
		{"syncs_peers", []applyStep{
			set(doc(server, peer("5", k1, "da", null), peer("6", k2, "db", null)), 0),
			set(doc(server, peer("5", k2, "da", null), peer("6", k3, "db", null)), 0),
			set(doc(foreign, peer("5", k1, "da", null), peer("6", k2, "db", null)), 0),
			set(doc(server, peer("5", k1, "da", null)), 0),
			setErr("vpn.json: missing", 0),
			set(docVU("2026-11-13T11:00:00Z", server, "10.99.0.0/22"), 0),
			set(doc(server, peer("5", k1, "da", null)), 0),
		}},
		{"nil_without_error", []applyStep{set(doc(server, peer("5", k1, "da", null)), 0), setErr("", 0), tick(1000)}},
		{"builtin_null", []applyStep{set(doc(server, peer("5", k1, "da", null)), 0), set(noBuiltin, 0)}},
		{"server_key_crlf", []applyStep{set(doc(crlf(server), peer("5", k1, "da", null)), 0)}},
		{"server_key_lf", []applyStep{set(doc(lf(server), peer("5", k1, "da", null)), 0)}},
		{"crlf_duplicate_key", []applyStep{
			set(doc(server, peer("7", k2, "dc", null)), 0),
			set(doc(server, peer("5", k1, "da", null), peer("6", crlf(k1), "db", null)), 0),
			tick(1000),
			set(doc(server, peer("5", k1, "da", null)), 0),
		}},
		{"lf_duplicate_key_reordered", []applyStep{
			set(doc(server, peer("9", lf(k2), "da", null), peer("8", k3, "db", null), peer("5", k2, "dc", null)), 0),
		}},
		{"crlf_duplicate_one_expired", []applyStep{
			set(doc(server, peer("5", k1, "da", `"2026-11-13T10:00:05Z"`), peer("6", crlf(k1), "db", null)), 0),
			tick(5000),
			set(doc(server, peer("5", k1, "da", null), peer("6", crlf(k1), "db", `"2026-11-13T10:00:05Z"`)), 6000),
		}},
		{"own_key_peer", []applyStep{set(doc(server, peer("5", k1, "da", null)), 0), set(doc(server, peer("5", server, "da", null)), 0)}},
		{"own_key_peer_crlf", []applyStep{set(doc(server, peer("6", k1, "db", null), peer("5", crlf(server), "da", null)), 0)}},
		{"duplicate_before_own_key", []applyStep{set(doc(server, peer("5", k1, "da", null), peer("6", crlf(k1), "db", null), peer("7", server, "dc", null)), 0)}},
		{"own_key_before_duplicate", []applyStep{set(doc(server, peer("7", server, "dc", null), peer("5", k1, "da", null), peer("6", crlf(k1), "db", null)), 0)}},
		{"valid_until", []applyStep{
			set(docVU("2026-11-13T10:00:05Z", server, "10.213.0.0/22", peer("5", k1, "da", null)), 0),
			tick(4999),
			tick(5000),
			tick(4000),
		}},
		{"expires", []applyStep{
			set(doc(server, peer("5", k1, "d1", `"2026-11-13T10:00:05Z"`), peer("6", k2, "d2", null)), 0),
			tick(4999),
			tick(5000),
			tick(1000),
		}},
		{"expired_at_set", []applyStep{set(doc(server, peer("5", k1, "d1", `"2026-11-13T10:00:05Z"`), peer("6", k2, "d2", null)), 10000)}},
		{"foreign_subnet", []applyStep{set(docVU("2026-11-13T11:00:00Z", server, "10.213.4.0/22"), 0)}},
		{"wider_subnet", []applyStep{set(docVU("2026-11-13T11:00:00Z", server, "10.213.0.0/21", peer("5", k1, "da", null)), 0)}},
		{"narrower_subnet", []applyStep{set(docVU("2026-11-13T11:00:00Z", server, "10.213.0.0/23", peer("5", k1, "da", null)), 0)}},
		{"no_peers", []applyStep{set(doc(server, peer("5", k1, "da", null)), 0), set(doc(server), 0)}},
		{"same_doc_twice", []applyStep{set(doc(server, peer("5", k1, "da", null)), 0), set(doc(server, peer("5", k1, "da", null)), 0)}},
		{"address_moves", []applyStep{set(doc(server, peer("5", k1, "da", null)), 0), set(doc(server, peer("9", k1, "da", null)), 0)}},
		{"addresses_swap", []applyStep{
			set(doc(server, peer("5", k1, "da", null), peer("6", k2, "db", null)), 0),
			set(doc(server, peer("6", k1, "da", null), peer("5", k2, "db", null)), 0),
		}},
	}
	for ci := range cases {
		c := &cases[ci]
		now := pt0
		var mu sync.Mutex
		clockFn := func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
		s, err := tunnel.New(tunnel.Config{PrivateKey: serverPriv, ListenPort: freePort(t), Address: netip.MustParseAddr("10.213.0.1"), MTU: 1280})
		if err != nil {
			t.Fatal(err)
		}
		r := NewRole(s, netip.MustParsePrefix("10.213.0.0/22"), clockFn)
		for si := range c.Steps {
			st := &c.Steps[si]
			mu.Lock()
			now = pt0.Add(time.Duration(st.AtMS) * time.Millisecond)
			mu.Unlock()
			switch st.Op {
			case "set":
				if st.Doc == "" {
					var e error
					if st.Err != "" {
						e = errors.New(st.Err)
					}
					r.SetDoc(nil, e)
				} else {
					d, err := vpndoc.ParseAt([]byte(st.Doc), pt0)
					if err != nil {
						t.Fatalf("%s step %d: fixture: %v", c.Name, si, err)
					}
					r.SetDoc(d, nil)
				}
			case "tick":
				r.Tick()
			case "status":
			default:
				t.Fatalf("op %q", st.Op)
			}
			st.OK, st.Error = r.Status()
			st.Peers = peerKeys(t, s)
		}
		s.Close()
	}
	ctx.WriteVectors(t, "people_apply", map[string]any{
		"server_private": hex.EncodeToString(serverPriv[:]),
		"subnet":         "10.213.0.0/22",
		"address":        "10.213.0.1",
		"pt0":            pt0.Format(time.RFC3339Nano),
		"cases":          cases,
	})
}

// --- people_serve ---

type logBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

// lines: the captured lines naming "people:", sorted, unique.
func (l *logBuf) lines() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	set := map[string]bool{}
	for _, ln := range strings.Split(l.b.String(), "\n") {
		if strings.Contains(ln, "people:") {
			set[ln] = true
		}
	}
	out := []string{}
	for ln := range set {
		out = append(out, ln)
	}
	sort.Strings(out)
	return out
}

type serveCase struct {
	Name           string   `json:"name"`
	Taken          string   `json:"taken,omitempty"` // 443 | 80 | 53/tcp | 53/udp: held before Serve
	Result         string   `json:"result"`          // Serve's error ("" = nil; "running" = not returned)
	FreeAfter      []string `json:"free_after,omitempty"`
	ClosedReturned bool     `json:"closed_returned,omitempty"`
	ClosedLog      []string `json:"closed_log,omitempty"`
}

var servePorts = []string{"443", "80", "53/tcp", "53/udp"}

// take opens one of servePorts on the stack (nil, nil when it can't).
func take(s *tunnel.Stack, p string) (io.Closer, error) {
	switch p {
	case "443":
		return s.ListenTCP(443)
	case "80":
		return s.ListenTCP(80)
	case "53/tcp":
		return s.ListenTCP(53)
	case "53/udp":
		return s.ListenUDP(53)
	}
	return nil, errors.New("unknown port")
}

// freePorts: which of servePorts (except skip) can be opened now.
func freePorts(s *tunnel.Stack, skip string) []string {
	out := []string{}
	for _, p := range servePorts {
		if p == skip {
			continue
		}
		c, err := take(s, p)
		if err != nil {
			continue
		}
		c.Close()
		out = append(out, p)
	}
	return out
}

func serveStack(t *testing.T) *tunnel.Stack {
	t.Helper()
	s, err := tunnel.New(tunnel.Config{PrivateKey: fixedKey(1), ListenPort: freePort(t), Address: netip.MustParseAddr("10.213.0.1"), MTU: 1280})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func serveEdge() *edge.Edge {
	return edge.New(netip.MustParseAddrPort("127.0.0.1:1"), netip.Addr{}, func() *vpndoc.Doc { return nil }, time.Now)
}

var nopDNS = dns.HandlerFunc(func(dns.ResponseWriter, *dns.Msg) {})

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func generateServe(t *testing.T, ctx *oracle.Context) {
	var cases []serveCase
	for _, p := range servePorts {
		s := serveStack(t)
		r := NewRole(s, netip.MustParsePrefix("10.213.0.0/22"), time.Now)
		held, err := take(s, p)
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- r.Serve(context.Background(), serveEdge(), nopDNS) }()
		c := serveCase{Name: "taken_" + strings.ReplaceAll(p, "/", "_"), Taken: p}
		select {
		case err := <-done:
			c.Result = errText(err)
		case <-time.After(3 * time.Second):
			c.Result = "running"
		}
		c.FreeAfter = freePorts(s, p)
		held.Close()
		s.Close()
		cases = append(cases, c)
	}
	{
		s := serveStack(t)
		r := NewRole(s, netip.MustParsePrefix("10.213.0.0/22"), time.Now)
		cctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- r.Serve(cctx, serveEdge(), nopDNS) }()
		time.Sleep(200 * time.Millisecond)
		cancel()
		c := serveCase{Name: "ctx_cancelled"}
		select {
		case err := <-done:
			c.Result = errText(err)
		case <-time.After(3 * time.Second):
			c.Result = "running"
		}
		time.Sleep(500 * time.Millisecond)
		c.FreeAfter = freePorts(s, "")
		s.Close()
		cases = append(cases, c)
	}
	{
		buf := &logBuf{}
		log.SetOutput(buf)
		flags := log.Flags()
		log.SetFlags(0)
		s := serveStack(t)
		r := NewRole(s, netip.MustParsePrefix("10.213.0.0/22"), time.Now)
		cctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- r.Serve(cctx, serveEdge(), nopDNS) }()
		time.Sleep(200 * time.Millisecond)
		s.Close()
		c := serveCase{Name: "stack_closed"}
		select {
		case err := <-done:
			c.ClosedReturned = true
			c.Result = errText(err)
		case <-time.After(time.Second):
		}
		c.ClosedLog = buf.lines()
		cancel()
		if !c.ClosedReturned {
			select {
			case err := <-done:
				c.Result = errText(err)
			case <-time.After(3 * time.Second):
				c.Result = "running"
			}
		}
		log.SetFlags(flags)
		log.SetOutput(io.Discard)
		log.SetOutput(nil)
		cases = append(cases, c)
	}
	ctx.WriteVectors(t, "people_serve", map[string]any{"cases": cases})
}
