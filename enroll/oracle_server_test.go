// oracle_server_test.go: Task 6b's vectors (gocompat/http_server), Go
// 1.27.4's HTTP/1 server on real loopback connections. One http.Server
// per enroll listener (ReadHeaderTimeout 10 s, as main.go:566 / :584):
// public = CrossOriginProtection over the public mux's patterns, oidc /
// api / local = their mux's patterns (generateMux holds the patterns
// equal to enroll's own muxes). Every pattern's handler is the probe
// handler below, which gocompat's tests/http_server.rs mirrors on the
// Rust server.
//
// A vector is a list of steps: bytes to send (optionally followed by a
// write-side shutdown) and the number of responses to read. The record
// is every response's exact bytes (Date's value replaced by "*" once it
// has http.TimeFormat's shape), how the reads ended, and then a probe
// request's answer on the same connection: "open" with its bytes, or
// "closed", or "timeout" (the server is still reading).
package main

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// probeOpts: the X-Probe request header, "k=v;k=v".
func probeOpts(v string) map[string]string {
	m := map[string]string{}
	for _, f := range strings.Split(v, ";") {
		if k, val, ok := strings.Cut(f, "="); ok {
			m[k] = val
		}
	}
	return m
}

// probeEcho: what the probe handler tells about the request it got.
func probeEcho(r *http.Request, pattern string, names []string, body []byte, berr error, form string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "m %s\nu %s\np %s %d %d\nh %s\n", xf(r.Method), xf(r.RequestURI), xf(r.Proto), r.ProtoMajor, r.ProtoMinor, xf(r.Host))
	f := []string{"pat", xf(pattern), strconv.Itoa(len(names))}
	for _, n := range names {
		f = append(f, xf(n), xf(r.PathValue(n)))
	}
	b.WriteString(strings.Join(f, " ") + "\n")
	b.WriteString("hdr " + headerFields(r.Header) + "\n")
	fmt.Fprintf(&b, "cl %d te %s close %s\n", r.ContentLength, hexListNil(r.TransferEncoding), b01(r.Close))
	bf := xf(string(body))
	if len(body) > 256 {
		h := fnv.New32a()
		h.Write(body)
		bf = fmt.Sprintf("fnv%08x", h.Sum32())
	}
	e := "nil"
	if berr != nil {
		e = xf(berr.Error())
	}
	fmt.Fprintf(&b, "body %d %s err %s\n", len(body), bf, e)
	if r.Trailer == nil {
		b.WriteString("tr nil\n")
	} else {
		b.WriteString("tr " + headerFields(r.Trailer) + "\n")
	}
	if form != "" {
		b.WriteString("form " + form + "\n")
	}
	// A line over 1024 bytes (a long target or header) is its tag, its
	// FNV-1a and its length.
	lines := strings.SplitAfter(b.String(), "\n")
	for i, l := range lines {
		if len(l) > 1024 {
			tag, _, _ := strings.Cut(l, " ")
			h := fnv.New32a()
			h.Write([]byte(l))
			lines[i] = fmt.Sprintf("%s fnv%08x %d\n", tag, h.Sum32(), len(l))
		}
	}
	return strings.Join(lines, "")
}

// probeHandler: X-Probe "b" = none (default) | all (io.ReadAll) |
// max<N> (ReadAll of MaxBytesReader) | lim<N> (ReadAll of LimitReader) |
// form (ParseForm) | maxform<N> (MaxBytesReader, then ParseForm); then
// the answer: "ct" / "cl" / "cn" / "te" set Content-Type /
// Content-Length / Connection / Transfer-Encoding, "nl=1" a value with
// CR LF, "bad=1" an invalid header name, "e=1" an empty body, "s" the
// WriteHeader status, "w" the Write sizes (the rest in one more Write).
// GET /healthz without X-Probe answers "ok\n" (main.go:495).
func probeHandler(pattern string) http.HandlerFunc {
	names := wildcardNames(pattern)
	return func(w http.ResponseWriter, r *http.Request) {
		xp := r.Header.Get("X-Probe")
		if pattern == "GET /healthz" && xp == "" {
			w.Write([]byte("ok\n"))
			return
		}
		o := probeOpts(xp)
		var body []byte
		var berr error
		form := ""
		num := func(prefix string) int64 {
			n, _ := strconv.ParseInt(strings.TrimPrefix(o["b"], prefix), 10, 64)
			return n
		}
		switch b := o["b"]; {
		case b == "all":
			body, berr = io.ReadAll(r.Body)
		case strings.HasPrefix(b, "maxform"):
			r.Body = http.MaxBytesReader(w, r.Body, num("maxform"))
			berr = r.ParseForm()
			form = valuesFields(r.PostForm) + " | " + valuesFields(r.Form)
		case strings.HasPrefix(b, "max"):
			body, berr = io.ReadAll(http.MaxBytesReader(w, r.Body, num("max")))
		case strings.HasPrefix(b, "lim"):
			body, berr = io.ReadAll(io.LimitReader(r.Body, num("lim")))
		case b == "form":
			berr = r.ParseForm()
			form = valuesFields(r.PostForm) + " | " + valuesFields(r.Form)
		}
		out := []byte(probeEcho(r, pattern, names, body, berr, form))
		for k, h := range map[string]string{"ct": "Content-Type", "cl": "Content-Length", "cn": "Connection", "te": "Transfer-Encoding"} {
			if v, ok := o[k]; ok {
				w.Header().Set(h, v)
			}
		}
		if o["nl"] == "1" {
			w.Header().Set("X-Nl", " a\r\nb\n c ")
		}
		if o["bad"] == "1" {
			w.Header().Set("Bad Name", "1")
		}
		if o["e"] == "1" {
			out = nil
		}
		if s, ok := o["s"]; ok {
			code, _ := strconv.Atoi(s)
			w.WriteHeader(code)
		}
		if ws, ok := o["w"]; ok {
			for _, f := range strings.Split(ws, ",") {
				n, _ := strconv.Atoi(f)
				n = min(n, len(out))
				w.Write(out[:n])
				out = out[n:]
			}
		}
		if len(out) > 0 {
			w.Write(out)
		}
	}
}

// probeMux: the listener's patterns, each with the probe handler.
func probeMux(patterns []string) *http.ServeMux {
	m := http.NewServeMux()
	for _, p := range patterns {
		m.HandleFunc(p, probeHandler(p))
	}
	return m
}

// serverStep: pre + pad_len copies of pad + post, then maybe a write-side
// shutdown; then n responses read (head: they answer HEAD requests).
type serverStep struct {
	Pre    string `json:"pre"`
	Pad    string `json:"pad"`
	PadLen int    `json:"pad_len"`
	Post   string `json:"post"`
	Shut   bool   `json:"shut"`
	N      int    `json:"n"`
	Head   bool   `json:"head"`
}

func (s serverStep) bytes() []byte {
	var b bytes.Buffer
	b.WriteString(s.Pre)
	if s.PadLen > 0 {
		b.WriteString(strings.Repeat(s.Pad, s.PadLen))
	}
	b.WriteString(s.Post)
	return b.Bytes()
}

// The probe that tells an open connection from a closed one.
const serverProbe = "GET /healthz HTTP/1.1\r\nHost: probe\r\nConnection: close\r\n\r\n"

var dateLine = regexp.MustCompile(`^Date: (Mon|Tue|Wed|Thu|Fri|Sat|Sun), [0-3][0-9] (Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) [0-9]{4} [0-2][0-9]:[0-5][0-9]:[0-6][0-9] GMT\r\n$`)

// readServerResponse reads one response: its head (Date normalised), and
// its body by the head's framing.
func readServerResponse(br *bufio.Reader, head bool) ([]byte, error) {
	var buf bytes.Buffer
	status, chunked, cl := 0, false, -1
	first := true
	for {
		line, err := br.ReadString('\n')
		if strings.HasPrefix(line, "Date: ") {
			if dateLine.MatchString(line) {
				line = "Date: *\r\n"
			} else {
				line = "Date: BAD " + line
			}
		}
		buf.WriteString(line)
		if err != nil {
			return buf.Bytes(), err
		}
		if first {
			first = false
			if f := strings.Fields(line); len(f) >= 2 {
				status, _ = strconv.Atoi(f[1])
			}
			continue
		}
		if line == "\r\n" {
			break
		}
		k, v, _ := strings.Cut(strings.TrimRight(line, "\r\n"), ":")
		v = strings.TrimSpace(v)
		switch strings.ToLower(k) {
		case "transfer-encoding":
			chunked = strings.EqualFold(v, "chunked")
		case "content-length":
			if n, err := strconv.Atoi(v); err == nil {
				cl = n
			}
		}
	}
	if (status >= 100 && status < 200 && status != 101) || head || status == 204 || status == 304 {
		return buf.Bytes(), nil
	}
	switch {
	case chunked:
		for {
			line, err := br.ReadString('\n')
			buf.WriteString(line)
			if err != nil {
				return buf.Bytes(), err
			}
			sz, _, _ := strings.Cut(strings.TrimRight(line, "\r\n"), ";")
			n, err := strconv.ParseInt(strings.TrimSpace(sz), 16, 64)
			if err != nil {
				return buf.Bytes(), errors.New("bad chunk size")
			}
			if n == 0 {
				for {
					l, err := br.ReadString('\n')
					buf.WriteString(l)
					if err != nil {
						return buf.Bytes(), err
					}
					if l == "\r\n" {
						return buf.Bytes(), nil
					}
				}
			}
			chunk := make([]byte, n+2)
			k, err := io.ReadFull(br, chunk)
			buf.Write(chunk[:k])
			if err != nil {
				return buf.Bytes(), err
			}
		}
	case cl >= 0:
		body := make([]byte, cl)
		k, err := io.ReadFull(br, body)
		buf.Write(body[:k])
		return buf.Bytes(), err
	default:
		rest, err := io.ReadAll(br)
		buf.Write(rest)
		if err == nil {
			err = io.EOF
		}
		return buf.Bytes(), err
	}
}

func endOf(err error) string {
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "timeout"
	}
	return "eof"
}

// runServerVector runs the steps on a new connection to addr.
func runServerVector(addr string, steps []serverStep) map[string]any {
	c, err := net.Dial("tcp", addr)
	if err != nil {
		return map[string]any{"error": err.Error()}
	}
	defer c.Close()
	br := bufio.NewReader(c)
	var got []string
	end := "done"
	for _, s := range steps {
		data := s.bytes()
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			c.SetWriteDeadline(time.Now().Add(10 * time.Second))
			c.Write(data)
			if s.Shut {
				c.(*net.TCPConn).CloseWrite()
			}
		}()
		for range s.N {
			c.SetReadDeadline(time.Now().Add(3 * time.Second))
			raw, err := readServerResponse(br, s.Head)
			got = append(got, hx(string(raw)))
			if err != nil {
				end = endOf(err)
				break
			}
		}
		wg.Wait()
		if end != "done" {
			break
		}
	}
	rec := map[string]any{"got": got, "end": end}
	if end != "done" {
		return rec
	}
	c.SetWriteDeadline(time.Now().Add(3 * time.Second))
	c.Write([]byte(serverProbe))
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	raw, err := readServerResponse(br, false)
	switch {
	case len(raw) > 0:
		rec["probe"] = "open"
		rec["probe_answer"] = hx(string(raw))
	case endOf(err) == "timeout":
		rec["probe"] = "timeout"
	default:
		rec["probe"] = "closed"
	}
	return rec
}

// serverVector: one corpus entry.
type serverVector struct {
	name     string
	listener string
	steps    []serverStep
}

// one: a vector of one step that reads n responses.
func one(name, listener, raw string, n int) serverVector {
	return serverVector{name, listener, []serverStep{{Pre: raw, N: n}}}
}

// serverCorpus: the raw-request corpus (task 6b brief: U1-U8,
// pipelining, keep-alive, chunked bodies, bad CL/TE, Expect, HEAD,
// OPTIONS *, oversize heads, folding, versions, bare CR / LF).
func serverCorpus() []serverVector {
	const h = "Host: x\r\n"
	get := func(target, extra string) string { return "GET " + target + " HTTP/1.1\r\n" + h + extra + "\r\n" }
	post := func(target, probe, extra, body string) string {
		return "POST " + target + " HTTP/1.1\r\n" + h + "X-Probe: " + probe + "\r\n" + extra + "\r\n" + body
	}
	cl := func(body string) string { return "Content-Length: " + strconv.Itoa(len(body)) + "\r\n" }
	te := "Transfer-Encoding: chunked\r\n"
	var v []serverVector
	add := func(x ...serverVector) { v = append(v, x...) }

	// Keep-alive, pipelining, versions.
	add(one("healthz", "public", get("/healthz", ""), 1),
		one("healthz_close", "public", get("/healthz", "Connection: close\r\n"), 1),
		one("healthz_close_token_case", "public", get("/healthz", "Connection: Keep-Alive, CLOSE\r\n"), 1),
		serverVector{"keepalive_two_steps", "public", []serverStep{{Pre: get("/healthz", ""), N: 1}, {Pre: get("/invite/a", "X-Probe: x\r\n"), N: 1}}},
		one("pipelined_two", "public", get("/healthz", "")+get("/invite/b", "X-Probe: x\r\n"), 2),
		one("pipelined_three_last_close", "public", get("/healthz", "")+get("/healthz", "")+get("/healthz", "Connection: close\r\n"), 3),
		one("http10", "public", "GET /healthz HTTP/1.0\r\n\r\n", 1),
		one("http10_keepalive", "public", "GET /healthz HTTP/1.0\r\nConnection: keep-alive\r\n\r\n", 1),
		one("http10_keepalive_echo", "public", "GET /invite/t HTTP/1.0\r\nConnection: keep-alive\r\nX-Probe: x\r\n\r\n", 1),
		one("http10_keepalive_chunky", "public", "GET /invite/t HTTP/1.0\r\nConnection: keep-alive\r\nX-Probe: w=3000\r\nX-Pad: "+strings.Repeat("p", 3000)+"\r\n\r\n", 1),
		one("http10_cn_keepalive", "public", "GET /invite/t HTTP/1.0\r\nConnection: keep-alive\r\nX-Probe: cn=keep-alive\r\n\r\n", 1),
		one("http10_host_missing_ok", "public", "GET /invite/t HTTP/1.0\r\nX-Probe: x\r\n\r\n", 1),
		one("U4_http12", "public", "GET /healthz HTTP/1.2\r\n"+h+"\r\n", 1),
		one("U4_http19", "public", "GET /invite/v HTTP/1.9\r\n"+h+"X-Probe: x\r\n\r\n", 1),
		one("http20", "public", "GET /healthz HTTP/2.0\r\n"+h+"\r\n", 1),
		one("http09", "public", "GET /healthz HTTP/0.9\r\n"+h+"\r\n", 1),
		one("http00", "public", "GET /invite/z HTTP/0.0\r\n"+h+"X-Probe: x\r\n\r\n", 1),
		one("http110", "public", "GET /healthz HTTP/1.10\r\n"+h+"\r\n", 1),
		one("http_lower", "public", "GET /healthz http/1.1\r\n"+h+"\r\n", 1),
		one("pri_h2", "public", "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", 1),
		one("U1_leading_crlf", "public", "\r\n"+get("/healthz", ""), 1),
		one("U1_leading_lf_after_get", "public", get("/healthz", "")+"\n"+get("/healthz", ""), 2),
		one("U2_post_crlf2", "public", post("/invite/p", "b=all", cl("a"), "a")+"\r\n"+get("/healthz", ""), 2),
		one("U2_post_crlf4", "public", post("/invite/p", "b=all", cl("a"), "a")+"\r\n\r\n"+get("/healthz", ""), 2),
		one("U2_post_crlf6", "public", post("/invite/p", "b=all", cl("a"), "a")+"\r\n\r\n\r\n"+get("/healthz", ""), 2),
		one("bare_lf_lines", "public", "GET /invite/l HTTP/1.1\nHost: x\nX-Probe: x\n\n", 1),
		one("bare_cr_in_value", "public", get("/invite/c", "X-Probe: x\r\nX: a\rb\r\n"), 1),
		one("bare_cr_request_line", "public", "GET /healthz HTTP/1.1\rX: y\r\n"+h+"\r\n", 1),
		one("empty_line_only", "public", "\r\n\r\n", 1),
		one("request_line_no_space", "public", "GET\r\n"+h+"\r\n", 1),
		one("request_line_one_space", "public", "GET /healthz\r\n"+h+"\r\n", 1),
		one("request_line_double_space", "public", "GET  /healthz HTTP/1.1\r\n"+h+"\r\n", 1),
		one("method_lower", "public", "get /healthz HTTP/1.1\r\n"+h+"\r\n", 1),
		one("method_bad", "public", "G(T /healthz HTTP/1.1\r\n"+h+"\r\n", 1),
		one("method_8bit", "public", "G\xffT /healthz HTTP/1.1\r\n"+h+"\r\n", 1),
		one("target_relative", "public", get("healthz", ""), 1),
		one("target_absolute", "public", "GET http://other/invite/abs HTTP/1.1\r\nHost: x\r\nX-Probe: x\r\n\r\n", 1),
		one("target_star_get", "public", get("*", ""), 1),
		one("target_fragment", "public", get("/invite/f#frag", "X-Probe: x\r\n"), 1),
		one("target_ctl", "public", "GET /invite/a\x01b HTTP/1.1\r\n"+h+"\r\n", 1),
		one("connect_authority", "public", "CONNECT x:443 HTTP/1.1\r\n"+h+"\r\n", 1),
		one("U5_8bit", "public", get("/invite/a\x80b", "X-Probe: x\r\n"), 1),
		one("U5_quote_lt", "public", get("/invite/a\"<>`b", "X-Probe: x\r\n"), 1),
		one("U6_obs_fold", "public", get("/invite/o", "X-Probe: x\r\nX: a\r\n  b\r\n\tc\r\n"), 1),
		one("U7_http10_te", "public", "POST /invite/s HTTP/1.0\r\nTransfer-Encoding: chunked\r\nX-Probe: b=all\r\n\r\n5\r\nhello\r\n0\r\n\r\n", 1),
		one("U8_long_target", "public", get("/invite/"+strings.Repeat("t", 70000), "X-Probe: x\r\n"), 1),
		one("long_header_line", "public", get("/invite/h", "X-Probe: x\r\nX-Long: "+strings.Repeat("v", 70000)+"\r\n"), 1),
		one("pragma_no_cache", "public", get("/invite/n", "X-Probe: x\r\nPragma: no-cache\r\n"), 1),
		one("dup_headers_order", "public", get("/invite/d", "X-Probe: x\r\nx-a: 1\r\nX-A: 2\r\nx-b: 3\r\n"), 1),
	)

	// Header errors and Host.
	add(one("host_missing", "public", "GET /healthz HTTP/1.1\r\n\r\n", 1),
		one("host_empty", "public", "GET /invite/e HTTP/1.1\r\nHost:\r\nX-Probe: x\r\n\r\n", 1),
		one("host_malformed", "public", "GET /healthz HTTP/1.1\r\nHost: x y\r\n\r\n", 1),
		one("host_two", "public", "GET /healthz HTTP/1.1\r\nHost: x\r\nHost: y\r\n\r\n", 1),
		one("host_port", "public", "GET /invite/hp HTTP/1.1\r\nHost: x:8080\r\nX-Probe: x\r\n\r\n", 1),
		one("hdr_space_before_colon", "public", get("/healthz", "X : a\r\n"), 1),
		one("hdr_8bit_name", "public", get("/healthz", "X\xff: 1\r\n"), 1),
		one("hdr_nul_value", "public", get("/healthz", "X: a\x00b\r\n"), 1),
		one("hdr_del_value", "public", get("/healthz", "X: a\x7fb\r\n"), 1),
		one("hdr_8bit_value", "public", get("/invite/v8", "X-Probe: x\r\nX: \xff\r\n"), 1),
		one("hdr_no_colon", "public", get("/healthz", "NoColon\r\n"), 1),
		one("hdr_empty_name", "public", get("/healthz", ": empty\r\n"), 1),
		one("hdr_no_space", "public", get("/invite/ns", "X-Probe: x\r\nX:no-space\r\nY: trailing  \t\r\n"), 1),
		one("hdr_initial_space", "public", "GET /healthz HTTP/1.1\r\n Foo: bar\r\n"+h+"\r\n", 1),
		one("hdr_initial_space_long", "public", "GET /healthz HTTP/1.1\r\n Foo: "+strings.Repeat("b", 100)+"\r\n"+h+"\r\n", 1),
		one("hdr_eof_mid_head", "public", "GET /healthz HTTP/1.1\r\nHost: x\r\n", 0),
		serverVector{"hdr_eof_mid_head_shut", "public", []serverStep{{Pre: "GET /healthz HTTP/1.1\r\nHost: x\r\n", Shut: true, N: 1}}},
		serverVector{"eof_after_request_line", "public", []serverStep{{Pre: "GET /healthz HTTP/1.1\r\n", Shut: true, N: 1}}},
		serverVector{"eof_partial_request_line", "public", []serverStep{{Pre: "GET /hea", Shut: true, N: 1}}},
	)

	// Transfer-Encoding and Content-Length.
	add(one("te_chunked_chunked", "public", get("/healthz", "Transfer-Encoding: chunked, chunked\r\n")+"0\r\n\r\n", 1),
		one("te_two_headers", "public", get("/healthz", te+te)+"0\r\n\r\n", 1),
		one("te_identity", "public", get("/healthz", "Transfer-Encoding: identity\r\n"), 1),
		one("te_gzip_chunked", "public", get("/healthz", "Transfer-Encoding: gzip, chunked\r\n")+"0\r\n\r\n", 1),
		one("te_upper", "public", post("/invite/u", "b=all", "Transfer-Encoding: CHUNKED\r\n", "3\r\nabc\r\n0\r\n\r\n"), 1),
		one("cl_two_differ", "public", post("/invite/c", "b=all", "Content-Length: 1\r\nContent-Length: 2\r\n", "ab"), 1),
		one("cl_two_same", "public", post("/invite/c", "b=all", "Content-Length: 2\r\nContent-Length:  2 \r\n", "ab"), 1),
		one("cl_list", "public", post("/invite/c", "b=all", "Content-Length: 2, 2\r\n", "ab"), 1),
		one("cl_plus", "public", post("/invite/c", "b=all", "Content-Length: +1\r\n", "a"), 1),
		one("cl_empty", "public", post("/invite/c", "b=all", "Content-Length: \r\n", ""), 1),
		one("cl_spaces", "public", post("/invite/c", "b=all", "Content-Length:  3 \r\n", "abc"), 1),
		one("cl_huge", "public", post("/invite/c", "b=all", "Content-Length: 9223372036854775808\r\n", ""), 1),
		one("cl_and_te", "public", post("/invite/c", "b=all", "Content-Length: 100\r\n"+te, "3\r\nabc\r\n0\r\n\r\n"), 1),
		serverVector{"cl_short_then_fin", "public", []serverStep{{Pre: post("/invite/c", "b=all", "Content-Length: 10\r\n", "abcde"), Shut: true, N: 1}}},
		one("cl_body_on_get", "public", get("/invite/g", "X-Probe: b=all\r\nContent-Length: 3\r\n")+"abc", 1),
		one("cl_unread_small_keepalive", "public", post("/invite/k", "x", "Content-Length: 1000\r\n", strings.Repeat("k", 1000)), 1),
		serverVector{"cl_unread_big_close", "public", []serverStep{{Pre: post("/invite/k", "x", "Content-Length: 300000\r\n", ""), Pad: "k", PadLen: 300000, N: 1}}},
		serverVector{"cl_unread_256k", "public", []serverStep{{Pre: post("/invite/k", "x", "Content-Length: 262144\r\n", ""), Pad: "k", PadLen: 262144, N: 1}}},
		serverVector{"cl_unread_256k_minus1", "public", []serverStep{{Pre: post("/invite/k", "x", "Content-Length: 262143\r\n", ""), Pad: "k", PadLen: 262143, N: 1}}},
		one("cl_pipelined_after_body", "public", post("/invite/k", "b=all", cl("abc"), "abc")+get("/healthz", ""), 2),
	)

	// Chunked bodies.
	chunk := func(name, body string, probe string) serverVector {
		return one(name, "public", post("/invite/ch", probe, te, body), 1)
	}
	add(chunk("chunked_ok", "5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n", "b=all"),
		chunk("chunked_ext", "5;a=b\r\nhello\r\n0;x\r\n\r\n", "b=all"),
		chunk("chunked_upper_hex", "A\r\n0123456789\r\n0\r\n\r\n", "b=all"),
		chunk("chunked_size_ws", "5 \t\r\nhello\r\n0\r\n\r\n", "b=all"),
		chunk("U3_16_digits", "0000000000000005\r\nhello\r\n0\r\n\r\n", "b=all"),
		chunk("U3_17_digits", "00000000000000005\r\nhello\r\n0\r\n\r\n", "b=all"),
		chunk("chunked_bad_hex", "zz\r\nhello\r\n0\r\n\r\n", "b=all"),
		chunk("chunked_empty_size", "\r\nhello\r\n0\r\n\r\n", "b=all"),
		chunk("chunked_bare_lf", "5\nhello\r\n0\r\n\r\n", "b=all"),
		chunk("chunked_cr_inside", "5\r5\r\nhello\r\n0\r\n\r\n", "b=all"),
		chunk("chunked_no_crlf_after_data", "5\r\nhelloXX0\r\n\r\n", "b=all"),
		chunk("chunked_long_line", "5;"+strings.Repeat("e", 5000)+"\r\nhello\r\n0\r\n\r\n", "b=all"),
		chunk("chunked_line_4095", "5;"+strings.Repeat("e", 4093)+"\r\nhello\r\n0\r\n\r\n", "b=all"),
		chunk("chunked_line_4096", "5;"+strings.Repeat("e", 4094)+"\r\nhello\r\n0\r\n\r\n", "b=all"),
		chunk("chunked_too_much_nondata", strings.Repeat("1;"+strings.Repeat("e", 100)+"\r\nz\r\n", 200)+"0\r\n\r\n", "b=all"),
		chunk("chunked_trailer", "3\r\nabc\r\n0\r\nX-T: 1\r\nX-U: 2\r\n\r\n", "b=all"),
		one("chunked_declared_trailer", "public", post("/invite/ch", "b=all", te+"Trailer: x-t, X-U\r\n", "3\r\nabc\r\n0\r\nX-T: 1\r\n\r\n"), 1),
		one("chunked_declared_trailer_unread", "public", post("/invite/ch", "x", te+"Trailer: X-T\r\n", "3\r\nabc\r\n0\r\nX-T: 1\r\n\r\n"), 1),
		one("chunked_bad_trailer_key", "public", post("/invite/ch", "b=all", te+"Trailer: Content-Length\r\n", "0\r\n\r\n"), 1),
		chunk("chunked_trailer_eof", "3\r\nabc\r\n0\r\nX-T: 1\r\n", "b=all"),
		chunk("chunked_trailer_bad", "3\r\nabc\r\n0\r\nX-T 1\r\n\r\n", "b=all"),
		chunk("chunked_unread_small", "5\r\nhello\r\n0\r\n\r\n", "x"),
		serverVector{"chunked_unread_big", "public", []serverStep{{Pre: post("/invite/ch", "x", te, "40000\r\n"), Pad: "q", PadLen: 0x40000, Post: "\r\n0\r\n\r\n", N: 1}}},
		one("chunked_pipelined", "public", post("/invite/ch", "b=all", te, "3\r\nabc\r\n0\r\n\r\n")+get("/healthz", ""), 2),
		serverVector{"chunked_eof_mid", "public", []serverStep{{Pre: post("/invite/ch", "b=all", te, "5\r\nhel"), Shut: true, N: 1}}},
	)

	// Expect.
	add(serverVector{"expect_continue_read", "public", []serverStep{
		{Pre: post("/invite/e", "b=all", "Expect: 100-continue\r\n"+cl("hello"), ""), N: 1},
		{Pre: "hello", N: 1}}},
		one("expect_continue_unread", "public", post("/invite/e", "x", "Expect: 100-continue\r\n"+cl("hello"), ""), 1),
		one("expect_continue_sent_anyway", "public", post("/invite/e", "x", "Expect: 100-continue\r\n"+cl("hello"), "hello"), 1),
		one("expect_continue_cl0", "public", post("/invite/e", "b=all", "Expect: 100-continue\r\nContent-Length: 0\r\n", ""), 1),
		one("expect_continue_http10", "public", "POST /invite/e HTTP/1.0\r\nX-Probe: b=all\r\nExpect: 100-continue\r\n"+cl("hi")+"\r\nhi", 1),
		one("expect_continue_case", "public", post("/invite/e", "b=all", "Expect: 100-Continue\r\n"+cl("hi"), "hi"), 2),
		one("expect_foo", "public", get("/healthz", "Expect: foo\r\n"), 1),
		one("expect_empty", "public", get("/healthz", "Expect: \r\n"), 1),
		one("expect_continue_status_first", "public", post("/invite/e", "s=403", "Expect: 100-continue\r\n"+cl("hello"), ""), 1),
	)

	// HEAD, OPTIONS *.
	add(serverVector{"head_healthz", "public", []serverStep{{Pre: "HEAD /healthz HTTP/1.1\r\n" + h + "\r\n", N: 1, Head: true}}},
		serverVector{"head_echo_big", "public", []serverStep{{Pre: "HEAD /invite/h HTTP/1.1\r\n" + h + "X-Probe: w=3000\r\nX-Pad: " + strings.Repeat("p", 3000) + "\r\n\r\n", N: 1, Head: true}}},
		serverVector{"head_empty", "public", []serverStep{{Pre: "HEAD /invite/h HTTP/1.1\r\n" + h + "X-Probe: e=1\r\n\r\n", N: 1, Head: true}}},
		serverVector{"head_then_get", "public", []serverStep{{Pre: "HEAD /healthz HTTP/1.1\r\n" + h + "\r\n", N: 1, Head: true}, {Pre: get("/healthz", ""), N: 1}}},
		one("options_star", "public", "OPTIONS * HTTP/1.1\r\n"+h+"\r\n", 1),
		one("options_star_http10", "public", "OPTIONS * HTTP/1.0\r\n\r\n", 1),
		one("options_star_body", "public", "OPTIONS * HTTP/1.1\r\n"+h+cl("0123456789")+"\r\n0123456789", 1),
		serverVector{"options_star_body_4096", "public", []serverStep{{Pre: "OPTIONS * HTTP/1.1\r\n" + h + "Content-Length: 4096\r\n\r\n", Pad: "o", PadLen: 4096, N: 1}}},
		serverVector{"options_star_body_5000", "public", []serverStep{{Pre: "OPTIONS * HTTP/1.1\r\n" + h + "Content-Length: 5000\r\n\r\n", Pad: "o", PadLen: 5000, N: 1}}},
		one("options_star_chunked", "public", "OPTIONS * HTTP/1.1\r\n"+h+te+"\r\n3\r\nabc\r\n0\r\n\r\n", 1),
		one("options_star_cross_origin", "public", "OPTIONS * HTTP/1.1\r\n"+h+"Sec-Fetch-Site: cross-site\r\n\r\n", 1),
		one("options_star_api", "api", "OPTIONS * HTTP/1.1\r\n"+h+"\r\n", 1),
		one("options_path", "public", "OPTIONS /healthz HTTP/1.1\r\n"+h+"\r\n", 1),
	)

	// Cross-origin protection runs before the mux.
	add(one("cop_post_healthz_cross_site", "public", "POST /healthz HTTP/1.1\r\n"+h+"Sec-Fetch-Site: cross-site\r\nContent-Length: 0\r\n\r\n", 1),
		one("cop_post_healthz_plain", "public", "POST /healthz HTTP/1.1\r\n"+h+"Content-Length: 0\r\n\r\n", 1),
		one("cop_post_invite_origin_other", "public", post("/invite/t", "b=all", "Origin: https://evil.example\r\n"+cl("a"), "a"), 1),
		one("cop_post_invite_origin_same", "public", post("/invite/t", "b=all", "Origin: http://x\r\n"+cl("a"), "a"), 1),
		one("cop_post_invite_same_origin", "public", post("/invite/t", "b=all", "Sec-Fetch-Site: same-origin\r\n"+cl("a"), "a"), 1),
		one("cop_get_cross_site", "public", get("/invite/t", "X-Probe: x\r\nSec-Fetch-Site: cross-site\r\n"), 1),
		one("cop_unknown_path_cross_site", "public", "POST /nope HTTP/1.1\r\n"+h+"Sec-Fetch-Site: cross-site\r\nContent-Length: 0\r\n\r\n", 1),
		one("cop_absent_on_api", "api", "POST /internal/invites HTTP/1.1\r\n"+h+"X-Probe: b=all\r\nSec-Fetch-Site: cross-site\r\n"+cl("{}")+"\r\n{}", 1),
	)

	// Body limits.
	add(one("max_under", "public", post("/invite/m", "b=max10", cl("hello"), "hello"), 1),
		one("max_exact", "public", post("/invite/m", "b=max5", cl("hello"), "hello"), 1),
		one("max_over", "public", post("/invite/m", "b=max4", cl("hello"), "hello"), 1),
		one("max_over_chunked", "public", post("/invite/m", "b=max4", te, "5\r\nhello\r\n0\r\n\r\n"), 1),
		one("max_over_status", "public", post("/invite/m", "b=max4;s=400", cl("hello"), "hello"), 1),
		one("maxform_over", "public", post("/invite/m", "b=maxform4", "Content-Type: application/x-www-form-urlencoded\r\n"+cl("a=1&b=2"), "a=1&b=2"), 1),
		one("maxform_under", "public", post("/invite/m", "b=maxform100", "Content-Type: application/x-www-form-urlencoded\r\n"+cl("a=1&b=2"), "a=1&b=2"), 1),
		one("form_urlencoded", "public", post("/invite/f?q=1&a=0", "b=form", "Content-Type: application/x-www-form-urlencoded\r\n"+cl("a=1&b=%zz"), "a=1&b=%zz"), 1),
		one("form_unicode_ct", "public", post("/invite/f", "b=form", "Content-Type: appl\xc4\xb0cation/x-www-form-urlencoded\r\n"+cl("a=1"), "a=1"), 1),
		one("form_get", "public", get("/invite/f?x=1&x=2", "X-Probe: b=form\r\n"), 1),
		serverVector{"invite_limit_4096_cut", "public", []serverStep{{Pre: post("/invite/l", "b=lim4096", "Content-Length: 5000\r\n", ""), Pad: "l", PadLen: 5000, N: 1}}},
		serverVector{"invite_limit_4096_chunked", "public", []serverStep{{Pre: post("/invite/l", "b=lim4096", te, "1388\r\n"), Pad: "l", PadLen: 5000, Post: "\r\n0\r\n\r\n", N: 1}}},
		one("invite_limit_4096_short", "public", post("/invite/l", "b=lim4096", cl("short"), "short"), 1),
	)

	// Answers.
	ans := func(name, probe string) serverVector {
		return one(name, "public", get("/invite/r", "X-Probe: "+probe+"\r\n"), 1)
	}
	add(ans("ans_status_0", "x"),
		ans("ans_status_201", "s=201"),
		ans("ans_status_204", "s=204"),
		ans("ans_status_304", "s=304;ct=text/x"),
		ans("ans_status_103", "s=103;ct=text/x"),
		ans("ans_status_101", "s=101"),
		ans("ans_status_600", "s=600"),
		ans("ans_status_299", "s=299"),
		ans("ans_empty", "e=1"),
		ans("ans_empty_404", "e=1;s=404"),
		ans("ans_writes_small", "w=1,2,0,3"),
		ans("ans_writes_2048", "w=2048"),
		ans("ans_writes_2049", "w=2049"),
		ans("ans_writes_big", "w=100,3000,10"),
		ans("ans_ct_set", "ct=application/json"),
		ans("ans_cl_exact_short", "cl=5"),
		ans("ans_cl_long", "cl=100000"),
		ans("ans_cl_bad", "cl=abc"),
		ans("ans_cl_plus", "cl=+3"),
		ans("ans_te_identity", "te=identity"),
		ans("ans_te_chunked", "te=chunked"),
		ans("ans_te_and_cl", "te=chunked;cl=3"),
		ans("ans_cn_close", "cn=close"),
		ans("ans_cn_keepalive", "cn=keep-alive"),
		ans("ans_nl", "nl=1"),
		ans("ans_bad_name", "bad=1"),
		one("ans_http10_chunky", "public", "GET /invite/r HTTP/1.0\r\nX-Probe: w=3000\r\nX-Pad: "+strings.Repeat("p", 3000)+"\r\n\r\n", 1),
		one("ans_http10_te_identity", "public", "GET /invite/r HTTP/1.0\r\nX-Probe: te=identity\r\n\r\n", 1),
	)

	// The other listeners.
	add(one("api_invites", "api", "POST /internal/invites HTTP/1.1\r\n"+h+"X-Probe: b=all\r\n"+cl(`{"username":"a"}`)+"\r\n"+`{"username":"a"}`, 1),
		one("api_ssh_role", "api", "PUT /internal/ssh-roles/web HTTP/1.1\r\n"+h+"X-Probe: x\r\nContent-Length: 0\r\n\r\n", 1),
		one("api_404", "api", get("/healthz", ""), 1),
		one("api_405", "api", get("/internal/invites", ""), 1),
		one("oidc_token", "oidc", "POST /oidc/token HTTP/1.1\r\n"+h+"X-Probe: b=form\r\nContent-Type: application/x-www-form-urlencoded\r\n"+cl("grant_type=x")+"\r\ngrant_type=x", 1),
		serverVector{"oidc_jwks_head", "oidc", []serverStep{{Pre: "HEAD /oidc/jwks HTTP/1.1\r\n" + h + "X-Probe: x\r\n\r\n", N: 1, Head: true}}},
		one("local_invites", "local", "POST /internal/invites HTTP/1.1\r\n"+h+"X-Probe: b=all\r\n"+cl("{}")+"\r\n{}", 1),
		one("local_ssh_404", "local", get("/internal/ssh-roles", ""), 1),
	)

	// Read limits (connReader, server.go:819-845, :1044): bytes already
	// buffered from the previous request don't count against the next
	// request's 1048576+4096 limit.
	const limit = 1<<20 + 4096
	big := func(n int) (string, int, string) {
		pre := "GET /healthz HTTP/1.1\r\nHost: x\r\nX-Pad: "
		const post = "\r\n\r\n"
		return pre, n - len(pre) - len(post), post
	}
	pre, pad, postS := big(limit)
	add(serverVector{"limit_exact", "public", []serverStep{{Pre: pre, Pad: "a", PadLen: pad, Post: postS, N: 1}}})
	pre, pad, postS = big(limit + 1)
	add(serverVector{"limit_plus1", "public", []serverStep{{Pre: pre, Pad: "a", PadLen: pad, Post: postS, N: 1}}})
	pre, pad, postS = big(limit + 2000)
	add(serverVector{"limit_pipelined_buffered_bytes_free", "public", []serverStep{{Pre: get("/healthz", "") + pre, Pad: "a", PadLen: pad, Post: postS, N: 2}}})
	pre, pad, postS = big(limit + 4096 + 100)
	add(serverVector{"limit_pipelined_over", "public", []serverStep{{Pre: get("/healthz", "") + pre, Pad: "a", PadLen: pad, Post: postS, N: 2}}})
	// A head over the limit that also fails to parse: 431 still.
	add(serverVector{"limit_over_bad_line", "public", []serverStep{{Pre: "GET /healthz HTTP/1.1\r\nHost: x\r\nX-Pad ", Pad: "a", PadLen: limit, Post: "\r\n\r\n", N: 1}}})
	add(serverVector{"limit_request_line", "public", []serverStep{{Pre: "GET /", Pad: "a", PadLen: limit + 10, Post: " HTTP/1.1\r\n\r\n", N: 1}}})

	// Chunk sizes at and past 2^62: chunked.go's excess arithmetic wraps
	// in int64 (fix round 1, C1). Each is sent with a write-side shutdown
	// so a size Go accepts ends in an unexpected EOF, not a timeout.
	for _, sz := range []string{"4000000000000008", "4000000000010000", "ffffffffffff0000",
		"3fffffffffffffff", "7fffffffffffffff", "8000000000000000", "c000000000000000", "fffffffffffffff0"} {
		body := sz + "\r\nhello"
		add(serverVector{"chunk_bigsize_" + sz + "_all", "public", []serverStep{{Pre: post("/invite/ch", "b=all", te, body), Shut: true, N: 1}}},
			serverVector{"chunk_bigsize_" + sz + "_lim4096", "public", []serverStep{{Pre: post("/invite/ch", "b=lim4096", te, body), Shut: true, N: 1}}},
			serverVector{"chunk_bigsize_" + sz + "_get_unread", "public", []serverStep{{Pre: get("/invite/ch", "X-Probe: x\r\n"+te) + body, Shut: true, N: 1}}},
			// No shutdown: what the connection does after the unread
			// body's discard (an error closes it, an accepted size
			// keeps reading the probe as chunk data).
			one("chunk_bigsize_"+sz+"_get_unread_noshut", "public", get("/invite/ch", "X-Probe: x\r\n"+te)+body, 1),
		)
	}

	// Header value counts (DefaultMaxHeaderValueCount 500, server.go:940;
	// fixTrailer, transfer.go:775).
	lines := func(n int, f string) string {
		var b strings.Builder
		for i := range n {
			fmt.Fprintf(&b, f, i)
		}
		return b.String()
	}
	elems := func(n int) string {
		var e []string
		for i := range n {
			e = append(e, fmt.Sprintf("X-T%d", i))
		}
		return strings.Join(e, ", ")
	}
	add(one("hdr_count_500", "public", get("/invite/hc", "X-Probe: x\r\n"+lines(498, "X-H%d: v\r\n")), 1),
		one("hdr_count_501", "public", get("/invite/hc", "X-Probe: x\r\n"+lines(499, "X-H%d: v\r\n")), 1),
		one("trailer_decl_500", "public", post("/invite/ch", "b=all", te+"Trailer: "+elems(500)+"\r\n", "3\r\nabc\r\n0\r\n\r\n"), 1),
		one("trailer_decl_501", "public", post("/invite/ch", "b=all", te+"Trailer: "+elems(501)+"\r\n", "3\r\nabc\r\n0\r\n\r\n"), 1),
		one("trailer_lines_500", "public", post("/invite/ch", "b=all", te, "3\r\nabc\r\n0\r\n"+lines(500, "X-T%d: v\r\n")+"\r\n"), 1),
		one("trailer_lines_501", "public", post("/invite/ch", "b=all", te, "3\r\nabc\r\n0\r\n"+lines(501, "X-T%d: v\r\n")+"\r\n"), 1),
		// Short lines stay under the 4 KiB "suspiciously long trailer"
		// cut, so these pin the trailer's value count itself.
		one("trailer_lines_500_short", "public", post("/invite/ch", "b=all", te, "3\r\nabc\r\n0\r\n"+strings.Repeat("a:\r\n", 500)+"\r\n"), 1),
		one("trailer_lines_501_short", "public", post("/invite/ch", "b=all", te, "3\r\nabc\r\n0\r\n"+strings.Repeat("a:\r\n", 501)+"\r\n"), 1),
	)

	// Byte sweeps (every byte 0x00-0xff): a header name, a header value,
	// a method, a target and a Host.
	for c := range 256 {
		bs := string([]byte{byte(c)})
		x := fmt.Sprintf("%02x", c)
		add(one("sweep_hdr_name_"+x, "public", get("/invite/s", "X-Probe: x\r\nX"+bs+"Y: 1\r\n"), 1),
			one("sweep_hdr_value_"+x, "public", get("/invite/s", "X-Probe: x\r\nX: a"+bs+"b\r\n"), 1),
			one("sweep_method_"+x, "public", "G"+bs+"T /invite/s HTTP/1.1\r\n"+h+"X-Probe: x\r\n\r\n", 1),
			one("sweep_target_"+x, "public", "GET /invite/a"+bs+"b HTTP/1.1\r\n"+h+"X-Probe: x\r\n\r\n", 1),
			one("sweep_host_"+x, "public", "GET /invite/s HTTP/1.1\r\nHost: a"+bs+"b\r\nX-Probe: x\r\n\r\n", 1),
		)
	}

	// Content-Length forms.
	clv := func(name, v, body string) serverVector {
		return one(name, "public", post("/invite/c", "b=all", "Content-Length: "+v+"\r\n", body), 1)
	}
	add(clv("cl_hex", "0x1", "a"),
		clv("cl_leading_zeros", "007", "abcdefg"),
		clv("cl_minus1", "-1", ""),
		clv("cl_tab_padded", "\t3\t", "abc"),
		clv("cl_underscore", "1_0", "abcdefghij"),
		serverVector{"cl_max_int64", "public", []serverStep{{Pre: post("/invite/c", "b=all", "Content-Length: 9223372036854775807\r\n", "abc"), Shut: true, N: 1}}},
		one("cl_second_empty", "public", post("/invite/c", "b=all", "Content-Length: 3\r\nContent-Length: \r\n", "abc"), 1),
	)

	// Chunk-size forms.
	add(chunk("chunked_size_0x", "0x1\r\na\r\n0\r\n\r\n", "b=all"),
		chunk("chunked_size_leading_space", " 1\r\na\r\n0\r\n\r\n", "b=all"),
		chunk("chunked_size_minus1", "-1\r\na\r\n0\r\n\r\n", "b=all"),
		chunk("chunked_size_21_digits", "000000000000000000005\r\nhello\r\n0\r\n\r\n", "b=all"),
		chunk("chunked_last_ext", "5\r\nhello\r\n0;ext\r\n\r\n", "b=all"),
		chunk("chunked_line_4095_unread", "5;"+strings.Repeat("e", 4093)+"\r\nhello\r\n0\r\n\r\n", "x"),
		chunk("chunked_line_4096_unread", "5;"+strings.Repeat("e", 4094)+"\r\nhello\r\n0\r\n\r\n", "x"),
	)

	// Trailer edges.
	add(chunk("trailer_folded", "3\r\nabc\r\n0\r\nX-T: 1\r\n  more\r\n\r\n", "b=all"),
		chunk("trailer_bare_lf", "3\r\nabc\r\n0\r\nX-T: 1\n\n", "b=all"),
		chunk("trailer_host", "3\r\nabc\r\n0\r\nHost: y\r\n\r\n", "b=all"),
		chunk("trailer_content_length", "3\r\nabc\r\n0\r\nContent-Length: 9\r\n\r\n", "b=all"),
	)

	// TE on HTTP/1.0, Expect, Connection.
	add(one("http10_te_and_cl", "public", "POST /invite/s HTTP/1.0\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\nX-Probe: b=all\r\n\r\n5\r\nhello\r\n0\r\n\r\n", 1),
		one("http10_te_keepalive_pipelined", "public", "POST /invite/s HTTP/1.0\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\nX-Probe: b=all\r\n\r\n5\r\nhello\r\n0\r\n\r\n"+get("/healthz", ""), 2),
		one("expect_continue_chunked", "public", post("/invite/e", "b=all", "Expect: 100-continue\r\n"+te, "5\r\nhello\r\n0\r\n\r\n"), 2),
		one("expect_foo_and_continue", "public", post("/invite/e", "b=all", "Expect: foo, 100-continue\r\n"+cl("hi"), "hi"), 2),
		one("expect_two_continue_first", "public", post("/invite/e", "b=all", "Expect: 100-continue\r\nExpect: foo\r\n"+cl("hi"), "hi"), 2),
		one("expect_two_foo_first", "public", post("/invite/e", "b=all", "Expect: foo\r\nExpect: 100-continue\r\n"+cl("hi"), "hi"), 2),
		one("connection_keepalive_close", "public", get("/healthz", "Connection: keep-alive, close\r\n"), 1),
		one("connection_two_headers", "public", get("/healthz", "Connection: keep-alive\r\nConnection: close\r\n"), 1),
	)

	// Bytes after a body, HTTP/1.0 keep-alive.
	add(one("U2_post_cr1", "public", post("/invite/p", "b=all", cl("a"), "a")+"\r"+get("/healthz", ""), 2),
		one("U2_post_lf1", "public", post("/invite/p", "b=all", cl("a"), "a")+"\n"+get("/healthz", ""), 2),
		one("U2_post_crlfcr3", "public", post("/invite/p", "b=all", cl("a"), "a")+"\r\n\r"+get("/healthz", ""), 2),
		one("U2_post_crlflf3", "public", post("/invite/p", "b=all", cl("a"), "a")+"\r\n\n"+get("/healthz", ""), 2),
		one("U1_get_then_crlf", "public", get("/healthz", "")+"\r\n"+get("/healthz", ""), 2),
		one("http10_keepalive_unread_pipelined", "public", "POST /invite/k HTTP/1.0\r\nConnection: keep-alive\r\nX-Probe: x\r\nContent-Length: 5\r\n\r\nhello"+get("/healthz", ""), 2),
		serverVector{"http10_keepalive_head", "public", []serverStep{{Pre: "HEAD /invite/h HTTP/1.0\r\nConnection: keep-alive\r\nX-Probe: x\r\n\r\n", N: 1, Head: true}}},
	)

	// Request lines, targets, headers.
	add(one("request_line_tabs", "public", "GET\t/healthz\tHTTP/1.1\r\n"+h+"\r\n", 1),
		one("request_line_trailing_space", "public", "GET /healthz HTTP/1.1 \r\n"+h+"\r\n", 1),
		one("http_01_1", "public", "GET /healthz HTTP/01.1\r\n"+h+"\r\n", 1),
		one("http_1_dot", "public", "GET /healthz HTTP/1.\r\n"+h+"\r\n", 1),
		one("http_11x", "public", "GET /healthz HTTP/1.1x\r\n"+h+"\r\n", 1),
		one("host_utf8", "public", "GET /invite/u HTTP/1.1\r\nHost: \xc3\xa9.example\r\nX-Probe: x\r\n\r\n", 1),
		one("target_foo_scheme", "public", "GET foo://x/invite/a HTTP/1.1\r\n"+h+"X-Probe: x\r\n\r\n", 1),
		one("upgrade_h2c", "public", get("/invite/u", "X-Probe: x\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQAoAAAAAIAAAAA\r\n"), 1),
		one("chunked_bad_size_get_unread_pipelined", "public", get("/invite/ch", "X-Probe: x\r\n"+te)+"zz\r\nhello\r\n0\r\n\r\n"+get("/healthz", ""), 2),
	)
	return v
}

func generateServer(t *testing.T) {
	listeners := map[string]http.Handler{}
	for _, m := range enrollMuxPatterns {
		listeners[m.name] = probeMux(m.patterns)
	}
	listeners["public"] = http.NewCrossOriginProtection().Handler(listeners["public"])
	addrs := map[string]string{}
	for name, h := range listeners {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			preconditionSkip(t, "http_server: listen: %v", err)
		}
		srv := &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second}
		go srv.Serve(l)
		defer srv.Close()
		addrs[name] = l.Addr().String()
	}
	corpus := serverCorpus()
	recs := make([]map[string]any, len(corpus))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 16)
	for i, sv := range corpus {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			rec := runServerVector(addrs[sv.listener], sv.steps)
			steps := make([]map[string]any, len(sv.steps))
			for j, s := range sv.steps {
				steps[j] = map[string]any{"pre": hx(s.Pre), "pad": hx(s.Pad), "pad_len": s.PadLen, "post": hx(s.Post), "shut": s.Shut, "n": s.N, "head": s.Head}
			}
			rec["name"] = sv.name
			rec["listener"] = sv.listener
			rec["steps"] = steps
			recs[i] = rec
		}()
	}
	wg.Wait()
	seen := map[string]bool{}
	for _, r := range recs {
		n := r["name"].(string)
		if seen[n] {
			t.Fatalf("http_server: vector %s twice", n)
		}
		seen[n] = true
	}
	writeVectors(t, "gocompat/http_server", map[string]any{"probe": hx(serverProbe), "vectors": recs})
}
