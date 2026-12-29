package main

// oracle_httpclient_test.go: TestOracleGocompatHTTPClient pins
// gocompat::http::client (Task 4, spec M23) on Go's net/http client as the
// gate builds it (gocompat/http_client_mcp.json.gz, ruling D21).
//
// Every case runs a fresh http.Client{Transport, CheckRedirect:
// ErrUseLastResponse} against a fresh recording raw server on 127.0.0.1.
// The transports are the gate's, value for value:
//
//   - proxy: internal/portcullis/proxy.go New (Proxy nil, a 5 s dialer,
//     DisableCompression, MaxIdleConns 50, IdleConnTimeout 90 s);
//   - bridge: internal/bridge/bridge.go (the same with MaxIdleConns 100);
//   - hubapi: internal/hubapi/client.go New (MaxIdleConns 16,
//     ResponseHeaderTimeout 25 s, TLSHandshakeTimeout 5 s);
//   - rht: hubapi's with ResponseHeaderTimeout 300 ms, so the timeout
//     itself is pinned without a 25 s wait (a test value, not the gate's).
//
// The server reads each request to its end (the head, then Content-Length
// bytes or the chunked body and its trailer), records the raw bytes and
// the connection they came on, and answers the case's raw response (after
// stall_ms), closing the connection after it when close is set. A case
// sends its request repeat times, one after the other, each response read
// to its end with io.ReadAll and closed. Recorded: the request bytes the
// server saw (nothing for a request the client refused), and per request
// err.Error() of Client.Do, or the response's Status, StatusCode,
// ContentLength, header (sorted keys) and body bytes with ReadAll's error.
// The server's "127.0.0.1:<port>" is written as "127.0.0.1:PORT" in every
// text and byte string (the port is random).
//
// The cases: request writing (Host, User-Agent, Content-Length vs chunked
// bodies and the probe of GET / DELETE bodies; the body kinds: nil, an
// in-memory reader with GetBody (empty = NoBody), proxy.go's
// io.NopCloser with ContentLength set and no GetBody (empty = unknown
// length), an unknown-length reader; sorted headers, values
// trimmed, the excluded keys, Accept-Encoding absent under
// DisableCompression), Go's refusal of header names and values for every
// byte 0x00-0xff (in a name; in a value, alone and at both ends: Review
// Focus 4), redirects never followed (and redirectBehavior's 307 / 308
// without GetBody), the response framings and their faults (the 10 MiB
// header limit, chunk sizes, chunk extensions), 1xx answers,
// ResponseHeaderTimeout, connection reuse, the reused-connection retry
// (shouldRetryRequest / isReplayable), and a dial to a closed port (its
// errno text is the OS's: the Rust replay compares it up to "connect: ").

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

type hcCase struct {
	name      string
	transport string // proxy | bridge | hubapi | rht
	method    string
	path      string // appended to http://127.0.0.1:PORT
	host      string // req.Host ("" = the URL's)
	header    [][2]string
	body      string
	bodyMode  string // "" (nil) | sized (strings.Reader: GetBody) | chunked (unknown length) | nopcloser (proxy.go: known length, no GetBody)
	response  string // the server's raw answer to every request
	close     bool   // the server closes after answering
	stallMs   int
	repeat    int
	// dropSecond: each connection answers its first request, then reads
	// the second to its end and closes without answering (a pooled
	// connection the server dropped: the reused-connection retry).
	dropSecond bool
	// fill: response's hcFill marker replaced by fill 'a' bytes (the
	// header limit without a 10 MiB string in the vector).
	fill int
	// dialClosed: the listener is closed before the requests (a dial to a
	// closed loopback port).
	dialClosed bool
}

const hcFill = "<FILL>"

func hcTransport(name string) *http.Transport {
	tr := &http.Transport{
		Proxy:              nil,
		DialContext:        (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
		DisableCompression: true,
		IdleConnTimeout:    90 * time.Second,
	}
	switch name {
	case "proxy":
		tr.MaxIdleConns = 50
	case "bridge":
		tr.MaxIdleConns = 100
	case "hubapi", "rht":
		tr.TLSHandshakeTimeout = 5 * time.Second
		tr.ResponseHeaderTimeout = 25 * time.Second
		tr.MaxIdleConns = 16
		if name == "rht" {
			tr.ResponseHeaderTimeout = 300 * time.Millisecond
		}
	default:
		panic("hcTransport: " + name)
	}
	return tr
}

// hcReadRequest reads one request's raw bytes: the head, then its
// Content-Length bytes or its chunked body with the trailer.
func hcReadRequest(br *bufio.Reader) ([]byte, error) {
	var raw []byte
	cl, chunked := -1, false
	for {
		line, err := br.ReadBytes('\n')
		raw = append(raw, line...)
		if err != nil {
			return raw, err
		}
		if string(line) == "\r\n" {
			break
		}
		k, v, ok := strings.Cut(strings.TrimRight(string(line), "\r\n"), ":")
		if !ok {
			continue
		}
		switch strings.ToLower(k) {
		case "content-length":
			cl, _ = strconv.Atoi(strings.TrimSpace(v))
		case "transfer-encoding":
			chunked = strings.EqualFold(strings.TrimSpace(v), "chunked")
		}
	}
	read := func(n int) error {
		b := make([]byte, n)
		_, err := io.ReadFull(br, b)
		raw = append(raw, b...)
		return err
	}
	switch {
	case chunked:
		for {
			line, err := br.ReadBytes('\n')
			raw = append(raw, line...)
			if err != nil {
				return raw, err
			}
			size, _, _ := strings.Cut(strings.TrimRight(string(line), "\r\n"), ";")
			n, err := strconv.ParseInt(strings.TrimSpace(size), 16, 64)
			if err != nil {
				return raw, err
			}
			if n == 0 {
				for {
					tl, err := br.ReadBytes('\n')
					raw = append(raw, tl...)
					if err != nil || string(tl) == "\r\n" {
						return raw, err
					}
				}
			}
			if err := read(int(n) + 2); err != nil {
				return raw, err
			}
		}
	case cl > 0:
		return raw, read(cl)
	}
	return raw, nil
}

type hcSeen struct {
	conn int
	raw  []byte
}

// hcServe accepts connections until the listener closes; each connection
// answers its requests in turn.
func hcServe(ln net.Listener, c hcCase, mu *sync.Mutex, seen *[]hcSeen, wg *sync.WaitGroup) {
	defer wg.Done()
	n := 0
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		id := n
		n++
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
			br := bufio.NewReader(conn)
			response := strings.Replace(c.response, hcFill, strings.Repeat("a", c.fill), 1)
			for i := 0; ; i++ {
				raw, err := hcReadRequest(br)
				if len(raw) > 0 {
					mu.Lock()
					*seen = append(*seen, hcSeen{conn: id, raw: raw})
					mu.Unlock()
				}
				if err != nil || (c.dropSecond && i == 1) {
					return
				}
				if c.stallMs > 0 {
					time.Sleep(time.Duration(c.stallMs) * time.Millisecond)
				}
				if _, err := io.WriteString(conn, response); err != nil || c.close {
					return
				}
			}
		}()
	}
}

func hcRun(t *testing.T, c hcCase) map[string]any {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	port := func(s string) string { return strings.ReplaceAll(s, addr, "127.0.0.1:PORT") }
	var mu sync.Mutex
	var seen []hcSeen
	var wg sync.WaitGroup
	if c.dialClosed {
		ln.Close()
	} else {
		wg.Add(1)
		go hcServe(ln, c, &mu, &seen, &wg)
	}
	tr := hcTransport(c.transport)
	client := &http.Client{
		Transport:     tr,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	repeat := c.repeat
	if repeat == 0 {
		repeat = 1
	}
	var results []map[string]any
	for i := 0; i < repeat; i++ {
		results = append(results, hcOnce(t, client, c, addr, port))
	}
	tr.CloseIdleConnections()
	ln.Close()
	wg.Wait()
	var reqs []map[string]any
	for _, s := range seen {
		reqs = append(reqs, map[string]any{"conn": s.conn, "raw_hex": hex.EncodeToString([]byte(port(string(s.raw))))})
	}
	var header []any
	for _, kv := range c.header {
		header = append(header, []any{hex.EncodeToString([]byte(kv[0])), hex.EncodeToString([]byte(kv[1]))})
	}
	return map[string]any{
		"name":         c.name,
		"transport":    c.transport,
		"method":       c.method,
		"path_hex":     hex.EncodeToString([]byte(c.path)),
		"host":         c.host,
		"header":       header,
		"body_hex":     hex.EncodeToString([]byte(c.body)),
		"body_mode":    c.bodyMode,
		"response_hex": hex.EncodeToString([]byte(c.response)),
		"close":        c.close,
		"stall_ms":     c.stallMs,
		"repeat":       repeat,
		"drop_second":  c.dropSecond,
		"fill":         c.fill,
		"dial_closed":  c.dialClosed,
		"requests":     reqs,
		"results":      results,
	}
}

func hcOnce(t *testing.T, client *http.Client, c hcCase, addr string, port func(string) string) map[string]any {
	t.Helper()
	var body io.Reader
	switch c.bodyMode {
	case "sized":
		body = strings.NewReader(c.body)
	case "chunked":
		// No WriterTo and no known length: ContentLength -1, the body
		// copied through io.Copy's 32 KiB buffer.
		body = struct{ io.Reader }{strings.NewReader(c.body)}
	case "nopcloser":
		// proxy.go Hub.Serve's shape: the gate's
		// io.NopCloser(bytes.NewReader(body)) (main.go) handed to
		// NewRequestWithContext, which gives it no GetBody, then
		// ContentLength set from the incoming request (below).
		body = io.NopCloser(bytes.NewReader([]byte(c.body)))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	// A CONNECT's unknown-length body goes after the headers, flushed on
	// their own (FlushHeaders: not a known in-memory reader), and unframed,
	// so the server answers before it reads it; readLoop drops a CONNECT's
	// connection once the answer is read, and roundTrip doesn't wait for
	// the write. Waiting for WroteRequest before reading the answer keeps
	// that close behind the body's write, so the server always records it
	// (CI 52445740193 recorded the head alone).
	var wrote chan struct{}
	if c.method == "CONNECT" && c.bodyMode == "chunked" {
		wrote = make(chan struct{})
		var once sync.Once
		ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
			WroteRequest: func(httptrace.WroteRequestInfo) { once.Do(func() { close(wrote) }) },
		})
	}
	req, err := http.NewRequestWithContext(ctx, c.method, "http://"+addr+c.path, body)
	if err != nil {
		return map[string]any{"new_error": port(err.Error())}
	}
	req.Host = c.host
	if c.bodyMode == "nopcloser" {
		req.ContentLength = int64(len(c.body))
	}
	for _, kv := range c.header {
		req.Header[kv[0]] = append(req.Header[kv[0]], kv[1])
	}
	resp, err := client.Do(req)
	if err != nil {
		return map[string]any{"error": port(err.Error())}
	}
	if wrote != nil {
		select {
		case <-wrote:
		case <-time.After(5 * time.Second):
			resp.Body.Close()
			t.Fatalf("oracle: %s: the CONNECT body's write didn't finish (WroteRequest) within 5 s", c.name)
		}
	}
	b, rerr := io.ReadAll(resp.Body)
	resp.Body.Close()
	berr := ""
	if rerr != nil {
		berr = port(rerr.Error())
	}
	keys := make([]string, 0, len(resp.Header))
	for k := range resp.Header {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var header []any
	for _, k := range keys {
		var vs []any
		for _, v := range resp.Header[k] {
			vs = append(vs, hex.EncodeToString([]byte(port(v))))
		}
		header = append(header, []any{hex.EncodeToString([]byte(k)), vs})
	}
	return map[string]any{
		"error":          "",
		"status":         resp.StatusCode,
		"status_text":    resp.Status,
		"content_length": resp.ContentLength,
		"header":         header,
		"body_hex":       hex.EncodeToString([]byte(port(string(b)))),
		"body_error":     berr,
	}
}

const hcOK = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"

func hcCases() []hcCase {
	post := func(name string, header [][2]string) hcCase {
		return hcCase{name: name, transport: "proxy", method: "POST", path: "/mcp", header: header, body: `{"a":1}`, bodyMode: "sized", response: hcOK}
	}
	var cs []hcCase
	// Request writing.
	cs = append(cs,
		hcCase{name: "get_none", transport: "proxy", method: "GET", path: "/", response: hcOK},
		hcCase{name: "get_query", transport: "proxy", method: "GET", path: "/mcp?x=1&y=%20z&x=2", response: hcOK},
		hcCase{name: "get_escaped_path", transport: "proxy", method: "GET", path: "/a%2Fb/c%20d", response: hcOK},
		hcCase{name: "post_none", transport: "proxy", method: "POST", path: "/mcp", response: hcOK},
		hcCase{name: "put_none", transport: "proxy", method: "PUT", path: "/mcp", response: hcOK},
		hcCase{name: "delete_none", transport: "proxy", method: "DELETE", path: "/mcp", response: hcOK},
		hcCase{name: "head_none", transport: "proxy", method: "HEAD", path: "/", response: "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n"},
		hcCase{name: "post_sized", transport: "proxy", method: "POST", path: "/mcp", body: `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, bodyMode: "sized", response: hcOK},
		hcCase{name: "delete_sized", transport: "proxy", method: "DELETE", path: "/mcp", body: "abc", bodyMode: "sized", response: hcOK},
		hcCase{name: "post_chunked", transport: "proxy", method: "POST", path: "/mcp", body: "abc", bodyMode: "chunked", response: hcOK},
		hcCase{name: "post_chunked_empty", transport: "proxy", method: "POST", path: "/mcp", body: "", bodyMode: "chunked", response: hcOK},
		hcCase{name: "post_chunked_large", transport: "proxy", method: "POST", path: "/mcp", body: strings.Repeat("0123456789abcdef", 4500), bodyMode: "chunked", response: hcOK},
		hcCase{name: "put_chunked", transport: "proxy", method: "PUT", path: "/mcp", body: "xyz", bodyMode: "chunked", response: hcOK},
		hcCase{name: "delete_chunked", transport: "proxy", method: "DELETE", path: "/mcp", body: "abc", bodyMode: "chunked", response: hcOK},
		hcCase{name: "delete_chunked_one", transport: "proxy", method: "DELETE", path: "/mcp", body: "a", bodyMode: "chunked", response: hcOK},
		hcCase{name: "delete_chunked_empty", transport: "proxy", method: "DELETE", path: "/mcp", body: "", bodyMode: "chunked", response: hcOK},
		hcCase{name: "get_chunked", transport: "proxy", method: "GET", path: "/", body: strings.Repeat("q", 40000), bodyMode: "chunked", response: hcOK},
		hcCase{name: "get_chunked_empty", transport: "proxy", method: "GET", path: "/", body: "", bodyMode: "chunked", response: hcOK},
		post("headers_sorted", [][2]string{
			{"Mcp-Session-Id", "s1"}, {"Accept", "application/json, text/event-stream"},
			{"Content-Type", "application/json"}, {"X-Forwarded-User", "alice"},
			{"Authorization", "Bearer RDSECRET1"}, {"Mcp-Protocol-Version", "2025-11-25"},
			{"X-Portcullis-Attr-Tier", "gold"}, {"a-lower", "x"}, {"Z", "z"}, {"_u", "u"},
		}),
		post("header_multi_values", [][2]string{{"X-Groups", "a"}, {"X-Groups", "b"}, {"X-Groups", ""}, {"X-Groups", "c"}}),
		post("header_values_trimmed", [][2]string{{"X-A", "  a b  "}, {"X-B", "\tb\t"}, {"X-C", " "}, {"X-D", "\xc3\xa9t\xc3\xa9"}, {"X-E", "\xff\xfe"}}),
		post("header_noncanonical_keys", [][2]string{{"x-lower", "1"}, {"X-LOUD", "2"}, {"x-Mixed", "3"}, {"X-Lower", "4"}}),
		post("user_agent_set", [][2]string{{"User-Agent", "portcullis-mcp-gate"}}),
		post("user_agent_multi", [][2]string{{"User-Agent", "first"}, {"User-Agent", "second"}}),
		post("user_agent_empty", [][2]string{{"User-Agent", ""}}),
		post("user_agent_spaces", [][2]string{{"User-Agent", "  ua  "}}),
		post("excluded_keys", [][2]string{{"Host", "evil.test"}, {"Content-Length", "99"}, {"Transfer-Encoding", "chunked"}, {"Trailer", "X-T"}, {"X-Kept", "1"}}),
		post("accept_encoding_set", [][2]string{{"Accept-Encoding", "gzip"}, {"Range", "bytes=0-1"}}),
		post("header_empty_name", [][2]string{{"", "v"}}),
		post("header_name_space", [][2]string{{"X A", "v"}}),
		post("header_name_colon", [][2]string{{"X:A", "v"}}),
		post("header_value_crlf", [][2]string{{"X-A", "a\r\nX-Injected: 1"}}),
		post("header_value_lf", [][2]string{{"X-A", "a\nb"}}),
		post("header_value_del", [][2]string{{"X-A", "a\x7fb"}}),
		post("authorization_crlf", [][2]string{{"Authorization", "Bearer RDSECRET2\r\nX-Evil: 1"}}),
		hcCase{name: "host_override", transport: "proxy", method: "GET", path: "/", host: "hub:8890", response: hcOK},
		hcCase{name: "host_invalid", transport: "proxy", method: "GET", path: "/", host: "bad host", response: hcOK},
		hcCase{name: "host_zone", transport: "proxy", method: "GET", path: "/", host: "[fe80::1%25eth0]:80", response: hcOK},
		hcCase{name: "path_control", transport: "proxy", method: "GET", path: "/a\x01b", response: hcOK},
		hcCase{name: "bridge_post", transport: "bridge", method: "POST", path: "/mcp", body: "{}", bodyMode: "sized", response: hcOK},
		hcCase{name: "hubapi_post", transport: "hubapi", method: "POST", path: "/api/ai/mint", body: `{"x":1}`, bodyMode: "sized", header: [][2]string{{"Content-Type", "application/json"}, {"X-Portcullis-Gate-Secret", "RDSECRET3"}}, response: hcOK},
	)
	// Go's refusal of every byte in a header name, and in a value alone
	// and at both ends (Review Focus 4).
	for b := 0; b < 256; b++ {
		s := string([]byte{byte(b)})
		cs = append(cs,
			post(fmt.Sprintf("name_byte_%02x", b), [][2]string{{"X" + s + "y", "v"}}),
			post(fmt.Sprintf("name_only_byte_%02x", b), [][2]string{{s, "v"}}),
			post(fmt.Sprintf("value_byte_%02x", b), [][2]string{{"X-V", "a" + s + "z"}}),
			post(fmt.Sprintf("value_ends_byte_%02x", b), [][2]string{{"X-V", s + "a" + s}}),
			post(fmt.Sprintf("value_only_byte_%02x", b), [][2]string{{"X-V", s}}),
		)
	}
	// Responses.
	get := func(name, response string) hcCase {
		return hcCase{name: name, transport: "proxy", method: "GET", path: "/", response: response}
	}
	chunk := func(s string) string { return fmt.Sprintf("%x\r\n%s\r\n", len(s), s) }
	gz, _ := hex.DecodeString("1f8b08000000000000ffcb48cdc9c90700863ba63605000000")
	cs = append(cs,
		get("resp_cl", "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 5\r\n\r\nhello"),
		get("resp_chunked", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n4;ext=1\r\ndefg\r\n0\r\nX-Trailer: t\r\n\r\n"),
		get("resp_sse", "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n"+chunk("event: message\ndata: {}\n\n")+chunk("event: message\ndata: [1,2]\n\n")+"0\r\n\r\n"),
		hcCase{name: "resp_close_delimited", transport: "proxy", method: "GET", path: "/", response: "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nuntil the end", close: true},
		hcCase{name: "resp_http10", transport: "proxy", method: "GET", path: "/", response: "HTTP/1.0 200 OK\r\n\r\nold", close: true},
		get("resp_100_then_200", "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"),
		get("resp_204", "HTTP/1.1 204 No Content\r\n\r\n"),
		get("resp_304_cl", "HTTP/1.1 304 Not Modified\r\nContent-Length: 10\r\n\r\n"),
		get("resp_302", "HTTP/1.1 302 Found\r\nLocation: /elsewhere\r\nContent-Length: 0\r\n\r\n"),
		get("resp_307_abs", "HTTP/1.1 307 Temporary Redirect\r\nLocation: http://other.test/x\r\nContent-Length: 4\r\n\r\nmove"),
		get("resp_301_no_location", "HTTP/1.1 301 Moved Permanently\r\nContent-Length: 0\r\n\r\n"),
		get("resp_302_bad_location", "HTTP/1.1 302 Found\r\nLocation: http://[::1\r\nContent-Length: 0\r\n\r\n"),
		get("resp_303_ctl_location", "HTTP/1.1 303 See Other\r\nLocation: /a\x01b\r\nContent-Length: 0\r\n\r\n"),
		get("resp_gzip_not_decoded", "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: "+strconv.Itoa(len(gz))+"\r\n\r\n"+string(gz)),
		get("resp_set_cookie", "HTTP/1.1 200 OK\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\nx-lower: v\r\nX-Spaces:   padded  \r\nContent-Length: 0\r\n\r\n"),
		get("resp_status_text", "HTTP/1.1 418 I'm a teapot really\r\nContent-Length: 0\r\n\r\n"),
		get("resp_status_no_text", "HTTP/1.1 200\r\nContent-Length: 0\r\n\r\n"),
		get("resp_bad_status", "HTTP/1.1 abc OK\r\n\r\n"),
		get("resp_bad_version", "HTTP/2.x 200 OK\r\n\r\n"),
		get("resp_no_space", "HTTP/1.1\r\n\r\n"),
		get("resp_bad_header", "HTTP/1.1 200 OK\r\nNo colon here\r\n\r\n"),
		hcCase{name: "resp_header_name_space", transport: "proxy", method: "GET", path: "/", response: "HTTP/1.1 200 OK\r\nBad Name: v\r\n\r\nbody", close: true},
		get("resp_header_name_ctl", "HTTP/1.1 200 OK\r\nBad\x01Name: v\r\nContent-Length: 0\r\n\r\n"),
		get("resp_dup_cl", "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\nok"),
		get("resp_same_cl", "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\nok"),
		get("resp_bad_cl", "HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\n"),
		get("resp_te_gzip_chunked", "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n"),
		get("resp_te_and_cl", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 99\r\n\r\n2\r\nok\r\n0\r\n\r\n"),
		get("resp_bad_chunk_size", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\nab\r\n0\r\n\r\n"),
		get("resp_chunk_bare_lf", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\nab\r\n0\r\n\r\n"),
		get("resp_chunk_bad_end", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nabXY0\r\n\r\n"),
		get("resp_bad_trailer_key", "HTTP/1.1 200 OK\r\nTrailer: Content-Length\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"),
		hcCase{name: "resp_short_body", transport: "proxy", method: "GET", path: "/", response: "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nshort", close: true},
		hcCase{name: "resp_chunked_cut", transport: "proxy", method: "GET", path: "/", response: "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nab", close: true},
		hcCase{name: "resp_none_closed", transport: "proxy", method: "POST", path: "/mcp", body: "{}", bodyMode: "sized", response: "", close: true},
		hcCase{name: "resp_head_cut", transport: "proxy", method: "GET", path: "/", response: "HTTP/1.1 200 OK\r\nContent-Le", close: true},
		hcCase{name: "rht_fires", transport: "rht", method: "POST", path: "/api/ai/mint", body: "{}", bodyMode: "sized", response: hcOK, stallMs: 1500},
		hcCase{name: "rht_in_time", transport: "rht", method: "POST", path: "/api/ai/mint", body: "{}", bodyMode: "sized", response: hcOK, stallMs: 50},
		// Connection reuse.
		hcCase{name: "reuse_cl", transport: "proxy", method: "POST", path: "/mcp", body: "{}", bodyMode: "sized", response: hcOK, repeat: 3},
		hcCase{name: "reuse_chunked", transport: "bridge", method: "GET", path: "/", response: "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n", repeat: 3},
		hcCase{name: "reuse_conn_close", transport: "proxy", method: "GET", path: "/", response: "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok", close: true, repeat: 3},
		hcCase{name: "reuse_http10_keepalive", transport: "hubapi", method: "GET", path: "/", response: "HTTP/1.0 200 OK\r\nConnection: keep-alive\r\nContent-Length: 2\r\n\r\nok", repeat: 3},
		hcCase{name: "reuse_http10_plain", transport: "hubapi", method: "GET", path: "/", response: "HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nok", close: true, repeat: 3},
		hcCase{name: "reuse_head", transport: "proxy", method: "HEAD", path: "/", response: "HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\n", repeat: 2},
		hcCase{name: "reuse_204", transport: "proxy", method: "DELETE", path: "/mcp", response: "HTTP/1.1 204 No Content\r\n\r\n", repeat: 2},
	)
	// The reused-connection retry (shouldRetryRequest / isReplayable): the
	// second request goes out on the pooled connection, which the server
	// reads and drops; Go re-sends it on a new connection only when the
	// body can be rewound (none, or GetBody) and the request is replayable.
	drop := func(name, method, body, mode string, header [][2]string) hcCase {
		return hcCase{name: name, transport: "proxy", method: method, path: "/mcp", header: header, body: body, bodyMode: mode, response: hcOK, repeat: 2, dropSecond: true}
	}
	idem := [][2]string{{"Idempotency-Key", "k1"}}
	head := drop("retry_head_none", "HEAD", "", "", nil)
	head.response = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
	cs = append(cs,
		drop("retry_get_none", "GET", "", "", nil),
		head,
		drop("retry_get_sized", "GET", "abc", "sized", nil),
		drop("retry_get_chunked", "GET", "abc", "chunked", nil),
		drop("retry_get_chunked_empty", "GET", "", "chunked", nil),
		drop("retry_delete_none", "DELETE", "", "", nil),
		drop("retry_post_none", "POST", "", "", nil),
		drop("retry_post_sized", "POST", "{}", "sized", nil),
		drop("retry_post_chunked", "POST", "{}", "chunked", nil),
		drop("retry_post_idempotency_key", "POST", "{}", "sized", idem),
		drop("retry_post_x_idempotency_key", "POST", "{}", "sized", [][2]string{{"X-Idempotency-Key", "k2"}}),
		drop("retry_post_idempotency_key_empty", "POST", "{}", "sized", [][2]string{{"Idempotency-Key", ""}}),
		drop("retry_post_idempotency_key_lower", "POST", "{}", "sized", [][2]string{{"idempotency-key", "k3"}}),
		drop("retry_post_chunked_idempotency_key", "POST", "{}", "chunked", idem),
		drop("retry_put_none_idempotency_key", "PUT", "", "", idem),
	)
	// redirectBehavior: a 307 / 308 for a body without GetBody is returned
	// as it is (its Location never parsed); 301-303 and a rewindable body
	// parse it.
	redir := func(name, method, body, mode, status string) hcCase {
		return hcCase{name: name, transport: "proxy", method: method, path: "/mcp", body: body, bodyMode: mode, response: "HTTP/1.1 " + status + "\r\nLocation: http://[::1\r\nContent-Length: 0\r\n\r\n"}
	}
	cs = append(cs,
		redir("redirect_307_chunked_bad_location", "POST", "{}", "chunked", "307 Temporary Redirect"),
		redir("redirect_308_chunked_bad_location", "PUT", "x", "chunked", "308 Permanent Redirect"),
		redir("redirect_307_chunked_empty_bad_location", "GET", "", "chunked", "307 Temporary Redirect"),
		redir("redirect_307_sized_bad_location", "POST", "{}", "sized", "307 Temporary Redirect"),
		redir("redirect_308_none_bad_location", "POST", "", "", "308 Permanent Redirect"),
		redir("redirect_302_chunked_bad_location", "POST", "{}", "chunked", "302 Found"),
	)
	// proxy.go's forwarded body (nopcloser: ContentLength known, no
	// GetBody; an empty one is outgoingLength -1) and the in-memory empty
	// body (NoBody), written, retried and redirected.
	nc := func(name, method, body, mode string) hcCase {
		return hcCase{name: name, transport: "proxy", method: method, path: "/mcp", body: body, bodyMode: mode, response: hcOK}
	}
	headOK := "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
	ncHead := func(name, body string) hcCase {
		c := nc(name, "HEAD", body, "nopcloser")
		c.response = headOK
		return c
	}
	cs = append(cs,
		nc("nopcloser_get", "GET", "abc", "nopcloser"),
		nc("nopcloser_get_empty", "GET", "", "nopcloser"),
		ncHead("nopcloser_head", "q"),
		ncHead("nopcloser_head_empty", ""),
		nc("nopcloser_delete", "DELETE", "abc", "nopcloser"),
		nc("nopcloser_delete_empty", "DELETE", "", "nopcloser"),
		nc("nopcloser_post", "POST", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, "nopcloser"),
		nc("nopcloser_post_empty", "POST", "", "nopcloser"),
		nc("nopcloser_put_empty", "PUT", "", "nopcloser"),
		nc("nopcloser_post_large", "POST", strings.Repeat("0123456789abcdef", 4500), "nopcloser"),
		nc("sized_get_empty", "GET", "", "sized"),
		nc("sized_delete_empty", "DELETE", "", "sized"),
		nc("sized_post_empty", "POST", "", "sized"),
		drop("retry_get_nopcloser", "GET", "abc", "nopcloser", nil),
		drop("retry_get_nopcloser_empty", "GET", "", "nopcloser", nil),
		drop("retry_delete_nopcloser_empty", "DELETE", "", "nopcloser", nil),
		drop("retry_post_nopcloser", "POST", "{}", "nopcloser", nil),
		drop("retry_post_nopcloser_idempotency_key", "POST", "{}", "nopcloser", idem),
		drop("retry_get_sized_empty", "GET", "", "sized", nil),
		drop("retry_post_sized_empty_idempotency_key", "POST", "", "sized", idem),
		redir("redirect_307_nopcloser_bad_location", "POST", "{}", "nopcloser", "307 Temporary Redirect"),
		redir("redirect_308_nopcloser_bad_location", "PUT", "x", "nopcloser", "308 Permanent Redirect"),
		redir("redirect_307_nopcloser_empty_bad_location", "GET", "", "nopcloser", "307 Temporary Redirect"),
		redir("redirect_308_nopcloser_empty_bad_location", "POST", "", "nopcloser", "308 Permanent Redirect"),
		redir("redirect_302_nopcloser_bad_location", "POST", "{}", "nopcloser", "302 Found"),
		redir("redirect_307_sized_empty_bad_location", "GET", "", "sized", "307 Temporary Redirect"),
	)
	// proxy.go forwards any method: CONNECT is never framed chunked
	// (shouldSendChunkedRequestBody), its unknown-length body goes as it is,
	// an empty path sends the host as the target, and its connection is
	// never kept (readLoop's isConnect: two requests, two connections);
	// PROPFIND and SEARCH are probed like GET (requestMethodUsuallyLacksBody).
	conn := func(name, method, path, body, mode string, repeat int) hcCase {
		return hcCase{name: name, transport: "proxy", method: method, path: path, body: body, bodyMode: mode, response: hcOK, repeat: repeat}
	}
	cs = append(cs,
		conn("connect_none", "CONNECT", "/mcp", "", "", 2),
		conn("connect_nopcloser_empty", "CONNECT", "/mcp", "", "nopcloser", 2),
		conn("connect_nopcloser", "CONNECT", "/mcp", `{"jsonrpc":"2.0"}`, "nopcloser", 2),
		conn("connect_sized", "CONNECT", "/mcp", "abc", "sized", 2),
		conn("connect_chunked_body", "CONNECT", "/mcp", "abc", "chunked", 1),
		conn("connect_empty_path", "CONNECT", "", "", "", 1),
		conn("propfind_nopcloser_empty", "PROPFIND", "/mcp", "", "nopcloser", 2),
		conn("propfind_nopcloser", "PROPFIND", "/mcp", "abc", "nopcloser", 2),
		conn("propfind_chunked", "PROPFIND", "/mcp", "abc", "chunked", 1),
		conn("search_nopcloser_empty", "SEARCH", "/mcp", "", "nopcloser", 2),
		conn("search_nopcloser", "SEARCH", "/mcp", "abc", "nopcloser", 2),
	)
	// fixPragmaCacheControl (response.go:201): Cache-Control: no-cache added
	// only for a first Pragma value of exactly no-cache and no
	// Cache-Control key at all.
	pragma := func(name, fields string) hcCase {
		return get(name, "HTTP/1.1 200 OK\r\n"+fields+"Content-Length: 2\r\n\r\nok")
	}
	cs = append(cs,
		pragma("resp_pragma_no_cache", "Pragma: no-cache\r\n"),
		pragma("resp_pragma_no_cache_lower_key", "pragma: no-cache\r\n"),
		pragma("resp_pragma_no_cache_second", "Pragma: x\r\nPragma: no-cache\r\n"),
		pragma("resp_pragma_no_cache_first_of_two", "Pragma: no-cache\r\nPragma: x\r\n"),
		pragma("resp_pragma_No_Cache", "Pragma: No-Cache\r\n"),
		pragma("resp_pragma_no_cache_list", "Pragma: no-cache, x\r\n"),
		pragma("resp_pragma_no_cache_empty_cc", "Pragma: no-cache\r\nCache-Control: \r\n"),
		pragma("resp_pragma_no_cache_cc", "Cache-Control: no-store\r\nPragma: no-cache\r\n"),
		pragma("resp_pragma_empty", "Pragma: \r\n"),
	)
	// The response header limit (10 MiB, 1xx heads included: no trace, so
	// no reset), chunk sizes past 16 hex digits, chunk extensions past the
	// non-data budget, a lone unsupported Transfer-Encoding, and a dial to
	// a closed port.
	ext := ""
	for i := 0; i < 8; i++ {
		ext += "1;e=" + strings.Repeat("x", 4000) + "\r\na\r\n"
	}
	cs = append(cs,
		hcCase{name: "resp_header_over_limit", transport: "proxy", method: "GET", path: "/", response: "HTTP/1.1 200 OK\r\nX-Big: " + hcFill + "\r\nContent-Length: 2\r\n\r\nok", fill: 11 << 20, close: true},
		hcCase{name: "resp_1xx_under_limit", transport: "proxy", method: "GET", path: "/", response: "HTTP/1.1 100 Continue\r\nX-Big: " + hcFill + "\r\n\r\n" + hcOK, fill: 10<<20 - 200},
		hcCase{name: "resp_1xx_over_limit", transport: "proxy", method: "GET", path: "/", response: "HTTP/1.1 100 Continue\r\nX-Big: " + hcFill + "\r\n\r\n" + hcOK, fill: 10<<20 + 10, close: true},
		get("resp_chunk_size_17_digits", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n10000000000000000\r\nab\r\n0\r\n\r\n"),
		get("resp_chunk_size_16_digits", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0000000000000002\r\nok\r\n0\r\n\r\n"),
		hcCase{name: "resp_chunk_too_much_non_data", transport: "proxy", method: "GET", path: "/", response: "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" + ext + "0\r\n\r\n", close: true},
		get("resp_te_gzip", "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n"),
		get("resp_te_identity", "HTTP/1.1 200 OK\r\nTransfer-Encoding: identity\r\nContent-Length: 2\r\n\r\nok"),
		hcCase{name: "dial_closed_port", transport: "proxy", method: "GET", path: "/", response: hcOK, dialClosed: true},
	)
	// Header lines with a CR at a line edge (Task 20 fix round: CI run
	// 52155347613's hubapi_answers inputs, without the harness's selector
	// byte, and the malformed-200 family of main's enroll
	// vault_header_trim.json): textproto's private trim strips SP and HT
	// only, so Go refuses each with "malformed MIME header line"; the
	// well-formed controls are read, a CR inside a key, a value or the
	// Content-Length is refused by both.
	for i, h := range []string{
		"485454502f312e3120333031204d6f76e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e582e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e50a436f6e2d4c656e6774683a20e5e5e5e5e59090909090e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5c1e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e50a436f6e74656e742d44656e6774683a2032300d0a0d742d4c656e6774683a2032300d0a0d0a7b226964223a2237227d",
		"485454502f312e3120333031204d6f76e5e5e5e5e5ffffffffffffff00e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e50a436f2a2a2a6e74656e742d44656e6774683a2032300d0a0d742d4c656e6774683a20e5e5e5e5e59090909090e5e5e5e5e5e5e5e56f6e74656e742d44656e6774683a2034300d0a0d742d4c656e6776683a2032300d0a0d0a7b226964223a2237227d",
		"485454502f312e3120333031204d6f76e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e50a436f6e74656e742d44656e6774683a2032300d0a0d742d4c656e6774683a20e5e5e5e5e59090909090e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e50a436f6e74656e742d44656e6774683a2032300d0a0d742d4c656e6774683a2032300d0a0d0a7b226964223a2237227d",
		"485454502f312e312034303920436f6e6674656e2d7469d9000000000000000000000000000000000000000000000000000000000000000000000000000000006f6e0a0d683a2031380d0a0d0a7b2273747465223a225c70656e64696e67227d",
		"485454502f312e3120333031204d6f76e5e5e5e5e5745454502f312e3120333031204d6f76e5e5e5e5e5742d44656e6774683a2032300d0a0d742d4c656e6774683a20e5e5e5e5e59090909090e5e5e5e5e5e5fbffffff74656e742d44656e6774683a2034300d0a0d742d44656e6774683a2032300d0a0d742d4c656e6774683a20e5e5e5e5e59090909090e5e5e5e5e5e5fbffffff74656e742d44656e6774683a2034300d0a0d742d4c656e6776683a2032300d0a0d0a7b226964223a2237227d",
	} {
		raw, err := hex.DecodeString(h)
		if err != nil {
			panic(err)
		}
		cs = append(cs, hcCase{name: fmt.Sprintf("resp_trim_fuzz_%d", i), transport: "hubapi", method: "POST", path: "/internal/confirmations/consume", body: `{"x":1}`, bodyMode: "sized", response: string(raw), close: true})
	}
	const tb = `{"id":"7"}`
	cl := "Content-Length: 10"
	for _, tc := range []struct{ name, head string }{
		{"lead_cr_key", "HTTP/1.1 200 OK\r\n\rX: y\r\n" + cl + "\r\n\r\n"},
		{"lead_cr_cl_key", "HTTP/1.1 200 OK\r\nX: y\r\n\r" + cl + "\r\n\r\n"},
		{"trail_cr_value", "HTTP/1.1 200 OK\r\nX: 1\r\r\n" + cl + "\r\n\r\n"},
		{"trail_cr_cl", "HTTP/1.1 200 OK\r\n" + cl + "\r\r\n\r\n"},
		{"trail_cr_te", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\r\n\r\n"},
		{"fold_trail_cr", "HTTP/1.1 200 OK\r\nX: a\r\n b\r\r\n" + cl + "\r\n\r\n"},
		{"fold_lead_cr", "HTTP/1.1 200 OK\r\nX: a\r\n \rb\r\n" + cl + "\r\n\r\n"},
		{"fold_trail_cr_cl", "HTTP/1.1 200 OK\r\nContent-Length:\r\n 10\r\r\n\r\n"},
		{"lf_only_lead_cr_key", "HTTP/1.1 200 OK\n\rX: y\n" + cl + "\n\n"},
		{"lf_only_lead_cr_cl_key", "HTTP/1.1 200 OK\nX: y\n\r" + cl + "\n\n"},
		{"lf_only_fold_lead_cr", "HTTP/1.1 200 OK\nX: a\n \rb\n" + cl + "\n\n"},
		{"lf_only_trail_cr_cr", "HTTP/1.1 200 OK\nX: 1\r\r\n" + cl + "\n\n"},
		{"ok_crlf", "HTTP/1.1 200 OK\r\n" + cl + "\r\n\r\n"},
		{"ok_lf_only", "HTTP/1.1 200 OK\n" + cl + "\n\n"},
		{"ok_fold", "HTTP/1.1 200 OK\r\nX: a\r\n b\r\n" + cl + "\r\n\r\n"},
		{"ok_ows_edges", "HTTP/1.1 200 OK\r\nX: \t y \t\r\n" + cl + " \t\r\n\r\n"},
		{"ok_fold_ows_cl", "HTTP/1.1 200 OK\r\nContent-Length:\r\n \t10 \t\r\n\r\n"},
		{"cl_fold_trailing_sp", "HTTP/1.1 200 OK\r\n" + cl + "\r\n \t\r\n\r\n"},
		{"mid_cr_key", "HTTP/1.1 200 OK\r\nX-Pr\robe: y\r\n" + cl + "\r\n\r\n"},
		{"mid_cr_value", "HTTP/1.1 200 OK\r\nX: a\rb\r\n" + cl + "\r\n\r\n"},
		{"mid_cr_cl", "HTTP/1.1 200 OK\r\nContent-Length: 1\r0\r\n\r\n"},
	} {
		body := tb
		if strings.Contains(tc.head, "chunked") {
			body = chunk(tb) + "0\r\n\r\n"
		}
		cs = append(cs, hcCase{name: "resp_trim_" + tc.name, transport: "hubapi", method: "POST", path: "/internal/confirmations/consume", body: `{"x":1}`, bodyMode: "sized", response: tc.head + body, close: true})
	}
	return cs
}

func TestOracleGocompatHTTPClient(t *testing.T) {
	seed := oracleSeed(t)
	cases := hcCases()
	seenNames := map[string]bool{}
	var out []map[string]any
	for _, c := range cases {
		if seenNames[c.name] {
			t.Fatalf("duplicate case %s", c.name)
		}
		seenNames[c.name] = true
		out = append(out, hcRun(t, c))
	}
	if len(out) == 0 {
		t.Fatal(errors.New("no cases"))
	}
	writeVectors(t, "gocompat/http_client_mcp.json.gz", map[string]any{"seed": seed, "cases": out})
}
