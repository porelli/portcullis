package main

// The status port (statusport.go): newStatusServer(file) behind
// newBoundedListener (4 slots, the per-connection deadline shortened to
// spDeadline so a stalled request ends within the case), answering a raw
// request corpus over the status file's states. Written to
// tests/vectors/statusport.json and replayed by tests/statusport.rs.
//
// The server's own mechanics (timeouts, header limit, keep-alives off,
// the clamp) are gocompat's http_server_wg vector ("status" servers);
// this one pins statusHandler and readStatus on that server:
//   - the request corpus (methods, paths, raw paths, queries, the
//     absolute form, HTTP/1.0, pipelining, bodies, oversize heads) on a
//     plain document;
//   - GET /v1/status over every file state: absent (the file, or its
//     parent), a parent that is a file, empty, a document, binary bytes,
//     unreadable (mode 0; needs a non-root user), a symlink (to a file,
//     dangling, to a directory), a FIFO, a unix socket, a directory,
//     /dev/null, and sizes 4 MiB - 1, 4 MiB and 4 MiB + 1;
//   - a few method / path refusals over the absent file (the method and
//     path checks come before the read).
//
// Out = every byte read until EOF, a reset or spWait ("open"), each Date
// line replaced by "Date: *"; an out longer than 16 KiB is stored as its
// sha256 and length.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"syscall"
	"testing"
	"time"

	"github.com/portcullis/wg/internal/oracle"
)

// spDeadline: the per-connection deadline the cases' servers use.
const spDeadline = 1500 * time.Millisecond

// spWait: how long the client reads after writing the request.
const spWait = 5 * time.Second

// spDoc: the plain document's bytes (what status.Write would leave).
const spDoc = `{"version":1,"written":"2026-12-23T10:00:00Z","mode":"apps","edge":{"ok":true,"error":""},"people":null,"link":null}` + "\n"

type spCase struct {
	Name    string `json:"name"`
	State   string `json:"state"`
	Request string `json:"request"` // hex
	Out     string `json:"out,omitempty"`
	OutSHA  string `json:"out_sha256,omitempty"`
	OutLen  int    `json:"out_len"`
	End     string `json:"end"`
}

// spSized: n bytes of the size states' pattern.
func spSized(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i % 251)
	}
	return b
}

// spState makes the file state in dir and returns the path the server
// reads.
func spState(t *testing.T, dir, state string) string {
	t.Helper()
	file := filepath.Join(dir, "status.json")
	write := func(p string, b []byte, mode os.FileMode) {
		if err := os.WriteFile(p, b, mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
	}
	switch state {
	case "absent":
	case "absent_parent":
		return filepath.Join(dir, "missing", "status.json")
	case "parent_is_file":
		write(filepath.Join(dir, "f"), []byte(spDoc), 0o640)
		return filepath.Join(dir, "f", "status.json")
	case "empty":
		write(file, nil, 0o640)
	case "doc":
		write(file, []byte(spDoc), 0o640)
	case "binary":
		b := make([]byte, 256)
		for i := range b {
			b[i] = byte(i)
		}
		write(file, b, 0o640)
	case "unreadable":
		write(file, []byte(spDoc), 0)
	case "symlink":
		write(filepath.Join(dir, "other.json"), []byte(`{"secret":1}`), 0o640)
		if err := os.Symlink(filepath.Join(dir, "other.json"), file); err != nil {
			t.Fatal(err)
		}
	case "symlink_dangling":
		if err := os.Symlink(filepath.Join(dir, "nothing.json"), file); err != nil {
			t.Fatal(err)
		}
	case "symlink_dir":
		if err := os.Mkdir(filepath.Join(dir, "d"), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(dir, "d"), file); err != nil {
			t.Fatal(err)
		}
	case "fifo":
		if err := syscall.Mkfifo(file, 0o640); err != nil {
			t.Fatal(err)
		}
	case "socket":
		ln, err := net.Listen("unix", file)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
	case "directory":
		if err := os.Mkdir(file, 0o750); err != nil {
			t.Fatal(err)
		}
	case "dev_null":
		return "/dev/null"
	case "size_4mib_minus1":
		write(file, spSized(statusMax-1), 0o640)
	case "size_4mib":
		write(file, spSized(statusMax), 0o640)
	case "size_4mib_plus1":
		write(file, spSized(statusMax+1), 0o640)
	default:
		t.Fatalf("unknown state %q", state)
	}
	return file
}

// spCorpus: the cases (see the file comment).
func spCorpus() []spCase {
	var out []spCase
	add := func(name, state, req string) {
		out = append(out, spCase{Name: name, State: state, Request: hex.EncodeToString([]byte(req))})
	}
	get := func(target string) string { return "GET " + target + " HTTP/1.1\r\nHost: x\r\n\r\n" }
	for _, m := range []string{"POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE", "FOO", "get", "Get"} {
		add("method_"+m, "doc", m+" /v1/status HTTP/1.1\r\nHost: x\r\n\r\n")
	}
	add("method_POST_body", "doc", "POST /v1/status HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\nhello")
	add("method_CONNECT_path", "doc", "CONNECT /v1/status HTTP/1.1\r\nHost: x\r\n\r\n")
	add("method_CONNECT_host", "doc", "CONNECT x:443 HTTP/1.1\r\nHost: x:443\r\n\r\n")
	add("options_star", "doc", "OPTIONS * HTTP/1.1\r\nHost: x\r\n\r\n")
	for name, target := range map[string]string{
		"root":             "/",
		"trailing_slash":   "/v1/status/",
		"log":              "/v1/log",
		"metrics":          "/metrics",
		"query":            "/v1/status?x=1",
		"empty_query":      "/v1/status?",
		"fragment":         "/v1/status#x",
		"escaped_s":        "/v1/%73tatus",
		"escaped_u":        "/v1/stat%75s",
		"escaped_slash":    "/v1/status%2F",
		"double_escape":    "/v1/%2573tatus",
		"escaped_nul":      "/v1/status%00",
		"bad_escape":       "/v1/status%zz",
		"double_slash":     "//v1/status",
		"inner_slash":      "/v1//status",
		"dot":              "/v1/./status",
		"dotdot":           "/v1/../v1/status",
		"upper":            "/V1/STATUS",
		"semicolon":        "/v1/status;x",
		"star":             "*",
		"absolute":         "http://x/v1/status",
		"absolute_https":   "https://x/v1/status",
		"absolute_query":   "http://x/v1/status?a",
		"absolute_noslash": "http://x",
		"no_slash":         "v1/status",
	} {
		add("path_"+name, "doc", get(target))
	}
	add("http10", "doc", "GET /v1/status HTTP/1.0\r\n\r\n")
	add("http10_keepalive", "doc", "GET /v1/status HTTP/1.0\r\nConnection: keep-alive\r\n\r\n")
	add("http11_keepalive", "doc", "GET /v1/status HTTP/1.1\r\nHost: x\r\nConnection: keep-alive\r\n\r\n")
	add("http11_close", "doc", "GET /v1/status HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
	add("http11_no_host", "doc", "GET /v1/status HTTP/1.1\r\n\r\n")
	add("http11_two_hosts", "doc", "GET /v1/status HTTP/1.1\r\nHost: x\r\nHost: y\r\n\r\n")
	add("http2_version", "doc", "GET /v1/status HTTP/2.0\r\nHost: x\r\n\r\n")
	add("http09", "doc", "GET /v1/status\r\n\r\n")
	add("garbage", "doc", "GARBAGE\r\n\r\n")
	add("pipelined", "doc", get("/v1/status")+get("/v1/status"))
	add("pipelined_404_first", "doc", get("/nope")+get("/v1/status"))
	add("get_body", "doc", "GET /v1/status HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\nhello")
	add("get_short_body", "doc", "GET /v1/status HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\nhe")
	add("get_chunked", "doc", "GET /v1/status HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n")
	add("get_expect", "doc", "GET /v1/status HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\nExpect: 100-continue\r\n\r\n")
	add("get_bad_expect", "doc", "GET /v1/status HTTP/1.1\r\nHost: x\r\nExpect: frob\r\n\r\n")
	add("get_head_16k", "doc", "GET /v1/status HTTP/1.1\r\nHost: x\r\nX-Pad: "+string(bytes.Repeat([]byte("a"), 16<<10))+"\r\n\r\n")
	add("get_head_21k", "doc", "GET /v1/status HTTP/1.1\r\nHost: x\r\nX-Pad: "+string(bytes.Repeat([]byte("a"), 21<<10))+"\r\n\r\n")
	add("stall_header", "doc", "GET /v1/status HTTP/1.1\r\nHost: x\r\n")
	add("stall_nothing", "doc", "")
	for _, st := range []string{"absent", "absent_parent", "parent_is_file", "empty", "doc", "binary", "unreadable",
		"symlink", "symlink_dangling", "symlink_dir", "fifo", "socket", "directory", "dev_null",
		"size_4mib_minus1", "size_4mib", "size_4mib_plus1"} {
		add("state_"+st, st, get("/v1/status"))
		add("state_"+st+"_head", st, "HEAD /v1/status HTTP/1.1\r\nHost: x\r\n\r\n")
	}
	add("absent_404", "absent", get("/v1/log"))
	add("absent_query", "absent", get("/v1/status?x"))
	add("absent_http10", "absent", "GET /v1/status HTTP/1.0\r\n\r\n")
	add("symlink_404", "symlink", get("/v1/log"))
	return out
}

// spRun serves one case on a fresh server and reads its answer.
func spRun(t *testing.T, c *spCase) {
	t.Helper()
	file := spState(t, t.TempDir(), c.State)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := newStatusServer(file)
	go func() {
		_ = srv.Serve(newBoundedListener(ln, statusMaxConns, func() time.Duration { return spDeadline }))
	}()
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
	_ = conn.SetReadDeadline(time.Now().Add(spWait))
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
	b := wgDateLine.ReplaceAll(out.Bytes(), []byte("Date: *\r\n"))
	c.OutLen = len(b)
	if len(b) > 16<<10 {
		sum := sha256.Sum256(b)
		c.OutSHA = hex.EncodeToString(sum[:])
	} else {
		c.Out = hex.EncodeToString(b)
	}
}

func generateStatusport(t *testing.T, ctx *oracle.Context) {
	if os.Geteuid() == 0 {
		preconditionSkip(t, "statusport: the unreadable state needs a non-root user")
	}
	cases := spCorpus()
	// Sorted by name: the corpus map's order is random.
	sort.Slice(cases, func(a, b int) bool { return cases[a].Name < cases[b].Name })
	// The group returns once every parallel case has finished.
	t.Run("cases", func(t *testing.T) {
		for i := range cases {
			t.Run(cases[i].Name, func(t *testing.T) {
				t.Parallel()
				spRun(t, &cases[i])
			})
		}
	})
	if t.Failed() {
		return
	}
	ctx.WriteVectors(t, "statusport", map[string]any{
		"go":          goMinor(),
		"deadline_ms": spDeadline.Milliseconds(),
		"cases":       cases,
	})
}
