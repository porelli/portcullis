package main

// oracle_httpstream_test.go: TestOracleGocompatHTTPServerStream pins
// gocompat::http::server's streaming side (Task 5, spec "gocompat
// additions": Flush, the header snapshot, ResponseController.
// SetReadDeadline, Context().Done() on a disconnect) on Go's net/http
// server as the gate builds it (gocompat/http_server_stream.json.gz,
// ruling D21).
//
// Every case runs a fresh server on 127.0.0.1 with the gate's own
// settings, taken from the gate's own constructors:
//
//   - main: newServer (main.go: ReadHeaderTimeout 10 s, ReadTimeout 60 s,
//     IdleTimeout 120 s, MaxHeaderBytes 64 KiB);
//   - log: newLogServer (logport.go: 10 s / 10 s, WriteTimeout 30 s,
//     MaxHeaderBytes 16 KiB, keep-alives off) on newBoundedListener
//     (logMaxConns, each connection clamped to logDeadline).
//
// The handler is a small program (ops, run for every request of the
// case): header Set / Add / Del, WriteHeader, Write of n pattern bytes or
// of a text, Flush (http.Flusher, as gate.go / bridge.go / aggregate.go /
// proxy.go flush), ResponseController.SetReadDeadline (now + ms; 0 = the
// zero time), io.ReadAll of the body, the gate's body read (main.go's
// newHandler: SetReadDeadline, ReadAll(LimitReader(body, 8 MiB + 1)), 408
// "request body too slow" on a timeout, 400 on another error), a select
// on Context().Done() against a timer, a pause, http.Error.
//
// A raw client writes the case's steps (after a delay each: bytes, a
// half-close, or a full close), reads with an optional slow pace (at most
// read_chunk bytes per read, read_delay_ms between reads) until EOF, an
// error or its read deadline (start + the steps' delays + wait_ms), and
// notes how many bytes it had read at each snap time. Recorded, never a
// wall-clock duration: the bytes read (Date by shape), how the read ended
// (eof | open | closed | reset), the byte counts at the snaps, and the
// handler's events in order (each Write's result class, each read's byte
// count and error class, whether Done or the timer won). Every delay is a
// multiple of 10 ms and every outcome is at least 200 ms from the time
// that decides it, so a loaded host doesn't change a vector; the Rust
// replay runs on tokio's paused clock.

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

type ssStep struct {
	delayMs int
	data    string
	shut    bool // CloseWrite
	close   bool // Close (the client stops reading)
}

type ssCase struct {
	name        string
	server      string // main | log
	steps       []ssStep
	ops         []string
	snaps       []int // ms after the start
	waitMs      int
	readChunk   int // 0 = 32 KiB reads
	readDelayMs int
	readStartMs int // the client's first read, ms after the start (0 = at once)
	outHead     int // record only the first N bytes read, Date normalised, and snapshot counts capped at N (0 = all): what a full socket buffer holds is the OS's
}

type ssRec struct {
	mu     sync.Mutex
	events []string
	active atomic.Int64
}

func (r *ssRec) add(e string) {
	r.mu.Lock()
	r.events = append(r.events, e)
	r.mu.Unlock()
}

// ssPattern: n bytes 'a'..'z' repeating.
func ssPattern(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte('a' + i%26)
	}
	return b
}

func ssWriteClass(err error) string {
	switch {
	case err == nil:
		return "ok"
	case errors.Is(err, http.ErrBodyNotAllowed):
		return "notallowed"
	case errors.Is(err, http.ErrContentLength):
		return "contentlength"
	}
	return "conn"
}

func ssReadClass(err error) string {
	if err == nil {
		return "nil"
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "timeout"
	}
	return "err"
}

func ssAtoi(s string) int {
	n, err := strconv.Atoi(s)
	if err != nil {
		panic("ss: bad number " + s)
	}
	return n
}

func ssHandler(rec *ssRec, ops []string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.active.Add(1)
		defer rec.active.Add(-1)
		for _, op := range ops {
			f := strings.SplitN(op, " ", 3)
			arg := func(i int) string {
				if i < len(f) {
					return f[i]
				}
				return ""
			}
			switch f[0] {
			case "set":
				w.Header().Set(arg(1), arg(2))
			case "add":
				w.Header().Add(arg(1), arg(2))
			case "del":
				w.Header().Del(arg(1))
			case "wh":
				w.WriteHeader(ssAtoi(arg(1)))
			case "w":
				n := ssAtoi(arg(1))
				_, err := w.Write(ssPattern(n))
				rec.add(fmt.Sprintf("w %d %s", n, ssWriteClass(err)))
			case "wloop":
				// Up to N writes of SIZE bytes, stopping at the first error:
				// its class only (how many fit is the OS's buffers).
				p := ssPattern(ssAtoi(arg(1)))
				class := "ok"
				for i := 0; i < ssAtoi(arg(2)); i++ {
					if _, err := w.Write(p); err != nil {
						class = ssWriteClass(err)
						break
					}
				}
				rec.add("wloop " + class)
			case "wtext":
				text := strings.TrimPrefix(op, "wtext ")
				_, err := io.WriteString(w, text)
				rec.add(fmt.Sprintf("w %d %s", len(text), ssWriteClass(err)))
			case "flush":
				w.(http.Flusher).Flush()
			case "rd":
				var dl time.Time
				if ms := ssAtoi(arg(1)); ms > 0 {
					dl = time.Now().Add(time.Duration(ms) * time.Millisecond)
				}
				_ = http.NewResponseController(w).SetReadDeadline(dl)
			case "read":
				b, err := io.ReadAll(r.Body)
				rec.add(fmt.Sprintf("read %d %s", len(b), ssReadClass(err)))
			case "readgate":
				// main.go newHandler, with the gate's default 8 MiB cap.
				const max = 8 << 20
				_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(time.Duration(ssAtoi(arg(1))) * time.Millisecond))
				body, err := io.ReadAll(io.LimitReader(r.Body, max+1))
				rec.add(fmt.Sprintf("readgate %d %s", len(body), ssReadClass(err)))
				if err != nil {
					var ne net.Error
					if errors.As(err, &ne) && ne.Timeout() {
						http.Error(w, "request body too slow", http.StatusRequestTimeout)
						return
					}
					http.Error(w, "cannot read the request", http.StatusBadRequest)
					return
				}
			case "done":
				select {
				case <-r.Context().Done():
					rec.add("done")
				case <-time.After(time.Duration(ssAtoi(arg(1))) * time.Millisecond):
					rec.add("timer")
				}
			case "pause":
				time.Sleep(time.Duration(ssAtoi(arg(1))) * time.Millisecond)
			case "error":
				http.Error(w, arg(2), ssAtoi(arg(1)))
			default:
				panic("ss: unknown op " + op)
			}
		}
	})
}

var ssDateRe = regexp.MustCompile(`Date: (Mon|Tue|Wed|Thu|Fri|Sat|Sun), [0-3][0-9] (Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) [0-9]{4} [0-2][0-9]:[0-5][0-9]:[0-6][0-9] GMT\r\n`)

// ssRun runs one case (from its own goroutine: failures are t.Errorf and
// a nil result).
func ssRun(t *testing.T, c ssCase) map[string]any {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Errorf("%s: %v", c.name, err)
		return nil
	}
	rec := &ssRec{}
	h := ssHandler(rec, c.ops)
	var srv *http.Server
	var l net.Listener = ln
	switch c.server {
	case "main":
		srv = newServer("", h)
	case "log":
		srv = newLogServer("", "")
		srv.Handler = h
		l = newBoundedListener(ln, logMaxConns, func() time.Duration { return logDeadline })
	default:
		t.Errorf("ss: unknown server %s", c.server)
		return nil
	}
	go func() { _ = srv.Serve(l) }()
	defer srv.Close()

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Errorf("%s: %v", c.name, err)
		return nil
	}
	start := time.Now()
	total := 0
	for _, s := range c.steps {
		total += s.delayMs
	}
	var mu sync.Mutex
	var out []byte
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for _, s := range c.steps {
			time.Sleep(time.Duration(s.delayMs) * time.Millisecond)
			if s.data != "" {
				_, _ = io.WriteString(conn, s.data)
			}
			if s.shut {
				_ = conn.(*net.TCPConn).CloseWrite()
			}
			if s.close {
				_ = conn.Close()
				return
			}
		}
	}()
	snapLens := []int{}
	snapEnds := []bool{}
	ended := false
	go func() {
		defer wg.Done()
		for _, ms := range c.snaps {
			time.Sleep(time.Until(start.Add(time.Duration(ms) * time.Millisecond)))
			mu.Lock()
			n := len(out)
			if c.outHead > 0 && n > c.outHead {
				n = c.outHead
			}
			snapLens = append(snapLens, n)
			snapEnds = append(snapEnds, ended)
			mu.Unlock()
		}
	}()
	_ = conn.SetReadDeadline(start.Add(time.Duration(total+c.waitMs) * time.Millisecond))
	size := c.readChunk
	if size == 0 {
		size = 32 << 10
	}
	buf := make([]byte, size)
	if c.readStartMs > 0 {
		time.Sleep(time.Until(start.Add(time.Duration(c.readStartMs) * time.Millisecond)))
	}
	end := ""
	for end == "" {
		n, err := conn.Read(buf)
		mu.Lock()
		out = append(out, buf[:n]...)
		ended = err != nil
		mu.Unlock()
		var ne net.Error
		switch {
		case err == nil:
		case errors.Is(err, io.EOF):
			end = "eof"
		case errors.Is(err, net.ErrClosed):
			end = "closed"
		case errors.As(err, &ne) && ne.Timeout():
			end = "open"
		case errors.Is(err, syscall.ECONNRESET):
			end = "reset"
		default:
			t.Errorf("%s: read: %v", c.name, err)
			end = "error"
		}
		if err == nil && c.readDelayMs > 0 {
			time.Sleep(time.Duration(c.readDelayMs) * time.Millisecond)
		}
	}
	_ = conn.Close()
	wg.Wait()
	for i := 0; i < 2000 && rec.active.Load() > 0; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if rec.active.Load() > 0 {
		t.Errorf("%s: the handler is still running", c.name)
		return nil
	}
	rec.mu.Lock()
	events := append([]string{}, rec.events...)
	rec.mu.Unlock()
	steps := []map[string]any{}
	for _, s := range c.steps {
		steps = append(steps, map[string]any{"delay_ms": s.delayMs, "data": hex.EncodeToString([]byte(s.data)), "shut": s.shut, "close": s.close})
	}
	mu.Lock()
	defer mu.Unlock()
	norm := ssDateRe.ReplaceAll(out, []byte("Date: *\r\n"))
	if c.outHead > 0 && len(norm) > c.outHead {
		norm = norm[:c.outHead]
	}
	return map[string]any{
		"name":          c.name,
		"server":        c.server,
		"steps":         steps,
		"ops":           c.ops,
		"snaps":         c.snaps,
		"wait_ms":       c.waitMs,
		"read_chunk":    c.readChunk,
		"read_delay_ms": c.readDelayMs,
		"read_start_ms": c.readStartMs,
		"out_head":      c.outHead,
		"out":           hex.EncodeToString(norm),
		"end":           end,
		"snap_lens":     snapLens,
		"snap_ends":     snapEnds,
		"events":        events,
	}
}

func ssCases() []ssCase {
	const get = "GET / HTTP/1.1\r\nHost: x\r\n\r\n"
	one := func(data string) []ssStep { return []ssStep{{data: data}} }
	post := func(n int) string {
		return "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: " + strconv.Itoa(n) + "\r\n\r\n"
	}
	var cs []ssCase
	add := func(c ssCase) {
		if c.server == "" {
			c.server = "main"
		}
		if c.waitMs == 0 {
			c.waitMs = 1000
		}
		cs = append(cs, c)
	}
	// Framing: Flush before the body's length is known, the 2048-byte
	// buffer, an explicit Content-Length, bodies a status or HEAD forbid.
	add(ssCase{name: "flush_then_write", steps: one(get), ops: []string{"set Content-Type text/plain", "flush", "pause 400", "wtext hello"}, snaps: []int{200}})
	add(ssCase{name: "flush_twice_no_write", steps: one(get), ops: []string{"flush", "flush"}})
	add(ssCase{name: "many_small_flushes", steps: one(get), ops: []string{"wtext a", "flush", "wtext bb", "flush", "wtext ccc"}})
	for _, n := range []int{1, 2047, 2048, 2049, 4096, 70000} {
		add(ssCase{name: "write_" + strconv.Itoa(n), steps: one(get), ops: []string{"w " + strconv.Itoa(n)}})
	}
	add(ssCase{name: "write_1000_then_1049", steps: one(get), ops: []string{"w 1000", "w 1049"}})
	add(ssCase{name: "write_2048_then_flush", steps: one(get), ops: []string{"w 2048", "flush"}})
	add(ssCase{name: "write_10_flush_write_3000", steps: one(get), ops: []string{"w 10", "flush", "w 3000"}})
	add(ssCase{name: "content_length_then_flush", steps: one(get), ops: []string{"set Content-Length 5", "flush", "wtext hello"}})
	add(ssCase{name: "content_length_overflow", steps: one(get), ops: []string{"set Content-Length 3", "wtext hello", "wtext x"}})
	add(ssCase{name: "content_length_short_after_flush", steps: one(get), ops: []string{"set Content-Length 9", "flush", "wtext abc"}})
	add(ssCase{name: "te_identity_flush", steps: one(get), ops: []string{"set Transfer-Encoding identity", "flush", "wtext abc"}})
	add(ssCase{name: "status_204_write", steps: one(get), ops: []string{"wh 204", "wtext x", "flush"}})
	add(ssCase{name: "status_304_flush", steps: one(get), ops: []string{"set Content-Type a/b", "set Content-Length 7", "wh 304", "flush"}})
	add(ssCase{name: "head_flush", steps: one("HEAD / HTTP/1.1\r\nHost: x\r\n\r\n"), ops: []string{"set Content-Type text/plain", "flush", "wtext hello"}})
	add(ssCase{name: "http10_flush", steps: one("GET / HTTP/1.0\r\n\r\n"), ops: []string{"flush", "wtext abc"}})
	add(ssCase{name: "http10_keepalive_flush", steps: one("GET / HTTP/1.0\r\nConnection: keep-alive\r\n\r\n"), ops: []string{"flush", "wtext abc"}})
	add(ssCase{name: "http10_keepalive_length_flush", steps: one("GET / HTTP/1.0\r\nConnection: keep-alive\r\n\r\n"), ops: []string{"set Content-Length 3", "set Connection keep-alive", "flush", "wtext abc"}})
	add(ssCase{name: "connection_close_flush", steps: one("GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"), ops: []string{"flush", "wtext abc"}})
	add(ssCase{name: "sniff_after_flush", steps: one(get), ops: []string{"flush", "wtext <html><body>x"}})
	add(ssCase{name: "sniff_before_flush", steps: one(get), ops: []string{"wtext <html><body>x", "flush"}})
	add(ssCase{name: "flush_after_write_header", steps: one(get), ops: []string{"wh 201", "flush", "wtext a"}})
	add(ssCase{name: "superfluous_write_header", steps: one(get), ops: []string{"flush", "wh 500", "wtext a"}})
	add(ssCase{name: "error_after_flush", steps: one(get), ops: []string{"flush", "error 500 boom"}})
	// The header snapshot: what the handler sets after WriteHeader (or the
	// first Write) is not sent, except trailers.
	add(ssCase{name: "header_snapshot_at_first_write", steps: one(get), ops: []string{"set X-A 1", "wtext hi", "set X-A 2", "set X-B 3"}})
	add(ssCase{name: "header_snapshot_at_write_header", steps: one(get), ops: []string{"wh 202", "set X-A 1", "wtext a", "flush"}})
	add(ssCase{name: "header_set_after_flush", steps: one(get), ops: []string{"flush", "set X-Late v", "wtext a"}})
	add(ssCase{name: "header_del_after_write", steps: one(get), ops: []string{"set X-A 1", "add X-A 2", "w 3000", "del X-A"}})
	add(ssCase{name: "trailer_declared_then_flush", steps: one(get), ops: []string{"set Trailer X-T", "flush", "wtext a", "set X-T v"}})
	add(ssCase{name: "trailer_prefix_after_flush", steps: one(get), ops: []string{"wtext a", "flush", "set Trailer:X-P v"}})
	add(ssCase{name: "trailer_declared_short_body", steps: one(get), ops: []string{"set Trailer X-T", "wtext a", "set X-T v"}})
	// What reaches the wire before the handler returns: conn.bufw's 4 KiB.
	add(ssCase{name: "write_3000_pause", steps: one(get), ops: []string{"w 3000", "pause 600", "wtext z"}, snaps: []int{300}})
	add(ssCase{name: "write_5000_pause", steps: one(get), ops: []string{"w 5000", "pause 600", "wtext z"}, snaps: []int{300}})
	add(ssCase{name: "write_9000_pause", steps: one(get), ops: []string{"w 1500", "w 9000", "pause 600", "wtext z"}, snaps: []int{300}})
	add(ssCase{name: "write_1000_flush_pause", steps: one(get), ops: []string{"w 1000", "flush", "pause 600", "w 1000"}, snaps: []int{300}})
	add(ssCase{name: "header_4000_flush_pause", steps: one(get), ops: []string{"set X-Big " + strings.Repeat("v", 4000), "set X-Big2 " + strings.Repeat("w", 9000), "flush", "pause 600"}, snaps: []int{300}})
	// A slow reader: everything arrives, in order.
	var big []string
	for i := 0; i < 32; i++ {
		big = append(big, "w 32768", "flush")
	}
	add(ssCase{name: "slow_reader_1mib", steps: one(get), ops: big, readChunk: 16384, readDelayMs: 10, waitMs: 3000})
	add(ssCase{name: "slow_reader_unflushed", steps: one(get), ops: []string{"w 300000"}, readChunk: 8192, readDelayMs: 10, waitMs: 3000})
	// Keep-alive after a streamed answer.
	add(ssCase{name: "keepalive_after_chunked", steps: []ssStep{{data: get}, {delayMs: 400, data: get}}, ops: []string{"w 2049"}})
	add(ssCase{name: "keepalive_after_flush", steps: []ssStep{{data: get}, {delayMs: 400, data: get}}, ops: []string{"flush", "wtext a"}})
	// 100-continue against Flush.
	add(ssCase{name: "expect_flush_then_read", steps: []ssStep{{data: "POST / HTTP/1.1\r\nHost: x\r\nExpect: 100-continue\r\nContent-Length: 5\r\n\r\n"}, {delayMs: 300, data: "hello"}}, ops: []string{"flush", "read", "wtext ok"}})
	add(ssCase{name: "expect_read_then_flush", steps: []ssStep{{data: "POST / HTTP/1.1\r\nHost: x\r\nExpect: 100-continue\r\nContent-Length: 5\r\n\r\n"}, {delayMs: 300, data: "hello"}}, ops: []string{"read", "flush", "wtext ok"}})
	// The gate's body read under SetReadDeadline (main.go): 408.
	add(ssCase{name: "readgate_slow_body_408", steps: []ssStep{{data: post(10)}, {delayMs: 800, data: "0123456789"}}, ops: []string{"readgate 300", "wtext unreachable"}})
	add(ssCase{name: "readgate_partial_body_408", steps: []ssStep{{data: post(10) + "01234"}, {delayMs: 800, data: "56789"}}, ops: []string{"readgate 300", "wtext unreachable"}})
	add(ssCase{name: "readgate_in_time", steps: []ssStep{{data: post(10) + "0123456789"}}, ops: []string{"readgate 300", "wtext ok"}})
	add(ssCase{name: "readgate_in_time_then_late", steps: []ssStep{{data: post(4)}, {delayMs: 100, data: "abcd"}}, ops: []string{"readgate 400", "wtext ok"}})
	add(ssCase{name: "readgate_chunked_slow_end", steps: []ssStep{{data: "POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n"}, {delayMs: 800, data: "0\r\n\r\n"}}, ops: []string{"readgate 300", "wtext unreachable"}})
	add(ssCase{name: "readgate_body_cut", steps: []ssStep{{data: post(10) + "012"}, {delayMs: 100, shut: true}}, ops: []string{"readgate 600", "wtext unreachable"}})
	add(ssCase{name: "read_deadline_past", steps: []ssStep{{data: post(4)}, {delayMs: 300, data: "abcd"}}, ops: []string{"rd 100", "pause 300", "read", "wtext x"}})
	add(ssCase{name: "read_deadline_cleared", steps: []ssStep{{data: post(4)}, {delayMs: 500, data: "abcd"}}, ops: []string{"rd 200", "rd 0", "read", "wtext x"}})
	// Context().Done(): the background read past the body sees the client
	// go away, or a read deadline the handler set after it started pass
	// (startBackgroundRead clears the deadline: one set before the body's
	// end, or ReadTimeout's, never cancels).
	add(ssCase{name: "done_timer_idle", steps: one(get), ops: []string{"done 600", "wtext x"}})
	add(ssCase{name: "done_client_shut", steps: []ssStep{{data: get}, {delayMs: 300, shut: true}}, ops: []string{"done 2000", "wtext after"}})
	add(ssCase{name: "done_client_close", steps: []ssStep{{data: get}, {delayMs: 300, close: true}}, ops: []string{"done 2000"}})
	add(ssCase{name: "done_client_close_mid_stream", steps: []ssStep{{data: get}, {delayMs: 400, close: true}}, ops: []string{"flush", "wtext a", "flush", "done 1500", "wtext b"}, snaps: []int{200}})
	add(ssCase{name: "done_body_unread", steps: []ssStep{{data: post(5) + "hello"}, {delayMs: 300, shut: true}}, ops: []string{"done 800", "wtext x"}})
	add(ssCase{name: "done_body_partly_read", steps: []ssStep{{data: "POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nab\r\n"}, {delayMs: 300, shut: true}}, ops: []string{"done 800", "wtext x"}})
	add(ssCase{name: "done_after_body_read", steps: []ssStep{{data: post(2) + "ab"}, {delayMs: 300, shut: true}}, ops: []string{"read", "done 2000", "wtext x"}})
	add(ssCase{name: "done_after_chunked_body", steps: []ssStep{{data: "POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nab\r\n0\r\n\r\n"}, {delayMs: 300, shut: true}}, ops: []string{"read", "done 2000", "wtext x"}})
	add(ssCase{name: "done_pipelined", steps: one(get + get), ops: []string{"done 600", "wtext x"}, waitMs: 1600})
	add(ssCase{name: "done_stream_then_shut", steps: []ssStep{{data: get}, {delayMs: 300, shut: true}}, ops: []string{"flush", "wtext a", "flush", "done 2000", "wtext b"}})
	add(ssCase{name: "done_read_deadline_before_body_end", steps: one(post(2) + "ab"), ops: []string{"rd 400", "read", "done 1500", "wtext after"}, waitMs: 2500})
	add(ssCase{name: "done_read_deadline_after_body_end", steps: one(post(2) + "ab"), ops: []string{"read", "rd 400", "done 1500", "wtext after"}})
	add(ssCase{name: "done_read_deadline_cleared", steps: one(post(2) + "ab"), ops: []string{"read", "rd 400", "rd 0", "done 800", "wtext after"}})
	add(ssCase{name: "done_read_deadline_moved", steps: one(get), ops: []string{"rd 300", "rd 900", "done 1500", "wtext after"}, waitMs: 2000})
	add(ssCase{name: "done_gate_shape", steps: one(post(2) + "ab"), ops: []string{"readgate 400", "flush", "wtext a", "flush", "done 1500", "wtext b"}, waitMs: 2500})
	add(ssCase{name: "done_client_gone_at_its_deadline", steps: one(post(2) + "ab"), ops: []string{"readgate 400", "flush", "wtext a", "flush", "done 1500", "wtext b"}, snaps: []int{700}})
	// The log port: not Done at its ReadTimeout (10 s; the background
	// read cleared it), Done at a deadline the handler sets (clamped to
	// the slot's end); Flush with keep-alives off.
	add(ssCase{name: "log_done_read_timeout", server: "log", steps: one(get), ops: []string{"done 10500", "wtext x"}, waitMs: 11500})
	add(ssCase{name: "log_done_handler_deadline", server: "log", steps: one(get), ops: []string{"rd 400", "done 1500", "wtext x"}})
	add(ssCase{name: "log_flush", server: "log", steps: one(get), ops: []string{"set Cache-Control no-store", "flush", "wtext a"}})
	add(ssCase{name: "log_done_client_shut", server: "log", steps: []ssStep{{data: get}, {delayMs: 300, shut: true}}, ops: []string{"done 2000", "wtext x"}})
	// A client that reads nothing until past the 30 s WriteTimeout (and
	// the slot's end): the blocked write fails, chunkWriter.Write closes
	// the socket at once and the handler runs on for 4 s. The client
	// sees EOF as soon as it drains (snap_ends at 33 s), not at the
	// handler's end; Done has fired; later writes fail.
	add(ssCase{name: "log_write_timeout_closes", server: "log", steps: one(get), ops: []string{"wloop 65536 4096", "done 100", "pause 4000", "w 10"}, readStartMs: 31000, snaps: []int{29000, 33000}, outHead: 160, waitMs: 36000})
	return cs
}

func TestOracleGocompatHTTPServerStream(t *testing.T) {
	seed := oracleSeed(t)
	cases := ssCases()
	seen := map[string]bool{}
	for _, c := range cases {
		if seen[c.name] {
			t.Fatalf("duplicate case %s", c.name)
		}
		seen[c.name] = true
	}
	// Cases run side by side (each on its own server and client), so the
	// log port's 10 s case doesn't add up with the rest.
	out := make([]map[string]any, len(cases))
	var wg sync.WaitGroup
	for i, c := range cases {
		wg.Add(1)
		go func() {
			defer wg.Done()
			out[i] = ssRun(t, c)
		}()
	}
	wg.Wait()
	if t.Failed() {
		t.FailNow()
	}
	if len(out) == 0 {
		t.Fatal(errors.New("no cases"))
	}
	writeVectors(t, "gocompat/http_server_stream.json.gz", map[string]any{"seed": seed, "cases": out})
}
