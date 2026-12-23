package main

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"testing"
)

// ---------------------------------------------------------------- body sweeps
//
// Where Go's decoder stops reading a request body decides what the server
// does after the handler (Go 1.27.4 writeHeader on w.reqBody): 256 KiB or
// more left (Content-Length) closes the connection, a chunked body is
// drained up to 256 KiB + 1, and under Expect: 100-continue the
// connection closes unless the body was read to its EOF. Go's decoder
// reads through the connection's 4 KiB bufio.Reader, whose short reads
// depend on how much of the body came in with the request head, so the
// header length and the depth of the decoder's error move Go's position.
// The sweep finds, for each header pad, error depth, framing and Expect,
// the first body length L whose answer closes the connection (Go's
// position + 256 KiB, or + 1 under Expect) by bisection, and records
// L-2 .. L+2. Every request goes out in one write.

// sweepRecord is one request of a sweep: POST Path with Content-Type
// application/json, Authorization "Bearer <api_secret>", then X-Pad
// (Pad × 'p') when Pad > 0, then Expect: 100-continue when Expect; the
// body is Head + AN × 'a' + Mid + BN × 'b'; kept alive with capiNext
// pipelined after it.
type sweepRecord struct {
	Name     string `json:"name"`
	Path     string `json:"path"`
	Pad      int    `json:"pad"`
	Chunked  bool   `json:"chunked"`
	Expect   bool   `json:"expect"`
	Head     string `json:"head"`
	AN       int    `json:"an"`
	Mid      string `json:"mid"`
	BN       int    `json:"bn"`
	Kept     bool   `json:"kept"`     // capiNext was answered
	Response string `json:"response"` // hex, Date masked
	// Unstable: the decoder's room reaches a direct socket read (32 KiB
	// and up, depth >= directReadDepth), whose count is what TCP has
	// delivered so far: a rare send reads less there (Go and Rust alike).
	// Only these records may be matched by one of several sends.
	Unstable bool `json:"unstable,omitempty"`
}

// directReadDepth: from this error depth on the decoder's room reaches
// 32 KiB, which bufio reads straight from the socket.
const directReadDepth = 32768

func (r sweepRecord) bytes(secret string) []byte {
	body := r.Head + strings.Repeat("a", r.AN) + r.Mid + strings.Repeat("b", r.BN)
	var b bytes.Buffer
	b.WriteString("POST " + r.Path + " HTTP/1.1\r\nHost: enroll.example.org\r\nContent-Type: application/json\r\nAuthorization: Bearer " + secret + "\r\n")
	if r.Pad > 0 {
		b.WriteString("X-Pad: " + strings.Repeat("p", r.Pad) + "\r\n")
	}
	if r.Expect {
		b.WriteString("Expect: 100-continue\r\n")
	}
	if r.Chunked {
		b.WriteString("Transfer-Encoding: chunked\r\n\r\n" + strconv.FormatInt(int64(len(body)), 16) + "\r\n" + body + "\r\n0\r\n\r\n")
	} else {
		b.WriteString("Content-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n" + body)
	}
	b.WriteString(capiNext)
	return b.Bytes()
}

// sweepShape: a body of total length l whose decoder error is at offset
// depth (the 'x' after a string that ends at depth-1; depth 0 = the
// body starts with 'x').
func sweepShape(r *sweepRecord, head string, depth, l int) {
	if depth == 0 {
		r.Head, r.AN, r.Mid = "", 0, "x"
	} else {
		r.Head, r.AN, r.Mid = head, depth-len(head)-1, `"x`
	}
	r.BN = l - len(r.Head) - r.AN - len(r.Mid)
}

type sweepConfig struct {
	pad, depth      int
	chunked, expect bool
}

// bodySweep runs the sweep of every config against the server at addr.
func bodySweep(t *testing.T, addr, path, head, secret string, cfgs []sweepConfig) []sweepRecord {
	t.Helper()
	var out []sweepRecord
	once := func(r sweepRecord) sweepRecord {
		resp := capiRaw(t, addr, r.bytes(secret))
		r.Kept = bytes.Contains(resp, []byte("\r\n\r\n404 page not found\n"))
		r.Response = hex.EncodeToString(capiMaskDate(resp))
		return r
	}
	// probe: three answers in a row that agree. A direct socket read of a
	// large room (the decoder's 32 KiB and up, from about 64 KiB into the
	// body) returns what TCP has delivered so far, so a rare run reads
	// less there; such an answer is retried, never recorded. Any other
	// record must answer the same three times at once (it is matched
	// with a single send).
	probe := func(r sweepRecord) sweepRecord {
		for try := 0; try < 10; try++ {
			a, b, c := once(r), once(r), once(r)
			if a == b && b == c {
				return a
			}
			if !r.Unstable {
				t.Fatalf("sweep %s pad=%d chunked=%v expect=%v an=%d bn=%d: a stable record answered differently", r.Path, r.Pad, r.Chunked, r.Expect, r.AN, r.BN)
			}
		}
		t.Fatalf("sweep %s pad=%d chunked=%v expect=%v an=%d bn=%d: no three agreeing answers in 10 tries", r.Path, r.Pad, r.Chunked, r.Expect, r.AN, r.BN)
		return r
	}
	for _, c := range cfgs {
		base := sweepRecord{Path: path, Pad: c.pad, Chunked: c.chunked, Expect: c.expect, Unstable: c.depth >= directReadDepth}
		at := func(l int) sweepRecord {
			r := base
			sweepShape(&r, head, c.depth, l)
			return probe(r)
		}
		lo := c.depth + 2
		if c.depth == 0 {
			lo = 1
		}
		hi := 400000
		if at(hi).Kept {
			t.Fatalf("sweep %s %+v: a %d-byte body kept the connection", path, c, hi)
		}
		first := lo
		if !at(lo).Kept {
			// Closed from the shortest body on: no transition to find.
			first = lo
		} else {
			// at(lo) kept, at(hi) closed: the first closing length.
			a, b := lo, hi
			for b-a > 1 {
				m := (a + b) / 2
				if at(m).Kept {
					a = m
				} else {
					b = m
				}
			}
			first = b
		}
		for l := first - 2; l <= first+2; l++ {
			if l < lo {
				continue
			}
			r := at(l)
			r.Name = fmt.Sprintf("%s pad=%d depth=%d chunked=%v expect=%v L=first%+d", path, c.pad, c.depth, c.chunked, c.expect, l-first)
			out = append(out, r)
		}
	}
	return out
}

// sweepConfigs: every pad × depth × framing × Expect, plus extra
// configs (no pad, both framings, no Expect).
func sweepConfigs(depths []int, extra []int) []sweepConfig {
	var cs []sweepConfig
	for _, pad := range []int{0, 500, 1500, 3000} {
		for _, d := range depths {
			for _, ch := range []bool{false, true} {
				for _, ex := range []bool{false, true} {
					cs = append(cs, sweepConfig{pad, d, ch, ex})
				}
			}
		}
	}
	for _, d := range extra {
		for _, ch := range []bool{false, true} {
			cs = append(cs, sweepConfig{0, d, ch, false})
		}
	}
	return cs
}
