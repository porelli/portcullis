package accesslog

// oracle_accesslog_test.go: mcp-gate's oracle for log.go's line encoding
// and read.go (Task 10). Three vectors:
//
//   - line_encode: Log.encode (redact against the secrets, then clip each
//     string field to 512 bytes on a rune boundary, the contract's key
//     order, confirmation_id omitted when empty, the zero time = the log's
//     clock) over hand and seeded lines, and ParseLine over a hostile
//     corpus (unknown, missing, repeated and case-varied keys, wrong
//     types, trailing data, time spellings, invalid UTF-8);
//   - the shared tests/vectors/shared/accesslog_wire.json (MG8, plain
//     bytes): the deterministic part of both, for the Hub's
//     parseAccessLine;
//   - read_pages: Read over files built from recipes (torn, malformed,
//     CRLF, unknown-key and 64 KiB-bound lines, out-of-order times, long
//     lines around the binary search's window), with the generation file
//     written from a template (its inode filled in by the replayer):
//     every page (body, next cursor, truncated) or its error; ParseCursor
//     over a corpus; seekTime over the recipe files.
//
// Ruling MG2; replayed by mcp-gate/tests/accesslog.rs.

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

type alBytes struct {
	Text *string `json:"text,omitempty"`
	Hex  *string `json:"hex,omitempty"`
}

func alB(b []byte) alBytes {
	if utf8.Valid(b) {
		s := string(b)
		return alBytes{Text: &s}
	}
	h := hex.EncodeToString(b)
	return alBytes{Hex: &h}
}

// alLine is a Line in a vector: the time as Unix seconds + nanoseconds
// (null = the zero time), every string field.
type alLine map[string]any

func lineJSON(l Line) alLine {
	m := alLine{
		"user": l.User, "client": l.Client, "resource": l.Resource, "instance": l.Instance,
		"companion": l.Companion, "via": l.Via, "method": l.Method, "tool": l.Tool,
		"args_sha256": l.ArgsSHA256, "decision": l.Decision, "upstream_status": l.UpstreamStatus,
		"duration_ms": l.DurationMS, "confirmation_id": l.ConfirmationID,
	}
	if l.Time.IsZero() {
		m["time"] = nil
	} else {
		m["time"] = map[string]int64{"unix": l.Time.Unix(), "nsec": int64(l.Time.Nanosecond()), "offset": int64(zoneOffset(l.Time))}
	}
	return m
}

func zoneOffset(t time.Time) int { _, o := t.Zone(); return o }

type encodeCase struct {
	Line    alLine   `json:"line"`
	Secrets []string `json:"secrets"`
	NowNS   int64    `json:"now_ns"`
	Wire    string   `json:"wire"`
}

type parseCase struct {
	Input alBytes `json:"input"`
	OK    bool    `json:"ok"`
	Line  alLine  `json:"line,omitempty"`
}

func TestOracleAccessLog(t *testing.T) {
	seed := oracleSeed(t)
	rng := rand.New(rand.NewPCG(seed, 0x6163636573736c67))
	r := oracleSetup(t)

	now := time.Date(2026, 11, 5, 10, 16, 2, 0, time.UTC)
	var secrets []string
	l, err := OpenWith(filepath.Join(t.TempDir(), "access.jsonl"), Options{Group: -1,
		Secrets: func() []string { return secrets }, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	encode := func(ln Line, sec []string) encodeCase {
		secrets = sec
		return encodeCase{Line: lineJSON(ln), Secrets: append([]string{}, sec...), NowNS: now.UnixNano(), Wire: string(l.encode(ln))}
	}

	full := Line{
		Time: time.Date(2026, 11, 5, 10, 16, 2, 0, time.UTC), User: "alice", Client: "portcullis-ai-claude",
		Resource: "https://gitea.example.com/mcp", Instance: "gitea", Companion: "gitea", Via: "direct",
		Method: "tools/call", Tool: "list_issues", ArgsSHA256: strings.Repeat("ab", 32), Decision: "allow",
		UpstreamStatus: 200, DurationMS: 184,
	}
	cred := "s3cr3t-credential-RDSECRET1"
	var shared []encodeCase
	add := func(ln Line, sec []string) { shared = append(shared, encode(ln, sec)) }
	add(full, nil)
	add(Line{Time: full.Time, Method: "initialize", Decision: "deny:token"}, nil)
	withID := full
	withID.ConfirmationID = "ABCD-EFGH-IJKL-MNOP-QRST-UVWX-YZ"
	add(withID, nil)
	add(Line{Decision: "allow"}, nil) // the zero time: the log's clock
	add(Line{Time: time.Date(2026, 11, 5, 10, 16, 2, 999999999, time.FixedZone("x", -7*3600)), Decision: "allow"}, nil)
	add(Line{Time: full.Time, Tool: "x" + cred + "y", Method: cred, Client: strings.Repeat("é", 300) + cred, Decision: "allow"}, []string{cred, ""})
	add(Line{Time: full.Time, Tool: strings.Repeat("a", maxField-12) + cred, Decision: "allow"}, []string{cred})
	add(Line{Time: full.Time, Resource: "<script>&\u2028\u2029\"\\\n\r\t\b\f\x00\x1f\x7f", Decision: "deny:x"}, nil)
	add(Line{Time: full.Time, UpstreamStatus: -1, DurationMS: -9223372036854775808, Decision: "allow"}, nil)
	add(Line{Time: full.Time, UpstreamStatus: 9223372036854775807, DurationMS: 9223372036854775807}, nil)
	for _, n := range []int{510, 511, 512, 513, 514} {
		for _, fill := range []string{"a", "é", "€", "😀"} {
			var b strings.Builder
			for b.Len() < n {
				b.WriteString(fill)
			}
			add(Line{Time: full.Time, User: b.String(), Decision: "allow"}, nil)
		}
	}
	// Secrets: overlapping, nested, one made by an earlier replacement,
	// the marker itself.
	add(Line{Time: full.Time, Tool: "aaaa", Decision: "allow"}, []string{"aa"})
	add(Line{Time: full.Time, Tool: "abcabc", Decision: "allow"}, []string{"bca", "abc"})
	add(Line{Time: full.Time, Tool: "xRDSECRET2y", Decision: "allow"}, []string{"RDSECRET2", "[redacted]"})
	add(Line{Time: full.Time, Tool: "[x]RDSECRET3", Decision: "allow"}, []string{"RDSECRET3", "d]"})
	add(Line{Time: full.Time, Decision: "allowRDSECRET4", ConfirmationID: "RDSECRET4"}, []string{"RDSECRET4"})
	add(Line{Time: full.Time, Via: strings.Repeat("RDSECRET5", 80), Decision: "allow"}, []string{"RDSECRET5"})

	var cases []encodeCase
	cases = append(cases, shared...)
	pick := []string{"a", "é", "😀", "<", "&", "\u2028", "\n", "\x00", "\"", "\\", "RDSECRET6", "ſ", "K"}
	str := func() string {
		var b strings.Builder
		n := rng.IntN(40)
		if rng.IntN(4) == 0 {
			n = 490 + rng.IntN(40)
		} else if rng.IntN(3) == 0 {
			n = rng.IntN(8)
		}
		for b.Len() < n {
			b.WriteString(pick[rng.IntN(len(pick))])
		}
		return b.String()
	}
	for i := 0; i < 200; i++ {
		ln := Line{User: str(), Client: str(), Resource: str(), Instance: str(), Companion: str(), Via: str(),
			Method: str(), Tool: str(), ArgsSHA256: str(), Decision: str(), ConfirmationID: str(),
			UpstreamStatus: rng.IntN(1000) - 100, DurationMS: rng.Int64() - rng.Int64()}
		if rng.IntN(5) != 0 {
			ln.Time = time.Unix(rng.Int64N(1<<34)-(1<<32), rng.Int64N(1e9)).In(time.FixedZone("z", (rng.IntN(48)-24)*1800))
		}
		var sec []string
		for j := rng.IntN(4); j > 0; j-- {
			sec = append(sec, []string{"RDSECRET6", "a", "é", "aé", "<", "\n", "RDSECRET6RDSECRET6", ""}[rng.IntN(8)])
		}
		cases = append(cases, encode(ln, sec))
	}

	// ParseLine.
	good := `{"time":"2026-11-05T10:16:02Z","user":"alice","client":"c","resource":"r","instance":"i","companion":"p","via":"direct","method":"tools/call","tool":"t","args_sha256":"","decision":"allow","upstream_status":200,"duration_ms":184}`
	var pin [][]byte
	pin = append(pin, []byte(good), []byte(strings.TrimSuffix(good, "}")+`,"confirmation_id":"X"}`), []byte(" "+good+" \n\t"),
		[]byte(good+good), []byte(good+" x"), []byte(good+"\r"), []byte(""), []byte("null"), []byte("{}"), []byte("[]"),
		[]byte(`{"time":"2026-11-05T10:16:02Z"}`), []byte(`{"time":"2026-11-05T10:16:02Z","extra":1}`),
		[]byte(`{"TIME":"2026-11-05T10:16:02Z","USER":"bob"}`), []byte(`{"time":"2026-11-05T10:16:02Z","user":"a","user":"b"}`),
		[]byte(`{"time":"2026-11-05T10:16:02Z","Upstream_Status":7}`), []byte(`{"time":"2026-11-05T10:16:02Z","upstream_status":"7"}`),
		[]byte(`{"time":"2026-11-05T10:16:02Z","upstream_status":7.0}`), []byte(`{"time":"2026-11-05T10:16:02Z","duration_ms":1e3}`),
		[]byte(`{"time":"2026-11-05T10:16:02Z","duration_ms":9223372036854775808}`), []byte(`{"time":"2026-11-05T10:16:02Z","user":null}`),
		[]byte(`{"time":null}`), []byte(`{"time":5}`), []byte(`{"time":"2026-11-05T10:16:02.5Z"}`), []byte(`{"time":"2026-11-05T10:16:02+01:00"}`),
		[]byte(`{"time":"2026-11-05 10:16:02Z"}`), []byte(`{"time":"0001-01-01T00:00:00Z"}`), []byte(`{"time":"2026-11-05T10:16:60Z"}`),
		[]byte(`{"time":"2026-11-05T10:16:02Z","user":"\u00e9\ud800x"}`), []byte("{\"time\":\"2026-11-05T10:16:02Z\",\"user\":\"\xff\xfe\"}"),
		[]byte("{\"time\":\"2026-11-05T10:16:02Z\",\"us\xffer\":1}"), []byte(`{"time":"2026-11-05T10:16:02Z","tool":{"a":1}}`),
		[]byte(`{"time":"2026-11-05T10:16:02Z",}`), []byte(`{"time":"2026-11-05T10:16:02Z"`), []byte("\xef\xbb\xbf"+good),
		[]byte(`{"time":"2026-11-05T10:16:02Z","confirmation_id":""}`), []byte(`{"time":"2026-11-05T10:16:02Z","ſuser":"x"}`),
		[]byte(`{"time":"2026-11-05T10:16:02Z","upstream_status":-0}`), []byte(`{"time":"2026-11-05T10:16:02Z","upstream_status":01}`))
	// Task 21G: the Rust gate's optional "after" key (main's ruling: only
	// "allow", only on deny:write_timeout; the Hub's afterAllow). Go's
	// ParseLine refuses every after key (unknown field); these are the
	// ones the Rust gate and the Hub refuse too. The one the Rust gate and
	// the Hub accept (after "allow" on deny:write_timeout) is Rust only, so
	// it isn't here (Go refuses it): mcp-gate/tests/accesslog.rs pins it.
	wt := strings.Replace(good, `"decision":"allow"`, `"decision":"deny:write_timeout"`, 1)
	for _, a := range []string{`null`, `""`, `"Allow"`, `"allow "`, `"deny"`, `1`, `true`, `["allow"]`, `{}`} {
		pin = append(pin, []byte(strings.TrimSuffix(wt, "}")+`,"after":`+a+`}`))
	}
	for _, d := range []string{"allow", "deny:timeout", "deny:write_timeout ", "Deny:write_timeout", ""} {
		ln := strings.Replace(good, `"decision":"allow"`, `"decision":"`+d+`"`, 1)
		pin = append(pin, []byte(strings.TrimSuffix(ln, "}")+`,"after":"allow"}`))
	}
	var parses []parseCase
	parse := func(in []byte) parseCase {
		c := parseCase{Input: alB(in)}
		if ln, err := ParseLine(in); err == nil {
			c.OK, c.Line = true, lineJSON(ln)
		}
		return c
	}
	var sharedParse []parseCase
	for _, in := range pin {
		sharedParse = append(sharedParse, parse(in))
	}
	for _, c := range shared {
		sharedParse = append(sharedParse, parse([]byte(strings.TrimSuffix(c.Wire, "\n"))))
	}
	parses = append(parses, sharedParse...)
	for i := 0; i < 400; i++ {
		b := []byte(cases[rng.IntN(len(cases))].Wire)
		b = bytes.TrimSuffix(b, []byte("\n"))
		for j := 1 + rng.IntN(3); j > 0 && len(b) > 0; j-- {
			p := rng.IntN(len(b))
			switch rng.IntN(4) {
			case 0:
				b = append(b[:p:p], b[p+1:]...)
			case 1:
				b[p] = byte(rng.IntN(256))
			case 2:
				b = append(b[:p:p], append([]byte{"{}[]\":,0eE.-\\ "[rng.IntN(14)]}, b[p:]...)...)
			default:
				b = bytes.ToUpper(b)
			}
		}
		parses = append(parses, parse(b))
	}
	writeVectors(t, "line_encode.json.gz", map[string]any{"encode": cases, "parse": parses})
	writeSharedWire(t, r, shared, sharedParse)
	writeVectors(t, "read_pages.json.gz", readPages(t, rng))
}

// writeSharedWire writes the shared access-log wire vectors (MG8: plain
// bytes, for the Hub's parseAccessLine), or compares them with the
// committed file.
func writeSharedWire(t *testing.T, r oracleRun, enc []encodeCase, parse []parseCase) {
	data, err := json.MarshalIndent(map[string]any{
		"about":  "mcp-gate's access-log lines (contract §15.8; internal/accesslog): encode = a Line (time null = the log's clock now_ns; unix / nsec / offset otherwise) with the secrets redacted then each string clipped to 512 bytes, as the exact wire bytes (with the newline); parse = ParseLine over the input (ok false = refused), the line read back",
		"encode": enc, "parse": parse,
	}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	data = append(data, '\n')
	rel := filepath.Join("tests", "vectors", "shared", "accesslog_wire.json")
	committed := filepath.Join(r.root, rel)
	if r.check {
		old, err := os.ReadFile(committed)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(old, data) {
			t.Fatalf("oracle: %s differs from a fresh generation", rel)
		}
		t.Logf("oracle: checked shared/accesslog_wire")
		return
	}
	path := filepath.Join(r.out, rel)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

// --- read_pages ---------------------------------------------------------

// rpLine is the recipe line: lineTemplate with {T} = the time's RFC 3339
// text and {R} = reslen × "r".
const lineTemplate = `{"time":"{T}","user":"","client":"","resource":"{R}","instance":"","companion":"","via":"direct","method":"m","tool":"","args_sha256":"","decision":"allow","upstream_status":0,"duration_ms":0}` + "\n"

// rpSeg is one piece of a file: raw bytes, or a run of template lines
// ([seconds after base, reslen] each).
type rpSeg struct {
	Raw   *alBytes   `json:"raw,omitempty"`
	Lines [][2]int64 `json:"lines,omitempty"`
}

type rpFile struct {
	BaseNS int64   `json:"base_ns"`
	Segs   []rpSeg `json:"segs"`
}

func (f rpFile) bytes() []byte {
	var b bytes.Buffer
	base := time.Unix(0, f.BaseNS).UTC()
	for _, s := range f.Segs {
		if s.Raw != nil {
			if s.Raw.Text != nil {
				b.WriteString(*s.Raw.Text)
			} else {
				h, _ := hex.DecodeString(*s.Raw.Hex)
				b.Write(h)
			}
		}
		for _, l := range s.Lines {
			ln := strings.Replace(lineTemplate, "{T}", base.Add(time.Duration(l[0])*time.Second).Format(time.RFC3339), 1)
			b.WriteString(strings.Replace(ln, "{R}", strings.Repeat("r", int(l[1])), 1))
		}
	}
	return b.Bytes()
}

func raw(s string) rpSeg { b := alB([]byte(s)); return rpSeg{Raw: &b} }

const rpToken = "0123456789abcdef0123456789abcdef"

// rpQuery is one Read; Cursor "$next" = the previous query's Next.
type rpQuery struct {
	Cursor *string `json:"cursor"`
	From   *string `json:"from"` // RFC 3339 nano
	Limit  int     `json:"limit"`
	Max    int     `json:"max"`
	// Results.
	Err       string `json:"err,omitempty"` // expired | gen_unknown | error
	Body      string `json:"body,omitempty"`
	BodyLen   int    `json:"body_len"`
	BodySHA   string `json:"body_sha256"`
	Next      string `json:"next,omitempty"`
	Truncated bool   `json:"truncated"`
}

// rpCase: the file (absent = no log; symlink = a symlink to it; dir = a
// directory), the generation file (a template, {INO} = the log's inode;
// absent = none) and the queries in order.
type rpCase struct {
	Name    string    `json:"name"`
	File    *rpFile   `json:"file"`
	Kind    string    `json:"kind"` // file | missing | symlink | dir
	Gen     *string   `json:"gen"`
	Queries []rpQuery `json:"queries"`
	// seekTime over the file: key (Unix seconds) → offset.
	Seeks [][2]int64 `json:"seeks,omitempty"`
}

func strp(s string) *string { return &s }

func readPages(t *testing.T, rng *rand.Rand) map[string]any {
	old := genWait
	genWait = 30 * time.Millisecond
	defer func() { genWait = old }()
	base := time.Date(2026, 11, 18, 10, 0, 0, 0, time.UTC)
	okGen := `{"token":"` + rpToken + `","ino":{INO}}`
	run := func(from, n, perSec int, skew int, reslen func(i int) int64) rpSeg {
		var ls [][2]int64
		for i := 0; i < n; i++ {
			s := int64(from + i/perSec)
			if skew > 0 && i%skew == 5 {
				s -= 2
			}
			rl := int64(8)
			if reslen != nil {
				rl = reslen(i)
			}
			ls = append(ls, [2]int64{s, rl})
		}
		return rpSeg{Lines: ls}
	}
	var cases []rpCase
	c := func(name string, f *rpFile, kind string, gen *string, qs []rpQuery, seeks []int64) {
		cases = append(cases, readCase(t, rpCase{Name: name, File: f, Kind: kind, Gen: gen, Queries: qs}, seeks))
	}
	q := func(cur *string, from *string, limit, max int) rpQuery {
		return rpQuery{Cursor: cur, From: from, Limit: limit, Max: max}
	}
	next := strp("$next")
	ts := func(sec int, ns int) *string {
		return strp(base.Add(time.Duration(sec)*time.Second + time.Duration(ns)).Format(time.RFC3339Nano))
	}
	pages := func(limit, max, n int) []rpQuery {
		qs := []rpQuery{q(nil, nil, limit, max)}
		for i := 1; i < n; i++ {
			qs = append(qs, q(next, nil, limit, max))
		}
		return qs
	}

	small := &rpFile{BaseNS: base.UnixNano(), Segs: []rpSeg{run(0, 5, 1, 0, nil)}}
	c("small_all", small, "file", &okGen, pages(1000, 4<<20, 2), []int64{-1, 0, 2, 4, 5, 99})
	c("small_limit", small, "file", &okGen, pages(2, 4<<20, 4), nil)
	c("small_from", small, "file", &okGen, []rpQuery{q(nil, ts(3, 0), 1000, 4<<20), q(nil, ts(2, 1), 1, 4<<20), q(next, nil, 1, 4<<20),
		q(nil, ts(-100, 0), 2, 4<<20), q(nil, ts(100, 0), 2, 4<<20), q(next, nil, 2, 4<<20), q(nil, ts(4, 999999999), 2, 4<<20)}, nil)
	ll := len(strings.Replace(strings.Replace(lineTemplate, "{T}", "2026-11-18T10:00:00Z", 1), "{R}", "rrrrrrrr", 1))
	c("small_bytes", small, "file", &okGen, append(pages(10000, 2*ll+5, 4), q(nil, nil, 10, ll-1), q(nil, nil, 10, ll), q(nil, nil, 10, ll+1)), nil)
	c("small_limit_exact", small, "file", &okGen, []rpQuery{q(nil, nil, 5, 4<<20), q(next, nil, 5, 4<<20), q(next, nil, 5, 4<<20)}, nil)

	many := &rpFile{BaseNS: base.UnixNano(), Segs: []rpSeg{run(0, 2500, 2500, 0, nil), run(1, 1, 1, 0, nil)}}
	c("many_one_second", many, "file", &okGen, pages(1000, 4<<20, 4), nil)
	c("many_from", many, "file", &okGen, append(pages(999, 4<<20, 1), q(next, nil, 999, 4<<20), q(next, nil, 999, 4<<20),
		q(nil, ts(1, 0), 1, 4<<20), q(next, nil, 10, 4<<20)), nil)

	odd := &rpFile{BaseNS: base.UnixNano(), Segs: []rpSeg{run(7, 1, 1, 0, nil), run(6, 1, 1, 0, nil), raw("not json\n"),
		raw(`{"time":"2026-11-18T10:00:08Z","extra":1}` + "\n"), raw("\n"), raw("\r\n"), run(9, 1, 1, 0, nil),
		raw(strings.TrimSuffix(strings.Replace(strings.Replace(lineTemplate, "{T}", "2026-11-18T10:00:10Z", 1), "{R}", "", 1), "\n") + "\r\n"),
		raw(`{"time":"2026-11-18T10:00:11Z","user":"","client":"","resource":"","instance":"","companion":"","via":"","method":"","tool":"","args_sha256":"","decision":"","upstream_status":0,"duration_ms":0,"confirmation_id":"C"}` + "\n"),
		raw("{\"time\":\"2026-11-18T10:00:12Z\",\"user\":\"\xff\"}\n"),
		raw(strings.TrimSuffix(strings.Replace(strings.Replace(lineTemplate, "{T}", "2026-11-18T10:00:13Z", 1), "{R}", "", 1), "\n"))}}
	c("odd_lines", odd, "file", &okGen, append(pages(1000, 4<<20, 1), pages(1, 4<<20, 9)...), []int64{5, 6, 7, 8, 9, 10, 11, 12, 13, 14})

	// The 64 KiB line bound: a line of exactly maxLine bytes (with its
	// newline) is read, one byte more is skipped.
	tmplLen := len(strings.Replace(strings.Replace(lineTemplate, "{T}", "2026-11-18T10:00:00Z", 1), "{R}", "", 1))
	exact := int64(maxLine - tmplLen)
	bound := &rpFile{BaseNS: base.UnixNano(), Segs: []rpSeg{run(0, 1, 1, 0, nil),
		{Lines: [][2]int64{{1, exact - 1}, {2, exact}, {3, exact + 1}, {4, exact + 70000}, {5, 8}}}}}
	c("line_bound", bound, "file", &okGen, append(pages(1000, 4<<20, 1), pages(1, 4<<20, 6)...), []int64{0, 1, 2, 3, 4, 5, 6})
	torn := &rpFile{BaseNS: base.UnixNano(), Segs: []rpSeg{run(0, 3, 1, 0, nil), raw(`{"time":"2026-11-18T10:1`)}}
	c("torn_tail", torn, "file", &okGen, append(pages(1000, 4<<20, 2), q(nil, ts(3, 0), 10, 4<<20)), []int64{2, 3})
	longTorn := &rpFile{BaseNS: base.UnixNano(), Segs: []rpSeg{run(0, 2, 1, 0, nil), raw(strings.Repeat("x", 70000))}}
	c("long_torn_tail", longTorn, "file", &okGen, pages(1000, 4<<20, 2), []int64{1, 2})

	// Cursors.
	expired := Cursor{Gen: "fedcba9876543210fedcba9876543210", Off: 0}.String()
	c("cursor_other_gen", small, "file", &okGen, []rpQuery{q(strp(expired), nil, 10, 4<<20)}, nil)
	for _, cur := range []Cursor{{Gen: rpToken, Off: 0}, {Gen: rpToken, Off: 1}, {Gen: rpToken, Off: int64(ll)},
		{Gen: rpToken, Off: int64(ll) - 1}, {Gen: rpToken, Off: int64(5 * ll)}, {Gen: rpToken, Off: int64(5*ll) + 1},
		{Gen: rpToken, Off: int64(2 * ll), Time: 7}, {Gen: "", Off: 0}} {
		c("cursor_"+strconv.FormatInt(cur.Off, 10)+"_"+cur.Gen, small, "file", &okGen, []rpQuery{q(strp(cur.String()), nil, 2, 4<<20), q(next, nil, 2, 4<<20)}, nil)
	}
	empty := &rpFile{BaseNS: base.UnixNano()}
	c("empty", empty, "file", &okGen, []rpQuery{q(nil, nil, 10, 4<<20), q(next, nil, 10, 4<<20), q(nil, ts(5, 0), 10, 4<<20)}, []int64{0})
	c("missing", nil, "missing", nil, []rpQuery{q(nil, nil, 10, 4<<20), q(nil, ts(5, 3), 10, 4<<20),
		q(strp(Cursor{Off: 10, Time: 4}.String()), nil, 10, 4<<20), q(strp(Cursor{Gen: rpToken, Off: 10}.String()), nil, 10, 4<<20)}, nil)
	c("symlink", small, "symlink", &okGen, []rpQuery{q(nil, nil, 10, 4<<20)}, nil)
	c("dir", nil, "dir", &okGen, []rpQuery{q(nil, nil, 10, 4<<20)}, nil)

	// Generation files.
	for i, g := range []string{"", "{}", `{"token":"` + rpToken + `","ino":0}`, `{"token":"` + strings.ToUpper(rpToken) + `","ino":{INO}}`,
		`{"token":"` + rpToken + `","ino":{INO},"extra":1}`, `{"token":"` + rpToken + `","ino":{INO}} trailing`,
		`{"token":"` + rpToken + `","ino":{INO}}{"token":"x"}`, `{"TOKEN":"` + rpToken + `","Ino":{INO}}`,
		`{"token":"` + rpToken[:31] + `","ino":{INO}}`, `{"token":"` + rpToken + `","ino":"{INO}"}`,
		`{"token":"` + rpToken + `","ino":{INO}.0}`, `{"token":"` + rpToken + `","ino":-{INO}}`,
		` {"ino":{INO},"token":"` + rpToken + `"} `, `{"token":"` + rpToken + `","ino":{INO},"token":"` + rpToken + `"}`,
		`{"token":"` + rpToken + `","pad":"` + strings.Repeat("p", 4096) + `","ino":{INO}}`,
		`{"token":"` + rpToken + `","ino":{INO},"pad":"` + strings.Repeat("p", 4096) + `"}`, "null", `{"token":null,"ino":{INO}}`} {
		g := g
		c(fmt.Sprintf("gen_%d", i), small, "file", &g, []rpQuery{q(nil, nil, 2, 4<<20), q(strp(Cursor{Gen: rpToken, Off: 0}.String()), nil, 2, 4<<20)}, nil)
	}
	c("gen_missing", small, "file", nil, []rpQuery{q(nil, nil, 2, 4<<20)}, nil)

	// The binary search: many lines per second, skew, long lines around
	// the search window, a gap; from at every interesting second.
	big := &rpFile{BaseNS: base.UnixNano(), Segs: []rpSeg{run(0, 60000, 20, 97, nil)}}
	var seeks []int64
	for _, s := range []int64{-1, 0, 1, 2, 3, 777, 1500, 2998, 2999, 3000, 3001} {
		seeks = append(seeks, s)
	}
	c("search_big", big, "file", &okGen, []rpQuery{q(nil, ts(777, 0), 3, 4<<20), q(nil, ts(2999, 5), 3, 4<<20), q(nil, ts(0, 0), 2, 4<<20)}, seeks)
	longs := &rpFile{BaseNS: base.UnixNano(), Segs: []rpSeg{run(0, 400, 2, 0, func(i int) int64 {
		switch i % 7 {
		case 0:
			return 60000
		case 3:
			return int64(maxLine - tmplLen + 1)
		case 5:
			return 30000
		}
		return 8
	})}}
	c("search_long_lines", longs, "file", &okGen, []rpQuery{q(nil, ts(50, 0), 3, 4<<20), q(nil, ts(150, 0), 2, 4<<20)}, []int64{0, 1, 17, 50, 51, 99, 100, 150, 199, 200, 201})
	gappy := &rpFile{BaseNS: base.UnixNano(), Segs: []rpSeg{run(0, 3000, 30, 0, nil), raw(strings.Repeat("garbage line\n", 20000)), run(500, 3000, 30, 0, nil)}}
	c("search_gap", gappy, "file", &okGen, []rpQuery{q(nil, ts(300, 0), 2, 4<<20), q(nil, ts(500, 0), 2, 4<<20)}, []int64{0, 50, 99, 100, 300, 499, 500, 501, 599, 600})
	for s := 0; s < 40; s++ {
		var segs []rpSeg
		sec := 0
		for k := 1 + rng.IntN(6); k > 0; k-- {
			switch rng.IntN(5) {
			case 0:
				segs = append(segs, raw([]string{"x\n", "\n", "{}\n", `{"time":"2026-11-18T10:00:00Z"}` + "\n", strings.Repeat("y", 70000) + "\n"}[rng.IntN(5)]))
			default:
				n := 1 + rng.IntN(3000)
				per := 1 + rng.IntN(40)
				rl := int64(rng.IntN(3)) * int64(rng.IntN(40000))
				if rl > 2000 {
					n = 1 + n%80 // long lines: a few MB per segment at most
				}
				segs = append(segs, run(sec, n, per, rng.IntN(3)*(50+rng.IntN(50)), func(int) int64 { return rl }))
				sec += n/per + rng.IntN(20) - 5
			}
		}
		f := &rpFile{BaseNS: base.UnixNano(), Segs: segs}
		var qs []rpQuery
		for k := 0; k < 4; k++ {
			qs = append(qs, q(nil, ts(rng.IntN(sec+20)-5, rng.IntN(2)*rng.IntN(1e9)), 1+rng.IntN(50), 1000+rng.IntN(200000)))
			qs = append(qs, q(next, nil, 1+rng.IntN(500), 1000+rng.IntN(400000)))
		}
		var sk []int64
		for k := 0; k < 8; k++ {
			sk = append(sk, int64(rng.IntN(sec+20)-5))
		}
		c(fmt.Sprintf("seeded_%d", s), f, "file", &okGen, qs, sk)
	}

	// ParseCursor.
	cur := Cursor{Gen: rpToken, Off: 1234, Time: 1790000000}
	enc := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	inputs := []string{cur.String(), Cursor{}.String(), Cursor{Off: 0, Time: 253402300799}.String(), "", "***", cur.String() + "A",
		cur.String() + "=", enc("mg2|" + rpToken + "|1234"), enc("mg1|" + rpToken + "|1|5"), enc("mg2|42|1|5"),
		enc("mg2|" + rpToken + "|-1|5"), enc("mg2|" + rpToken + "|01|5"), enc("mg2|" + rpToken + "|+1|5"),
		enc("mg2|" + strings.ToUpper(rpToken) + "|1|5"), enc("mg2|" + rpToken + "|1|253402300800"), enc("mg2|" + rpToken + "|1|999999999999"),
		enc("mg2|" + rpToken + "|9223372036854775807|5"), enc("mg2|" + rpToken + "|9223372036854775808|5"),
		enc("mg2|" + rpToken + "|1|5|"), enc("mg2||1|5"), enc("mg2|||"), enc("MG2|" + rpToken + "|1|5"), enc("mg2|" + rpToken + "|1 |5"),
		enc("mg2|" + rpToken + "|0x1|5"), enc("mg2|" + rpToken + "|1|-0"), enc("mg2|\xff|1|5"),
		base64.URLEncoding.EncodeToString([]byte("mg2|" + rpToken + "|1|5")), base64.StdEncoding.EncodeToString([]byte("mg2|" + rpToken + "|1|5")),
		strings.Repeat("A", 128), strings.Repeat("A", 129), enc(strings.Repeat("x", 96)), enc("mg2|" + rpToken + "|1|5")[:20] + "\n" + enc("mg2|" + rpToken + "|1|5")[20:]}
	for i := 0; i < 300; i++ {
		b := []byte(cur.String())
		p := rng.IntN(len(b))
		b[p] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_+/=."[rng.IntN(68)]
		inputs = append(inputs, string(b))
	}
	var cursors []map[string]any
	for _, in := range inputs {
		m := map[string]any{"input": alB([]byte(in))}
		if c, err := ParseCursor(in); err == nil {
			m["ok"] = map[string]any{"gen": c.Gen, "off": c.Off, "time": c.Time}
		} else {
			m["err"] = err.Error()
		}
		cursors = append(cursors, m)
	}
	return map[string]any{"line_template": lineTemplate, "gen_wait_ms": 30, "cases": cases, "cursors": cursors}
}

// readCase builds the case's files in a temp dir and runs its queries.
func readCase(t *testing.T, c rpCase, seeks []int64) rpCase {
	dir := t.TempDir()
	path := filepath.Join(dir, "access.jsonl")
	var data []byte
	switch c.Kind {
	case "file":
		data = c.File.bytes()
		if err := os.WriteFile(path, data, 0o640); err != nil {
			t.Fatal(err)
		}
	case "symlink":
		data = c.File.bytes()
		other := filepath.Join(dir, "other.jsonl")
		if err := os.WriteFile(other, data, 0o640); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(other, path); err != nil {
			t.Fatal(err)
		}
	case "dir":
		if err := os.Mkdir(path, 0o750); err != nil {
			t.Fatal(err)
		}
	}
	if c.Gen != nil {
		fi, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		g := strings.ReplaceAll(*c.Gen, "{INO}", strconv.FormatUint(inoOf(fi), 10))
		if err := os.WriteFile(GenPath(path), []byte(g), 0o640); err != nil {
			t.Fatal(err)
		}
	}
	var prev *Cursor
	for i, q := range c.Queries {
		var cur *Cursor
		if q.Cursor != nil {
			if *q.Cursor == "$next" {
				if prev == nil {
					// The previous query failed: nothing to continue.
					q.Err = "skipped"
					c.Queries[i] = q
					continue
				}
				p := *prev
				cur = &p
			} else {
				p, err := ParseCursor(*q.Cursor)
				if err != nil {
					t.Fatalf("oracle: %s: %v", c.Name, err)
				}
				cur = &p
			}
		}
		var from time.Time
		if q.From != nil {
			f, err := time.Parse(time.RFC3339Nano, *q.From)
			if err != nil {
				t.Fatal(err)
			}
			from = f
		}
		pg, err := Read(path, cur, from, q.Limit, q.Max)
		switch {
		case errors.Is(err, ErrCursorExpired):
			q.Err = "expired"
		case errors.Is(err, ErrGenUnknown):
			q.Err = "gen_unknown"
		case err != nil:
			q.Err = "error"
		default:
			if len(pg.Body) <= 4096 {
				q.Body = string(pg.Body)
			}
			q.BodyLen = len(pg.Body)
			s := sha256.Sum256(pg.Body)
			q.BodySHA = hex.EncodeToString(s[:])
			q.Next = pg.Next.String()
			q.Truncated = pg.Truncated
			n := pg.Next
			prev = &n
		}
		c.Queries[i] = q
	}
	base := time.Unix(0, c.File.baseNS()).UTC()
	for _, s := range seeks {
		off, err := seekTime(bytes.NewReader(data), int64(len(data)), base.Add(time.Duration(s)*time.Second))
		if err != nil {
			t.Fatal(err)
		}
		c.Seeks = append(c.Seeks, [2]int64{s, off})
	}
	return c
}

func (f *rpFile) baseNS() int64 {
	if f == nil {
		return 0
	}
	return f.BaseNS
}
