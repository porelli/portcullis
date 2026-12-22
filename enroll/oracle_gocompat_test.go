// oracle_gocompat_test.go: the generators of the shared gocompat crate's
// vectors that enroll's port needs (Task 3): strings, unicode tables,
// strconv, time, base64 and subtle. Each writes "gocompat/<x>" through
// writeVectors (oracle_test.go) and draws from its own PCG stream.
//
// Byte strings travel as hex (json.Marshal would replace invalid UTF-8).
// The big corpora are lists of one-line records ("<field> <field> ...",
// hex fields, lists as "<n>:<a>,<b>") so the files stay small.
package main

import (
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"go/ast"
	"go/parser"
	gotoken "go/token"
	"math"
	"math/rand/v2"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"
)

// hexList: "<n>:<hex>,<hex>,..." (n = len(xs), so [] and [""] differ).
func hexList(xs []string) string {
	parts := make([]string, len(xs))
	for i, x := range xs {
		parts[i] = hex.EncodeToString([]byte(x))
	}
	return strconv.Itoa(len(xs)) + ":" + strings.Join(parts, ",")
}

func hx(s string) string { return hex.EncodeToString([]byte(s)) }

func b01(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

// ---------------------------------------------------------------- unicode

// goSourceTable parses $GOROOT/src/unicode/tables.go's unexported
// composite literal `var <name> = ...{...}` into its integer elements
// (one []uint64 per element: a struct literal's fields, or a single
// value).
func goSourceTable(t *testing.T, name string) [][]uint64 {
	t.Helper()
	goroot := runtime.GOROOT()
	if goroot == "" {
		preconditionSkip(t, "unicode_tables: runtime.GOROOT() is empty")
	}
	if b, err := os.ReadFile(filepath.Join(goroot, "VERSION")); err != nil || !strings.HasPrefix(string(b), runtime.Version()) {
		preconditionSkip(t, "unicode_tables: %s/VERSION is not %s (%v)", goroot, runtime.Version(), err)
	}
	path := filepath.Join(goroot, "src", "unicode", "tables.go")
	f, err := parser.ParseFile(gotoken.NewFileSet(), path, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	lit := func(e ast.Expr) uint64 {
		bl, ok := e.(*ast.BasicLit)
		if !ok || bl.Kind != gotoken.INT {
			t.Fatalf("unicode_tables: %s: element %T is not an integer literal", name, e)
		}
		v, err := strconv.ParseUint(bl.Value, 0, 64)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	for _, d := range f.Decls {
		gd, ok := d.(*ast.GenDecl)
		if !ok || gd.Tok != gotoken.VAR {
			continue
		}
		for _, sp := range gd.Specs {
			vs := sp.(*ast.ValueSpec)
			if len(vs.Names) != 1 || vs.Names[0].Name != name || len(vs.Values) != 1 {
				continue
			}
			cl, ok := vs.Values[0].(*ast.CompositeLit)
			if !ok {
				t.Fatalf("unicode_tables: %s is not a composite literal", name)
			}
			var out [][]uint64
			for _, e := range cl.Elts {
				if inner, ok := e.(*ast.CompositeLit); ok {
					var row []uint64
					for _, x := range inner.Elts {
						row = append(row, lit(x))
					}
					out = append(out, row)
				} else {
					out = append(out, []uint64{lit(e)})
				}
			}
			return out
		}
	}
	t.Fatalf("unicode_tables: var %s not found in %s", name, path)
	return nil
}

type unicodeData struct {
	caseRanges []string
	caseOrbit  [][2]uint64
	asciiFold  []uint64
	ws16, ws32 []string
	wsLatinOff int
}

// generateUnicodeTables: gocompat/unicode_tables.json, Go 1.27's tables
// (unicode.CaseRanges, the unexported caseOrbit and asciiFold parsed from
// $GOROOT/src/unicode/tables.go, unicode.White_Space) and the behaviour of
// ToLower, ToUpper, SimpleFold, IsSpace, IsControl over every rune
// (surrogates excluded), run-length encoded: "<first rune> <lower-r>
// <upper-r> <fold-r> <space> <control>" for each maximal run of
// consecutive runes with the same values. With
// ENROLL_UNICODE_TABLES_RS=<path> (OUT only) it also writes the Rust table
// file (rust-shared/gocompat/src/unicode_tables.rs).
func generateUnicodeTables(t *testing.T) {
	d := unicodeData{ws16: []string{}, ws32: []string{}}
	for _, cr := range unicode.CaseRanges {
		d.caseRanges = append(d.caseRanges, fmt.Sprintf("%d %d %d %d %d", cr.Lo, cr.Hi, cr.Delta[0], cr.Delta[1], cr.Delta[2]))
	}
	for _, row := range goSourceTable(t, "caseOrbit") {
		if len(row) != 2 {
			t.Fatalf("caseOrbit row %v", row)
		}
		d.caseOrbit = append(d.caseOrbit, [2]uint64{row[0], row[1]})
	}
	for _, row := range goSourceTable(t, "asciiFold") {
		d.asciiFold = append(d.asciiFold, row[0])
	}
	if len(d.asciiFold) != 128 {
		t.Fatalf("asciiFold has %d entries", len(d.asciiFold))
	}
	// Cross-check the parsed tables with the exported behaviour.
	for i, f := range d.asciiFold {
		if unicode.SimpleFold(rune(i)) != rune(f) {
			t.Fatalf("asciiFold[%d] = %d, SimpleFold = %d", i, f, unicode.SimpleFold(rune(i)))
		}
	}
	for _, p := range d.caseOrbit {
		if unicode.SimpleFold(rune(p[0])) != rune(p[1]) {
			t.Fatalf("caseOrbit %v disagrees with SimpleFold", p)
		}
	}
	for _, r := range unicode.White_Space.R16 {
		d.ws16 = append(d.ws16, fmt.Sprintf("%d %d %d", r.Lo, r.Hi, r.Stride))
	}
	for _, r := range unicode.White_Space.R32 {
		d.ws32 = append(d.ws32, fmt.Sprintf("%d %d %d", r.Lo, r.Hi, r.Stride))
	}
	d.wsLatinOff = unicode.White_Space.LatinOffset

	var runs []string
	var prev string
	last := rune(-2)
	for r := rune(0); r <= unicode.MaxRune; r++ {
		if r >= 0xD800 && r <= 0xDFFF {
			continue
		}
		v := fmt.Sprintf("%d %d %d %s %s", unicode.ToLower(r)-r, unicode.ToUpper(r)-r, unicode.SimpleFold(r)-r, b01(unicode.IsSpace(r)), b01(unicode.IsControl(r)))
		if r != last+1 || v != prev {
			runs = append(runs, fmt.Sprintf("%d %s", r, v))
			prev = v
		}
		last = r
	}

	asciiFold := make([]string, len(d.asciiFold))
	for i, f := range d.asciiFold {
		asciiFold[i] = strconv.FormatUint(f, 10)
	}
	orbit := make([]string, len(d.caseOrbit))
	for i, p := range d.caseOrbit {
		orbit[i] = fmt.Sprintf("%d %d", p[0], p[1])
	}
	writeVectors(t, "gocompat/unicode_tables", map[string]any{
		"unicode_version": unicode.Version,
		"case_ranges":     d.caseRanges,
		"case_orbit":      orbit,
		"ascii_fold":      strings.Join(asciiFold, " "),
		"white_space":     map[string]any{"r16": d.ws16, "r32": d.ws32, "latin_offset": d.wsLatinOff},
		"behaviour":       runs,
	})

	if path := os.Getenv("ENROLL_UNICODE_TABLES_RS"); path != "" {
		if oracle.check {
			t.Fatal("ENROLL_UNICODE_TABLES_RS is for OUT runs only")
		}
		if err := os.WriteFile(path, unicodeTablesRS(d), 0o644); err != nil {
			t.Fatal(err)
		}
		t.Logf("wrote %s", path)
	}
}

// unicodeTablesRS renders the Rust table file (rustfmt-stable).
func unicodeTablesRS(d unicodeData) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, strings.Join([]string{
		"//! The Unicode tables of %s's unicode package (Unicode %s), fixed data.",
		"//!",
		"//! Generated once by enroll's Go oracle (enroll/oracle_gocompat_test.go,",
		"//! generateUnicodeTables) with",
		"//! ENROLL_UNICODE_TABLES_RS=$PWD/../rust-shared/gocompat/src/unicode_tables.rs",
		"//! ENROLL_ORACLE_OUT=$PWD GOTOOLCHAIN=go1.27.4 go test -run TestOracle ./...",
		"//! from enroll/: unicode.CaseRanges and unicode.White_Space as exported,",
		"//! caseOrbit and asciiFold parsed from $GOROOT/src/unicode/tables.go.",
		"//! Never regenerated from a Rust crate (Rust's Unicode version differs);",
		"//! tests/unicode.rs::unicode_tables_vectors compares every entry with",
		"//! tests/vectors/unicode_tables.json and the behaviour over every rune.",
		"",
		"/// Go `unicode.UpperLower` (`MaxRune + 1`): the delta of an alternating",
		"/// Upper/Lower range.",
		"pub const UPPER_LOWER: i32 = 0x11_0000;",
		"",
		"/// Go `unicode.CaseRanges`: (Lo, Hi, [upper, lower, title] deltas).",
		"pub static CASE_RANGES: &[(u32, u32, [i32; 3])] = &[",
		"",
	}, "\n"), goMinor(), unicode.Version)
	for _, cr := range unicode.CaseRanges {
		ds := make([]string, 3)
		for i, x := range cr.Delta {
			if x == unicode.UpperLower {
				ds[i] = "UPPER_LOWER"
			} else {
				ds[i] = strconv.Itoa(int(x))
			}
		}
		fmt.Fprintf(&b, "    (0x%04X, 0x%04X, [%s]),\n", cr.Lo, cr.Hi, strings.Join(ds, ", "))
	}
	b.WriteString("];\n\n/// Go's unexported `caseOrbit` (`foldPair{From, To}`).\npub static CASE_ORBIT: &[(u16, u16)] = &[\n")
	for _, p := range d.caseOrbit {
		fmt.Fprintf(&b, "    (0x%04X, 0x%04X),\n", p[0], p[1])
	}
	b.WriteString("];\n\n/// Go's unexported `asciiFold`.\npub static ASCII_FOLD: [u16; 128] = [\n")
	for _, f := range d.asciiFold {
		fmt.Fprintf(&b, "    0x%04X,\n", f)
	}
	b.WriteString("];\n\n/// Go `unicode.White_Space.R16`: (Lo, Hi, Stride).\npub static WHITE_SPACE_R16: &[(u16, u16, u16)] = &[\n")
	for _, r := range unicode.White_Space.R16 {
		fmt.Fprintf(&b, "    (0x%04X, 0x%04X, %d),\n", r.Lo, r.Hi, r.Stride)
	}
	b.WriteString("];\n\n/// Go `unicode.White_Space.R32`: (Lo, Hi, Stride).\npub static WHITE_SPACE_R32: &[(u32, u32, u32)] = &[\n")
	for _, r := range unicode.White_Space.R32 {
		fmt.Fprintf(&b, "    (0x%04X, 0x%04X, %d),\n", r.Lo, r.Hi, r.Stride)
	}
	if len(unicode.White_Space.R32) == 0 {
		// rustfmt keeps an empty slice on one line.
		s := b.String()
		b.Reset()
		b.WriteString(strings.TrimSuffix(s, "\n") + "];\n")
	} else {
		b.WriteString("];\n")
	}
	fmt.Fprintf(&b, "\n/// Go `unicode.White_Space.LatinOffset`.\npub const WHITE_SPACE_LATIN_OFFSET: usize = %d;\n", unicode.White_Space.LatinOffset)
	return []byte(b.String())
}

// ---------------------------------------------------------------- strings

// stringPieces: the runes and bytes Go folds, lowers or trims specially,
// and the invalid UTF-8 forms.
func stringPieces() []string {
	p := []string{
		"A", "Z", "a", "z", "0", "9", " ", "\t", "\n", "\v", "\f", "\r", "\x00", "\x1f", "\x7f",
		",", "=", ".", "/", "?", "#", "-", "_", "@", "Bearer ", "bearer ",
		"\u0085", "\u00a0", "\u1680", "\u2000", "\u200a", "\u2028", "\u2029", "\u202f", "\u205f", "\u3000",
		"\u180e", "\u200b", "\ufeff", "\u2010", "\u00ad", "\u0080", "\u009f",
		"ſ", "\u212a", "\u212b", "å", "Å", "İ", "ı", "i", "I", "k", "K", "s", "S", "ß", "ẞ",
		"µ", "Μ", "μ", "Σ", "σ", "ς", "ǅ", "ǆ", "Ǆ", "ϑ", "θ", "Θ", "ϴ", "ꙋ", "ᲈ", "Ω", "ω", "\u2126",
		"\U00010400", "\U00010428", "\U0001E900", "\U0001E922", "\ufffd",
		"\xff", "\x80", "\xc0\x80", "\xc3", "\xe2\x80", "\xed\xa0\x80", "\xf4\x90\x80\x80", "\xf0\x9f\x98", "\xef\xbf\xbd", "\xf8\x88\x80\x80\x80",
		"admin", "portcullis-hub", "portcullis-readiness-none",
	}
	// Every rune in a case orbit of more than two runes, and every space.
	for r := rune(0x80); r <= unicode.MaxRune; r++ {
		if f := unicode.SimpleFold(r); f != r && unicode.SimpleFold(f) != r {
			p = append(p, string(r))
		}
		if unicode.IsSpace(r) {
			p = append(p, string(r))
		}
	}
	return uniqStrings(p)
}

func uniqStrings(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// stringCorpus: fixed cases, then n seeded strings of 0..12 pieces.
func stringCorpus(rng *rand.Rand, n int) []string {
	pieces := stringPieces()
	c := []string{"", " ", "  x  ", "\t\n\v\f\r ", "a b  c", ",", ",,", "a,b", " a , b ,", "a=b", "=", "a==b", "Bearer x", "Bearer ", "bearer x", "Bearerx",
		"ADMİN", "admİn", "ſam", "SAM", "\u212aate", "admin\u00a0", "\u00a0admin", "ad\u2010min", "Admin", "ADMIN", "PORTCULLIS-HUB", "portcullis-ſhub",
		"PORTCULLIS-READINESS-NONE", "\u2028x\u2029", "\u0085x\u0085", "x\xff", "\xffx", "\xff", "a.b.c", "a..b", ".", "a\nb\n", "\r\n"}
	for _, p := range pieces {
		c = append(c, p, p+p, " "+p+" ", "x"+p+"y")
	}
	for range n {
		var b strings.Builder
		for range rng.IntN(13) {
			if rng.IntN(4) == 0 {
				b.WriteByte(byte('A' + rng.IntN(58)))
			} else {
				b.WriteString(pieces[rng.IntN(len(pieces))])
			}
		}
		c = append(c, b.String())
	}
	return uniqStrings(c)
}

// foldVariant: s with each rune replaced by ToUpper, ToLower, SimpleFold
// or itself (invalid bytes kept), so EqualFold has many true cases.
func foldVariant(rng *rand.Rand, s string) string {
	var b strings.Builder
	for len(s) > 0 {
		r, size := utf8.DecodeRuneInString(s)
		if r == utf8.RuneError && size == 1 {
			b.WriteByte(s[0])
		} else {
			switch rng.IntN(4) {
			case 0:
				r = unicode.ToUpper(r)
			case 1:
				r = unicode.ToLower(r)
			case 2:
				r = unicode.SimpleFold(r)
			}
			b.WriteRune(r)
		}
		s = s[size:]
	}
	return b.String()
}

// generateStrings: gocompat/strings.json, the strings functions enroll
// calls (TrimSpace, EqualFold, ToLower, Fields, FieldsFunc with enroll's
// comma-or-space predicate, Cut, CutPrefix, Split, ContainsAny) over the
// special runes and 5000 seeded strings.
func generateStrings(t *testing.T) {
	rng := oracleRand("strings")
	corpus := stringCorpus(rng, 5000)
	commaSpace := func(r rune) bool { return r == ',' || r == ' ' }
	out := map[string][]string{}
	add := func(op string, fields ...string) { out[op] = append(out[op], strings.Join(fields, " ")) }
	foldTargets := []string{"admin", "portcullis-hub", "portcullis-readiness-none", "ADMİN", "ſ", "k"}
	for i, s := range corpus {
		add("to_lower", hx(s), hx(strings.ToLower(s)))
		add("trim_space", hx(s), hx(strings.TrimSpace(s)))
		add("fields", hx(s), hexList(strings.Fields(s)))
		add("fields_func_comma_space", hx(s), hexList(strings.FieldsFunc(s, commaSpace)))
		for _, u := range []string{s, foldVariant(rng, s), corpus[rng.IntN(len(corpus))], foldTargets[i%len(foldTargets)]} {
			add("equal_fold", hx(s), hx(u), b01(strings.EqualFold(s, u)))
		}
		add("cut", hx(s), hx("="), cutRecord(s, "="))
		for _, p := range []string{"Bearer "} {
			after, ok := strings.CutPrefix(s, p)
			add("cut_prefix", hx(s), hx(p), hx(after), b01(ok))
		}
		if i%4 == 0 {
			for _, chars := range []string{"/?#", "\r\n", "", "\ufffd", "é?", "\xff", "abcdefghij"} {
				add("contains_any", hx(s), hx(chars), b01(strings.ContainsAny(s, chars)))
			}
			for _, sep := range []string{",", ".", "\n", "", "\xff", "ab"} {
				add("split", hx(s), hx(sep), hexList(strings.Split(s, sep)))
			}
		}
	}
	writeVectors(t, "gocompat/strings", out)
}

func cutRecord(s, sep string) string {
	before, after, found := strings.Cut(s, sep)
	return hx(before) + " " + hx(after) + " " + b01(found)
}

// ---------------------------------------------------------------- strconv

// generateStrconv: gocompat/strconv.json, ParseInt / ParseUint / Atoi
// results and NumError texts (enroll calls ParseInt(s, 10, 64); the other
// bases and bit sizes pin the rest of the port).
func generateStrconv(t *testing.T) {
	rng := oracleRand("strconv")
	fixed := []string{"", "+", "-", "0", "+0", "-0", "+5", "-5", "5", "007", "-007", "00", "9223372036854775807", "9223372036854775808",
		"-9223372036854775808", "-9223372036854775809", "18446744073709551615", "18446744073709551616", "99999999999999999999999",
		"1_000", "1__0", "_1", "1_", "0x1f", "0X1F", "0x", "0b101", "0B2", "0o17", "0o", "017", "08", "0_7", "0x_1f", " 1", "1 ", "1e3",
		"١", "\xff", "1\xff", "\"", "\\", "\u2028", "+-1", "--1", "1.0", "z", "Z", "zz", "-1", "-123456789012345678", "1234567890123456789",
		"12345678901234567890", "+123456789012345678", "-", "2147483647", "2147483648", "-2147483648", "-2147483649", "4294967296", "255", "256", "-128", "-129"}
	alphabet := []string{"0", "1", "5", "9", "+", "-", "_", "x", "X", "b", "o", "O", "a", "f", "z", " ", "\xff", "é"}
	corpus := slices.Clone(fixed)
	for range 2000 {
		var b strings.Builder
		n := 1 + rng.IntN(22)
		for j := range n {
			if j == 0 || rng.IntN(3) != 0 {
				b.WriteByte(byte('0' + rng.IntN(10)))
			} else {
				b.WriteString(alphabet[rng.IntN(len(alphabet))])
			}
		}
		corpus = append(corpus, b.String())
	}
	corpus = uniqStrings(corpus)
	// "<fn>\t<in hex>\t<base>\t<bits>\t+<value>" or "...\t-<error text>".
	var recs []string
	rec := func(fn, s string, base, bits int, v string, err error) {
		r := fn + "\t" + hx(s) + "\t" + strconv.Itoa(base) + "\t" + strconv.Itoa(bits) + "\t"
		if err != nil {
			r += "-" + err.Error()
		} else {
			r += "+" + v
		}
		recs = append(recs, r)
	}
	bases := [][2]int{{10, 64}, {0, 64}, {10, 0}, {16, 32}, {2, 8}, {36, 64}, {37, 64}, {1, 64}, {10, 65}, {10, -1}, {8, 16}, {10, 1}, {10, 2}}
	for i, s := range corpus {
		for j, bb := range bases {
			if i >= len(fixed) && j >= 3 {
				break
			}
			v, err := strconv.ParseInt(s, bb[0], bb[1])
			rec("ParseInt", s, bb[0], bb[1], strconv.FormatInt(v, 10), err)
			u, err := strconv.ParseUint(s, bb[0], bb[1])
			rec("ParseUint", s, bb[0], bb[1], strconv.FormatUint(u, 10), err)
		}
		a, err := strconv.Atoi(s)
		rec("Atoi", s, 10, 0, strconv.Itoa(a), err)
	}
	writeVectors(t, "gocompat/strconv", recs)
}

// ---------------------------------------------------------------- time

// generateTime: gocompat/time.json, ParseDuration (3000 seeded strings,
// the overflow edges), time.Parse with RFC3339 and RFC3339Nano (the fast
// path and Go's general parser behind it), and Format in UTC with the
// layouts enroll uses (RFC3339, RFC3339Nano, "20060102",
// "2006-01-02 15:04 MST") over the whole int64 second range.
func generateTime(t *testing.T) {
	rng := oracleRand("time")
	durFixed := []string{"", "0", "+0", "-0", "00", "0s", "1", "1s", "+1s", "-1s", "1.5h", ".5s", "5.s", ".s", "-.s", "+.s", "1h2m3s4ms5us6ns",
		"1µs", "1μs", "1us", "1ns", "1ms", "1m", "1h", "1d", "1S", "1hh", "1 s", " 1s", "1s ", "1e3s", "1.s.s", "1..5s", "1.5.5s",
		"9223372036854775807ns", "9223372036854775808ns", "-9223372036854775808ns", "-9223372036854775809ns",
		"2562047h47m16.854775807s", "2562047h47m16.854775808s", "-2562047h47m16.854775808s", "-2562047h47m16.854775809s",
		"9223372036854775808ns9223372036854775808ns", "-9223372036854775808ns9223372036854775808ns", "9223372036854775807ns1ns", "4611686018427387904ns4611686018427387904ns",
		"2562048h", "2562047h", "9223372036s", "9223372037s", "0.000000001s", "0.0000000001s", "1.00000000000000000000000000001s",
		"0.9999999999999999999999999999h", "100000000000000000000s", "18446744073709551616ns", "1.000000000000000000001h",
		"\xffs", "1\xff", "1\u00b5", "1\xce", "1\xc2", "\"", "\\", "1\"s", "1\\s", "1\x00", "1\x7f", "1\ufffd", "1\xef\xbf\xbd", "1é", "1s\u2028",
		"24h", "168h", "720h", "8760h", "-1h30m", "1h-30m", "1h+30m", "300ms", "-1.5h", "2h45m", ".000001ms"}
	units := []string{"ns", "us", "µs", "μs", "ms", "s", "m", "h", "d", "", "S", "\xce", "\xb5", "x", "µ"}
	durs := slices.Clone(durFixed)
	for range 3000 {
		var b strings.Builder
		switch rng.IntN(3) {
		case 0:
			b.WriteByte('-')
		case 1:
			if rng.IntN(2) == 0 {
				b.WriteByte('+')
			}
		}
		for range 1 + rng.IntN(4) {
			for range rng.IntN(21) {
				b.WriteByte(byte('0' + rng.IntN(10)))
			}
			if rng.IntN(3) == 0 {
				b.WriteByte('.')
				for range rng.IntN(25) {
					b.WriteByte(byte('0' + rng.IntN(10)))
				}
			}
			b.WriteString(units[rng.IntN(len(units))])
			if rng.IntN(20) == 0 {
				b.WriteString([]string{" ", "\x00", "\"", "\xff", "\\"}[rng.IntN(5)])
			}
		}
		durs = append(durs, b.String())
	}
	durs = uniqStrings(durs)
	// "<in hex>\t+<ns>" or "<in hex>\t-<error text>".
	var dr []string
	for _, s := range durs {
		d, err := time.ParseDuration(s)
		if err != nil {
			dr = append(dr, hx(s)+"\t-"+err.Error())
		} else {
			dr = append(dr, hx(s)+"\t+"+strconv.FormatInt(int64(d), 10))
		}
	}

	parseFixed := []string{"", "2006-01-02T15:04:05Z", "2006-01-02T15:04:05+07:00", "2006-01-02T15:04:05-07:00", "2006-01-02T15:04:05.999999999Z",
		"2006-01-02T15:04:05.1234567891Z", "2006-01-02T15:04:05.Z", "2006-01-02T15:04:05,5Z", "2006-01-02T15:04:05,Z", "2006-01-02T1:04:05Z",
		"2006-01-02T15:4:05Z", "2006-01-02T15:04:5Z", "2006-1-02T15:04:05Z", "2006-01-2T15:04:05Z", "06-01-02T15:04:05Z", "2006-01-02t15:04:05z",
		"2006-01-02T15:04:05z", "2006-01-02 15:04:05Z", "2006-01-02T15:04:05", "2006-01-02T15:04:05+0700", "2006-01-02T15:04:05+07",
		"2006-01-02T15:04:05+24:00", "2006-01-02T15:04:05+23:59", "2006-01-02T15:04:05+23:60", "2006-01-02T15:04:05+25:00", "2006-01-02T15:04:05+00:61",
		"2006-01-02T15:04:05-00:00", "2006-01-02T15:04:05+00:00", "2006-01-02T24:00:00Z", "2006-01-02T23:60:00Z", "2006-01-02T23:59:60Z",
		"2006-02-29T00:00:00Z", "2004-02-29T00:00:00Z", "2000-02-29T00:00:00Z", "1900-02-29T00:00:00Z", "2006-04-31T00:00:00Z", "2006-13-01T00:00:00Z",
		"2006-00-01T00:00:00Z", "2006-01-00T00:00:00Z", "0000-01-01T00:00:00Z", "9999-12-31T23:59:59.999999999Z", "9999-12-31T23:59:59-23:59",
		"0000-01-01T00:00:00+23:59", "10000-01-01T00:00:00Z", "-001-01-01T00:00:00Z", "+2006-01-02T15:04:05Z", "2006-01-02T15:04:05ZZ",
		"2006-01-02T15:04:05Z ", " 2006-01-02T15:04:05Z", "2006-01-02T15:04:05.000Z", "2006-01-02T15:04:05.100Z", "1970-01-01T00:00:00Z",
		"1969-12-31T23:59:59.999999999Z", "2038-01-19T03:14:08Z", "2006-01-02T15:04:05\xffZ", "2006-01-02T15:04:05.\xff", "2006-01-02T15:04:05+07:0a",
		"2006-01-02T15:04:05+0a:00", "2006-01-02T15:04:05*07:00", "2006-01-02T15:04:05+07-00", "2006-01-02T15:04:05.5+07:00", "2006-01-02T15:04:05,5+07:00",
		"2006-01-02T15:04:05.0000000000000000000001Z", "2006-01-02T1:4:5Z", "2006-01-02T01:02:03Z", "2006-01-02T15:04:05.-1Z", "2006-01-02T15:04:05.+1Z",
		"2006-01-02T15:04:05.1", "2006-01-02T15:04:05.", "2006-01-02T15:04:05,", "20a6-01-02T15:04:05Z", "2006-0a-02T15:04:05Z", "2006-01-0aT15:04:05Z",
		"2006-01-02T15:04:05+7:00", "2006-01-02T15:04:05+07:0", "2006-01-02T15:04:05+07:000", "2006-01-02T15:04:05Z07:00"}
	parses := slices.Clone(parseFixed)
	mut := "0123456789-:TZtz+.,  \xff"
	for range 2000 {
		sec := rng.Int64N(253402300800+62167219200) - 62167219200
		ts := time.Unix(sec, 0).UTC()
		var b strings.Builder
		b.WriteString(ts.Format("2006-01-02T15:04:05"))
		if rng.IntN(2) == 0 {
			b.WriteString([]string{".", ","}[rng.IntN(2)])
			for range rng.IntN(13) {
				b.WriteByte(byte('0' + rng.IntN(10)))
			}
		}
		if rng.IntN(3) == 0 {
			b.WriteByte('Z')
		} else {
			fmt.Fprintf(&b, "%c%02d:%02d", "+-"[rng.IntN(2)], rng.IntN(26), rng.IntN(62))
		}
		s := []byte(b.String())
		for range rng.IntN(3) {
			i := rng.IntN(len(s))
			c := mut[rng.IntN(len(mut))]
			switch rng.IntN(3) {
			case 0:
				s[i] = c
			case 1:
				s = append(s[:i], s[i+1:]...)
			case 2:
				s = append(s[:i], append([]byte{c}, s[i:]...)...)
			}
			if len(s) == 0 {
				break
			}
		}
		parses = append(parses, string(s))
	}
	parses = uniqStrings(parses)
	// "<in hex>\t<RFC3339|RFC3339Nano>\t+<unix> <nsec> <zone offset>" or
	// "...\t-<error text>".
	var pr []string
	for _, s := range parses {
		for _, l := range []struct{ name, layout string }{{"RFC3339", time.RFC3339}, {"RFC3339Nano", time.RFC3339Nano}} {
			tm, err := time.Parse(l.layout, s)
			r := hx(s) + "\t" + l.name + "\t"
			if err != nil {
				r += "-" + err.Error()
			} else {
				_, off := tm.Zone()
				r += fmt.Sprintf("+%d %d %d", tm.Unix(), tm.Nanosecond(), off)
			}
			pr = append(pr, r)
		}
	}

	secs := []int64{0, -1, 1, math.MinInt64, math.MaxInt64, math.MinInt64 + 1, math.MaxInt64 - 1, 253402300799, 253402300800, -62135596800,
		-62135596801, -62167219200, -62167219201, 951782400, 951868800, 4107542400, 1 << 62, -(1 << 62), 1 << 40, -(1 << 40), 1 << 35,
		67768036191676799, 67768036191676800, -67768040609740800, -67768040609740801}
	for range 1000 {
		secs = append(secs, int64(rng.Uint64()))
	}
	for range 1000 {
		secs = append(secs, rng.Int64N(253402300800+62167219200)-62167219200)
	}
	nsecs := []int{0, 1, 999999999, 100000000, 120000000, 123456789, 5000, 10}
	// "<unix> <nsec>\t<RFC3339>\t<RFC3339Nano>\t<20060102>\t<2006-01-02 15:04 MST>"
	var fr []string
	for i, sec := range secs {
		ns := nsecs[i%len(nsecs)]
		if i >= 200 && rng.IntN(2) == 0 {
			ns = rng.IntN(1e9)
		}
		tm := time.Unix(sec, int64(ns)).UTC()
		fr = append(fr, strings.Join([]string{fmt.Sprintf("%d %d", sec, ns), tm.Format(time.RFC3339), tm.Format(time.RFC3339Nano), tm.Format("20060102"), tm.Format("2006-01-02 15:04 MST")}, "\t"))
	}
	writeVectors(t, "gocompat/time", map[string]any{"parse_duration": dr, "parse": pr, "format": fr})
}

// ---------------------------------------------------------------- base64

// generateBase64: gocompat/base64.json, EncodeToString and DecodeString
// (results and CorruptInputError texts) for StdEncoding, its Strict(),
// URLEncoding, RawStdEncoding, RawURLEncoding and its Strict(): random
// bytes, their encodings mutated (CR / LF anywhere, padding removed or
// added, trailing bits, garbage), fixed cases.
func generateBase64(t *testing.T) {
	rng := oracleRand("base64")
	encs := []struct {
		name string
		enc  *base64.Encoding
	}{
		{"std", base64.StdEncoding}, {"std_strict", base64.StdEncoding.Strict()}, {"url", base64.URLEncoding},
		{"raw_std", base64.RawStdEncoding}, {"raw_url", base64.RawURLEncoding}, {"raw_url_strict", base64.RawURLEncoding.Strict()},
	}
	// encode: "<in hex>\t<std>\t<std_strict>\t..." in encs order;
	// decode: "<in hex>\t<r>\t<r>..." with r = "+<out hex>" or "-<error text>".
	var er []string
	var raws [][]byte
	for i := range 600 {
		b := make([]byte, i%49)
		for j := range b {
			b[j] = byte(rng.UintN(256))
		}
		raws = append(raws, b)
		r := hx(string(b))
		for _, e := range encs {
			r += "\t" + e.enc.EncodeToString(b)
		}
		er = append(er, r)
	}
	decs := []string{"", "=", "==", "===", "====", "A", "AA", "AAA", "AAAA", "AA==", "AA=", "AAA=", "AB==", "AAB=", "A===", "AA==AA==", "AAAA====",
		"\n", "\r\n", "AA\n==", "AA=\n=", "AA==\n", "A\nA==", "\nAAAA", "AAAA\n", "AA AA", " AAAA", "AAAA ", "-_-_", "+/+/", "-_+/", "AA==\x00",
		"QUJD", "QUJDRA==", "QUJDRA", "QUJDRA=", "QUJDRA\r\n==", "QUJDRA=\r=", "QUJDRB==", "QUJDRA==QUJD", "\xffAAA", "AAA\xff", "AA=A", "AA=\n",
		"AAAAAAAAAAAA", "AAAAAAAAAAA=", "AAAAAAAAAA==", "AAAAAAAA\nAAAA", "AAAAAAAAAAAAAAAAAAAAAAA", "AAAAAAAAAAAAAAAAAAAAAAAA=", "AA==="}
	alpha := "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/-_=\r\n \xff."
	for range 2000 {
		src := raws[rng.IntN(len(raws))]
		var s []byte
		switch rng.IntN(3) {
		case 0:
			s = []byte(base64.StdEncoding.EncodeToString(src))
		case 1:
			s = []byte(base64.RawURLEncoding.EncodeToString(src))
		default:
			s = []byte(base64.URLEncoding.EncodeToString(src))
		}
		for range rng.IntN(4) {
			c := alpha[rng.IntN(len(alpha))]
			i := rng.IntN(len(s) + 1)
			switch rng.IntN(4) {
			case 0:
				if i < len(s) {
					s[i] = c
				}
			case 1:
				if i < len(s) {
					s = append(s[:i], s[i+1:]...)
				}
			case 2:
				s = append(s[:i], append([]byte{c}, s[i:]...)...)
			case 3:
				s = append(s[:i], append([]byte("\r\n"[rng.IntN(2):]), s[i:]...)...)
			}
		}
		decs = append(decs, string(s))
	}
	decs = uniqStrings(decs)
	var dr []string
	for _, s := range decs {
		r := hx(s)
		for _, e := range encs {
			b, err := e.enc.DecodeString(s)
			if err != nil {
				r += "\t-" + err.Error()
			} else {
				r += "\t+" + hx(string(b))
			}
		}
		dr = append(dr, r)
	}
	names := make([]string, len(encs))
	for i, e := range encs {
		names[i] = e.name
	}
	writeVectors(t, "gocompat/base64", map[string]any{"encodings": names, "encode": er, "decode": dr})
}

// ---------------------------------------------------------------- subtle

// generateSubtle: gocompat/subtle.json, ConstantTimeCompare over the
// length cases (empty, one side empty, lengths differing by one with the
// same prefix), single-byte differences at the first / middle / last byte,
// and random pairs.
func generateSubtle(t *testing.T) {
	rng := oracleRand("subtle")
	rnd := func(n int) []byte {
		b := make([]byte, n)
		for i := range b {
			b[i] = byte(rng.UintN(256))
		}
		return b
	}
	type pair struct{ a, b []byte }
	pairs := []pair{{nil, nil}, {[]byte{}, []byte{0}}, {[]byte{0}, []byte{}}, {[]byte{0}, []byte{0}}, {[]byte{0}, []byte{1}}, {[]byte{0x80}, []byte{0}}}
	for n := 1; n <= 64; n++ {
		a := rnd(n)
		pairs = append(pairs, pair{a, slices.Clone(a)}, pair{a, a[:n-1]}, pair{a[:n-1], a}, pair{a, append(slices.Clone(a), 0)})
		for _, i := range []int{0, n / 2, n - 1} {
			b := slices.Clone(a)
			b[i] ^= byte(1 << rng.IntN(8))
			pairs = append(pairs, pair{a, b})
		}
	}
	for range 200 {
		n := rng.IntN(40)
		pairs = append(pairs, pair{rnd(n), rnd(n + rng.IntN(2))})
	}
	var out []string
	for _, p := range pairs {
		out = append(out, hx(string(p.a))+" "+hx(string(p.b))+" "+strconv.Itoa(subtle.ConstantTimeCompare(p.a, p.b)))
	}
	writeVectors(t, "gocompat/subtle", out)
}
