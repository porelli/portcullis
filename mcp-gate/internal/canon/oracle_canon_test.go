package canon

// oracle_canon_test.go: mcp-gate's oracle for canon.Arguments (canon.go's
// check + gowebpki/jcs v1.0.2): RFC 8785's test inputs (jcs's testdata),
// canon_test.go's cases, a hostile corpus and seeded random documents.
// Ruling MG2; replayed by mcp-gate/tests/canon.rs. The deterministic part
// is also the shared tests/vectors/shared/canon_vectors.json (MG8: the
// Hub's internal/mcpsdk/canon.go must give the same bytes).

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math/rand/v2"
	"os"
	"path/filepath"
	"runtime/debug"
	"sort"
	"strings"
	"testing"
	"unicode/utf8"
)

type canonBytes struct {
	Text *string `json:"text,omitempty"`
	Hex  *string `json:"hex,omitempty"`
}

func canonB(b []byte) canonBytes {
	if utf8.Valid(b) {
		s := string(b)
		return canonBytes{Text: &s}
	}
	h := hex.EncodeToString(b)
	return canonBytes{Hex: &h}
}

type canonCase struct {
	Input     canonBytes `json:"input"`
	Canonical *string    `json:"canonical"`
	SHA256    *string    `json:"sha256"`
}

func canonRun(in []byte) canonCase {
	c := canonCase{Input: canonB(in)}
	out, err := Arguments(json.RawMessage(in))
	if err == nil {
		s := string(out)
		sum := sha256.Sum256(out)
		h := hex.EncodeToString(sum[:])
		c.Canonical, c.SHA256 = &s, &h
	}
	return c
}

// jcsModuleDir: gowebpki/jcs's module directory (its RFC 8785 testdata).
func jcsModuleDir(t *testing.T) string {
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		t.Fatal("oracle: no build info")
	}
	version := ""
	for _, d := range bi.Deps {
		if d.Path == "github.com/gowebpki/jcs" {
			version = d.Version
		}
	}
	if version != "v1.0.2" {
		t.Fatalf("oracle: gowebpki/jcs %q, want v1.0.2", version)
	}
	gomodcache := os.Getenv("GOMODCACHE")
	if gomodcache == "" {
		gopath := os.Getenv("GOPATH")
		if gopath == "" {
			home, err := os.UserHomeDir()
			if err != nil {
				t.Fatal(err)
			}
			gopath = filepath.Join(home, "go")
		}
		gomodcache = filepath.Join(strings.Split(gopath, string(os.PathListSeparator))[0], "pkg", "mod")
	}
	return filepath.Join(gomodcache, "github.com", "gowebpki", "jcs@v1.0.2")
}

func canonRFC(t *testing.T) [][]byte {
	dir := filepath.Join(jcsModuleDir(t), "testdata", "input")
	names, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out [][]byte
	for _, n := range names {
		b, err := os.ReadFile(filepath.Join(dir, n.Name()))
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, b, append(append([]byte(`{"v":`), bytes.TrimSpace(b)...), '}'))
	}
	return out
}

var canonNumbers = []string{
	"0", "-0", "0.0", "-0.0", "0e0", "0E+0", "-0e-0", "1", "-1", "1.0", "1.5", "-2.50", "100", "1e2", "1E2", "1e+2", "1e-2",
	"0.1", "0.10", "0.2", "0.3", "0.30000000000000004", "0.30000000000000000001", "1e-6", "1e-7", "0.000001", "0.0000001",
	"1e21", "1e20", "1e-5", "123456789012345678", "9007199254740991", "-9007199254740991", "9007199254740992",
	"-9007199254740992", "9007199254740993", "9007199254740991.0", "9007199254740990.5", "9007199254740991e0",
	"900719925474099.1", "90071992547409.91", "4503599627370496.5", "4503599627370497", "2.5e15", "1e15", "1e16",
	"12345678901234567890", "1e300", "1e400", "-1e400", "1e-400", "1e-1000000", "1e350", "1e351", "1e-350", "1e-351",
	"1e+350", "1e+351", "1e0350", "1e-0350", "5e-324", "2.2250738585072014e-308", "1.7976931348623157e308",
	"0.1e1", "10e-1", "1.23e2", "123e-2", "1.000000000000000000000000000000000001", "1.", ".5", "01", "-", "+1", "1e",
	"1e+", "0x10", "1_0", "NaN", "Infinity", "-Infinity", "1.0e+00", "1.5e-07", "1.5E-7", "0.0000015",
	"1234567890123456789012345678901234567890", "12345678901234567890123456789012345678901", "1.2345678901234567890123456789012345678",
	"1." + strings.Repeat("0", 37), "1." + strings.Repeat("0", 38), "1." + strings.Repeat("0", 100) + "1", "3.141592653589793",
	"2.718281828459045", "1e-6", "9.999999999999999e-7", "0.000009999999999999999", "999999999999999900000", "1e+21",
	"-1e-7", "4.35", "0.5e-6", "5e-7", "100000000000000000000", "123456789e-12", "-5e-324",
}

var canonStrings = []string{
	`""`, `"a"`, `"é"`, `"\u00e9"`, `"\u00E9"`, `"\/"`, `"/"`, `"\\"`, `"\""`, `"\b\f\n\r\t"`, `"\u0000"`, `"\u001f"`,
	`"\u0020"`, `"\u007f"`, "\"\x7f\"", `"\u0080"`, `"\ud83d\ude00"`, `"\uD83D\uDE00"`, `"😀"`, `"\ud800"`, `"\udc00"`,
	`"\udc00\ud800"`, `"\ud800\u0041"`, `"\ud800x"`, `"\ud800\\"`, `"\ud800\udbff"`, `"\u2028"`, `"\u2029"`, "\"\u2028\"",
	"\"\u2029\"", `"\u2027"`, `"\u202a"`, `"\uffff"`, `"\ufffe"`, `"\ufeff"`, "\"\xef\xbb\xbf\"", `"\x"`, `"\a"`, `"\'"`,
	`"\u12"`, `"\u12g4"`, `"\u+123"`, `"\U0041"`, "\"\t\"", "\"\n\"", "\"a\x00b\"", "\"\xff\"", "\"\xc3\"", "\"\xed\xa0\x80\"",
	"\"\xf4\x90\x80\x80\"", "\"\xc0\xaf\"", `"€"`, `"\u20ac"`, `"𝄞"`, `"\ud834\udd1e"`, `"ﬀ"`, `"Å"`, `"Å"`,
	// The HTML-escape trap (json.Marshal would write \u003c \u003e \u0026; JCS never does).
	`"<>&"`, `"\u003c\u003e\u0026"`, `"a<b>c&d"`,
}

func canonHostile(rng *rand.Rand) [][]byte {
	var out []string
	for _, n := range canonNumbers {
		out = append(out, `{"n":`+n+`}`, `{"n":[`+n+`]}`, `{"n":{"m":`+n+`}}`, `{"n":`+n+` }`, `{"n":`+n+`,"o":1}`)
	}
	for _, s := range canonStrings {
		out = append(out, `{"s":`+s+`}`, `{`+s+`:1}`, `{"s":[`+s+`]}`)
	}
	for _, s := range []string{
		``, ` `, `null`, ` null `, "\tnull\n", `nul`, `NULL`, `{}`, ` {} `, `[]`, `[1]`, `"x"`, `1`, `true`, `false`,
		`{`, `}`, `{"a":`, `{"a"}`, `{"a":1,}`, `{,"a":1}`, `{"a":1 "b":2}`, `{"a" 1}`, `{a:1}`, `{'a':1}`, `{"a":1}}`,
		`{"a":1} {}`, `{"a":1}{}`, `{"a":1} x`, `{"a":1}` + "\x00", "{\"a\":1}\u00a0", "\u00a0{\"a\":1}", "{\"a\":1}\u0085",
		"{\"a\":1}\u2028", "\u3000{\"a\":1}\u3000", "{\"a\":1}\v", "\f{\"a\":1}", "{\"a\":1}\r\n", "{\"a\":\u00a01}",
		"{\"a\":1,\v\"b\":2}", "{\"a\"\t:\n1\r}", `{"a":1,"a":1}`, `{"a":1,"A":1}`, `{"a":1,"\u0061":2}`,
		`{"\ud800":1,"\ufffd":2}`, `{"\ufffd":1,"\ud800":2}`, `{"é":1,"é":2}`, `{"x":{"a":1,"a":2}}`, `{"x":[{"a":1},{"a":1}]}`,
		`{"b":1,"a":2,"c":{"z":1,"y":2},"A":3,"_":4,"aa":5,"":6}`, `{"€":1,"\r":2,"1":3,"ö":4,"😀":5,"ﬀ":6,"\ud83d\ude00x":7}`,
		`{"true":true,"false":false,"null":null}`, `{"a":tru}`, `{"a":True}`, `{"a":nulll}`, `{"a":truefalse}`,
		`{"b":1,"a":"é"}`, `{"a":"é","b":1.0}`, `{"a":"é","b":2}`,
		`{"b":1,"a":"é","c":[100,0.1,0,-2.5],"d":{"y":null,"x":true}}`,
		` { "d" : { "x" : true , "y" : null } , "c" : [ 1e2 , 0.10 , -0 , -2.50 ] , "b" : 1.0 , "a" : "é" } `,
		`{"a":12345678901234567890}`, `{"a":9007199254740993}`, `{"a":9007199254740992}`, `{"a":-9007199254740992}`,
		`{"a":1e300}`, `{"a":0.30000000000000000001}`, `{"a":1e400}`, `{"a":1e-1000000}`, `{"a":1.` + strings.Repeat("0", 100) + `1}`,
		`{"a":{"x":1,"x":1}}`, `{"a":[{"x":1,"x":2}]}`, "{\"a\":\"\u2029\"}", "{\"a\":\"\xff\"}", `{"a":"\u2028"}`,
		`{"a":9007199254740991,"b":-9007199254740991}`, `{"a":[1,2,]}`, `{"a":[,1]}`, `{"a":[1 2]}`, `{"a":[1,,2]}`,
	} {
		out = append(out, s)
	}
	for _, d := range []int{62, 63, 64, 65, 66, 70, 200} {
		out = append(out, `{"a":`+strings.Repeat("[", d)+strings.Repeat("]", d)+`}`,
			strings.Repeat(`{"a":`, d)+`{}`+strings.Repeat("}", d),
			strings.Repeat(`{"a":`, d)+`1`+strings.Repeat("}", d),
			`{"a":`+strings.Repeat("[", d)+`1`+strings.Repeat("]", d)+`}`)
	}
	res := make([][]byte, 0, len(out))
	for _, s := range out {
		res = append(res, []byte(s))
	}
	_ = rng
	return res
}

// canonRandom: seeded random documents over the hostile pieces.
func canonRandom(rng *rand.Rand, n int) [][]byte {
	keys := []string{`"a"`, `"b"`, `"A"`, `"é"`, `"\u00e9"`, `"😀"`, `"\ud83d\ude00"`, `""`, `"\n"`, `"\u0000"`, `"z"`, `"aa"`, `"ﬀ"`, `"€"`, `"1"`, `"<>&"`}
	var gen func(depth int) string
	gen = func(depth int) string {
		switch k := rng.IntN(10); {
		case k < 3 && depth < 6:
			var b strings.Builder
			b.WriteByte('{')
			m := rng.IntN(5)
			for i := 0; i < m; i++ {
				if i > 0 {
					b.WriteByte(',')
				}
				b.WriteString(keys[rng.IntN(len(keys))])
				b.WriteString(strings.Repeat(" ", rng.IntN(2)) + ":")
				b.WriteString(gen(depth + 1))
			}
			b.WriteByte('}')
			return b.String()
		case k < 5 && depth < 6:
			var parts []string
			for i := rng.IntN(4); i > 0; i-- {
				parts = append(parts, gen(depth+1))
			}
			return "[" + strings.Join(parts, ","+strings.Repeat(" ", rng.IntN(2))) + "]"
		case k < 7:
			return canonNumbers[rng.IntN(len(canonNumbers))]
		case k < 9:
			return canonStrings[rng.IntN(len(canonStrings))]
		default:
			return []string{"true", "false", "null"}[rng.IntN(3)]
		}
	}
	var out [][]byte
	for i := 0; i < n; i++ {
		var b strings.Builder
		b.WriteByte('{')
		m := 1 + rng.IntN(4)
		for j := 0; j < m; j++ {
			if j > 0 {
				b.WriteByte(',')
			}
			b.WriteString(keys[rng.IntN(len(keys))] + ":" + gen(1))
		}
		b.WriteByte('}')
		out = append(out, []byte(b.String()))
	}
	return out
}

func canonCases(t *testing.T, inputs [][]byte) []canonCase {
	seen := map[string]bool{}
	var out []canonCase
	for _, in := range inputs {
		if seen[string(in)] {
			continue
		}
		seen[string(in)] = true
		c := canonRun(in)
		if c.Canonical != nil {
			again, err := Arguments(json.RawMessage(*c.Canonical))
			if err != nil || string(again) != *c.Canonical {
				t.Fatalf("oracle: canon(canon(%q)) = %q %v", in, again, err)
			}
		}
		out = append(out, c)
	}
	return out
}

// writeShared writes the shared canon vectors (MG8: plain bytes, compared
// with the Hub's copy by CI), or compares them with the committed file.
func writeShared(t *testing.T, cases []canonCase) {
	r := oracleSetup(t)
	data, err := json.MarshalIndent(map[string]any{
		"about": "canon.Arguments (mcp-gate internal/canon, gowebpki/jcs v1.0.2): canonical = null means refused; sha256 = lowercase hex of the canonical bytes",
		"cases": cases,
	}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	data = append(data, '\n')
	rel := filepath.Join("tests", "vectors", "shared", "canon_vectors.json")
	committed := filepath.Join(r.root, rel)
	if r.check {
		old, err := os.ReadFile(committed)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(old, data) {
			t.Fatalf("oracle: %s differs from a fresh generation", rel)
		}
		t.Logf("oracle: checked shared/canon_vectors")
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

func TestOracleCanon(t *testing.T) {
	seed := oracleSeed(t)
	rng := rand.New(rand.NewPCG(seed, 0x63616e6f6e))
	fixed := append(canonRFC(t), canonHostile(rng)...)
	shared := canonCases(t, fixed)
	writeShared(t, shared)
	random := canonCases(t, canonRandom(rng, 4000))
	// The seeded part, sorted by input so a seed's file is stable.
	sort.SliceStable(random, func(i, j int) bool {
		return canonKey(random[i].Input) < canonKey(random[j].Input)
	})
	writeVectors(t, "canon.json.gz", map[string]any{
		"fixed":  shared,
		"random": random,
	})
}

func canonKey(b canonBytes) string {
	if b.Text != nil {
		return "t" + *b.Text
	}
	return "h" + *b.Hex
}
