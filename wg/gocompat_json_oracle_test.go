package main

// gocompat's json.Decoder Token / More / Decode(&json.RawMessage) (G-W3):
// Go 1.27.4's encoding/json v1 Decoder over a bytes.Reader, as wg's
// vpndoc / linkdoc use it (internal/vpndoc/vpndoc.go:632-661,
// internal/linkdoc/linkdoc.go:418-447: object(raw, path), and ParseAt's
// Decode then More). Written to rust-shared/gocompat/tests/vectors/
// json_token.json (owner wg) and replayed by
// rust-shared/gocompat/tests/json_token.rs.
//
// The corpus: the vpn.json and link.json documents of the shared vectors
// (tests/vpn_json_vectors.json, tests/link_json_vectors.json; every third), compact
// and indented, each mutated (truncated, a byte deleted / inserted /
// replaced, a span repeated) from this generator's PCG stream, plus
// hand-written edge cases (delimiters, missing values, numbers out of
// float64's range, invalid UTF-8 and escapes, the nesting limit). Each
// input is run through three drivers, each on a fresh Decoder:
//   - object: wg's object() step by step (Token '{', then More / Token /
//     Decode until More is false, then the closing Token), stopping where
//     object() returns;
//   - tokens: Token until the first error, then Token, More, Decode and
//     Token once more (Token's errors aren't sticky, More's and Decode's
//     are);
//   - mixed: a seeded sequence of 40 calls ("T" Token, "M" More, "D"
//     Decode), all recorded.
//
// A record: Token "d<delim>", "s<hex of the string>", "n<hex of the
// float64 bits>", "b0" / "b1", "z" (null); More "M0" / "M1"; Decode
// "r<end offset>-<length>" (the raw value is the input's bytes there:
// Decode copies them before anything is invalidated); an error "e:" + EOF | UEOF |
// syntax|<msg>|<offset> | type|<Error()>|<offset> | other|<Error()>.

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math"
	"math/rand/v2"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/portcullis/wg/internal/oracle"
)

type jsonTokenCase struct {
	In     string   `json:"in"`
	Ops    string   `json:"ops"`
	Object []string `json:"object"`
	Tokens []string `json:"tokens"`
	Mixed  []string `json:"mixed"`
}

func jtErr(err error) string {
	var se *json.SyntaxError
	var te *json.UnmarshalTypeError
	switch {
	case err == io.EOF:
		return "e:EOF"
	case err == io.ErrUnexpectedEOF:
		return "e:UEOF"
	case errors.As(err, &se):
		return "e:syntax|" + se.Error() + "|" + strconv.FormatInt(se.Offset, 10)
	case errors.As(err, &te):
		return "e:type|" + te.Error() + "|" + strconv.FormatInt(te.Offset, 10)
	default:
		return "e:other|" + err.Error()
	}
}

func jtTok(tok json.Token, err error) string {
	if err != nil {
		return jtErr(err)
	}
	switch v := tok.(type) {
	case json.Delim:
		return "d" + string(v)
	case string:
		return "s" + hex.EncodeToString([]byte(v))
	case float64:
		return "n" + strconv.FormatUint(math.Float64bits(v), 16)
	case bool:
		if v {
			return "b1"
		}
		return "b0"
	case nil:
		return "z"
	default:
		return "e:other|unexpected token type"
	}
}

func jtMore(dec *json.Decoder) string {
	if dec.More() {
		return "M1"
	}
	return "M0"
}

func jtDecode(dec *json.Decoder) string {
	var v json.RawMessage
	if err := dec.Decode(&v); err != nil {
		return jtErr(err)
	}
	// The value is the input's bytes ending at InputOffset (Decode clears
	// hadPeeked): its end and length keep the file small.
	return "r" + strconv.FormatInt(dec.InputOffset(), 10) + "-" + strconv.Itoa(len(v))
}

// jtObject is wg's object(raw, path), recording each call.
func jtObject(in []byte) []string {
	dec := json.NewDecoder(bytes.NewReader(in))
	tok, err := dec.Token()
	out := []string{jtTok(tok, err)}
	if err != nil || tok != json.Delim('{') {
		return out
	}
	for range 100000 {
		more := dec.More()
		if more {
			out = append(out, "M1")
		} else {
			out = append(out, "M0")
			break
		}
		tok, err := dec.Token()
		out = append(out, jtTok(tok, err))
		if err != nil {
			return out
		}
		d := jtDecode(dec)
		out = append(out, d)
		if strings.HasPrefix(d, "e:") {
			return out
		}
	}
	tok, err = dec.Token()
	return append(out, jtTok(tok, err))
}

func jtTokens(in []byte) []string {
	dec := json.NewDecoder(bytes.NewReader(in))
	var out []string
	for range 20000 {
		tok, err := dec.Token()
		out = append(out, jtTok(tok, err))
		if err != nil {
			break
		}
	}
	tok, err := dec.Token()
	out = append(out, jtTok(tok, err), jtMore(dec), jtDecode(dec))
	tok, err = dec.Token()
	return append(out, jtTok(tok, err))
}

func jtMixed(in []byte, ops string) []string {
	dec := json.NewDecoder(bytes.NewReader(in))
	var out []string
	for _, op := range ops {
		switch op {
		case 'T':
			tok, err := dec.Token()
			out = append(out, jtTok(tok, err))
		case 'M':
			out = append(out, jtMore(dec))
		case 'D':
			out = append(out, jtDecode(dec))
		}
	}
	return out
}

// jtSeeds: the documents of the shared vpn.json / link.json vectors.
func jtSeeds(t *testing.T) [][]byte {
	var seeds [][]byte
	for _, f := range []string{"../tests/vpn_json_vectors.json", "../tests/link_json_vectors.json"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var list []struct {
			Doc json.RawMessage `json:"doc"`
		}
		if err := json.Unmarshal(b, &list); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		for _, v := range list {
			var c bytes.Buffer
			if err := json.Compact(&c, v.Doc); err != nil {
				t.Fatalf("%s: %v", f, err)
			}
			seeds = append(seeds, c.Bytes())
		}
	}
	return seeds
}

var jtAlphabet = []string{
	"{", "}", "[", "]", ":", ",", "\"", "\\", " ", "\n", "0", "1", "-", ".",
	"e", "+", "t", "n", "f", "x", "u", "\x00", "\xff", "\xc3\xa9", "1e999",
	"null", "\"k\"", "\\ud800",
}

func jtMutate(r *rand.Rand, b []byte) []byte {
	b = bytes.Clone(b)
	for range 1 + r.IntN(3) {
		if len(b) == 0 {
			return b
		}
		i := r.IntN(len(b))
		switch r.IntN(6) {
		case 0: // truncate
			b = b[:i]
		case 1: // delete a byte
			b = append(b[:i:i], b[i+1:]...)
		case 2: // insert
			ins := jtAlphabet[r.IntN(len(jtAlphabet))]
			b = append(b[:i:i], append([]byte(ins), b[i:]...)...)
		case 3: // replace
			ins := jtAlphabet[r.IntN(len(jtAlphabet))]
			b = append(b[:i:i], append([]byte(ins), b[i+1:]...)...)
		case 4: // repeat a span
			j := i + r.IntN(min(len(b)-i, 40)+1)
			b = append(b[:j:j], append(bytes.Clone(b[i:j]), b[j:]...)...)
		case 5: // swap a structural byte for another
			for k := i; k < len(b); k++ {
				if c := b[k]; c == '{' || c == '}' || c == '[' || c == ']' || c == ':' || c == ',' {
					b[k] = "{}[]:,"[r.IntN(6)]
					break
				}
			}
		}
	}
	return b
}

func jtHand() []string {
	deep := func(n int) string { return strings.Repeat("[", n) + strings.Repeat("]", n) }
	return []string{
		``, ` `, `{`, `}`, `[`, `]`, `{}`, `[]`, `{} {}`, `{}}`, `{}]`, `[}`, `{]`,
		`{"a"}`, `{"a":}`, `{"a":1,}`, `{"a":1,`, `{"a":1`, `{"a":1 `, `{"a"`, `{"a":`, `{"a": `,
		`{1:2}`, `{null:1}`, `{{}:1}`, `{[]:1}`, `{"a":1 "b":2}`, `{"a" 1}`, `{"a"::1}`, `{,"a":1}`,
		`{"a":1,,"b":2}`, `{"a":1}x`, `{"a":1} ,`, `{"a":1} :`, `, {}`, `: {}`, `{"a":[1,]}`, `{"a":[1,}`,
		`{"a":]`, `{"a":}`, `{"a":[}`, `{"a":{]}`, `{"a":[1 2]}`, `{"a":nul}`, `{"a":nulx}`, `{"a":tru`,
		`{"a":"b`, `{"a":"\x"}`, `{"a":"\ud800"}`, `{"a":"\u00e9\u0000"}`, "{\"a\":\"\xff\xfe\"}",
		"{\"\xff\":1}", `{"a":1e999}`, `{"a":-1e999}`, `{"a":1e-999}`, `{"a":0.1}`, `{"a":-0}`,
		`{"a":01}`, `{"a":1.}`, `{"a":-}`, `{"a":1e}`, `1e999`, `"x"`, `null`, `true`, `false 1`,
		`1 2 3`, `[1,2,3]`, `[1,2,3`, `[1,2,3,`, `{"a":{"b":{"c":[true,false,null]}}}`,
		`{"a":1,"a":2}`, " \t\r\n{\"a\" : 1 , \"b\" : [ ] }\n", `{"a":1}` + "\x00", `#`, `{#}`,
		`{"a":` + deep(9998) + `}`, `{"a":` + deep(9999) + `}`, `{"a":` + deep(10000) + `}`,
		strings.Repeat("[", 10000), strings.Repeat("[", 10001), deep(10000), deep(10001),
		`{"a":` + strings.Repeat(" ", 3000) + `1}`, `{"` + strings.Repeat("k", 5000) + `":1}`,
	}
}

func generateJSONToken(t *testing.T, ctx *oracle.Context) {
	r := ctx.Rand("gocompat_json_token")
	var inputs [][]byte
	for _, h := range jtHand() {
		inputs = append(inputs, []byte(h))
	}
	for i, s := range jtSeeds(t) {
		if i%3 != 0 {
			continue // every third document keeps the file small
		}
		var ind bytes.Buffer
		if err := json.Indent(&ind, s, "", "  "); err != nil {
			t.Fatal(err)
		}
		for _, b := range [][]byte{s, ind.Bytes()} {
			inputs = append(inputs, b)
			for range 3 {
				inputs = append(inputs, jtMutate(r, b))
			}
		}
	}
	cases := make([]jsonTokenCase, 0, len(inputs))
	for _, in := range inputs {
		var ops strings.Builder
		for range 40 {
			ops.WriteByte("TTTMMD"[r.IntN(6)])
		}
		cases = append(cases, jsonTokenCase{
			In:     hex.EncodeToString(in),
			Ops:    ops.String(),
			Object: jtObject(in),
			Tokens: jtTokens(in),
			Mixed:  jtMixed(in, ops.String()),
		})
	}
	ctx.WriteVectors(t, "gocompat/json_token", map[string]any{
		"go":    goMinor(),
		"cases": cases,
	})
}
