package main

// oracle_gocompat_test.go: the gocompat vectors mcp-gate owns (Task 3).
//
// TestOracleGocompatJSON pins gocompat::json's three decode modes (ruling
// MG4 / spec M9) on one mutation corpus:
//
// (each written as gocompat/<name>.json.gz, ruling D21):
//
//   - gocompat/json_segmentio: go-sdk v1.9.1's internal/json (segmentio
//     encoding v0.5.4 with DontMatchCaseInsensitiveStructFields, the depth
//     check, first value only). internal/json can't be imported, so
//     sdkUnmarshal is its unmarshal verbatim; every jsonrpc decode is also
//     run through the exported jsonrpc.DecodeMessage, which must fail with
//     exactly "unmarshaling jsonrpc message: " + sdkUnmarshal's error.
//   - gocompat/json_jose16: go-jose v4.1.9's json (Go 1.6's encoding/json,
//     case-sensitive, duplicate keys refused).
//   - gocompat/json_stdlib_mcp: Go's encoding/json on the same corpus and
//     the gate's own uses: Valid, RawMessage, MarshalIndent,
//     UnmarshalTypeError.Field, and Decoder Token / More walks (with and
//     without UseNumber) as checkShape's object() and uniqueFoldedKeys
//     walk.
//
// Every input is "pre + unit*n + post" (hex), so the deep and long inputs
// stay small. A result is "e:" + err.Error() or "ok:" + gcRender of the
// decoded Go value (gocompat/tests/json_modes.rs renders the Rust value the
// same way).
//
// TestOracleGobPageToken pins gocompat::gob on go-sdk's pagination cursor
// (gocompat/gob_page_token.json.gz; see the comment above it).
//
// TestOracleGocompatStrconv pins strconv.FormatFloat and strconv.Quote /
// %q (gocompat/strconv_float.json.gz, gocompat/quote.json.gz; see the
// comment above it).
//
// TestOracleGocompatBase64 pins encoding/base64 as the gate and its
// modules decode (gocompat/base64_mcp.json.gz; see the comment above it).
//
// TestOracleGocompatFold pins Go's case mapping at every fold site
// (gocompat/fold.json.gz; see the comment above it).
//
// TestOracleGocompatTime pins the gate's time.Parse / IsZero / Format
// chain (gocompat/time_mcp.json.gz; see the comment above it).

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/gob"
	"encoding/hex"
	stdjson "encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"math"
	"math/rand/v2"
	"os"
	"os/exec"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"
	_ "unsafe" // go:linkname to go-sdk's decodeCursor / encodeCursor

	josejson "github.com/go-jose/go-jose/v4/json"
	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	segjson "github.com/segmentio/encoding/json"
)

// sdkMaxDepth .. sdkUnmarshal: go-sdk v1.9.1 internal/json/json.go,
// verbatim apart from the names.
const sdkMaxDepth = 1000

var sdkErrMaxDepth = fmt.Errorf("json: exceeded maximum nesting depth of %d", sdkMaxDepth)

func sdkNewDecoder(r io.Reader, useNumber bool) *segjson.Decoder {
	dec := segjson.NewDecoder(r)
	dec.DontMatchCaseInsensitiveStructFields()
	if useNumber {
		dec.UseNumber()
	}
	return dec
}

func sdkParseFlags(useNumber bool) segjson.ParseFlags {
	flags := segjson.DontMatchCaseInsensitiveStructFields
	if useNumber {
		flags |= segjson.UseNumber
	}
	return flags
}

func sdkUnmarshal(data []byte, v any, useNumber bool) error {
	if err := sdkCheckMaxDepth(data, sdkMaxDepth); err != nil {
		return err
	}
	flags := sdkParseFlags(useNumber)
	var value segjson.RawMessage
	if _, err := segjson.Parse(data, &value, flags|segjson.DontCopyRawMessage); err != nil {
		return sdkNewDecoder(bytes.NewReader(data), useNumber).Decode(v)
	}
	_, err := segjson.Parse(value, v, flags)
	return err
}

func sdkCheckMaxDepth(data []byte, maxDepth int) error {
	var (
		depth    int
		inString bool
		escaped  bool
	)
	for _, b := range data {
		if inString {
			switch {
			case escaped:
				escaped = false
			case b == '\\':
				escaped = true
			case b == '"':
				inString = false
			}
			continue
		}

		switch b {
		case '"':
			inString = true
		case '{', '[':
			depth++
			if depth > maxDepth {
				return sdkErrMaxDepth
			}
		case '}', ']':
			if depth > 0 {
				depth--
			}
		}
	}
	return nil
}

// The decode targets: a JSON-RPC message (go-sdk's wireDecode), a JWK
// (go-jose's rawJSONWebKey subset), a JWS header (rawHeader) and a
// config-like nesting for UnmarshalTypeError.Field.
type gcWireErr struct {
	Code    int64              `json:"code"`
	Message string             `json:"message"`
	Data    stdjson.RawMessage `json:"data,omitempty"`
}

type gcMsg struct {
	VersionTag string             `json:"jsonrpc"`
	ID         any                `json:"id,omitempty"`
	Method     stdjson.RawMessage `json:"method"`
	Params     stdjson.RawMessage `json:"params,omitempty"`
	Result     stdjson.RawMessage `json:"result,omitempty"`
	Error      *gcWireErr         `json:"error,omitempty"`
}

type gcJWK struct {
	Kty string   `json:"kty"`
	Kid string   `json:"kid,omitempty"`
	Use string   `json:"use,omitempty"`
	N   string   `json:"n,omitempty"`
	E   string   `json:"e,omitempty"`
	X5c []string `json:"x5c,omitempty"`
	Ext *bool    `json:"ext,omitempty"`
}

type gcRes struct {
	Name string   `json:"name"`
	Port int64    `json:"port"`
	Tags []string `json:"tags"`
}

type gcCfg struct {
	Resources []gcRes          `json:"resources"`
	Meta      map[string]gcRes `json:"meta"`
}

type gcHdr = map[string]*stdjson.RawMessage

// gcRender is the decoded value's text: z nil, b0/b1, f<float64 bits>,
// N<json.Number>, i<int64>, s<hex>, r<hex> / rnil RawMessage, p<v> / pnil
// pointer, l[..] / lnil slice, m{..} / mnil map (sorted keys), [..] / {..}
// for []any / map[string]any, {Field=v,..} structs.
func gcRender(v reflect.Value) string {
	switch v.Kind() {
	case reflect.Interface:
		if v.IsNil() {
			return "z"
		}
		return gcRender(v.Elem())
	case reflect.Bool:
		if v.Bool() {
			return "b1"
		}
		return "b0"
	case reflect.Float64:
		return "f" + strconv.FormatUint(math.Float64bits(v.Float()), 16)
	case reflect.Int64:
		return "i" + strconv.FormatInt(v.Int(), 10)
	case reflect.String:
		if v.Type() == reflect.TypeFor[stdjson.Number]() || v.Type() == reflect.TypeFor[josejson.Number]() {
			return "N" + v.String()
		}
		return "s" + hex.EncodeToString([]byte(v.String()))
	case reflect.Pointer:
		if v.IsNil() {
			return "pnil"
		}
		return "p" + gcRender(v.Elem())
	case reflect.Slice:
		if v.Type() == reflect.TypeFor[stdjson.RawMessage]() {
			if v.IsNil() {
				return "rnil"
			}
			return "r" + hex.EncodeToString(v.Bytes())
		}
		var parts []string
		for i := range v.Len() {
			parts = append(parts, gcRender(v.Index(i)))
		}
		if v.Type() == reflect.TypeFor[[]any]() {
			return "[" + strings.Join(parts, ",") + "]"
		}
		if v.IsNil() {
			return "lnil"
		}
		return "l[" + strings.Join(parts, ",") + "]"
	case reflect.Map:
		keys := make([]string, 0, v.Len())
		for _, k := range v.MapKeys() {
			keys = append(keys, k.String())
		}
		sort.Strings(keys)
		var parts []string
		for _, k := range keys {
			parts = append(parts, "s"+hex.EncodeToString([]byte(k))+":"+gcRender(v.MapIndex(reflect.ValueOf(k))))
		}
		if v.Type() == reflect.TypeFor[map[string]any]() {
			return "{" + strings.Join(parts, ",") + "}"
		}
		if v.IsNil() {
			return "mnil"
		}
		return "m{" + strings.Join(parts, ",") + "}"
	case reflect.Struct:
		var parts []string
		for i := range v.NumField() {
			parts = append(parts, v.Type().Field(i).Name+"="+gcRender(v.Field(i)))
		}
		return "{" + strings.Join(parts, ",") + "}"
	}
	panic(fmt.Sprintf("gcRender: %s", v.Type()))
}

// gcResult decodes data into a fresh T with dec.
func gcResult[T any](data []byte, dec func([]byte, any) error) string {
	var v T
	if err := dec(data, &v); err != nil {
		return "e:" + err.Error()
	}
	return "ok:" + gcRender(reflect.ValueOf(&v).Elem())
}

// gcResultOff is gcResult plus "|O:<Offset>" after a segmentio or go-jose
// SyntaxError / UnmarshalTypeError (segmentio leaves Offset 0, go-jose
// sets the input offset).
func gcResultOff[T any](data []byte, dec func([]byte, any) error) string {
	var v T
	err := dec(data, &v)
	if err == nil {
		return "ok:" + gcRender(reflect.ValueOf(&v).Elem())
	}
	var (
		segSyn  *segjson.SyntaxError
		typ     *stdjson.UnmarshalTypeError
		joseSyn *josejson.SyntaxError
		joseTyp *josejson.UnmarshalTypeError
	)
	switch {
	case errors.As(err, &segSyn):
		return "e:" + err.Error() + "|O:" + strconv.FormatInt(segSyn.Offset, 10)
	case errors.As(err, &typ):
		return "e:" + err.Error() + "|O:" + strconv.FormatInt(typ.Offset, 10)
	case errors.As(err, &joseSyn):
		return "e:" + err.Error() + "|O:" + strconv.FormatInt(joseSyn.Offset, 10)
	case errors.As(err, &joseTyp):
		return "e:" + err.Error() + "|O:" + strconv.FormatInt(joseTyp.Offset, 10)
	}
	return "e:" + err.Error()
}

// gcInput is one corpus entry: pre + unit*n + post.
type gcInput struct {
	Pre, Unit, Post []byte
	N               int
}

func (in gcInput) bytes() []byte {
	b := append([]byte{}, in.Pre...)
	b = append(b, bytes.Repeat(in.Unit, in.N)...)
	return append(b, in.Post...)
}

func (in gcInput) vector() map[string]any {
	return map[string]any{
		"pre":  hex.EncodeToString(in.Pre),
		"unit": hex.EncodeToString(in.Unit),
		"n":    in.N,
		"post": hex.EncodeToString(in.Post),
	}
}

var gcBases = []string{
	`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"text":"hi","n":2}}}`,
	`{"jsonrpc":"2.0","id":"abc","result":{"content":[{"type":"text","text":"ok"}],"isError":false}}`,
	`{"jsonrpc":"2.0","id":7,"error":{"code":-32600,"message":"bad request","data":{"k":[1,2.5,null,true]}}}`,
	`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
	`{"kty":"RSA","kid":"k1","use":"sig","n":"0vx7agoebGcQSuu","e":"AQAB","x5c":["MIIC","MIID"],"ext":true}`,
	`{"alg":"RS256","kid":"k1","typ":"JWT","crit":["exp"],"nested":{"a":[{}]}}`,
	`{"resources":[{"name":"a","port":8080,"tags":["x","y"]}],"meta":{"m1":{"name":"b","port":1,"tags":[]}}}`,
}

var gcValues = []string{
	`null`, `true`, `false`, `"s"`, `""`, `1`, `-1`, `0`, `-0`, `1.5`, `1.0`, `1e2`, `1E-2`,
	`99999999999999999999`, `9223372036854775807`, `-9223372036854775808`, `9223372036854775808`,
	`-9223372036854775809`, `9007199254740993`, `1e400`, `-1e400`, `1e-400`, `{}`, `[]`, `[1]`, `["a"]`,
	`{"a":1}`, `[null]`, `"\ud800"`, "\"\xff\"", `"\u00e9\ud83d\ude00"`, `"a\"b"`, `{"code":1}`,
	`"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"`, `[1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20]`,
}

var gcTrailers = []string{
	" ", "\n", "\t\r\n ", "x", "}", "]", "{}", ",", `"`, "[[[[", " null", "\x00", "\xff", `{"a":`,
	" 1", "\xef\xbb\xbf", `"[[[["`, "{}{}",
}

var gcStandalone = []string{
	``, ` `, "\n", `null`, `true`, `false`, `nul`, `tru`, `fals`, `nulll`, `truex`, `NaN`, `Infinity`, `-Infinity`,
	`1`, `-1`, `0`, `-0`, `01`, `-01`, `1.`, `.1`, `+1`, `1e`, `1e+`, `1E-5`, `-`, `2.5e-3`, `1e400`, `-1e400`,
	`1e-400`, `9007199254740993`, `123456789012345678901234567890`, `0.1`, `1.0`, `1e+x`, `1.x`, `-x`, `0x1`,
	`"abc"`, `"\ud800"`, `"\udc00"`, `"\ud83d\ude00"`, `"\ud83d\u0041"`, `"\uD83D\uDE00"`, `"\ud800\ud800"`,
	`"\u00"`, `"\uzzzz"`, `"\u12"`, `"\x"`, `"\'"`, `"a\u0000b"`, "\"\x01\"", "\"\x7f\"", "\"\xff\"",
	"\"\xc0\x80\"", "\"\xed\xa0\x80\"", "\"\xe2\x82\"", "\"\xf0\x9f\x98\x80\"", "\"\xc3\xa9\"", `"\\"`, `"\/"`,
	`"abc`, `"\`, `"\u`, `"\ud83d\u`, "\xef\xbb\xbf{}", "{}\xef\xbb\xbf", "{\"\xef\xbb\xbfid\":1}",
	" \xef\xbb\xbf", "\xef\xbb\xbf", `{`, `}`, `[`, `]`, `{,}`, `[,]`, `{"a"}`, `{"a":}`, `{"a" 1}`, `{1:2}`,
	`{"a":1,}`, `[1,]`, `[1 2]`, `{"a":1 "b":2}`, `{null:1}`, `{"a":1}}`, `[[]]]`, `{"a":[}`, `[{]`,
	`{"a":1,"a":2}`, `{"a":1,"A":2}`, `{"id":1,"id":"x"}`, `{"":1}`, `{"\u0061":1,"a":2}`, `[1,2`, `{"a":1`,
	`{"a"`, `{"a":"`, `["a",`, ` {} `, `[] `, "\t[\n1\r]\n", `{"a":{"b":{"c":[1,{"d":null}]}}}`,
	`{"id":{"a":[1,{"b":null}]}}`, `[1,"a",true,null,{},[]]`, `{"ſ":1,"K":2}`, `{"kty":"a","KTY":"b"}`,
	`{"jsonrpc":"2.0","id":null,"method":null}`, `{"jsonrpc":"2.0","id":1,"method":""}`,
	`{"jsonrpc":"2.0","id":1,"method":1}`, `{"jsonrpc":2,"method":"m"}`, `{"jsonrpc":"2.0","error":"x"}`,
	`{"jsonrpc":"2.0","id":1,"error":{"code":"1"}}`, `{"jsonrpc":"2.0","id":1,"error":{"code":1.5}}`,
	`{"jsonrpc":"2.0","id":1,"error":{"code":1e2}}`, `{"jsonrpc":"2.0","id":1,"error":null}`,
	`{"jsonrpc":"2.0","id":1,"error":{"code":99999999999999999999}}`, `{"jsonrpc":"2.0","id":1,"error":[]}`,
	`{"x5c":"a"}`, `{"x5c":[1]}`, `{"x5c":[null,"a"]}`, `{"x5c":null}`, `{"ext":"true"}`, `{"ext":null}`,
	`{"kty":1}`, `{"kty":{}}`, `{"kty":[]}`, `{"kty":true}`, `{"kid":null,"kty":"x"}`,
	`{"resources":[{"port":"x"}]}`, `{"resources":[{},{"port":1.5}]}`, `{"meta":{"a/b~c":{"port":true}}}`,
	`{"meta":{"m":{"tags":[1]}}}`, `{"resources":{"a":1}}`, `{"resources":[{"tags":"x"}]}`,
	`{"meta":{"m":{"tags":["a",{}]}}}`, `{"resources":[{"name":1,"port":"p"}]}`,
	`{"resources":[1]}`, `{"meta":[]}`, `{"meta":{"x":1}}`, `"string"`, `[{"a":1},{"a":2}]`,
	// readBatch's []json.RawMessage (mcp/transport.go:863).
	`[{"jsonrpc":"2.0","id":1,"method":"a"},{"jsonrpc":"2.0","method":"b"}]`, `[ {"jsonrpc":"2.0"} , 1 , null ]`,
	`[{"jsonrpc":"2.0","id":1,"method":"a"},]`, `[{"jsonrpc":"2.0","id":1,"method":"a"}`, `[[]]`, `[""]`,
	// U+2028 / U+2029, HTML characters and invalid UTF-8 inside a raw params
	// (RawMessage written back by Marshal).
	"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"m\",\"params\":{\"t\":\"a\u2028b\u2029c<&>\"}}",
	"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"m\",\"params\":[\"\u2028\",\"\\u2029\", \"\xe2\x80\"]}",
	"{\"jsonrpc\":\"2.0\",\"method\":\"m\",\"params\":{\"t\":\"\xff\xfe\", \"u\":\"\xed\xa0\x80\"}}",
}

// gcCorpus builds the mutation corpus (deterministic for a seed).
func gcCorpus(seed uint64) []gcInput {
	var out []gcInput
	seen := map[string]bool{}
	add := func(in gcInput) {
		k := string(in.Pre) + "\x00" + string(in.Unit) + "\x00" + strconv.Itoa(in.N) + "\x00" + string(in.Post)
		if !seen[k] {
			seen[k] = true
			out = append(out, in)
		}
	}
	plain := func(s string) { add(gcInput{Pre: []byte(s)}) }
	for _, s := range gcStandalone {
		plain(s)
		plain(`{"id":` + s + `}`)
		plain(`[` + s + `]`)
	}
	for _, base := range gcBases {
		plain(base)
		var top map[string]stdjson.RawMessage
		if err := stdjson.Unmarshal([]byte(base), &top); err != nil {
			panic(err)
		}
		keys := make([]string, 0, len(top))
		for k := range top {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		inner := base[1 : len(base)-1]
		for _, k := range keys {
			quoted := `"` + k + `":`
			variants := []string{
				strings.ToUpper(k),
				strings.ToUpper(k[:1]) + k[1:],
				strings.ReplaceAll(strings.ReplaceAll(k, "k", "\u212a"), "s", "\u017f"),
				`\u00` + strconv.FormatInt(int64(k[0]), 16) + k[1:],
				k + " ",
			}
			for _, kv := range variants {
				plain(strings.Replace(base, quoted, `"`+kv+`":`, 1))
				plain("{" + inner + `,"` + kv + `":"dup"}`)
			}
			plain("{" + inner + `,"` + k + `":"dup"}`)
			plain("{" + inner + `,"` + k + `":` + string(top[k]) + "}")
			plain(`{"` + k + `":"first",` + inner + "}")
			for _, val := range gcValues {
				plain(strings.Replace(base, quoted+string(top[k]), quoted+val, 1))
			}
		}
		for _, tr := range gcTrailers {
			plain(base + tr)
		}
	}
	// Depth: 999 / 1000 / 1001 (go-sdk's check), 10000 / 10001 (Go's and
	// go-jose's nesting limit), at the top, inside a message, and in the
	// bytes after the first value (go-sdk's check reads them too).
	for _, d := range []int{999, 1000, 1001, 10000, 10001} {
		add(gcInput{Unit: []byte("["), N: d, Post: bytes.Repeat([]byte("]"), d)})
		add(gcInput{Unit: []byte(`{"a":`), N: d, Post: append([]byte("1"), bytes.Repeat([]byte("}"), d)...)})
		add(gcInput{Pre: []byte(`{"jsonrpc":"2.0","id":1,"method":"m","params":`), Unit: []byte("["), N: d - 1,
			Post: append(bytes.Repeat([]byte("]"), d-1), '}')})
		add(gcInput{Pre: []byte(`{"jsonrpc":"2.0","method":"m"}`), Unit: []byte("["), N: d})
		add(gcInput{Pre: []byte(`{"jsonrpc":"2.0","method":"m"} "`), Unit: []byte("["), N: d})
		add(gcInput{Pre: []byte(`{"jsonrpc":"2.0","method":"m"}]]]]]`), Unit: []byte("["), N: d})
		add(gcInput{Unit: []byte("["), N: d})
		add(gcInput{Pre: []byte(`{"id":"`), Unit: []byte("["), N: d, Post: []byte(`"}`)})
		add(gcInput{Pre: []byte(`{"id":"\"`), Unit: []byte("["), N: d, Post: []byte(`"}`)})
	}
	// Long inputs: segmentio's Decoder reads 32 KiB windows, so an error
	// near a window's end quotes a shorter prefix.
	for _, n := range []int{32700, 32735, 32750, 32758, 32759, 32760, 32761, 32762, 32765, 32770, 40000, 65530, 70000} {
		add(gcInput{Pre: []byte(`{"id":"`), Unit: []byte("x"), N: n, Post: []byte("\x01\"}")})
		add(gcInput{Pre: []byte(`{"id":"`), Unit: []byte("x"), N: n, Post: []byte(`",x}`)})
		add(gcInput{Pre: []byte(`[`), Unit: []byte("1,"), N: n / 2, Post: []byte(`1 2]`)})
		add(gcInput{Unit: []byte(" "), N: n, Post: []byte(`{"id":tru}`)})
		add(gcInput{Pre: []byte(`{"id":"`), Unit: []byte("x"), N: n, Post: []byte(`"`)})
	}
	// Seeded byte mutations of the bases.
	rng := rand.New(rand.NewPCG(seed, 0x6a736f6e))
	alphabet := []byte("{}[]\",: \\0123456789aeElnrstuxEu-+.\x00\x01\x7f\xff\xc3\xa9")
	for _, base := range gcBases {
		for range 150 {
			b := []byte(base)
			for range 1 + rng.IntN(3) {
				i := rng.IntN(len(b))
				switch rng.IntN(5) {
				case 0:
					b = append(b[:i:i], b[i+1:]...)
				case 1:
					b = append(b[:i:i], append([]byte{alphabet[rng.IntN(len(alphabet))]}, b[i:]...)...)
				case 2:
					b[i] = alphabet[rng.IntN(len(alphabet))]
				case 3:
					j := i + rng.IntN(len(b)-i)
					b = append(b[:j:j], append(append([]byte{}, b[i:j]...), b[j:]...)...)
				case 4:
					if c := b[i]; c >= 'a' && c <= 'z' {
						b[i] = c - 32
					}
				}
				if len(b) == 0 {
					b = []byte(base)
				}
			}
			plain(string(b))
		}
	}
	// Errors whose text quotes the input at the decoder's buffer edges:
	// json.Unmarshal buffers the whole input (GetBufferedDecoder), a
	// json.Decoder fetches 64·2^k bytes, so a bad token straddling such an
	// offset tells the two apart (the Task 20 CI run's jwt_claims inputs:
	// a bad \u escape across byte 64). Each token starts at every offset
	// from b-len(token) to b, inside a string, after whitespace, or as an
	// object value.
	edgeTokens := []string{`\u12x4`, `\uZZZZ`, `\uD83D\uDE0x`, `\x`, "\x01", "\\\x00"}
	edgeValues := []string{`truX`, `nulx`, `-x`, `1.e`, `0x1`, `"\u00g0"`}
	for _, b := range []int{64, 128, 256, 512, 1024, 2048, 4096} {
		for _, tok := range edgeTokens {
			pre := []byte(`{"x":"`)
			for k := 0; k <= len(tok); k++ {
				if n := b - k - len(pre); n >= 0 {
					add(gcInput{Pre: pre, Unit: []byte("a"), N: n, Post: []byte(tok + `"}`)})
				}
			}
		}
		for _, val := range edgeValues {
			for _, pre := range [][]byte{[]byte(`[`), []byte(`{"x":`)} {
				for k := 0; k <= len(val); k++ {
					if n := b - k - len(pre); n >= 0 {
						add(gcInput{Pre: pre, Unit: []byte(" "), N: n, Post: []byte(val + `]`)})
					}
				}
			}
		}
	}
	return out
}

// segDecode / joseDecode / stdDecode: the three modes' Unmarshal.
func segDecode(useNumber bool) func([]byte, any) error {
	return func(b []byte, v any) error { return sdkUnmarshal(b, v, useNumber) }
}

func joseDecode(b []byte, v any) error { return josejson.Unmarshal(b, v) }

func stdDecode(b []byte, v any) error { return stdjson.Unmarshal(b, v) }

// gcTok is a Decoder token's text (gocompat/tests/json_token.rs's form,
// plus N<json.Number>).
func gcTok(t stdjson.Token, err error) string {
	if err != nil {
		return "e:" + err.Error()
	}
	switch x := t.(type) {
	case stdjson.Delim:
		return "d" + string(rune(x))
	case string:
		return "s" + hex.EncodeToString([]byte(x))
	case float64:
		return "n" + strconv.FormatUint(math.Float64bits(x), 16)
	case stdjson.Number:
		return "N" + string(x)
	case bool:
		if x {
			return "b1"
		}
		return "b0"
	case nil:
		return "z"
	}
	panic(fmt.Sprintf("gcTok: %T", t))
}

// gcWalkObject is checkShape's object() walk (internal/config/strict.go)
// and uniqueFoldedKeys' (internal/mcpsdk/sdk.go), recorded: Token, then
// More / Token / Decode(&raw) per member, then the closing Token and one
// more Token.
func gcWalkObject(data []byte, useNumber bool) []string {
	dec := stdjson.NewDecoder(bytes.NewReader(data))
	if useNumber {
		dec.UseNumber()
	}
	var steps []string
	tok, err := dec.Token()
	steps = append(steps, gcTok(tok, err))
	if err != nil || tok != stdjson.Delim('{') {
		return steps
	}
	for range 64 {
		more := dec.More()
		steps = append(steps, "M"+map[bool]string{true: "1", false: "0"}[more])
		if !more {
			break
		}
		tok, err := dec.Token()
		steps = append(steps, gcTok(tok, err))
		if err != nil {
			return steps
		}
		var raw stdjson.RawMessage
		if err := dec.Decode(&raw); err != nil {
			steps = append(steps, "e:"+err.Error())
			return steps
		}
		steps = append(steps, "r"+hex.EncodeToString(raw))
	}
	tok, err = dec.Token()
	steps = append(steps, gcTok(tok, err))
	tok, err = dec.Token()
	return append(steps, gcTok(tok, err))
}

// gcWalkTokens is canon.go's / policy.go's walk (UseNumber): More then
// Token until an error, at most 256 tokens.
func gcWalkTokens(data []byte) []string {
	dec := stdjson.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var steps []string
	for range 256 {
		more := dec.More()
		tok, err := dec.Token()
		steps = append(steps, map[bool]string{true: "M1", false: "M0"}[more]+gcTok(tok, err))
		if err != nil {
			break
		}
	}
	return steps
}

// gcHex is an encoding's bytes in hex, or "h<len>:<FNV-1a 64>" past 8 KiB
// (a 999-deep MarshalIndent is a megabyte).
func gcHex(b []byte, err error) string {
	if err != nil {
		return "e:" + err.Error()
	}
	if len(b) > 8192 {
		h := fnv.New64a()
		h.Write(b)
		return fmt.Sprintf("h%d:%016x", len(b), h.Sum64())
	}
	return hex.EncodeToString(b)
}

func TestOracleGocompatJSON(t *testing.T) {
	seed := oracleSeed(t)
	corpus := gcCorpus(seed)
	var seg, jose, std []map[string]any
	for _, in := range corpus {
		data := in.bytes()
		// segmentio, as go-sdk decodes: DecodeMessage's UnmarshalUseNumber
		// into wireDecode, Unmarshal into any / the JWK / the header, and
		// readBatch's Unmarshal into []json.RawMessage (mcp/transport.go:863).
		s := map[string]any{
			"in":      in.vector(),
			"any":     gcResultOff[any](data, segDecode(false)),
			"any_num": gcResultOff[any](data, segDecode(true)),
			"msg":     gcResultOff[gcMsg](data, segDecode(true)),
			"jwk":     gcResultOff[gcJWK](data, segDecode(false)),
			"hdr":     gcResultOff[gcHdr](data, segDecode(false)),
			"batch":   gcResultOff[[]stdjson.RawMessage](data, segDecode(false)),
		}
		var m gcMsg
		if err := sdkUnmarshal(data, &m, true); err != nil {
			_, derr := jsonrpc.DecodeMessage(data)
			want := strings.NewReplacer("main.gcMsg", "jsonrpc2.wireDecode", "main.gcWireErr", "jsonrpc2.WireError").Replace(err.Error())
			if derr == nil || derr.Error() != "unmarshaling jsonrpc message: "+want {
				t.Fatalf("oracle: sdkUnmarshal %q: %v, jsonrpc.DecodeMessage: %v", data, err, derr)
			}
		}
		seg = append(seg, s)
		jose = append(jose, map[string]any{
			"in":  in.vector(),
			"any": gcResultOff[any](data, joseDecode),
			"msg": gcResultOff[gcMsg](data, joseDecode),
			"jwk": gcResultOff[gcJWK](data, joseDecode),
			"hdr": gcResultOff[gcHdr](data, joseDecode),
		})
		st := map[string]any{
			"in":    in.vector(),
			"any":   gcResult[any](data, stdDecode),
			"msg":   gcResult[gcMsg](data, stdDecode),
			"jwk":   gcResult[gcJWK](data, stdDecode),
			"hdr":   gcResult[gcHdr](data, stdDecode),
			"valid": stdjson.Valid(data),
		}
		var cfg gcCfg
		if err := stdjson.Unmarshal(data, &cfg); err != nil {
			var te *stdjson.UnmarshalTypeError
			if errors.As(err, &te) {
				st["cfg"] = "e:" + err.Error() + "|F:" + te.Field
			} else {
				st["cfg"] = "e:" + err.Error()
			}
		} else {
			st["cfg"] = "ok:" + gcRender(reflect.ValueOf(cfg))
		}
		if len(data) <= 4096 {
			st["walk_obj"] = gcWalkObject(data, false)
			st["walk_obj_num"] = gcWalkObject(data, true)
			st["walk_tokens"] = gcWalkTokens(data)
		}
		// MarshalIndent / Marshal of what decoded: any with UseNumber
		// (numbers keep their text) and the message (its RawMessages).
		dec := stdjson.NewDecoder(bytes.NewReader(data))
		dec.UseNumber()
		var v any
		if len(data) <= 4096 && dec.Decode(&v) == nil && !dec.More() {
			st["indent"] = gcHex(stdjson.MarshalIndent(v, "", "  "))
			st["indent_tab"] = gcHex(stdjson.MarshalIndent(v, ">", "\t"))
			st["marshal"] = gcHex(stdjson.Marshal(v))
		}
		var sm gcMsg
		if len(data) <= 4096 && stdjson.Unmarshal(data, &sm) == nil {
			st["msg_marshal"] = gcHex(stdjson.Marshal(sm))
			st["msg_indent"] = gcHex(stdjson.MarshalIndent(sm, "", "  "))
		}
		std = append(std, st)
	}
	writeVectors(t, "gocompat/json_segmentio.json.gz", map[string]any{"seed": seed, "cases": seg})
	writeVectors(t, "gocompat/json_jose16.json.gz", map[string]any{"seed": seed, "cases": jose})
	writeVectors(t, "gocompat/json_stdlib_mcp.json.gz", map[string]any{"seed": seed, "cases": std})
}

// ---- TestOracleGobPageToken: gocompat/gob_page_token.json.gz ----
//
// go-sdk v1.9.1's pagination cursor (mcp/server.go:2492-2524): encodeCursor
// gob-encodes pageToken{LastUID} with a new Encoder and base64.URLEncoding
// encodes it; decodeCursor URLEncoding-decodes, then decodes ONE value with
// a new gob.Decoder into &pageToken{}, and fails with "failed to decode
// page token: <gob error>, cursor: <cursor>" (paginateList then answers
// jsonrpc2.ErrInvalidParams for any error: the text never leaves the
// process). Both are unexported, so they are reached by go:linkname and
// every case runs through the SDK's own code: the vector's "in" is the gob
// bytes, the cursor is their URLEncoding, and the recorded error is the gob
// error cut out of decodeCursor's text (checked to be exactly that shape).
// A Go runtime panic inside the decoder (not a gob error: it escapes
// Decode) is recorded as "panic".
//
// encoding/gob's error texts name a remote type id through the process's
// global type table, so ids >= 64 print as "<nil>" only while no gob type
// has been registered in this process: the corpus is decoded before
// anything is encoded here, and the real-encoder inputs (other types, the
// encode cases) come from a child run of this test binary (gobChildEnv),
// in which pageToken is the first gob type (id 64, as in the gate, where
// go-sdk is the only importer of encoding/gob).

//go:linkname gobSdkDecodeCursor github.com/modelcontextprotocol/go-sdk/mcp.decodeCursor
func gobSdkDecodeCursor(cursor string) (*gobPageToken, error)

//go:linkname gobSdkEncodeCursor github.com/modelcontextprotocol/go-sdk/mcp.encodeCursor
func gobSdkEncodeCursor(uid string) (string, error)

// gobPageToken has mcp.pageToken's layout (one string).
type gobPageToken struct{ LastUID string }

const gobChildEnv = "MCP_GATE_GOB_ORACLE_CHILD"

// The gob wire format, built by hand (encoding/gob's encodeUint / encodeInt).
func gbU(x uint64) []byte {
	if x <= 0x7f {
		return []byte{byte(x)}
	}
	var b []byte
	for v := x; v > 0; v >>= 8 {
		b = append([]byte{byte(v)}, b...)
	}
	n := -len(b)
	return append([]byte{byte(n)}, b...)
}

func gbI(i int64) []byte {
	if i < 0 {
		return gbU(uint64(^i<<1) | 1)
	}
	return gbU(uint64(i << 1))
}

func gbStr(s string) []byte { return append(gbU(uint64(len(s))), s...) }

func gbCat(p ...[]byte) []byte { return bytes.Join(p, nil) }

func gbMsg(p ...[]byte) []byte {
	body := gbCat(p...)
	return append(gbU(uint64(len(body))), body...)
}

type gbF struct {
	n int
	v []byte
}

// gbStruct encodes the fields (numbers ascending) as deltas, then the 0.
func gbStruct(fs ...gbF) []byte {
	var out []byte
	prev := -1
	for _, f := range fs {
		out = append(out, gbU(uint64(f.n-prev))...)
		out = append(out, f.v...)
		prev = f.n
	}
	return append(out, 0)
}

func gbCommon(name string, id int64) []byte {
	var fs []gbF
	if name != "" {
		fs = append(fs, gbF{0, gbStr(name)})
	}
	if id != 0 {
		fs = append(fs, gbF{1, gbI(id)})
	}
	return gbStruct(fs...)
}

type gbFld struct {
	name string
	id   int64
}

func gbStructT(name string, id int64, fields ...gbFld) []byte {
	fs := []gbF{{0, gbCommon(name, id)}}
	if len(fields) > 0 {
		fl := gbU(uint64(len(fields)))
		for _, f := range fields {
			var ff []gbF
			if f.name != "" {
				ff = append(ff, gbF{0, gbStr(f.name)})
			}
			if f.id != 0 {
				ff = append(ff, gbF{1, gbI(f.id)})
			}
			fl = append(fl, gbStruct(ff...)...)
		}
		fs = append(fs, gbF{1, fl})
	}
	return gbStruct(fs...)
}

// wireType field numbers: ArrayT 0, SliceT 1, StructT 2, MapT 3,
// GobEncoderT 4, BinaryMarshalerT 5, TextMarshalerT 6.
func gbWire(kind int, body []byte) []byte { return gbStruct(gbF{kind, body}) }

func gbDef(id int64, wire []byte) []byte { return gbMsg(gbI(-id), wire) }

func gbDefStruct(id int64, name string, fields ...gbFld) []byte {
	return gbDef(id, gbWire(2, gbStructT(name, id, fields...)))
}

func gbDefSlice(id, elem int64) []byte {
	return gbDef(id, gbWire(1, gbStruct(gbF{1, gbI(elem)})))
}

func gbDefArray(id, elem, n int64) []byte {
	return gbDef(id, gbWire(0, gbStruct(gbF{0, gbCommon("A", id)}, gbF{1, gbI(elem)}, gbF{2, gbI(n)})))
}

func gbDefMap(id, key, elem int64) []byte {
	return gbDef(id, gbWire(3, gbStruct(gbF{0, gbCommon("M", id)}, gbF{1, gbI(key)}, gbF{2, gbI(elem)})))
}

func gbVal(id int64, body ...[]byte) []byte { return gbMsg(gbI(id), gbCat(body...)) }

// gbPT is pageToken's type definition as the encoder sends it.
var gbPT = gbDefStruct(64, "pageToken", gbFld{"LastUID", 6})

func gbTok(uid string) []byte { return gbCat(gbPT, gbVal(64, gbStruct(gbF{0, gbStr(uid)}))) }

// gobChildTypes: real-encoder values of other types (encoded in the child).
type gobOtherInt struct{ LastUID int }
type gobOtherBytes struct{ LastUID []byte }
type gobOtherName struct{ Other string }
type gobOtherExtra struct {
	Extra   []int
	LastUID string
	More    map[string]bool
}
type gobOtherRec struct {
	Next    *gobOtherRec
	LastUID string
}
type gobOtherIface struct {
	V       any
	LastUID string
}
type gobOtherConcrete struct {
	A int
	B []string
}
type gobOtherTime struct {
	T       time.Time
	LastUID string
}
type gobOtherMap struct {
	M       map[string]struct{ X int }
	LastUID string
}
type gobOtherArr struct {
	A       [2]string
	LastUID string
}
type gobOtherNums struct {
	F       float64
	C       complex128
	B       bool
	U       uint
	I       int8
	LastUID string
}
type gobOtherPtr struct {
	LastUID *string
}

// gobChildRun is the child's whole job: the encode cases first (pageToken
// becomes id 64), then the other types, one "gobhex <name> <hex>" line each.
func gobChildRun(uids []string) {
	w := bufio.NewWriter(os.Stdout)
	defer w.Flush()
	for i, uid := range uids {
		c, err := gobSdkEncodeCursor(uid)
		if err != nil {
			fmt.Fprintf(w, "gobfail encode %d %v\n", i, err)
			continue
		}
		b, err := base64.URLEncoding.DecodeString(c)
		if err != nil {
			fmt.Fprintf(w, "gobfail encode %d %v\n", i, err)
			continue
		}
		fmt.Fprintf(w, "gobhex enc%d %x\n", i, b)
	}
	gob.Register(gobOtherConcrete{})
	s := "via-pointer"
	others := []struct {
		name string
		v    []any
	}{
		{"int", []any{5}},
		{"string", []any{"x"}},
		{"strings", []any{[]string{"a", "b"}}},
		{"map", []any{map[string]int{"a": 1}}},
		{"int_field", []any{gobOtherInt{LastUID: 7}}},
		{"bytes_field", []any{gobOtherBytes{LastUID: []byte("ab")}}},
		{"other_name", []any{gobOtherName{Other: "o"}}},
		{"extra", []any{gobOtherExtra{Extra: []int{1, 2}, LastUID: "u1", More: map[string]bool{"k": true}}}},
		{"recursive", []any{gobOtherRec{Next: &gobOtherRec{Next: &gobOtherRec{LastUID: "in"}}, LastUID: "out"}}},
		{"iface", []any{gobOtherIface{V: gobOtherConcrete{A: 1, B: []string{"q"}}, LastUID: "u2"}}},
		{"iface_twice", []any{gobOtherIface{V: gobOtherConcrete{A: 2}, LastUID: "u3"}, gobOtherIface{V: gobOtherConcrete{A: 3}, LastUID: "u4"}}},
		{"time", []any{time.Date(2026, 12, 25, 1, 2, 3, 4, time.UTC)}},
		{"time_field", []any{gobOtherTime{T: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), LastUID: "t"}}},
		{"map_field", []any{gobOtherMap{M: map[string]struct{ X int }{"a": {1}}, LastUID: "m"}}},
		{"array_field", []any{gobOtherArr{A: [2]string{"x", "y"}, LastUID: "a"}}},
		{"array", []any{[3]int{1, 2, 3}}},
		{"nums", []any{gobOtherNums{F: 1.5, C: complex(1, -2), B: true, U: 300, I: -3, LastUID: "n"}}},
		{"pointer", []any{gobOtherPtr{LastUID: &s}}},
		{"token_twice", []any{gobPageToken{LastUID: "first"}, gobPageToken{LastUID: "second"}}},
	}
	for _, o := range others {
		var b bytes.Buffer
		enc := gob.NewEncoder(&b)
		for _, v := range o.v {
			if err := enc.Encode(v); err != nil {
				fmt.Fprintf(w, "gobfail %s %v\n", o.name, err)
			}
		}
		fmt.Fprintf(w, "gobhex %s %x\n", o.name, b.Bytes())
	}
}

// gobDecode runs the SDK's decodeCursor on the gob bytes in.
func gobDecode(t *testing.T, in []byte) (res map[string]any) {
	cursor := base64.URLEncoding.EncodeToString(in)
	defer func() {
		if r := recover(); r != nil {
			res = map[string]any{"panic": fmt.Sprint(r)}
		}
	}()
	tok, err := gobSdkDecodeCursor(cursor)
	if err == nil {
		return map[string]any{"ok": true, "last_uid_hex": hex.EncodeToString([]byte(tok.LastUID))}
	}
	msg := err.Error()
	inner, ok := strings.CutPrefix(msg, "failed to decode page token: ")
	if ok {
		inner, ok = strings.CutSuffix(inner, ", cursor: "+cursor)
	}
	if !ok {
		t.Fatalf("oracle: decodeCursor error of another shape: %q", msg)
	}
	r := map[string]any{"error": inner}
	if !utf8.ValidString(inner) {
		r["error_hex"] = hex.EncodeToString([]byte(inner))
	}
	return r
}

type gobCase struct {
	name string
	in   []byte
}

// gobHandCases: hand-built streams (wire-type definitions, redefinitions,
// huge counts, interfaces, depth, the decoder's edges).
func gobHandCases() []gobCase {
	var cs []gobCase
	add := func(name string, p ...[]byte) { cs = append(cs, gobCase{name, gbCat(p...)}) }
	tokVal := func(id int64, uid string) []byte { return gbVal(id, gbStruct(gbF{0, gbStr(uid)})) }
	max := uint64(math.MaxUint64)
	// Valid tokens and their shapes.
	for _, uid := range []string{"", "a", "abc", "tool:x/y", strings.Repeat("u", 127), strings.Repeat("v", 128), strings.Repeat("w", 300), "日本", "\x00", "\xff\xfe", "a\x80b"} {
		add("tok_"+hex.EncodeToString([]byte(uid))[:min(16, 2*len(uid))], gbTok(uid))
	}
	add("empty")
	add("zero_len_msg", []byte{0})
	add("len_only", []byte{5})
	add("len_partial", []byte{0x82, 1})
	add("len_bad_uint", []byte{0x80})
	add("len_9_bytes", []byte{0xf7, 1, 2, 3, 4, 5, 6, 7, 8, 9})
	add("len_tooBig_minus1", gbU(1<<33-1), []byte{1, 2})
	add("len_tooBig", gbU(1<<33), []byte{1, 2})
	add("len_max", gbU(max), []byte{1})
	add("len_10M", gbU(10<<20), []byte{1})
	add("len_over_remaining", gbU(10), []byte{1, 2, 3})
	add("def_only", gbPT)
	add("def_then_empty_msg", gbPT, []byte{0})
	add("def_then_partial", gbPT, []byte{3, 0xff})
	add("value_without_def", tokVal(64, "x"))
	add("value_id0", gbVal(0, []byte{0}))
	add("value_id_neg_trunc", gbPT, gbVal(1<<32+64, gbStruct(gbF{0, gbStr("trunc")})))
	add("def_id_trunc", gbMsg(gbI(-64-(1<<32)), gbWire(2, gbStructT("pageToken", 64, gbFld{"LastUID", 6}))), tokVal(64, "t2"))
	add("def_id_minint32", gbMsg(gbI(math.MinInt32), []byte{0}), tokVal(64, "x"))
	add("def_twice", gbPT, gbPT, tokVal(64, "x"))
	add("def_id63", gbDefStruct(63, "pageToken", gbFld{"LastUID", 6}), tokVal(63, "x"))
	add("def_id16", gbDefStruct(16, "pageToken", gbFld{"LastUID", 6}), tokVal(16, "x"))
	add("def_extra_data", gbMsg(gbI(-64), gbWire(2, gbStructT("pageToken", 64, gbFld{"LastUID", 6})), []byte{7}), tokVal(64, "x"))
	add("def_other_id", gbDefStruct(65, "pageToken", gbFld{"LastUID", 6}), tokVal(65, "id65"))
	add("def_big_id", gbDefStruct(1<<30, "P", gbFld{"LastUID", 6}), tokVal(1<<30, "big"))
	add("redefine_after_value", gbPT, tokVal(64, "x"), gbPT)
	add("two_values", gbPT, tokVal(64, "one"), tokVal(64, "two"))
	add("trailing_bytes_in_msg", gbPT, gbVal(64, gbStruct(gbF{0, gbStr("x")}), []byte{9, 9, 9}))
	add("trailing_garbage", gbTok("x"), []byte{0xff, 0xff, 0x80})
	add("no_terminator", gbPT, gbVal(64, []byte{1}, gbStr("nt")))
	add("empty_value", gbPT, gbVal(64))
	add("value_zero", gbPT, gbVal(64, []byte{0}))
	add("delta2", gbPT, gbVal(64, []byte{2}, gbStr("x"), []byte{0}))
	add("delta_neg", gbPT, gbVal(64, gbU(1<<63), gbStr("x"), []byte{0}))
	add("delta_max", gbPT, gbVal(64, gbU(max), gbStr("x"), []byte{0}))
	add("str_len_big", gbPT, gbVal(64, []byte{1}, gbU(1<<40), []byte("abc")))
	add("str_len_over", gbPT, gbVal(64, []byte{1}, gbU(5), []byte("abc")))
	add("str_len_neg", gbPT, gbVal(64, []byte{1}, gbU(max), []byte("abc")))
	add("str_len_bad_uint", gbPT, gbVal(64, []byte{1, 0x80}))
	add("str_len_partial_uint", gbPT, gbVal(64, []byte{1, 0xfe, 1}))
	add("value_uint_eof", gbPT, gbVal(64, []byte{0x81}))
	// Struct shapes.
	add("two_lastuid_fields", gbDefStruct(64, "T", gbFld{"LastUID", 6}, gbFld{"LastUID", 6}),
		gbVal(64, gbStruct(gbF{0, gbStr("first")}, gbF{1, gbStr("second")})))
	add("lastuid_int", gbDefStruct(64, "T", gbFld{"LastUID", 2}), gbVal(64, gbStruct(gbF{0, gbI(3)})))
	add("lastuid_bytes", gbDefStruct(64, "T", gbFld{"LastUID", 5}), gbVal(64, []byte{0}))
	add("lastuid_undefined", gbDefStruct(64, "T", gbFld{"LastUID", 70}), gbVal(64, []byte{0}))
	add("lastuid_gobenc", gbDef(65, gbWire(4, gbStruct(gbF{0, gbCommon("G", 65)}))), gbDefStruct(64, "T", gbFld{"LastUID", 65}), gbVal(64, []byte{0}))
	add("lastuid_lower", gbDefStruct(64, "T", gbFld{"lastUID", 6}), gbVal(64, gbStruct(gbF{0, gbStr("x")})))
	add("lastuid_and_other", gbDefStruct(64, "T", gbFld{"Zed", 2}, gbFld{"LastUID", 6}), gbVal(64, gbStruct(gbF{0, gbI(-4)}, gbF{1, gbStr("lu")})))
	add("empty_field_name", gbDefStruct(64, "T", gbFld{"", 6}), gbVal(64, []byte{0}))
	add("empty_field_name_after", gbDefStruct(64, "T", gbFld{"LastUID", 6}, gbFld{"", 70}), gbVal(64, []byte{0}))
	add("no_fields", gbDefStruct(64, "T"), gbVal(64, []byte{0}))
	add("no_fields_data", gbDefStruct(64, "T"), gbVal(64, []byte{1, 0}))
	add("none_matched", gbDefStruct(64, "T", gbFld{"X", 6}), gbVal(64, gbStruct(gbF{0, gbStr("x")})))
	add("struct_name_invalid_utf8", gbDefStruct(64, "\xff\xfeT", gbFld{"LastUID", 2}), gbVal(64, []byte{0}))
	add("field_id_neg", gbDefStruct(64, "T", gbFld{"X", -5}, gbFld{"LastUID", 6}), gbVal(64, []byte{0}))
	for _, k := range []int64{0, 1, 5, 7, 8, 9, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 63, 64, 65, 100} {
		add(fmt.Sprintf("builtin_value_%d", k), gbVal(k, []byte{0}))
		add(fmt.Sprintf("builtin_field_%d", k), gbDefStruct(64, "T", gbFld{"X", k}, gbFld{"LastUID", 6}), gbVal(64, gbStruct(gbF{1, gbStr("b")})))
	}
	add("builtin_value_18_data", gbVal(18, gbStruct(gbF{0, gbStr("name")}, gbF{1, gbI(9)})))
	add("builtin_value_21_bad", gbVal(21, []byte{3}))
	// Wire types that aren't structs, or several kinds at once.
	add("value_of_slice", gbDefSlice(64, 6), gbVal(64, []byte{0, 1, 1, 'x'}))
	add("value_of_array", gbDefArray(64, 6, 1), gbVal(64, []byte{0}))
	add("value_of_map", gbDefMap(64, 6, 6), gbVal(64, []byte{0}))
	add("value_of_gobenc", gbDef(64, gbWire(4, gbStruct(gbF{0, gbCommon("G", 64)}))), gbVal(64, []byte{0}))
	add("value_of_empty_wire", gbDef(64, []byte{0}), gbVal(64, []byte{0}))
	add("wire_array_and_struct", gbDef(64, gbStruct(gbF{0, gbStruct(gbF{1, gbI(6)}, gbF{2, gbI(1)})}, gbF{2, gbStructT("T", 64, gbFld{"LastUID", 6})})), tokVal(64, "both"))
	add("field_empty_wire", gbDef(65, []byte{0}), gbDefStruct(64, "T", gbFld{"X", 65}, gbFld{"LastUID", 6}), gbVal(64, []byte{0}))
	add("field_array_and_struct", gbDef(65, gbStruct(gbF{0, gbStruct(gbF{1, gbI(6)}, gbF{2, gbI(1)})}, gbF{2, gbStructT("S", 65, gbFld{"Q", 2})})),
		gbDefStruct(64, "T", gbFld{"X", 65}, gbFld{"LastUID", 6}), gbVal(64, gbStruct(gbF{0, gbCat(gbU(1), gbStr("e"))}, gbF{1, gbStr("ok")})))
	// Malformed wireType definitions.
	add("wire_id_out_of_range", gbDef(64, gbWire(2, gbStruct(gbF{0, gbStruct(gbF{1, gbI(1 << 40)})}))), tokVal(64, "x"))
	add("wire_elem_out_of_range", gbDef(64, gbWire(1, gbStruct(gbF{1, gbI(-1 << 40)}))), tokVal(64, "x"))
	add("wire_field_id_out_of_range", gbDef(64, gbWire(2, gbStruct(gbF{1, gbCat(gbU(1), gbStruct(gbF{0, gbStr("LastUID")}, gbF{1, gbI(1 << 35)}))}))), tokVal(64, "x"))
	add("wire_fields_too_big", gbDef(64, gbWire(2, gbStruct(gbF{1, gbU(1 << 31)}))), tokVal(64, "x"))
	add("wire_fields_huge", gbDef(64, gbWire(2, gbStruct(gbF{1, gbU(max)}))), tokVal(64, "x"))
	add("wire_fields_short", gbDef(64, gbWire(2, gbStruct(gbF{1, gbCat(gbU(5), gbStruct(gbF{0, gbStr("LastUID")}, gbF{1, gbI(6)}))}))), tokVal(64, "x"))
	add("wire_delta_out", gbDef(64, []byte{8, 0}), tokVal(64, "x"))
	add("wire_delta_neg", gbDef(64, gbU(1<<63)), tokVal(64, "x"))
	add("wire_name_bad", gbDef(64, gbWire(2, gbStruct(gbF{0, gbCat([]byte{1}, gbU(1<<50))}))), tokVal(64, "x"))
	add("wire_nested_delta_out", gbDef(64, gbWire(2, []byte{3, 0})), tokVal(64, "x"))
	add("wire_no_terminators", gbMsg(gbI(-64), []byte{3, 1, 1}, gbStr("P"), []byte{0, 1}, gbU(1), []byte{1}, gbStr("LastUID"), []byte{1, 12}), tokVal(64, "nt"))
	add("wire_field_elem_empty", gbDef(64, gbWire(2, gbStruct(gbF{1, []byte{1}}))), tokVal(64, "x"))
	// Ignored fields of every kind.
	ign := func(name string, defs []byte, fieldType int64, data []byte) {
		add(name, defs, gbDefStruct(64, "T", gbFld{"X", fieldType}, gbFld{"LastUID", 6}),
			gbVal(64, gbStruct(gbF{0, data}, gbF{1, gbStr("after")})))
	}
	ign("ign_int", nil, 2, gbI(-77))
	ign("ign_uint_bad", nil, 3, []byte{0x89})
	ign("ign_float", nil, 4, gbU(0x40f0))
	ign("ign_complex", nil, 7, gbCat(gbU(1), gbU(2)))
	ign("ign_bytes", nil, 5, gbStr("raw"))
	ign("ign_string_big", nil, 6, gbU(1<<62))
	ign("ign_slice_int", gbDefSlice(65, 2), 65, gbCat(gbU(3), gbI(1), gbI(2), gbI(3)))
	ign("ign_slice_short", gbDefSlice(65, 2), 65, gbCat(gbU(1000), gbI(1)))
	ign("ign_slice_neg", gbDefSlice(65, 2), 65, gbU(max))
	ign("ign_slice_zero", gbDefSlice(65, 2), 65, gbU(0))
	ign("ign_array", gbDefArray(65, 6, 2), 65, gbCat(gbU(2), gbStr("a"), gbStr("b")))
	ign("ign_array_mismatch", gbDefArray(65, 6, 2), 65, gbCat(gbU(3), gbStr("a")))
	ign("ign_array_neg_len", gbDefArray(65, 6, -1), 65, gbU(max))
	ign("ign_array_short", gbDefArray(65, 6, 3), 65, gbCat(gbU(3), gbStr("a")))
	ign("ign_map", gbDefMap(65, 6, 2), 65, gbCat(gbU(2), gbStr("a"), gbI(1), gbStr("b"), gbI(2)))
	ign("ign_map_short", gbDefMap(65, 6, 2), 65, gbCat(gbU(2), gbStr("a")))
	ign("ign_map_undefined", gbDefMap(65, 6, 70), 65, gbU(0))
	ign("ign_struct", gbDefStruct(65, "S", gbFld{"A", 2}, gbFld{"B", 6}), 65, gbStruct(gbF{0, gbI(1)}, gbF{1, gbStr("b")}))
	ign("ign_struct_range", gbDefStruct(65, "S", gbFld{"A", 2}), 65, gbCat([]byte{2}, gbI(1), []byte{0}))
	ign("ign_struct_negdelta", gbDefStruct(65, "S", gbFld{"A", 2}), 65, gbCat(gbU(1<<63), []byte{0}))
	ign("ign_struct_overflow_panic", gbDefStruct(65, "S", gbFld{"A", 2}, gbFld{"B", 2}), 65, gbCat([]byte{2}, gbI(1), gbU(1<<63-1), []byte{0}))
	ign("ign_struct_empty_name", gbDefStruct(65, "S", gbFld{"", 2}), 65, []byte{0})
	ign("ign_struct_empty", gbDefStruct(65, "S"), 65, []byte{0})
	ign("ign_struct_empty_range", gbDefStruct(65, "S"), 65, []byte{1, 0})
	ign("ign_gobenc", gbDef(65, gbWire(4, gbStruct(gbF{0, gbCommon("G", 65)}))), 65, gbStr("enc"))
	ign("ign_binmarsh", gbDef(65, gbWire(5, gbStruct(gbF{0, gbCommon("B", 65)}))), 65, gbStr("enc"))
	ign("ign_textmarsh_big", gbDef(65, gbWire(6, gbStruct(gbF{0, gbCommon("X", 65)}))), 65, gbU(1<<40))
	ign("ign_iface_basic", nil, 8, gbCat(gbStr("T"), gbI(6), gbStr("vv")))
	ign("ign_iface_nil_name", nil, 8, gbCat(gbStr(""), gbI(6), gbStr("vv")))
	ign("ign_iface_name_big", nil, 8, gbU(1<<40))
	ign("ign_iface_inline_def", nil, 8, gbCat(gbStr("T"), gbI(-65), gbWire(2, gbStructT("C", 65, gbFld{"A", 2})), gbU(7), gbI(65), gbStr("xx")))
	ign("ign_iface_inline_def_dup", nil, 8, gbCat(gbStr("T"), gbI(-64), gbWire(2, gbStructT("C", 64)), gbU(7), gbI(64), gbStr("xx")))
	ign("ign_iface_inline_def_bad", nil, 8, gbCat(gbStr("T"), gbI(-65), []byte{9, 0}))
	ign("ign_iface_value_big", nil, 8, gbCat(gbStr("T"), gbI(6), gbU(1<<40)))
	ign("ign_iface_baduint_sticky", nil, 8, gbCat(gbStr("T"), []byte{0x80}, gbStr("vv")))
	ign("ign_iface_partial_id", nil, 8, gbCat(gbStr("T"), []byte{0x82, 1}))
	// An interface whose type sequence starts in the next message: the
	// outer struct goes on reading from it.
	add("iface_refill", gbDefStruct(64, "T", gbFld{"V", 8}, gbFld{"LastUID", 6}),
		gbVal(64, []byte{1}, gbStr("T")), gbMsg(gbI(6), gbStr("v"), []byte{1}, gbStr("refilled"), []byte{0}))
	add("iface_refill_def", gbDefStruct(64, "T", gbFld{"V", 8}, gbFld{"LastUID", 6}),
		gbVal(64, []byte{1}, gbStr("T")), gbDef(65, gbWire(2, gbStructT("C", 65, gbFld{"A", 2}))),
		gbMsg(gbI(65), gbStr("v"), []byte{1}, gbStr("two"), []byte{0}))
	add("iface_refill_eof", gbDefStruct(64, "T", gbFld{"V", 8}, gbFld{"LastUID", 6}), gbVal(64, []byte{1}, gbStr("T")))
	add("iface_refill_def_eof", gbDefStruct(64, "T", gbFld{"V", 8}, gbFld{"LastUID", 6}),
		gbVal(64, []byte{1}, gbStr("T")), gbDef(65, gbWire(2, gbStructT("C", 65, gbFld{"A", 2}))))
	add("iface_refill_empty_msg", gbDefStruct(64, "T", gbFld{"V", 8}, gbFld{"LastUID", 6}),
		gbVal(64, []byte{1}, gbStr("T")), []byte{0})
	add("iface_two_sticky", gbDefStruct(64, "T", gbFld{"V", 8}, gbFld{"W", 8}, gbFld{"LastUID", 6}),
		gbVal(64, []byte{1}, gbStr("T"), []byte{0x80}, gbStr("v"), []byte{1}, gbStr("T"), gbI(6), gbStr("w"), []byte{0}))
	add("iface_sticky_then_lastuid", gbDefStruct(64, "T", gbFld{"V", 8}, gbFld{"LastUID", 6}),
		gbVal(64, []byte{1}, gbStr("T"), []byte{0x80}, gbStr("v"), []byte{1}, gbStr("set"), []byte{0}))
	// Recursive types.
	add("rec_slice", gbDefSlice(65, 65), gbDefStruct(64, "T", gbFld{"X", 65}, gbFld{"LastUID", 6}),
		gbVal(64, gbStruct(gbF{0, gbCat(gbU(1), gbU(1), gbU(0))}, gbF{1, gbStr("r")})))
	add("rec_struct", gbDefStruct(65, "R", gbFld{"Next", 65}, gbFld{"V", 6}), gbDefStruct(64, "T", gbFld{"X", 65}, gbFld{"LastUID", 6}),
		gbVal(64, gbStruct(gbF{0, gbStruct(gbF{0, gbStruct(gbF{1, gbStr("deep")})})}, gbF{1, gbStr("r")})))
	add("rec_mutual", gbDefMap(65, 6, 66), gbDefSlice(66, 65), gbDefStruct(64, "T", gbFld{"X", 65}, gbFld{"LastUID", 6}),
		gbVal(64, gbStruct(gbF{0, gbCat(gbU(1), gbStr("k"), gbU(1), gbU(0))}, gbF{1, gbStr("m")})))
	add("rec_self_struct_value", gbDefStruct(64, "T", gbFld{"Self", 64}, gbFld{"LastUID", 6}), gbVal(64, gbStruct(gbF{1, gbStr("self")})))
	add("rec_undefined_deep", gbDefSlice(65, 66), gbDefSlice(66, 67), gbDefStruct(64, "T", gbFld{"X", 65}, gbFld{"LastUID", 6}), gbVal(64, []byte{0}))
	// Deep data in a self-recursive slice (one count per level; levels+1
	// nested values). Rust's bound is 10000 nested values (R6): deeper
	// cases are the generated deep_value ones.
	deep := func(levels int) []byte {
		return gbCat(gbDefSlice(65, 65), gbDefStruct(64, "T", gbFld{"X", 65}, gbFld{"LastUID", 6}),
			gbVal(64, []byte{1}, bytes.Repeat([]byte{1}, levels), []byte{0}, []byte{1}, gbStr("deep"), []byte{0}))
	}
	add("deep_data_1000", deep(1000))
	add("deep_data_10000", deep(9999))
	// The ignore compiler's nesting limit (10000): a chain of k slice types.
	chain := func(k int, last int64) []byte {
		var b []byte
		for i := 0; i < k; i++ {
			elem := int64(66 + i)
			if i == k-1 {
				elem = last
			}
			b = append(b, gbDefSlice(int64(65+i), elem)...)
		}
		return b
	}
	for _, k := range []int{9998, 9999, 10000} {
		add(fmt.Sprintf("depth_chain_%d", k), chain(k, 6), gbDefStruct(64, "T", gbFld{"X", 65}, gbFld{"LastUID", 6}), gbVal(64, gbStruct(gbF{1, gbStr("d")})))
	}
	add("depth_chain_9999_undefined", chain(9999, 70000), gbDefStruct(64, "T", gbFld{"X", 65}, gbFld{"LastUID", 6}), gbVal(64, []byte{0}))
	add("depth_chain_10000_undefined", chain(10000, 70000), gbDefStruct(64, "T", gbFld{"X", 65}, gbFld{"LastUID", 6}), gbVal(64, []byte{0}))
	// A chain of struct types (each compiled inside the previous one).
	schain := func(k int) []byte {
		var b []byte
		for i := k - 1; i >= 0; i-- {
			if i == k-1 {
				b = append(b, gbDefStruct(int64(100+i), "S", gbFld{"A", 6})...)
			} else {
				b = append(b, gbDefStruct(int64(100+i), "S", gbFld{"N", int64(101 + i)})...)
			}
		}
		return gbCat(b, gbDefStruct(64, "T", gbFld{"X", 100}, gbFld{"LastUID", 6}), gbVal(64, gbStruct(gbF{1, gbStr("s")})))
	}
	add("depth_structs_4999", schain(4999))
	add("depth_structs_5000", schain(5000))
	add("depth_structs_10000", schain(10000))
	// Many fields of one deep type (the compile walks the chain per field),
	// and a struct reached again at a depth.
	wide := func(fields, k int) []byte {
		fl := make([]gbFld, 0, fields+1)
		for i := 0; i < fields; i++ {
			fl = append(fl, gbFld{fmt.Sprintf("F%d", i), 65})
		}
		fl = append(fl, gbFld{"LastUID", 6})
		return gbCat(chain(k, 6), gbDefStruct(64, "T", fl...), gbVal(64, gbStruct(gbF{fields, gbStr("wide")})))
	}
	add("wide_200x200", wide(200, 200))
	add("wide_2000x2000", wide(2000, 2000))
	add("struct_shared_deep", chain(9990, 6), gbDefStruct(30000, "S", gbFld{"A", 65}), gbDefSlice(30001, 30000),
		gbDefStruct(64, "T", gbFld{"X", 30000}, gbFld{"Y", 30001}, gbFld{"LastUID", 6}), gbVal(64, gbStruct(gbF{2, gbStr("sd")})))
	add("struct_cached_then_deep", chain(9998, 30000), gbDefStruct(30000, "S", gbFld{"A", 6}),
		gbDefStruct(64, "T", gbFld{"X", 30000}, gbFld{"Y", 65}, gbFld{"LastUID", 6}), gbVal(64, gbStruct(gbF{2, gbStr("cd")})))
	add("struct_cached_then_too_deep", chain(10000, 30000), gbDefStruct(30000, "S", gbFld{"A", 6}),
		gbDefStruct(64, "T", gbFld{"X", 30000}, gbFld{"Y", 65}, gbFld{"LastUID", 6}), gbVal(64, gbStruct(gbF{2, gbStr("cd")})))
	// Maps whose key and element are empty structs: at the end of the
	// buffer every pair reads nothing, so the count alone decides the time.
	emptyMap := func(n uint64, tail []byte) []byte {
		return gbCat(gbDefStruct(66, "E"), gbDefMap(65, 66, 66), gbDefStruct(64, "T", gbFld{"M", 65}, gbFld{"LastUID", 6}),
			gbVal(64, []byte{1}, gbU(n), tail))
	}
	add("empty_map_3", emptyMap(3, []byte{0, 0, 0, 0, 0, 0, 1, 3, 'a', 'b', 'c', 0}))
	add("empty_map_1e7_at_end", emptyMap(10_000_000, nil))
	add("empty_map_neg", emptyMap(max, nil))
	add("empty_map_key_only", gbCat(gbDefStruct(66, "E"), gbDefMap(65, 66, 2), gbDefStruct(64, "T", gbFld{"M", 65}, gbFld{"LastUID", 6}),
		gbVal(64, []byte{1}, gbU(1000))))
	return cs
}

// gobMutate applies one to three seeded byte edits.
func gobMutate(rng *rand.Rand, in []byte) []byte {
	b := append([]byte(nil), in...)
	for n := 1 + rng.IntN(3); n > 0; n-- {
		if len(b) == 0 {
			b = append(b, byte(rng.IntN(256)))
			continue
		}
		i := rng.IntN(len(b))
		switch rng.IntN(9) {
		case 0:
			b[i] = byte(rng.IntN(256))
		case 1:
			b[i] = []byte{0, 1, 0x7f, 0x80, 0x81, 0xf8, 0xff}[rng.IntN(7)]
		case 2:
			b[i] ^= 1 << rng.IntN(8)
		case 3:
			b = append(b[:i], append([]byte{byte(rng.IntN(256))}, b[i:]...)...)
		case 4:
			b = append(b[:i], b[i+1:]...)
		case 5:
			b = b[:i]
		case 6:
			j := i + rng.IntN(len(b)-i)
			b = append(b[:j:j], append(append([]byte(nil), b[i:j]...), b[j:]...)...)
		case 7:
			for k := rng.IntN(4); k >= 0; k-- {
				b = append(b, byte(rng.IntN(256)))
			}
		case 8:
			b[i]++
		}
	}
	return b
}

// gobEncodeUIDs: the encode cases (go-sdk's encodeCursor in the child).
// gobGenerated: the large compile-work cases, recorded as their recipe,
// FNV-1a 64 of the bytes and Go's result (tests/gob.rs rebuilds them).
//
//   - field_chain k: types 65..65+k-1 a chain of slices (the last of
//     string), type 64 = struct T { F0 65; …; F(k-1) 65+k-1; LastUID
//     string }, value LastUID = "budget". Go walks the chain once per
//     field: quadratic CPU (~1.4 s at k = 5800, ~4.4 s at 9999).
//   - shared_chain k m: Z = types 100000..100000+m-1 a chain of slices
//     (the last of string), Y_i = type 200000+i = map[Z0]Y_(i+1) (the last
//     map[Z0]string), type 64 = struct T { F_i Y_i …; LastUID string },
//     value LastUID = "shared". Every field walks Z again (R6).
//
// The compile-depth cases (ignoreDepth is decoder-wide: a nested struct's
// fields continue at its depth). P = types 200000..200000+k-2, a chain of
// k-1 slices, so its end sits at depth k; X = types 100000..100000+m-1 a
// chain of m slices (the last of string); W = types 300000..300009 a
// chain of 10 slices (the last of string). Type 64 = struct T { F0; F1;
// LastUID string }, value LastUID only.
//
//   - memo_root k m: F0 = S1 struct { A X0 } (X's height remembered as a
//     struct field's walk), F1 = P ending in S2 struct { A X0 } (X0 again
//     as a field at depth k + 1: refused when k + m + 1 > 10000).
//   - memo_kids k m: the same with F0 = []X0 (X's height remembered inside
//     a walk).
//   - submin_kids k: F0 = R = map[W0]Xs with Xs = []W0, so Xs's in-walk
//     height is 2 (W0 already seen) but a fresh walk's is 12; F1 = P
//     ending in Xs (at depth k: refused when k + 11 > 10000).
//   - submin_root k: the same with P ending in S2 struct { A Xs } (Xs a
//     struct field at depth k + 1).
//
// The runtime cases:
//
//   - deep_value k: type 65 = []65, type 64 = struct T { X 65; LastUID
//     string }, the value k nested slices deep (one byte per level), then
//     LastUID = "deep". Rust refuses past 10000 (R6).
//   - map_spin k: type 66 = struct E {}, type 65 = map[E]E, type 64 =
//     struct T { M 65; LastUID string }, the value M with count k as its
//     last bytes (every pair reads nothing: Go spins k times; Rust refuses
//     past 2^24 such pairs, R6).
func gobGenerated(gen string, k, m int) []byte {
	var b []byte
	var fl []gbFld
	chain := func(first int64, n int, last int64) []byte {
		var c []byte
		for i := 0; i < n; i++ {
			elem := first + int64(i) + 1
			if i == n-1 {
				elem = last
			}
			c = append(c, gbDefSlice(first+int64(i), elem)...)
		}
		return c
	}
	two := func(defs []byte, f0, uid string, t0 int64, t1 int64) []byte {
		return gbCat(defs, gbDefStruct(64, "T", gbFld{f0, t0}, gbFld{"F1", t1}, gbFld{"LastUID", 6}),
			gbVal(64, gbStruct(gbF{2, gbStr(uid)})))
	}
	switch gen {
	case "memo_root":
		return two(gbCat(chain(100000, m, 6), gbDefStruct(65, "S1", gbFld{"A", 100000}), gbDefStruct(66, "S2", gbFld{"A", 100000}),
			chain(200000, k-1, 66)), "F0", "memo", 65, 200000)
	case "memo_kids":
		return two(gbCat(chain(100000, m, 6), gbDefSlice(67, 100000), gbDefStruct(66, "S2", gbFld{"A", 100000}),
			chain(200000, k-1, 66)), "F0", "memo", 67, 200000)
	case "submin_kids":
		return two(gbCat(chain(300000, 10, 6), gbDefSlice(68, 300000), gbDefMap(69, 300000, 68),
			chain(200000, k-1, 68)), "F0", "submin", 69, 200000)
	case "submin_root":
		return two(gbCat(chain(300000, 10, 6), gbDefSlice(68, 300000), gbDefMap(69, 300000, 68), gbDefStruct(66, "S2", gbFld{"A", 68}),
			chain(200000, k-1, 66)), "F0", "submin", 69, 200000)
	case "deep_value":
		return gbCat(gbDefSlice(65, 65), gbDefStruct(64, "T", gbFld{"X", 65}, gbFld{"LastUID", 6}),
			gbVal(64, []byte{1}, bytes.Repeat([]byte{1}, k-1), []byte{0, 1}, gbStr("deep"), []byte{0}))
	case "map_spin":
		return gbCat(gbDefStruct(66, "E"), gbDefMap(65, 66, 66), gbDefStruct(64, "T", gbFld{"M", 65}, gbFld{"LastUID", 6}),
			gbVal(64, []byte{1}, gbU(uint64(k))))
	}
	switch gen {
	case "field_chain":
		for i := 0; i < k; i++ {
			elem := int64(66 + i)
			if i == k-1 {
				elem = 6
			}
			b = append(b, gbDefSlice(int64(65+i), elem)...)
			fl = append(fl, gbFld{fmt.Sprintf("F%d", i), int64(65 + i)})
		}
	case "shared_chain":
		for j := 0; j < m; j++ {
			elem := int64(100001 + j)
			if j == m-1 {
				elem = 6
			}
			b = append(b, gbDefSlice(int64(100000+j), elem)...)
		}
		for i := 0; i < k; i++ {
			elem := int64(200001 + i)
			if i == k-1 {
				elem = 6
			}
			b = append(b, gbDefMap(int64(200000+i), 100000, elem)...)
			fl = append(fl, gbFld{fmt.Sprintf("F%d", i), int64(200000 + i)})
		}
	}
	uid := map[string]string{"field_chain": "budget", "shared_chain": "shared"}[gen]
	fl = append(fl, gbFld{"LastUID", 6})
	b = append(b, gbDefStruct(64, "T", fl...)...)
	return append(b, gbVal(64, gbStruct(gbF{k, gbStr(uid)}))...)
}

var gobEncodeUIDs = []string{"", "a", "abc", "tool:name", "aggregate__gitea__list_repos", strings.Repeat("x", 63), strings.Repeat("y", 64), strings.Repeat("z", 115), strings.Repeat("q", 116), strings.Repeat("r", 200), strings.Repeat("s", 255), strings.Repeat("t", 256), strings.Repeat("p", 70000), "日本語", "\x00\x01", "é"}

func TestOracleGobPageToken(t *testing.T) {
	if os.Getenv(gobChildEnv) == "1" {
		gobChildRun(gobEncodeUIDs)
		return
	}
	seed := oracleSeed(t)
	// The process must hold no gob type yet (see the comment above).
	for k := int64(64); k < 80; k++ {
		r := gobDecode(t, gbCat(gbDefStruct(64, "T", gbFld{"X", k + 1}), gbVal(64, []byte{0})))
		if r["error"] != "gob: bad data: undefined type <nil>" {
			t.Fatalf("oracle: gob type %d is registered in this process (%v): run the generator alone (-run TestOracleGobPageToken)", k+1, r)
		}
	}
	// The real-encoder inputs, from a child run.
	cmd := exec.Command(os.Args[0], "-test.run=^TestOracleGobPageToken$", "-test.count=1")
	cmd.Env = append(os.Environ(), gobChildEnv+"=1")
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("oracle: gob child: %v", err)
	}
	encoded := map[string][]byte{}
	var order []string
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(line)
		if len(f) >= 1 && f[0] == "gobfail" {
			t.Fatalf("oracle: gob child: %s", line)
		}
		if len(f) != 3 || f[0] != "gobhex" {
			continue
		}
		b, err := hex.DecodeString(f[2])
		if err != nil {
			t.Fatal(err)
		}
		encoded[f[1]] = b
		order = append(order, f[1])
	}
	var encCases []map[string]any
	for i, uid := range gobEncodeUIDs {
		b, ok := encoded[fmt.Sprintf("enc%d", i)]
		if !ok {
			t.Fatalf("oracle: gob child: no encoding of case %d", i)
		}
		encCases = append(encCases, map[string]any{"uid_hex": hex.EncodeToString([]byte(uid)), "out_hex": hex.EncodeToString(b)})
	}
	var corpus []gobCase
	for _, name := range order {
		if !strings.HasPrefix(name, "enc") {
			corpus = append(corpus, gobCase{"go_" + name, encoded[name]})
		} else if len(encoded[name]) < 512 {
			corpus = append(corpus, gobCase{"go_" + name, encoded[name]})
		}
	}
	corpus = append(corpus, gobHandCases()...)
	// Every prefix and a few extensions of three real tokens.
	for _, name := range []string{"enc2", "enc4", "iface"} {
		b := encoded[name]
		for n := 0; n < len(b); n++ {
			corpus = append(corpus, gobCase{fmt.Sprintf("trunc_%s_%d", name, n), b[:n]})
		}
		corpus = append(corpus, gobCase{"trail_" + name + "_zero", append(append([]byte(nil), b...), 0)})
		corpus = append(corpus, gobCase{"trail_" + name + "_self", append(append([]byte(nil), b...), b...)})
	}
	// 3000 seeded mutations of the small inputs.
	var seeds []gobCase
	for _, c := range corpus {
		if len(c.in) > 0 && len(c.in) <= 600 {
			seeds = append(seeds, c)
		}
	}
	rng := rand.New(rand.NewPCG(seed, 0x676f62))
	for i := 0; i < 3000; i++ {
		s := seeds[rng.IntN(len(seeds))]
		corpus = append(corpus, gobCase{fmt.Sprintf("mut%d_%s", i, s.name), gobMutate(rng, s.in)})
	}
	var cases []map[string]any
	for _, c := range corpus {
		start := time.Now()
		r := gobDecode(t, c.in)
		if d := time.Since(start); d > 50*time.Millisecond {
			t.Logf("oracle: gob case %s (%d bytes) took %v", c.name, len(c.in), d)
		}
		r["name"] = c.name
		r["in"] = hex.EncodeToString(c.in)
		cases = append(cases, r)
	}
	var generated []map[string]any
	for _, g := range []struct {
		gen  string
		k, m int
	}{
		{"field_chain", 5800, 0}, {"field_chain", 9999, 0}, {"shared_chain", 3500, 3500},
		{"memo_root", 4997, 5001}, {"memo_root", 4998, 5001}, {"memo_root", 4999, 5001},
		{"memo_kids", 4997, 5001}, {"memo_kids", 4998, 5001}, {"memo_kids", 4999, 5001},
		{"submin_kids", 9988, 0}, {"submin_kids", 9989, 0}, {"submin_kids", 9990, 0},
		{"submin_root", 9987, 0}, {"submin_root", 9988, 0}, {"submin_root", 9989, 0},
		{"deep_value", 10000, 0}, {"deep_value", 10001, 0},
		{"map_spin", 1 << 24, 0}, {"map_spin", 1<<24 + 1, 0},
	} {
		in := gobGenerated(g.gen, g.k, g.m)
		h := fnv.New64a()
		h.Write(in)
		start := time.Now()
		r := gobDecode(t, in)
		t.Logf("oracle: gob generated %s k=%d m=%d (%d bytes): %v in %v", g.gen, g.k, g.m, len(in), r, time.Since(start))
		r["gen"], r["k"], r["m"] = g.gen, g.k, g.m
		r["len"], r["fnv64a"] = len(in), fmt.Sprintf("%016x", h.Sum64())
		generated = append(generated, r)
	}
	// After every decode: the encode cases again in this process, and each
	// encoding decodes back to its uid.
	for i, uid := range gobEncodeUIDs {
		c, err := gobSdkEncodeCursor(uid)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := base64.URLEncoding.DecodeString(c)
		if !bytes.Equal(b, encoded[fmt.Sprintf("enc%d", i)]) {
			t.Fatalf("oracle: encodeCursor(%q) differs between the child and this process", uid)
		}
		tok, err := gobSdkDecodeCursor(c)
		if err != nil || tok.LastUID != uid {
			t.Fatalf("oracle: decodeCursor(encodeCursor(%q)) = %v, %v", uid, tok, err)
		}
	}
	writeVectors(t, "gocompat/gob_page_token.json.gz", map[string]any{"seed": seed, "cases": cases, "encode": encCases, "generated": generated})
}

// ---- TestOracleGocompatStrconv: gocompat/strconv_float.json.gz, gocompat/quote.json.gz ----
//
// strconv_float: strconv.FormatFloat (gocompat::strconv::format_float) on
// float64 bit patterns: RFC 8785's Appendix B numbers and jcs's own,
// 2^53 ± k, 2^63 / 2^64 ± k, every power of ten 1e-325..1e309 with both
// neighbours (JCS's 1e-6 / 1e21 switch points among them), subnormals,
// ±0, NaN / ±Inf, float32 edges, rounding ties, and seeded random bit
// patterns, decimal-looking values, integers and subnormals. A spec is
// "<fmt>:<prec>:<bitSize>": "short" (prec -1, jcs.NumberToJSON's
// 'e' / 'f' among them) for every case, "fixed" for the hand cases and the
// first sfFixedRandom random ones. 'q' is an unknown format ("%q").
//
// quote: strconv.Quote, which fmt's %q of a string is (checked here), on
// Go strings of any bytes (gocompat::strconv::quote_bytes, and quote for
// the valid UTF-8 ones), and strconv.QuoteRune: IsPrint's ranges over
// every rune, each range boundary rune alone and in context, every escape
// class, invalid UTF-8 and seeded random strings.

var sfShort = []string{"e:-1:64", "E:-1:64", "f:-1:64", "g:-1:64", "G:-1:64", "b:-1:64", "x:-1:64", "X:-1:64",
	"e:-1:32", "f:-1:32", "g:-1:32", "x:-1:32", "q:-1:64"}

const sfFixedRandom = 600

func sfFixedSpecs() []string {
	var s []string
	for _, f := range []string{"e", "f", "g", "G", "x"} {
		for _, p := range []int{0, 1, 2, 3, 4, 5, 6, 8, 10, 13, 14, 15, 16, 17, 18, 19, 20, 21, 25, 30, 40, 60, 100} {
			s = append(s, fmt.Sprintf("%s:%d:64", f, p))
		}
	}
	for _, f := range []string{"e", "f", "g", "x"} {
		for _, p := range []int{0, 3, 6, 9, 17} {
			s = append(s, fmt.Sprintf("%s:%d:32", f, p))
		}
	}
	return append(s, "E:7:64", "X:4:64", "b:5:64", "q:3:64")
}

func sfRun(bits uint64, specs []string) []string {
	f := math.Float64frombits(bits)
	out := make([]string, len(specs))
	for i, sp := range specs {
		p := strings.Split(sp, ":")
		prec, err1 := strconv.Atoi(p[1])
		bs, err2 := strconv.Atoi(p[2])
		if err1 != nil || err2 != nil {
			panic("oracle: bad float spec " + sp)
		}
		out[i] = strconv.FormatFloat(f, p[0][0], prec, bs)
	}
	return out
}

func sfHand() []uint64 {
	var c []uint64
	add := func(f float64) { c = append(c, math.Float64bits(f)) }
	addNeg := func(f float64) { add(f); add(-f) }
	for _, h := range []string{
		// RFC 8785 Appendix B.
		"0000000000000000", "8000000000000000", "0000000000000001", "8000000000000001",
		"7fefffffffffffff", "ffefffffffffffff", "4340000000000000", "c340000000000000",
		"4430000000000000", "44b52d02c7e14af5", "44b52d02c7e14af6", "44b52d02c7e14af7",
		"444b1ae4d6e2ef4e", "444b1ae4d6e2ef4f", "444b1ae4d6e2ef50", "3eb0c6f7a0b5ed8c",
		"3eb0c6f7a0b5ed8d", "41b3de4355555553", "41b3de4355555554", "41b3de4355555555",
		"41b3de4355555556", "41b3de4355555557", "becbf647612f3696", "43143ff3c1cb0959",
		"7fffffffffffffff", "7ff0000000000000", "fff0000000000000",
		// gowebpki/jcs's es6numfmt_test.go.
		"4340000000000001", "4340000000000002",
		// NaN payloads.
		"7ff8000000000000", "fff8000000000000", "7ff0000000000001", "fff0000000000001",
		// Subnormal / normal edges.
		"000fffffffffffff", "800fffffffffffff", "0010000000000000", "8010000000000000",
		"0008000000000000", "0000000000000002", "0000000000000003", "0010000000000001",
	} {
		v, err := strconv.ParseUint(h, 16, 64)
		if err != nil {
			panic(err)
		}
		c = append(c, v)
	}
	for k := -40; k <= 40; k++ {
		addNeg(float64(1<<53 + k))
		addNeg(float64(1<<52 + k))
		c = append(c, math.Float64bits(1<<53)+uint64(k), math.Float64bits(1<<63)+uint64(k), math.Float64bits(1<<64)+uint64(k))
	}
	for e := -325; e <= 309; e++ {
		f, _ := strconv.ParseFloat(fmt.Sprintf("1e%d", e), 64)
		add(f)
		add(math.Nextafter(f, 0))
		add(math.Nextafter(f, math.Inf(1)))
	}
	for i := uint64(1); i <= 64; i++ {
		c = append(c, i, 1<<63|i, 0x000fffffffffffff-i)
	}
	// Ties and the usual suspects of fixed precision.
	for _, f := range []float64{0.5, 1.5, 2.5, 3.5, 0.125, 0.375, 0.625, 1.25, 2.675, 1.005, 0.045, 0.1, 0.2, 0.3,
		123456789.125, 999.9999999, 9.5, 99.5, 0.95, 0.0095, 0.00095, 0.0009, 0.0099, 0.096, 0.6, 1, 10, 100,
		1e15, 1e16, 1e17, 123456, 1234567, 0.000123456, 1.0e-5, 1.0e-4, 5e-5, 9.999e20, 9.99999e-7,
		math.Pi, math.E, math.MaxInt64, math.MaxUint32, 4294967296.5, 0.30000000000000004,
		// float32 edges: MaxFloat32 and above it (to +Inf in float32), the
		// float32 subnormals and the tie below the smallest.
		math.MaxFloat32, math.Nextafter(math.MaxFloat32, math.Inf(1)), 3.4028235677973366e38,
		math.Nextafter(3.4028235677973366e38, 0), math.Nextafter(3.4028235677973366e38, math.Inf(1)),
		math.SmallestNonzeroFloat32, math.SmallestNonzeroFloat32 / 2, math.Nextafter(math.SmallestNonzeroFloat32/2, 1),
		math.Nextafter(math.SmallestNonzeroFloat32/2, 0), 1.1754942106924411e-38, 1.1754943508222875e-38,
		16777216, 16777217, 16777218, 16777219, 0.1 + 0.2, 1.0 / 3, 2.0 / 3,
	} {
		addNeg(f)
	}
	return c
}

func sfRandom(seed uint64) []uint64 {
	rng := rand.New(rand.NewPCG(seed, 0x666c74))
	var c []uint64
	for i := 0; i < 5000; i++ {
		c = append(c, rng.Uint64())
	}
	for i := 0; i < 3000; i++ {
		n := 1 + rng.IntN(17)
		d := make([]byte, n)
		for j := range d {
			d[j] = byte('0' + rng.IntN(10))
		}
		f, _ := strconv.ParseFloat(fmt.Sprintf("%s.%se%d", d[:1], d[1:], rng.IntN(640)-330), 64)
		if rng.IntN(2) == 0 {
			f = -f
		}
		c = append(c, math.Float64bits(f))
	}
	for i := 0; i < 1000; i++ {
		c = append(c, math.Float64bits(float64(rng.Uint64N(1<<(1+rng.IntN(63))))))
	}
	for i := 0; i < 1000; i++ {
		c = append(c, rng.Uint64N(1<<52)|uint64(rng.IntN(2))<<63)
	}
	return c
}

// qPrintRanges: the [lo, hi] runs of runes strconv.IsPrint accepts.
func qPrintRanges() [][2]int {
	var out [][2]int
	lo := -1
	for r := 0; r <= utf8.MaxRune+1; r++ {
		p := r <= utf8.MaxRune && strconv.IsPrint(rune(r))
		switch {
		case p && lo < 0:
			lo = r
		case !p && lo >= 0:
			out = append(out, [2]int{lo, r - 1})
			lo = -1
		}
	}
	return out
}

func qCorpus(seed uint64, ranges [][2]int) (strs []string, runes []rune) {
	valid := func(r int) bool { return r >= 0 && r <= utf8.MaxRune && (r < 0xd800 || r > 0xdfff) }
	seen := map[rune]bool{}
	addRune := func(r int) {
		if valid(r) && !seen[rune(r)] {
			seen[rune(r)] = true
			runes = append(runes, rune(r))
		}
	}
	for r := 0; r < 0x300; r++ {
		addRune(r)
	}
	var bounds []int
	for _, rg := range ranges {
		bounds = append(bounds, rg[0], rg[1]+1)
	}
	for _, b := range bounds {
		addRune(b - 1)
		addRune(b)
		addRune(b + 1)
	}
	for _, r := range []int{0xd7ff, 0xe000, 0xfeff, 0xfffd, 0xfffe, 0xffff, 0x10000, 0x2028, 0x2029, 0xe0001, 0x10ffff, 0x1f600} {
		addRune(r)
	}
	for _, r := range runes {
		strs = append(strs, string(r), "a"+string(r)+"\x00"+string(r)+"z")
	}
	strs = append(strs, "", "\a\b\f\n\r\t\v", `"`, `\`, "'", "`", "\x7f", "\u00ad", "\u2028\u2029", "\ufeff", "\U0010ffff",
		"\U000e0001", "héllo, 世界 😀", "tools/call params must be one object with distinct keys", "a\x00b", "\x1b[31m")
	for b := 0x80; b <= 0xff; b++ {
		strs = append(strs, string([]byte{byte(b)}), "a"+string([]byte{byte(b)})+"b")
	}
	strs = append(strs, "\xe2\x82", "\xf0\x9f\x98", "\xed\xa0\x80", "\xed\xbf\xbf", "\xc0\x80", "\xc1\xbf", "\xe0\x80\x80",
		"\xf0\x80\x80\x80", "\xf4\x90\x80\x80", "\xf5\x80\x80\x80", "\xef\xbf\xbd", "\xe2\x82\xac\xe2\x82", "\xff\xfe\xfd",
		"ok\xe2\x82\xacok\xe2", "\xc2", "\xc2\x41", "\xe0\xa0", "\xe0\xa0\x41")
	rng := rand.New(rand.NewPCG(seed, 0x71756f))
	for i := 0; i < 2000; i++ {
		var b []byte
		for n := rng.IntN(25); n > 0; n-- {
			switch rng.IntN(4) {
			case 0:
				b = append(b, byte(rng.IntN(256)))
			case 1:
				b = append(b, byte(rng.IntN(128)))
			case 2:
				r := bounds[rng.IntN(len(bounds))] + rng.IntN(3) - 1
				if valid(r) {
					b = utf8.AppendRune(b, rune(r))
				}
			default:
				if r := rng.IntN(utf8.MaxRune + 1); valid(r) {
					b = utf8.AppendRune(b, rune(r))
				}
			}
		}
		strs = append(strs, string(b))
	}
	return strs, runes
}

func TestOracleGocompatStrconv(t *testing.T) {
	seed := oracleSeed(t)
	fixed := sfFixedSpecs()
	var cases []map[string]any
	hand := sfHand()
	random := sfRandom(seed)
	for i, b := range append(hand, random...) {
		c := map[string]any{"bits": fmt.Sprintf("%016x", b), "short": sfRun(b, sfShort)}
		if i < len(hand)+sfFixedRandom {
			c["fixed"] = sfRun(b, fixed)
		}
		cases = append(cases, c)
	}
	writeVectors(t, "gocompat/strconv_float.json.gz", map[string]any{"seed": seed, "short_specs": sfShort, "fixed_specs": fixed, "cases": cases})

	ranges := qPrintRanges()
	strs, runes := qCorpus(seed, ranges)
	var qs []map[string]any
	for _, s := range strs {
		q := strconv.Quote(s)
		if f := fmt.Sprintf("%q", s); f != q {
			t.Fatalf("oracle: %%q of %q is %s, strconv.Quote %s", s, f, q)
		}
		qs = append(qs, map[string]any{"in": hex.EncodeToString([]byte(s)), "valid": utf8.ValidString(s), "q": q})
	}
	var qr []map[string]any
	for _, r := range runes {
		qr = append(qr, map[string]any{"r": int(r), "q": strconv.QuoteRune(r), "print": strconv.IsPrint(r)})
	}
	writeVectors(t, "gocompat/quote.json.gz", map[string]any{"seed": seed, "print_ranges": ranges, "strings": qs, "runes": qr})
}

// ---- TestOracleGocompatBase64: gocompat/base64_mcp.json.gz ----
//
// encoding/base64's DecodeString and EncodeToString on the eight
// encodings the gate, go-jose, go-oidc, go-sdk and age use or could: Std
// (Basic auth's encode), URL (go-sdk's padded cursor, server.go:2508),
// RawStd (age), RawURL (go-jose / go-oidc: non-zero trailing bits
// accepted; the log cursor), each also Strict(). Decode inputs: valid
// encodings in all four forms, every symbol of both alphabets (and '=') as
// the last data symbol of a 2- or 3-symbol tail (trailing bits), CR / LF /
// CRLF at every position, padding and garbage errors, and 3000 seeded
// mutations. A record is "<hex input>\t<result per encoding>", a result
// "+<hex>" or "-" + err.Error() (Go's partial output on an error is not
// kept). gocompat::base64 maps the names (tests/base64_mcp.rs).

var b64Encs = []struct {
	name string
	enc  *base64.Encoding
}{
	{"std", base64.StdEncoding}, {"std_strict", base64.StdEncoding.Strict()},
	{"url", base64.URLEncoding}, {"url_strict", base64.URLEncoding.Strict()},
	{"raw_std", base64.RawStdEncoding}, {"raw_std_strict", base64.RawStdEncoding.Strict()},
	{"raw_url", base64.RawURLEncoding}, {"raw_url_strict", base64.RawURLEncoding.Strict()},
}

func b64Corpus(seed uint64) (dec, enc [][]byte) {
	rng := rand.New(rand.NewPCG(seed, 0x623634))
	rb := func(n int) []byte {
		b := make([]byte, n)
		for i := range b {
			b[i] = byte(rng.IntN(256))
		}
		return b
	}
	add := func(s string) { dec = append(dec, []byte(s)) }
	forms := []*base64.Encoding{base64.StdEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.RawURLEncoding}
	for n := 0; n <= 14; n++ {
		for k := 0; k < 3; k++ {
			b := rb(n)
			if k == 0 {
				// 0xfb 0xff 0xbf: '+' '/' or '-' '_' symbols.
				b = bytes.Repeat([]byte{0xfb, 0xff, 0xbf}, 5)[:n]
			}
			for _, e := range forms {
				add(e.EncodeToString(b))
			}
		}
	}
	syms := "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/-_="
	for _, base := range []string{"Q?", "QU?", "AAAAQ?", "AAAAQU?", "Q?==", "QU?=", "AAAAQ?==", "AAAAQU?=", "Q?=\n=", "QU?\r\n="} {
		for _, c := range syms {
			add(strings.Replace(base, "?", string(c), 1))
		}
	}
	for _, v := range []string{"QUJD", "QUI=", "QQ==", "QUI", "QQ", "QUJDRA==", "QUJDRA", "_-8", "+/8=", "QR", "QUJ"} {
		for i := 0; i <= len(v); i++ {
			for _, nl := range []string{"\n", "\r", "\r\n", "\n\n\r"} {
				add(v[:i] + nl + v[i:])
			}
		}
	}
	for _, s := range []string{"", "\n", "\r\n", "\r\r\n\n", "=", "==", "===", "Q", "Q=", "Q==", "QQ=", "QQ===", "QUI==",
		"QQ=\n=", "QQ=\r\n=", "QQ\n==\n", "QQ==\nQQ==", "QQ==QQ==", "QQ=a", "QQ=\n", "QUJD=", "QUJD==", "QUJDQQ", "QUJDQ",
		" QUJD", "QUJD ", "QU JD", "\tQUJD", "QUJD\x00", "\x00", "\xff", "QUJD\x80", ".", "QUJD.", "QU*D", "Zm9vYmFy",
		"Zm9vYmFy\r\n", "Zm9v\nYmFy\n", "Zm9vYg", "Zm9vYg==", "Zm9vYmE", "Zm9vYmE=", "Zm9vYh", "Zm9vYh==", "Zm9vYmF", "Zm9vYmF=",
		"eyJhbGciOiJFUzI1NiJ9", "eyJhbGciOiJFUzI1NiJ9==", "YWxpY2U6cGFzcw==", "YWxpY2U6cGFzcw", "-_-_", "+/+/", "-/+_"} {
		add(s)
	}
	seeds := append([][]byte(nil), dec...)
	ins := []byte("\r\n=+/-_AQz9 \x00\x80")
	for i := 0; i < 3000; i++ {
		b := append([]byte(nil), seeds[rng.IntN(len(seeds))]...)
		for n := 1 + rng.IntN(3); n > 0; n-- {
			c := ins[rng.IntN(len(ins))]
			if len(b) == 0 {
				b = append(b, c)
				continue
			}
			j := rng.IntN(len(b))
			switch rng.IntN(4) {
			case 0:
				b[j] = c
			case 1:
				b = append(b[:j], append([]byte{c}, b[j:]...)...)
			case 2:
				b = append(b[:j], b[j+1:]...)
			default:
				b = b[:j]
			}
		}
		dec = append(dec, b)
	}
	for n := 0; n <= 40; n++ {
		enc = append(enc, rb(n))
	}
	for i := 0; i < 200; i++ {
		enc = append(enc, rb(rng.IntN(100)))
	}
	enc = append(enc, []byte("alice:pass"), []byte("user:p@ss:wörd"), []byte(":"), bytes.Repeat([]byte{0xfb, 0xff, 0xbf}, 4))
	return dec, enc
}

func TestOracleGocompatBase64(t *testing.T) {
	seed := oracleSeed(t)
	dec, enc := b64Corpus(seed)
	var names, decRecs, encRecs []string
	for _, e := range b64Encs {
		names = append(names, e.name)
	}
	for _, in := range dec {
		f := []string{hex.EncodeToString(in)}
		for _, e := range b64Encs {
			b, err := e.enc.DecodeString(string(in))
			if err != nil {
				f = append(f, "-"+err.Error())
			} else {
				f = append(f, "+"+hex.EncodeToString(b))
			}
		}
		decRecs = append(decRecs, strings.Join(f, "\t"))
	}
	for _, in := range enc {
		f := []string{hex.EncodeToString(in)}
		for _, e := range b64Encs {
			f = append(f, e.enc.EncodeToString(in))
		}
		encRecs = append(encRecs, strings.Join(f, "\t"))
	}
	writeVectors(t, "gocompat/base64_mcp.json.gz", map[string]any{"seed": seed, "encodings": names, "decode": decRecs, "encode": encRecs})
}

// ---- TestOracleGocompatFold: gocompat/fold.json.gz ----
//
// Go's rune-by-rune simple case mapping, which every fold site of the
// gate uses (strings.ToLower: the policy globs, header and user keys,
// uniqueFoldedKeys, the SDK field names, the aggregate's names;
// strings.EqualFold: the Bearer scheme). "runes": every rune whose
// unicode.ToLower, ToUpper or SimpleFold isn't itself, as
// "<rune> <lower> <upper> <fold>" in hex (every other rune maps to
// itself). "pairs": "<s> <t> <ToLower(s)> <ToLower(t)> <EqualFold(s, t)>"
// (hex, 0 / 1) over every pair of each fold orbit alone and in an ASCII
// context, each rune against its ToLower / ToUpper, the hand cases (AΣ /
// aσ, final sigma, Kelvin, long s, dotted / dotless i, ß, µ, Å, invalid
// UTF-8 against U+FFFD), and 3000 seeded strings with one case variant
// each (a third of them then changed by one rune).

func foldOrbit(r rune) []rune {
	o := []rune{r}
	for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
		o = append(o, f)
	}
	return o
}

func TestOracleGocompatFold(t *testing.T) {
	seed := oracleSeed(t)
	var runeRecs []string
	var mapped []rune
	for r := rune(0); r <= unicode.MaxRune; r++ {
		if r >= 0xd800 && r <= 0xdfff {
			continue
		}
		lo, up, fo := unicode.ToLower(r), unicode.ToUpper(r), unicode.SimpleFold(r)
		if lo == r && up == r && fo == r {
			continue
		}
		mapped = append(mapped, r)
		runeRecs = append(runeRecs, fmt.Sprintf("%x %x %x %x", r, lo, up, fo))
	}
	var pairs []string
	// A field is hex, or "-" for the empty string.
	add := func(s, u string) {
		b := 0
		if strings.EqualFold(s, u) {
			b = 1
		}
		pairs = append(pairs, fmt.Sprintf("%s %s %s %s %d", hexOrDash(s), hexOrDash(u),
			hexOrDash(strings.ToLower(s)), hexOrDash(strings.ToLower(u)), b))
	}
	for _, r := range mapped {
		// Each orbit's pairs once, from its smallest rune.
		if o := foldOrbit(r); slicesMin(o) == r {
			for _, a := range o {
				for _, b := range o {
					add(string(a), string(b))
					add("x"+string(a)+"Y", "X"+string(b)+"y")
				}
			}
		}
		add(string(r), string(unicode.ToLower(r)))
		add(string(r), string(unicode.ToUpper(r)))
		add(strings.Repeat(string(r), 3), strings.ToLower(strings.Repeat(string(r), 3)))
	}
	for _, p := range [][2]string{
		{"AΣ", "aσ"}, {"AΣ", "aς"}, {"ΑΣ", "ας"}, {"ΣΑΣ", "σας"}, {"Σ", "ς"}, {"σ", "ς"},
		{"K", "\u212a"}, {"k", "\u212a"}, {"s", "\u017f"}, {"S", "\u017f"}, {"ſ", "ſ"}, {"İ", "i"}, {"İ", "i\u0307"},
		{"ı", "i"}, {"ı", "I"}, {"ß", "ẞ"}, {"ß", "ss"}, {"ẞ", "SS"}, {"µ", "μ"}, {"µ", "Μ"}, {"Å", "\u212b"}, {"å", "\u212b"},
		{"\xff", "\xfe"}, {"\xff", "\ufffd"}, {"a\xff", "A\xef\xbf\xbd"}, {"\xed\xa0\x80", "\ufffd\ufffd\ufffd"},
		{"Bearer", "bearer"}, {"Bearer", "BEARER"}, {"Bearer", "bearer "}, {"Bearer", "Bearеr"}, {"Bearer", "Bearer\x00"},
		{"ARGUMENTS", "arguments"}, {"Arguments", "arguments"}, {"NAME", "name"}, {"_meta", "_META"}, {"ǅ", "ǆ"}, {"ǅ", "Ǆ"},
		{"ΐ", "\u1fd3"}, {"ﬀ", "ff"}, {"Ⅻ", "ⅻ"}, {"Ⓐ", "ⓐ"}, {"𐐀", "𐐨"}, {"𞤀", "𞤢"}, {"ab", "abc"}, {"abc", "ab"},
		{"aé", "Aé"}, {"aé", "AÉ"}, {"é", "e"}, {"ǰ", "J̌"},
	} {
		add(p[0], p[1])
	}
	add("", "")
	add("", "a")
	add("A", "")
	rng := rand.New(rand.NewPCG(seed, 0x666f6c))
	pick := func() rune {
		switch rng.IntN(3) {
		case 0:
			return rune(rng.IntN(128))
		case 1:
			return mapped[rng.IntN(len(mapped))]
		default:
			for {
				if r := rune(rng.IntN(unicode.MaxRune + 1)); r < 0xd800 || r > 0xdfff {
					return r
				}
			}
		}
	}
	for i := 0; i < 3000; i++ {
		var s, u []rune
		for n := 1 + rng.IntN(12); n > 0; n-- {
			r := pick()
			o := foldOrbit(r)
			s, u = append(s, r), append(u, o[rng.IntN(len(o))])
		}
		ss, us := string(s), string(u)
		if rng.IntN(5) == 0 {
			ss += string([]byte{byte(0x80 + rng.IntN(128))})
			us += string([]byte{byte(0x80 + rng.IntN(128))})
		}
		if i%3 == 0 {
			j := rng.IntN(len(u))
			switch rng.IntN(3) {
			case 0:
				u[j] = pick()
			case 1:
				u = append(u[:j], u[j+1:]...)
			default:
				u = append(u, pick())
			}
			us = string(u)
		}
		add(ss, us)
	}
	writeVectors(t, "gocompat/fold.json.gz", map[string]any{"seed": seed, "runes": runeRecs, "pairs": pairs})
}

// ---- TestOracleGocompatTime: gocompat/time_mcp.json.gz ----
//
// The gate's time chain: the log port's from (time.Parse(RFC3339Nano),
// refused when IsZero), accesslog.Read's rounding up to the next second
// (Truncate(time.Second).Add(time.Second) when Nanosecond() != 0), Unix()
// and seekTime's key t.UTC().Format(RFC3339); time.Parse(RFC3339) of the
// access-log line time and the Hub's expires_at; the config's
// RFC3339Nano timestamps. A record is "<hex input>\t<Parse(RFC3339Nano)>
// \t<Parse(RFC3339)>", each "e:" + err.Error() or "ok:<Unix()>:
// <Nanosecond()>:<zone offset>:<IsZero 0/1>:<rounded Unix()>:<rounded
// UTC RFC3339>:<UTC RFC3339Nano>". Inputs: the zero time in every
// spelling, year 0 / 1 / 9999 edges with offsets, fractions of 0–10
// digits, leap seconds, lower-case t / z, commas, seeded valid times and
// 2000 seeded mutations.

func tmResult(layout, s string) string {
	t, err := time.Parse(layout, s)
	if err != nil {
		return "e:" + err.Error()
	}
	_, off := t.Zone()
	z := 0
	if t.IsZero() {
		z = 1
	}
	r := t
	if r.Nanosecond() != 0 {
		r = r.Truncate(time.Second).Add(time.Second)
	}
	return fmt.Sprintf("ok:%d:%d:%d:%d:%d:%s:%s", t.Unix(), t.Nanosecond(), off, z, r.Unix(),
		r.UTC().Format(time.RFC3339), t.UTC().Format(time.RFC3339Nano))
}

func TestOracleGocompatTime(t *testing.T) {
	seed := oracleSeed(t)
	in := []string{
		"0001-01-01T00:00:00Z", "0001-01-01T00:00:00.000Z", "0001-01-01T00:00:00.000000000Z", "0001-01-01T00:00:00.000000001Z",
		"0001-01-01T01:00:00+01:00", "0000-12-31T23:00:00-01:00", "0000-12-31T23:59:59.999999999-00:00",
		"0001-01-01T00:00:00+00:00", "0001-01-01T00:00:00-00:00", "0001-01-01T00:00:01Z", "0000-01-01T00:00:00Z",
		"0000-01-01T00:00:00+23:59", "0000-01-01T00:00:00-23:59", "9999-12-31T23:59:59Z", "9999-12-31T23:59:59.5Z",
		"9999-12-31T23:59:59.999999999Z", "9999-12-31T23:59:59.5-23:59", "9999-12-31T23:59:59.1+23:59",
		"1970-01-01T00:00:00Z", "1969-12-31T23:59:59.999999999Z", "2026-12-25T10:00:00Z", "2026-12-25T10:00:00.5Z",
		"2026-12-25T10:00:00.123456789Z", "2026-12-25T10:00:00.1234567891Z", "2026-12-25T10:00:00.Z",
		"2026-12-25T10:00:00,5Z", "2026-12-25t10:00:00z", "2026-12-25T10:00:00z", "2026-12-25 10:00:00Z",
		"2026-12-25T23:59:60Z", "2026-12-25T24:00:00Z", "2026-02-29T00:00:00Z", "2024-02-29T00:00:00Z",
		"2026-12-25T10:00:00+24:00", "2026-12-25T10:00:00+05:60", "2026-12-25T10:00:00+0500", "2026-12-25T10:00:00+05",
		"2026-12-25T10:00:00", "2026-12-25", "", " 2026-12-25T10:00:00Z", "2026-12-25T10:00:00Z ", "+2026-12-25T10:00:00Z",
		"10000-01-01T00:00:00Z", "-0001-01-01T00:00:00Z", "2026-1-25T10:00:00Z", "2026-12-25T1:00:00Z", "2026-13-25T10:00:00Z",
		"2026-12-32T10:00:00Z", "2026-12-25T10:00:00.000000000000000000001Z", "2026-12-25T10:00:00.5+01:00",
		"2026-12-25T10:00:00.9999999999Z", "２026-12-25T10:00:00Z",
	}
	rng := rand.New(rand.NewPCG(seed, 0x74696d))
	for i := 0; i < 1500; i++ {
		s := fmt.Sprintf("%04d-%02d-%02dT%02d:%02d:%02d", rng.IntN(10000), 1+rng.IntN(12), 1+rng.IntN(31), rng.IntN(24), rng.IntN(60), rng.IntN(61))
		if n := rng.IntN(11); n > 0 {
			s += "."
			for j := 0; j < n; j++ {
				s += string(rune('0' + rng.IntN(10)))
			}
		}
		if rng.IntN(3) == 0 {
			s += "Z"
		} else {
			sign := "+"
			if rng.IntN(2) == 0 {
				sign = "-"
			}
			s += fmt.Sprintf("%s%02d:%02d", sign, rng.IntN(25), rng.IntN(61))
		}
		in = append(in, s)
	}
	seeds := append([]string(nil), in...)
	ins := []byte("0123456789:-+.,TtZz ")
	for i := 0; i < 2000; i++ {
		b := []byte(seeds[rng.IntN(len(seeds))])
		for n := 1 + rng.IntN(2); n > 0; n-- {
			c := ins[rng.IntN(len(ins))]
			if len(b) == 0 {
				b = append(b, c)
				continue
			}
			j := rng.IntN(len(b))
			switch rng.IntN(3) {
			case 0:
				b[j] = c
			case 1:
				b = append(b[:j], append([]byte{c}, b[j:]...)...)
			default:
				b = append(b[:j], b[j+1:]...)
			}
		}
		in = append(in, string(b))
	}
	var recs []string
	for _, s := range in {
		recs = append(recs, hex.EncodeToString([]byte(s))+"\t"+tmResult(time.RFC3339Nano, s)+"\t"+tmResult(time.RFC3339, s))
	}
	writeVectors(t, "gocompat/time_mcp.json.gz", map[string]any{"seed": seed, "records": recs})
}

func hexOrDash(s string) string {
	if s == "" {
		return "-"
	}
	return hex.EncodeToString([]byte(s))
}

func slicesMin(o []rune) rune {
	m := o[0]
	for _, r := range o {
		m = min(m, r)
	}
	return m
}
