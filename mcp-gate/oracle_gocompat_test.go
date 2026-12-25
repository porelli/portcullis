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

import (
	"bytes"
	"encoding/hex"
	stdjson "encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"math"
	"math/rand/v2"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"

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
