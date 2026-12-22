// oracle_json_test.go: the generator of gocompat's encoding/json vectors
// (Task 4): gocompat/json_decode.json and gocompat/json_encode.json.
//
// Go 1.27's encoding/json is the v1 API over encoding/json/v2 and
// jsontext (GOEXPERIMENT jsonv2 is the default), so these vectors pin that
// implementation, not the pre-1.25 scanner.
//
// Decode records replay enroll's two decode paths over every request
// struct enroll decodes:
//
//   - "action": decodeActionMax (certapi.go:237): http.MaxBytesReader(max),
//     json.NewDecoder, DisallowUnknownFields, Decode(v), then
//     Decode(&json.RawMessage) must be io.EOF. Every record is also run
//     through the real decodeActionMax and must agree (accept, 400, 413).
//   - "invite": handleAPICreate (invite.go:788): io.LimitReader(4096),
//     DisallowUnknownFields, Decode(&req), then dec.More().
//   - "plain": NewDecoder, UseNumber (vault/api's jsonutil), Decode, then
//     Decode(&json.RawMessage); for the any target and the probe struct.
//
// A record is "<target>\t<limit>\t<body>\t<first>\t<second>": body is
// base64 (std) or a recipe "R:<pre>:<open>:<n>:<mid>:<close>:<post>" (each
// part base64, body = pre + open*n + mid + close*n + post); first is
// "ok <dump>" or "err <class> <offset> <text>"; second is "-" (not run),
// "eof", "ok", an "err ..." or (invite) "more 0|1".
package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	gotoken "go/token"
	"hash/fnv"
	"io"
	"math"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"

	jose "github.com/go-jose/go-jose/v4"
)

// The anonymous request structs of the handlers, as aliases (an alias keeps
// the unnamed type: Name() "" and the struct literal as String()).
// checkAnonStructs compares each with the handler's source.
type (
	jBrowserCertReq = struct {
		User      string `json:"user"`
		Days      int    `json:"days"`
		MaxDays   int    `json:"max_days"`
		MaxActive int    `json:"max_active"`
	}
	jYubiKeyIssueReq = struct {
		User string `json:"user"`
		CSR  string `json:"csr"`
	}
	jYubiKeyRenewReq = struct {
		User      string `json:"user"`
		Presented string `json:"presented"`
		CSR       string `json:"csr"`
	}
	jRevokeReq = struct {
		User   string `json:"user"`
		Serial string `json:"serial"`
	}
	jNodeSignReq = struct {
		Role       string `json:"role"`
		CommonName string `json:"common_name"`
		CSR        string `json:"csr"`
	}
	jNodeRevokeReq = struct {
		Serial string `json:"serial"`
	}
)

// The anonymous answer structs (writeCreated's struct literals), as
// aliases; checkAnonStructs compares each with the handler's literal.
type (
	jBrowserCertAnswer = struct {
		P12      []byte `json:"p12"`
		Password string `json:"password"`
		Serial   string `json:"serial"`
		NotAfter string `json:"not_after"`
		Filename string `json:"filename"`
	}
	jIssuedAnswer = struct {
		Certificate string `json:"certificate"`
		Serial      string `json:"serial"`
		NotAfter    string `json:"not_after"`
	}
	jNodeSignedAnswer = struct {
		Certificate string `json:"certificate"`
		Serial      string `json:"serial"`
		NotAfter    string `json:"not_after"`
		CA          string `json:"ca"`
	}
)

// jsonAnswerStructs: each answer alias and the function whose one
// anonymous struct literal it copies.
func jsonAnswerStructs() []struct {
	file, fn string
	typ      reflect.Type
} {
	return []struct {
		file, fn string
		typ      reflect.Type
	}{
		{"certapi.go", "handleBrowserCert", reflect.TypeFor[jBrowserCertAnswer]()},
		{"certapi.go", "issuedAnswer", reflect.TypeFor[jIssuedAnswer]()},
		{"nodes.go", "handleNodeSign", reflect.TypeFor[jNodeSignedAnswer]()},
	}
}

// jsonProbe pins what enroll's structs don't have but gocompat offers:
// pointers (Option) and an any field (Value), decoded without
// DisallowUnknownFields and with UseNumber.
type jsonProbe struct {
	S string   `json:"s"`
	N int      `json:"n"`
	B bool     `json:"b"`
	L []string `json:"l"`
	P *string  `json:"p"`
	Q *int     `json:"q"`
	A any      `json:"a"`
}

type jsonTarget struct {
	id   string
	mode string // action | invite | plain
	max  int64
	newV func() any
	// file and fn locate the anonymous struct literal (`var req struct`)
	// for checkAnonStructs; empty for named types.
	file, fn string
}

func jsonTargets() []jsonTarget {
	return []jsonTarget{
		{"browser_cert", "action", maxActionBody, func() any { return new(jBrowserCertReq) }, "certapi.go", "handleBrowserCert"},
		{"yubikey_issue", "action", maxActionBody, func() any { return new(jYubiKeyIssueReq) }, "certapi.go", "handleYubiKeyIssue"},
		{"yubikey_renew", "action", maxActionBody, func() any { return new(jYubiKeyRenewReq) }, "certapi.go", "handleYubiKeyRenew"},
		{"revoke", "action", maxActionBody, func() any { return new(jRevokeReq) }, "certapi.go", "handleRevoke"},
		{"node_sign", "action", maxActionBody, func() any { return new(jNodeSignReq) }, "nodes.go", "handleNodeSign"},
		{"node_revoke", "action", maxActionBody, func() any { return new(jNodeRevokeReq) }, "nodes.go", "handleNodeRevoke"},
		{"ssh_role", "action", sshMaxRoleBody, func() any { return new(sshRoleSpec) }, "", ""},
		{"ssh_user_sign", "action", maxActionBody, func() any { return new(sshUserSign) }, "", ""},
		{"ssh_host_sign", "action", maxActionBody, func() any { return new(sshHostSign) }, "", ""},
		{"invite", "invite", 4096, func() any { return new(inviteRequest) }, "", ""},
		{"probe", "plain", 64 << 10, func() any { return new(jsonProbe) }, "", ""},
		{"any", "plain", 64 << 10, func() any { return new(any) }, "", ""},
	}
}

// checkAnonStructs: each alias above has exactly the fields (names, types,
// tags, order) of the handler's anonymous struct: the request's `var req
// struct` and the answer's struct literal.
func checkAnonStructs(t *testing.T) {
	t.Helper()
	fset := gotoken.NewFileSet()
	files := map[string]*ast.File{}
	parse := func(name string) *ast.File {
		f := files[name]
		if f == nil {
			var err error
			f, err = parser.ParseFile(fset, name, nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			files[name] = f
		}
		return f
	}
	// found: the field lists of every struct type in fn that pick selects.
	found := func(file, fn string, pick func(ast.Node) (*ast.StructType, bool)) [][]string {
		var out [][]string
		for _, d := range parse(file).Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Name.Name != fn {
				continue
			}
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				st, ok := pick(n)
				if !ok {
					return true
				}
				out = append(out, astStructFields(st))
				return false
			})
		}
		return out
	}
	check := func(file, fn, what string, got [][]string, rt reflect.Type) {
		want := strings.Join(reflectStructFields(rt), "; ")
		if len(got) != 1 || strings.Join(got[0], "; ") != want {
			t.Fatalf("json oracle: %s %s's %s struct is %q, the oracle's copy %q", file, fn, what, got, want)
		}
	}
	for _, tg := range jsonTargets() {
		if tg.file == "" {
			continue
		}
		got := found(tg.file, tg.fn, func(n ast.Node) (*ast.StructType, bool) {
			vs, ok := n.(*ast.ValueSpec)
			if !ok || len(vs.Names) != 1 || vs.Names[0].Name != "req" {
				return nil, false
			}
			st, ok := vs.Type.(*ast.StructType)
			return st, ok
		})
		check(tg.file, tg.fn, "request", got, reflect.TypeOf(tg.newV()).Elem())
	}
	for _, a := range jsonAnswerStructs() {
		got := found(a.file, a.fn, func(n ast.Node) (*ast.StructType, bool) {
			cl, ok := n.(*ast.CompositeLit)
			if !ok {
				return nil, false
			}
			st, ok := cl.Type.(*ast.StructType)
			return st, ok
		})
		check(a.file, a.fn, "answer", got, a.typ)
	}
}

// astStructFields: "Name type `tag`" per field, in reflect's type names.
func astStructFields(st *ast.StructType) []string {
	var out []string
	for _, fl := range st.Fields.List {
		typ := ""
		switch x := fl.Type.(type) {
		case *ast.Ident:
			typ = x.Name
		case *ast.ArrayType:
			if id, ok := x.Elt.(*ast.Ident); ok && x.Len == nil {
				typ = "[]" + id.Name
			}
		}
		if typ == "[]byte" {
			typ = "[]uint8"
		}
		tag := ""
		if fl.Tag != nil {
			tag = fl.Tag.Value
		}
		for _, nm := range fl.Names {
			out = append(out, nm.Name+" "+typ+" "+tag)
		}
	}
	return out
}

func reflectStructFields(rt reflect.Type) []string {
	var out []string
	for i := range rt.NumField() {
		fl := rt.Field(i)
		out = append(out, fl.Name+" "+fl.Type.String()+" `"+string(fl.Tag)+"`")
	}
	return out
}

// jsonDump is the canonical text of a decoded value: fields in order,
// "|"-joined; string = jsonHx, int = decimal, bool = 0/1, []string = "nil"
// or "<n>:<jsonHx>,...", pointer = "nil" or "&<elem>", any = jsonAnyDump.
func jsonDump(v reflect.Value) string {
	switch v.Kind() {
	case reflect.String:
		return jsonHx(v.String())
	case reflect.Int:
		return strconv.FormatInt(v.Int(), 10)
	case reflect.Bool:
		return b01(v.Bool())
	case reflect.Slice:
		if v.IsNil() {
			return "nil"
		}
		xs := make([]string, v.Len())
		for i := range xs {
			xs[i] = v.Index(i).String()
		}
		for i, x := range xs {
			xs[i] = jsonHx(x)
		}
		return strconv.Itoa(len(xs)) + ":" + strings.Join(xs, ",")
	case reflect.Pointer:
		if v.IsNil() {
			return "nil"
		}
		return "&" + jsonDump(v.Elem())
	case reflect.Interface:
		if v.IsNil() {
			return jsonAnyDump(nil)
		}
		return jsonAnyDump(v.Elem().Interface())
	case reflect.Struct:
		parts := make([]string, v.NumField())
		for i := range parts {
			parts[i] = jsonDump(v.Field(i))
		}
		return strings.Join(parts, "|")
	}
	panic("jsonDump: unexpected kind " + v.Kind().String())
}

// jsonHx: hex, or "h<len>:<FNV-1a 64 hex>" for a string over 64 bytes
// (the long bodies would otherwise bloat the file).
func jsonHx(s string) string {
	if len(s) <= 64 {
		return hx(s)
	}
	h := fnv.New64a()
	h.Write([]byte(s))
	return fmt.Sprintf("h%d:%016x", len(s), h.Sum64())
}

// jsonAnyDump: n (nil), t / f, #<number literal>, s<hex>, [a,b], {<key
// hex>:v,...} with keys sorted by bytes.
func jsonAnyDump(v any) string {
	switch x := v.(type) {
	case nil:
		return "n"
	case bool:
		if x {
			return "t"
		}
		return "f"
	case json.Number:
		return "#" + string(x)
	case string:
		return "s" + jsonHx(x)
	case []any:
		parts := make([]string, len(x))
		for i, e := range x {
			parts[i] = jsonAnyDump(e)
		}
		return "[" + strings.Join(parts, ",") + "]"
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := make([]string, len(keys))
		for i, k := range keys {
			parts[i] = jsonHx(k) + ":" + jsonAnyDump(x[k])
		}
		return "{" + strings.Join(parts, ",") + "}"
	}
	panic(fmt.Sprintf("jsonAnyDump: unexpected %T", v))
}

// jsonErr: "<class> <offset> <text>" for a Decode error.
func jsonErr(t *testing.T, err error) string {
	t.Helper()
	var syn *json.SyntaxError
	var typ *json.UnmarshalTypeError
	var mbe *http.MaxBytesError
	switch {
	case errors.As(err, &syn):
		return "syntax " + strconv.FormatInt(syn.Offset, 10) + " " + err.Error()
	case errors.As(err, &typ):
		return "type " + strconv.FormatInt(typ.Offset, 10) + " " + err.Error()
	case errors.As(err, &mbe):
		return "io - " + err.Error()
	case err == io.EOF:
		return "eof - " + err.Error()
	case err == io.ErrUnexpectedEOF:
		return "ueof - " + err.Error()
	case strings.HasPrefix(err.Error(), "json: unknown field "):
		return "unknown - " + err.Error()
	}
	t.Fatalf("json oracle: unexpected decode error %T %v", err, err)
	return ""
}

// jsonRun replays target's decode path over body (already cut to the
// reader's limit by the reader itself) and returns the record's first and
// second results; class is "accept", "400" or "413" (action) for the
// cross-check with decodeActionMax.
func jsonRun(t *testing.T, tg jsonTarget, body []byte, limit int64) (first, second, class string) {
	t.Helper()
	v := tg.newV()
	dump := func() string { return "ok " + jsonDump(reflect.ValueOf(v).Elem()) }
	switch tg.mode {
	case "action":
		dec := json.NewDecoder(http.MaxBytesReader(nil, io.NopCloser(bytes.NewReader(body)), limit))
		dec.DisallowUnknownFields()
		if err := dec.Decode(v); err != nil {
			e := jsonErr(t, err)
			return "err " + e, "-", jsonClass(e)
		}
		first = dump()
		var extra json.RawMessage
		switch err := dec.Decode(&extra); {
		case err == io.EOF:
			return first, "eof", "accept"
		case err == nil:
			return first, "ok", "400"
		default:
			e := jsonErr(t, err)
			return first, "err " + e, jsonClass(e)
		}
	case "invite":
		dec := json.NewDecoder(io.LimitReader(bytes.NewReader(body), limit))
		dec.DisallowUnknownFields()
		if err := dec.Decode(v); err != nil {
			return "err " + jsonErr(t, err), "-", ""
		}
		return dump(), "more " + b01(dec.More()), ""
	case "plain":
		dec := json.NewDecoder(io.LimitReader(bytes.NewReader(body), limit))
		dec.UseNumber()
		if err := dec.Decode(v); err != nil {
			return "err " + jsonErr(t, err), "-", ""
		}
		first = dump()
		var extra json.RawMessage
		switch err := dec.Decode(&extra); {
		case err == io.EOF:
			return first, "eof", ""
		case err == nil:
			return first, "ok", ""
		default:
			return first, "err " + jsonErr(t, err), ""
		}
	}
	t.Fatalf("json oracle: bad mode %q", tg.mode)
	return
}

func jsonClass(e string) string {
	if strings.HasPrefix(e, "io ") {
		return "413"
	}
	return "400"
}

// jsonCrossCheck runs the real decodeActionMax and compares its answer
// with the replay's class (and the decoded value on accept).
func jsonCrossCheck(t *testing.T, tg jsonTarget, body []byte, limit int64, first, class string) {
	t.Helper()
	req := httptest.NewRequest("POST", "/", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	v := tg.newV()
	ok := decodeActionMax(rec, req, v, limit)
	got := "accept"
	if !ok {
		got = strconv.Itoa(rec.Code)
	}
	if got != class {
		t.Fatalf("json oracle: %s body %q: decodeActionMax answered %s, the replay %s", tg.id, body, got, class)
	}
	if ok && "ok "+jsonDump(reflect.ValueOf(v).Elem()) != first {
		t.Fatalf("json oracle: %s body %q: decodeActionMax decoded another value", tg.id, body)
	}
}

// ------------------------------------------------------------ mutations

// jsonStrPieces: string contents (raw JSON text inside the quotes).
var jsonStrPieces = []string{
	"a", "Z", "admin", "alice", "x y", "0", "-", "_", ".", "/", "~", "<", ">", "&", "'", "é", "ß", "ſ", "\u212a", "İ", "ı",
	"\u2028", "\u2029", "\u00a0", "\ufeff", "\ufffd", "\U0001F600", "日本",
	`\"`, `\\`, `\/`, `\b`, `\f`, `\n`, `\r`, `\t`, `\u0000`, `\u001f`, `\u0041`, `\u00e9`, `\u00E9`, `\u2028`, `\ud83d\ude00`, `\uD83D\uDE00`,
	`\ud800`, `\udc00`, `\ud800\u0041`, `\ud800\ud800`, `\ud800x`, `\uDFFF`, `\x`, `\u12`, `\u12zz`, `\U0041`, `\'`, `\`,
	"\xff", "\xc3", "\xc3(", "\xe2\x80", "\xed\xa0\x80", "\xc0\xaf", "\xf4\x90\x80\x80", "\xf0\x9f\x98", "\x80",
	"\x00", "\x01", "\x1f", "\t", "\n", "\x7f",
}

var jsonNumForms = []string{
	"0", "-0", "1", "-1", "7", "30", "365", "1.0", "1.5", "1e2", "1E2", "1e+2", "1e-2", "-1.0", "0.0", "1.0e0", "100000000000000000000",
	"9223372036854775807", "9223372036854775808", "-9223372036854775808", "-9223372036854775809", "18446744073709551615",
	"18446744073709551616", "19999999999999999999", "99999999999999999999", "1e400", "-0.0", "0e0",
	"01", "00", "-", "--1", "+1", ".5", "1.", "1e", "1e+", "0x10", "1_000", "NaN", "Infinity", "-Infinity",
}

var jsonWrongValues = []string{`{}`, `{"a":1}`, `[]`, `[1]`, `["a"]`, `[null]`, `"s"`, `""`, `true`, `false`, `null`, `1`, `-2`, `1.5`, `[[]]`, `{"user":"x"}`}

var jsonTrailers = []string{"", " ", "\n", "\r\n\t ", "{}", " {}", `{"a":1}`, "[]", "]", "}", " ]", " }x", "]]", "}{", ",", " ,", ":", "x", " x", "null", "nul", "1", " 2",
	`"s"`, `"`, "\x00", "\xff", "\v", "\f", "\u00a0", "#", "/", "{", "[", "tru", "{]", "  \n  ", "\ufeff"}

var jsonWS = []string{"", "", "", " ", "\n", "\t", "\r\n", "  "}

// jsonMember is one "name": value of a body under construction.
type jsonMember struct{ name, val string }

// jsonFieldKinds: the target's JSON names and kinds (string, int, bool,
// list, ptrstr, ptrint, any).
func jsonFieldKinds(rt reflect.Type) (names, kinds []string) {
	for i := range rt.NumField() {
		f := rt.Field(i)
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		k := ""
		switch f.Type.Kind() {
		case reflect.String:
			k = "string"
		case reflect.Int:
			k = "int"
		case reflect.Bool:
			k = "bool"
		case reflect.Slice:
			k = "list"
		case reflect.Pointer:
			if f.Type.Elem().Kind() == reflect.String {
				k = "ptrstr"
			} else {
				k = "ptrint"
			}
		case reflect.Interface:
			k = "any"
		}
		names = append(names, name)
		kinds = append(kinds, k)
	}
	return
}

func jsonRandStr(rng *rand.Rand, hostile bool) string {
	var b strings.Builder
	b.WriteByte('"')
	for range rng.IntN(6) {
		if hostile && rng.IntN(3) == 0 {
			b.WriteString(jsonStrPieces[rng.IntN(len(jsonStrPieces))])
		} else {
			b.WriteString(jsonStrPieces[rng.IntN(29)])
			if rng.IntN(2) == 0 {
				b.WriteString(strconv.Itoa(rng.IntN(100)))
			}
		}
	}
	b.WriteByte('"')
	s := b.String()
	// Keep ordinary values valid: drop pieces that broke the string.
	if !hostile && !json.Valid([]byte(s)) {
		return `"ok"`
	}
	return s
}

func jsonRandValue(rng *rand.Rand, kind string, hostile bool) string {
	if hostile && rng.IntN(6) == 0 {
		return jsonWrongValues[rng.IntN(len(jsonWrongValues))]
	}
	switch kind {
	case "string", "ptrstr":
		return jsonRandStr(rng, hostile)
	case "int", "ptrint":
		if hostile && rng.IntN(2) == 0 {
			return jsonNumForms[rng.IntN(len(jsonNumForms))]
		}
		return strconv.Itoa(rng.IntN(400) - 20)
	case "bool":
		if rng.IntN(2) == 0 {
			return "true"
		}
		return "false"
	case "list":
		n := rng.IntN(5)
		parts := make([]string, n)
		for i := range parts {
			if hostile && rng.IntN(5) == 0 {
				parts[i] = jsonWrongValues[rng.IntN(len(jsonWrongValues))]
			} else {
				parts[i] = jsonRandStr(rng, hostile)
			}
		}
		return "[" + strings.Join(parts, ","+jsonWS[rng.IntN(len(jsonWS))]) + "]"
	case "any":
		return jsonRandAny(rng, 3, hostile)
	}
	return "null"
}

func jsonRandAny(rng *rand.Rand, depth int, hostile bool) string {
	switch k := rng.IntN(8); {
	case depth > 0 && k == 0:
		n := rng.IntN(4)
		parts := make([]string, n)
		for i := range parts {
			parts[i] = jsonRandAny(rng, depth-1, hostile)
		}
		return "[" + strings.Join(parts, ",") + "]"
	case depth > 0 && k == 1:
		n := rng.IntN(4)
		parts := make([]string, n)
		for i := range parts {
			parts[i] = jsonRandStr(rng, hostile) + ":" + jsonRandAny(rng, depth-1, hostile)
		}
		return "{" + strings.Join(parts, ",") + "}"
	case k == 2:
		return jsonNumForms[rng.IntN(28)]
	case k == 3:
		return []string{"true", "false", "null"}[rng.IntN(3)]
	default:
		return jsonRandStr(rng, hostile)
	}
}

// jsonFoldName: a variant of name that may still match it under
// encoding/json's case-insensitive rule (or nearly: delimiters, escapes).
func jsonFoldName(rng *rand.Rand, name string) string {
	var b strings.Builder
	for _, r := range name {
		switch rng.IntN(9) {
		case 0:
			b.WriteString(strings.ToUpper(string(r)))
		case 1:
			switch r {
			case 's', 'S':
				b.WriteString("ſ")
			case 'k', 'K':
				b.WriteString("\u212a")
			default:
				b.WriteRune(r)
			}
		case 2:
			fmt.Fprintf(&b, `\u%04x`, r)
		case 3:
			fmt.Fprintf(&b, `\u%04X`, r)
		default:
			b.WriteRune(r)
		}
	}
	s := b.String()
	switch rng.IntN(12) {
	case 0:
		s = strings.ReplaceAll(s, "_", "")
	case 1:
		s += "_"
	case 2:
		s = "_" + s
	case 3:
		s = strings.ReplaceAll(s, "_", "-")
	case 4:
		s += " "
	case 5:
		s += "\xff"
	}
	return s
}

func jsonBody(rng *rand.Rand, ms []jsonMember) string {
	ws := func() string { return jsonWS[rng.IntN(len(jsonWS))] }
	var b strings.Builder
	b.WriteString(ws() + "{")
	for i, m := range ms {
		if i > 0 {
			b.WriteString(ws() + ",")
		}
		b.WriteString(ws() + `"` + m.name + `"` + ws() + ":" + ws() + m.val)
	}
	b.WriteString(ws() + "}")
	return b.String()
}

const jsonByteAlphabet = "{}[]\":,\\ \t\n\r0123456789-+.eEtrufalsn\x00\x01\xff\xc3\x80u/ab"

// jsonMutate: a valid body for the target's fields, then 1..3 mutations.
func jsonMutate(rng *rand.Rand, names, kinds []string) string {
	var ms []jsonMember
	for i, n := range names {
		if rng.IntN(5) != 0 {
			ms = append(ms, jsonMember{n, jsonRandValue(rng, kinds[i], false)})
		}
	}
	rng.Shuffle(len(ms), func(i, j int) { ms[i], ms[j] = ms[j], ms[i] })
	pick := func() int { return rng.IntN(len(names)) }
	var pre, post string
	byteOps := 0
	for range 1 + rng.IntN(3) {
		switch rng.IntN(16) {
		case 0, 1: // folded key
			if len(ms) > 0 {
				i := rng.IntN(len(ms))
				ms[i].name = jsonFoldName(rng, ms[i].name)
			}
		case 2, 3: // duplicate, maybe folded, maybe null / list of nulls
			i := pick()
			n := names[i]
			if rng.IntN(2) == 0 {
				n = jsonFoldName(rng, n)
			}
			v := jsonRandValue(rng, kinds[i], rng.IntN(2) == 0)
			switch rng.IntN(4) {
			case 0:
				v = "null"
			case 1:
				if kinds[i] == "list" {
					v = "[" + strings.Repeat("null,", rng.IntN(4)) + "null]"
				}
			}
			ms = append(ms, jsonMember{n, v})
			if kinds[i] == "list" && rng.IntN(2) == 0 {
				ms = append(ms, jsonMember{names[i], "[" + strings.TrimSuffix(strings.Repeat(`"z",`, 1+rng.IntN(9)), ",") + "]"})
				ms[len(ms)-1], ms[len(ms)-2] = ms[len(ms)-2], ms[len(ms)-1]
			}
		case 4: // null value
			if len(ms) > 0 {
				ms[rng.IntN(len(ms))].val = "null"
			}
		case 5: // number forms
			if len(ms) > 0 {
				ms[rng.IntN(len(ms))].val = jsonNumForms[rng.IntN(len(jsonNumForms))]
			}
		case 6: // wrong type
			if len(ms) > 0 {
				ms[rng.IntN(len(ms))].val = jsonWrongValues[rng.IntN(len(jsonWrongValues))]
			}
		case 7, 8: // hostile strings: invalid UTF-8, escapes, control characters
			i := pick()
			v := jsonRandStr(rng, true)
			if kinds[i] == "list" {
				v = "[" + v + "]"
			}
			if rng.IntN(3) == 0 {
				ms = append(ms, jsonMember{jsonStrPieces[rng.IntN(len(jsonStrPieces))] + names[i], v})
			} else {
				ms = append(ms, jsonMember{names[i], v})
			}
		case 9: // unknown field
			unk := []string{"x", "users", "user_", "us_er", "u-ser", "User ", "", "__proto__", "a/b", "a~b", "a.b", "\xff", "\u212aey", "ttl\x00"}
			ms = append(ms, jsonMember{unk[rng.IntN(len(unk))], jsonRandAny(rng, 2, rng.IntN(3) == 0)})
		case 10, 11: // trailing data
			post += jsonTrailers[rng.IntN(len(jsonTrailers))]
		case 12: // top level replaced
			wrong := append([]string{"", " ", "\ufeff{}", "{", "}", "[", "nul", "{\"user\"", "{\"user\":", "{\"user\":\"a\"", "{\"user\":\"a\",", "{,}", "{\"a\" 1}", "{\"a\":1,}", "{1:2}", "{null:1}"}, jsonWrongValues...)
			return jsonWS[rng.IntN(len(jsonWS))] + wrong[rng.IntN(len(wrong))] + post
		case 13: // nested values
			d := 1 + rng.IntN(40)
			i := pick()
			v := strings.Repeat("[", d) + strings.Repeat("]", d)
			if rng.IntN(2) == 0 {
				v = strings.Repeat(`{"a":`, d) + "1" + strings.Repeat("}", d)
			}
			ms = append(ms, jsonMember{names[i], v})
		case 14: // prefix
			pre = []string{"\ufeff", " ", "\v", "\f", "\u00a0", "\x00", "//", "/**/"}[rng.IntN(8)]
		case 15:
			byteOps++
		}
	}
	s := pre + jsonBody(rng, ms) + post
	for range byteOps {
		b := []byte(s)
		i := rng.IntN(len(b) + 1)
		c := jsonByteAlphabet[rng.IntN(len(jsonByteAlphabet))]
		switch rng.IntN(3) {
		case 0:
			if i < len(b) {
				b[i] = c
			}
		case 1:
			if i < len(b) {
				b = append(b[:i], b[i+1:]...)
			}
		default:
			b = append(b[:i], append([]byte{c}, b[i:]...)...)
		}
		s = string(b)
	}
	return s
}

// jsonRecipe is a long body kept short in the file.
type jsonRecipe struct {
	pre, open string
	n         int
	mid, cls  string
	post      string
}

func (r jsonRecipe) body() []byte {
	return []byte(r.pre + strings.Repeat(r.open, r.n) + r.mid + strings.Repeat(r.cls, r.n) + r.post)
}

func (r jsonRecipe) String() string {
	e := base64.StdEncoding.EncodeToString
	return "R:" + e([]byte(r.pre)) + ":" + e([]byte(r.open)) + ":" + strconv.Itoa(r.n) + ":" + e([]byte(r.mid)) + ":" + e([]byte(r.cls)) + ":" + e([]byte(r.post))
}

// jsonRecipes: depth near 10000 (top level, inside an unknown field,
// inside an any), unclosed nesting, and bodies around the reader limits.
func jsonRecipes(tg jsonTarget, first string) []jsonRecipe {
	var rs []jsonRecipe
	for _, n := range []int{9998, 9999, 10000, 10001, 10002} {
		rs = append(rs,
			jsonRecipe{"", "[", n, "", "]", ""},
			jsonRecipe{`{"` + first + `":"a","zz":`, "[", n, "", "]", "}"},
			jsonRecipe{`{"zz":`, `{"a":`, n, "1", "}", "}"},
			jsonRecipe{"", "[", n, "", "", ""},
			jsonRecipe{`{"a":`, "[", n, `"x"`, "]", "}"},
		)
	}
	for _, d := range []int{-1, 0, 1} {
		n := int(tg.max) - len(`{"`+first+`":""}`) + d
		rs = append(rs,
			jsonRecipe{`{"` + first + `":"`, "a", n, "", "", `"}`},
			jsonRecipe{`{"` + first + `":"a"}`, " ", n + len(first) + 3, "", "", ""},
			jsonRecipe{`{"` + first + `":"a"}`, " ", n + len(first) + 3, "", "", "x"},
			jsonRecipe{`{"` + first + `":"a"}`, " ", n + len(first) + 3, "", "", "]"},
		)
	}
	return rs
}

// generateJSON: gocompat/json_decode.json and gocompat/json_encode.json.
func generateJSON(t *testing.T) {
	checkAnonStructs(t)
	rng := oracleRand("json")
	out := map[string]any{}

	var types []string
	var recs []string
	add := func(tg jsonTarget, body string, raw []byte, limit int64) {
		first, second, class := jsonRun(t, tg, raw, limit)
		if tg.mode == "action" {
			jsonCrossCheck(t, tg, raw, limit, first, class)
		}
		recs = append(recs, tg.id+"\t"+strconv.FormatInt(limit, 10)+"\t"+body+"\t"+first+"\t"+second)
	}
	addBody := func(tg jsonTarget, b []byte, limit int64) {
		add(tg, base64.StdEncoding.EncodeToString(b), b, limit)
	}
	for _, tg := range jsonTargets() {
		rt := reflect.TypeOf(tg.newV()).Elem()
		types = append(types, tg.id+"\t"+tg.mode+"\t"+strconv.FormatInt(tg.max, 10)+"\t"+rt.Name()+"\t"+rt.String())
		if tg.id == "any" {
			for range 1500 {
				s := jsonRandAny(rng, 4, rng.IntN(3) == 0)
				if rng.IntN(3) == 0 {
					b := []byte(s)
					i := rng.IntN(len(b) + 1)
					b = append(b[:i], append([]byte{jsonByteAlphabet[rng.IntN(len(jsonByteAlphabet))]}, b[i:]...)...)
					s = string(b)
				}
				if rng.IntN(4) == 0 {
					s += jsonTrailers[rng.IntN(len(jsonTrailers))]
				}
				addBody(tg, []byte(s), tg.max)
			}
			for _, r := range jsonRecipes(tg, "a") {
				add(tg, r.String(), r.body(), tg.max)
			}
			continue
		}
		names, kinds := jsonFieldKinds(rt)
		// Fixed bodies.
		var fixed []string
		for i, n := range names {
			for _, v := range append(append([]string{}, jsonWrongValues...), jsonNumForms...) {
				fixed = append(fixed, `{"`+n+`":`+v+`}`)
			}
			fixed = append(fixed, `{"`+strings.ToUpper(n)+`":`+jsonRandValue(rng, kinds[i], false)+`}`,
				`{"`+n+`":`+jsonRandValue(rng, kinds[i], false)+`,"`+n+`":null}`)
			if kinds[i] == "list" {
				fixed = append(fixed, `{"`+n+`":["a","b","c"],"`+n+`":[null,"y"]}`, `{"`+n+`":["a","b","c"],"`+n+`":["x"],"`+n+`":[null,null,null]}`,
					`{"`+n+`":["a"],"`+n+`":[]}`, `{"`+n+`":["a"],"`+n+`":null}`, `{"`+n+`":[]}`, `{"`+n+`":[1,"a",null,{}]}`)
			}
		}
		for _, w := range jsonWrongValues {
			fixed = append(fixed, w)
		}
		fixed = append(fixed, "", " ", "{}", "{}{}", "{} {}", "{}]", "{}}", "{},", "{} x", "{}\n", `{"zz":1}`, `{"`+names[0]+`":"a","zz":1,"yy":2}`,
			`{"zz":1,"`+names[0]+`":"\u00"}`, `{"zz":[1,2,{"a":[]}],"`+names[0]+`":7}`)
		for _, f := range fixed {
			addBody(tg, []byte(f), tg.max)
		}
		// Seeded mutations.
		for range 1200 {
			b := []byte(jsonMutate(rng, names, kinds))
			limit := tg.max
			if tg.mode == "action" && rng.IntN(20) == 0 {
				limit = int64(rng.IntN(len(b) + 1))
			}
			addBody(tg, b, limit)
		}
		// Truncation at every byte of one valid body.
		var ms []jsonMember
		for i, n := range names {
			ms = append(ms, jsonMember{n, jsonRandValue(rng, kinds[i], false)})
		}
		full := []byte(" " + jsonBody(rng, ms) + " ")
		for i := 0; i <= len(full); i++ {
			addBody(tg, full[:i], tg.max)
		}
		for _, r := range jsonRecipes(tg, names[0]) {
			add(tg, r.String(), r.body(), tg.max)
		}
	}
	// Go's []string growth (reflect.Value.Grow(1) at len == cap, as the
	// slice arshaler does): every capacity up to past sshMaxRoleBody / 2
	// elements.
	var caps []string
	sv := reflect.New(reflect.TypeFor[[]string]()).Elem()
	for sv.Cap() < sshMaxRoleBody {
		sv.Grow(1)
		sv.SetLen(sv.Cap())
		caps = append(caps, strconv.Itoa(sv.Cap()))
	}
	out["types"] = types
	out["records"] = recs
	out["string_slice_caps"] = strings.Join(caps, " ")
	writeVectors(t, "gocompat/json_decode", out)

	writeVectors(t, "gocompat/json_encode", jsonEncodeVectors(t, rng))
}

// ------------------------------------------------------------ encoding

// jsonEncStr: a Go string for the encoder (may hold invalid UTF-8).
func jsonEncStr(rng *rand.Rand) string {
	pieces := []string{"a", "Z", "0", " ", "<", ">", "&", `"`, `\`, "/", "'", "\x00", "\x01", "\x07", "\b", "\f", "\n", "\r", "\t", "\x1f", "\x7f",
		"é", "\u2028", "\u2029", "\u2027", "\u202a", "\ufffd", "\ufeff", "\U0001F600", "\xff", "\xc3", "\xe2\x80", "\xed\xa0\x80", "\xf4\x90\x80\x80", "\x80",
		"https://enroll.example.org/invite/", "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n", "1a:2b:3c"}
	var b strings.Builder
	for range rng.IntN(8) {
		b.WriteString(pieces[rng.IntN(len(pieces))])
	}
	return b.String()
}

func jsonEncList(rng *rand.Rand) []string {
	switch rng.IntN(4) {
	case 0:
		return nil
	case 1:
		return []string{}
	}
	xs := make([]string, 1+rng.IntN(4))
	for i := range xs {
		xs[i] = jsonEncStr(rng)
	}
	return xs
}

// hexListNil: "nil" or hexList.
func hexListNil(xs []string) string {
	if xs == nil {
		return "nil"
	}
	return hexList(xs)
}

func jsonMarshal(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func jsonEncode(t *testing.T, v any) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := json.NewEncoder(&buf).Encode(v); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// jsonEncodeVectors: "string" = "<in hex>\t<Marshal hex>"; "int" =
// "<n>\t<Marshal>"; "records" = "<kind>\t<inputs...>\t<output base64>",
// one kind per response enroll writes (inputs: strings hex, lists
// hexListNil, ints decimal, bools 0/1, bytes hex or "nil").
func jsonEncodeVectors(t *testing.T, rng *rand.Rand) map[string]any {
	var strs []string
	for c := range 256 {
		s := string([]byte{byte(c)})
		strs = append(strs, hx(s)+"\t"+hx(string(jsonMarshal(t, s))))
	}
	for _, s := range []string{"\u2028", "\u2029", "\ufffd", "\xed\xa0\x80", "\xe2\x80", "\xf0\x9f\x98", "a\u2028b<>&\xffc", ""} {
		strs = append(strs, hx(s)+"\t"+hx(string(jsonMarshal(t, s))))
	}
	for range 1500 {
		s := jsonEncStr(rng)
		strs = append(strs, hx(s)+"\t"+hx(string(jsonMarshal(t, s))))
	}
	var ints []string
	for _, n := range []int{0, 1, -1, 60, math.MaxInt, math.MinInt, 1 << 53, -(1 << 53)} {
		ints = append(ints, strconv.Itoa(n)+"\t"+string(jsonMarshal(t, n)))
	}
	for range 200 {
		n := int(rng.Uint64())
		ints = append(ints, strconv.Itoa(n)+"\t"+string(jsonMarshal(t, n)))
	}

	var recs []string
	rec := func(kind string, out []byte, inputs ...string) {
		recs = append(recs, kind+"\t"+strings.Join(inputs, "\t")+"\t"+base64.StdEncoding.EncodeToString(out))
	}
	for range 120 {
		s := jsonEncStr(rng)
		// jsonError (invite.go:710), oidcError (invite.go:612)
		rec("error", jsonEncode(t, map[string]string{"error": s}), hx(s))
		// handleAPICreate's 201 (invite.go:822)
		u, e := jsonEncStr(rng), jsonEncStr(rng)
		rec("invite_created", jsonEncode(t, map[string]string{"url": u, "expires_at": e}), hx(u), hx(e))
		// handleToken (invite.go:675)
		at, idt, exp := jsonEncStr(rng), jsonEncStr(rng), rng.IntN(1000)-10
		rec("token", jsonEncode(t, map[string]any{"access_token": at, "token_type": "Bearer", "expires_in": exp, "id_token": idt}), hx(at), strconv.Itoa(exp), hx(idt))
		// handleListCertificates (invite.go:777), certRecord (main.go:300)
		var certs []certRecord
		var cin []string
		switch rng.IntN(4) {
		case 0:
			certs = nil
			cin = append(cin, "nil")
		case 1:
			certs = []certRecord{}
			cin = append(cin, "0")
		default:
			n := 1 + rng.IntN(3)
			cin = append(cin, strconv.Itoa(n))
			for range n {
				c := certRecord{jsonEncStr(rng), jsonEncStr(rng), jsonEncStr(rng), jsonEncStr(rng), jsonEncStr(rng), rng.IntN(2) == 0}
				certs = append(certs, c)
				cin = append(cin, hx(c.User), hx(c.Serial), hx(c.Kind), hx(c.NotBefore), hx(c.NotAfter), b01(c.Revoked))
			}
		}
		rec("certificates", jsonEncode(t, map[string]any{"certificates": certs}), strings.Join(cin, " "))
		// writeCreated of handleBrowserCert (certapi.go:398)
		var p12 []byte
		p12in := "nil"
		if k := rng.IntN(5); k > 0 {
			p12 = make([]byte, k*k*3-3)
			for i := range p12 {
				p12[i] = byte(rng.UintN(256))
			}
			p12in = hex.EncodeToString(p12)
		}
		pw, se, na, fn := jsonEncStr(rng), jsonEncStr(rng), jsonEncStr(rng), jsonEncStr(rng)
		rec("browser_cert", jsonMarshal(t, jBrowserCertAnswer{p12, pw, se, na, fn}), p12in, hx(pw), hx(se), hx(na), hx(fn))
		// issuedAnswer (certapi.go:408)
		c1, s1, n1 := jsonEncStr(rng), jsonEncStr(rng), jsonEncStr(rng)
		rec("issued", jsonMarshal(t, jIssuedAnswer{c1, s1, n1}), hx(c1), hx(s1), hx(n1))
		// handleNodeSign's 201 (nodes.go:288)
		ca := jsonEncStr(rng)
		rec("node_signed", jsonMarshal(t, jNodeSignedAnswer{c1, s1, n1, ca}), hx(c1), hx(s1), hx(n1), hx(ca))
		// sshSigned (ssh.go:293)
		rec("ssh_signed", jsonMarshal(t, sshSigned{c1, s1, n1}), hx(c1), hx(s1), hx(n1))
		// handleSSHPutRole's answer (ssh.go:124 sshRoleSpec)
		role := sshRoleSpec{jsonEncList(rng), jsonEncStr(rng), jsonEncList(rng), int(rng.Int64()) >> rng.IntN(64)}
		rec("ssh_role", jsonMarshal(t, role), hexListNil(role.Principals), hx(role.Extensions), hexListNil(role.SourceAddress), strconv.Itoa(role.MaxTTLSeconds))
		// handleSSHListRoles (ssh.go:741)
		roles := jsonEncList(rng)
		rec("ssh_roles", jsonMarshal(t, map[string][]string{"roles": roles}), hexListNil(roles))
		// sshCAView (ssh.go:434)
		view := sshCAView{jsonEncList(rng), jsonEncList(rng), jsonEncList(rng)}
		rec("ssh_ca", jsonMarshal(t, view), hexListNil(view.UserCAs), hexListNil(view.HostCAs), hexListNil(view.Problems))
		// inviteCommandBody (invite.go:897) and the full inviteRequest
		ir := inviteRequest{Username: jsonEncStr(rng), Authenticator: rng.IntN(2) == 0}
		if rng.IntN(2) == 0 {
			ir.TTL = jsonEncStr(rng)
		}
		if rng.IntN(2) == 0 {
			ir.Landing = jsonEncStr(rng)
		}
		rec("invite_request", jsonMarshal(t, ir), hx(ir.Username), hx(ir.TTL), hx(ir.Landing), b01(ir.Authenticator))
	}
	// handleJWKS (invite.go:693): go-jose's JSONWebKeySet through Encode.
	for i := range 8 {
		d := make([]byte, 32)
		for j := range d {
			d[j] = byte(rng.UintN(256))
		}
		d[0] &= 0x7f
		d[0] |= 1
		key, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), d)
		if err != nil {
			t.Fatal(err)
		}
		pub, err := key.PublicKey.Bytes()
		if err != nil {
			t.Fatal(err)
		}
		kid := hex.EncodeToString(d[:8+i])
		out := jsonEncode(t, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: kid, Algorithm: string(jose.ES256), Use: "sig"}}})
		rec("jwks", out, hx(kid), hex.EncodeToString(pub[1:33]), hex.EncodeToString(pub[33:]))
	}
	return map[string]any{"string": strs, "int": ints, "records": recs}
}
