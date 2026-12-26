package mcpsdk

// oracle_sdk_test.go: mcp-gate's oracle for the gate's own JSON-RPC
// helpers (sdk.go): Decode (go-sdk's jsonrpc.DecodeMessage, segmentio),
// Name and InitializeVersion (encoding/json into go-sdk's param types,
// whose InputResponseMap decodes with segmentio), and CallParams
// (uniqueFoldedKeys, then encoding/json into CallToolParamsRaw). Ruling
// MG2; replayed by mcp-gate/tests/protocol.rs.

import (
	"encoding/hex"
	"encoding/json"
	"math/rand/v2"
	"strings"
	"testing"
	"unicode/utf8"
)

// sdkBytes: a byte string as text when valid UTF-8, else hex; nil = absent.
type sdkBytes struct {
	Text *string `json:"text,omitempty"`
	Hex  *string `json:"hex,omitempty"`
}

func sdkB(b []byte) *sdkBytes {
	if b == nil {
		return nil
	}
	if utf8.Valid(b) {
		s := string(b)
		return &sdkBytes{Text: &s}
	}
	h := hex.EncodeToString(b)
	return &sdkBytes{Hex: &h}
}

// The inputResponses values: every shape unmarshalInputResponse reads.
var sdkContents = []string{
	`{"type":"text","text":"hi"}`,
	`[{"type":"text","text":"a"},{"type":"image","data":"aGk=","mimeType":"image/png"}]`,
	`[]`, `[null]`, `null`, `"x"`, `5`, `{}`, `[{}]`, `[5]`,
	`{"type":"image","data":"!!"}`,
	`{"type":"image","data":"aGk"}`,
	`{"type":"image","data":"aGk=\n"}`,
	`{"type":"image","data":"a\u0047k="}`,
	`{"type":"image","data":"aGl="}`,
	`{"type":"image","data":[104,105]}`,
	`{"type":"image","data":[]}`,
	`{"type":"image","data":[256]}`,
	`{"type":"image","data":[-1]}`,
	`{"type":"image","data":[-0]}`,
	`{"type":"image","data":[1.5]}`,
	`{"type":"image","data":[1e2]}`,
	`{"type":"image","data":[null]}`,
	`{"type":"image","data":["a"]}`,
	`{"type":"image","data":5}`,
	`{"type":"image","data":null}`,
	`{"type":"image","data":{}}`,
	`{"type":"audio","data":"aGk=","mimeType":"audio/wav"}`,
	`{"type":"tool_use","id":"1","name":"t","input":{"a":1}}`,
	`{"type":"tool_use","input":[]}`,
	`{"type":"tool_use","input":{"a":1e400}}`,
	`{"type":"tool_use","input":null}`,
	`{"type":"tool_result","toolUseId":"1","content":[{"type":"text","text":"x"}]}`,
	`{"type":"resource_link","uri":"u"}`,
	`{"type":"resource","resource":{"uri":"u","text":"t"}}`,
	`{"type":"unknown"}`,
	`{"type":5}`,
	`{"text":"no type"}`,
	`{"type":"text","annotations":{"priority":1e400}}`,
	`{"type":"text","annotations":{"priority":0.5,"audience":["user"],"lastModified":"x"}}`,
	`{"type":"text","annotations":{"priority":"x"}}`,
	`{"type":"text","annotations":{"priority":null}}`,
	`{"type":"text","annotations":{"audience":"user"}}`,
	`{"type":"text","annotations":{"audience":[5]}}`,
	`{"type":"text","annotations":5}`,
	`{"type":"text","annotations":null}`,
	`{"type":"text","annotations":[]}`,
	`{"type":"text","size":"x"}`,
	`{"type":"text","size":1.5}`,
	`{"type":"text","size":9223372036854775808}`,
	`{"type":"text","size":-9223372036854775808}`,
	`{"type":"text","size":null}`,
	`{"type":"text","icons":[{"src":"a","sizes":["1"],"theme":"dark"}]}`,
	`{"type":"text","icons":[{"src":5}]}`,
	`{"type":"text","icons":[5]}`,
	`{"type":"text","icons":{}}`,
	`{"type":"text","icons":[{"sizes":"a"}]}`,
	`{"type":"text","resource":{"uri":"u","blob":"!!"}}`,
	`{"type":"text","resource":{"uri":"u","blob":"aGk="}}`,
	`{"type":"text","resource":{"uri":5}}`,
	`{"type":"text","resource":5}`,
	`{"type":"text","resource":{"_meta":[]}}`,
	`{"type":"text","text":5}`,
	`{"type":"text","_meta":[]}`,
	`{"type":"text","_meta":{"a":1e400}}`,
	`{"type":"text","isError":"x"}`,
	`{"type":"text","structuredContent":{"a":[1e400]}}`,
	`{"type":"text","content":[5]}`,
	`{"type":"text","content":[{"type":"text","text":5}]}`,
	`{"type":"text","content":[null]}`,
	`{"type":"text","content":{}}`,
	`{"type":"text","Type":"image"}`,
	`{"TYPE":"text"}`,
	`{"type":"text","type":"image","data":"aGk="}`,
	`{"type":"text","text":"a","text":5}`,
	`{"type":"text","id":5}`,
	`{"type":"text","toolUseId":[]}`,
	`{"type":"text","input":"x"}`,
	`{"type":"text","name":{}}`,
	`{"type":"text","title":1}`,
	`{"type":"text","description":true}`,
	`{"type":"text","uri":[]}`,
	`{"type":"text","mimeType":2}`,
}

func sdkInputResponses() []string {
	ir := []string{
		`{}`, `null`, `[]`, `"x"`, `5`, `true`,
		`{"k":null}`, `{"k":5}`, `{"k":"x"}`, `{"k":{}}`, `{"k":[]}`,
		`{"k":{"action":"accept"}}`,
		`{"k":{"action":"accept","content":{"a":1,"b":[true,null,"x"]}}}`,
		`{"k":{"action":5}}`,
		`{"k":{"action":null}}`,
		`{"k":{"action":"accept","content":{"a":1e400}}}`,
		`{"k":{"action":"accept","content":[]}}`,
		`{"k":{"action":"accept","content":null}}`,
		`{"k":{"action":"decline","_meta":{"x":1}}}`,
		`{"k":{"action":"decline","_meta":5}}`,
		`{"k":{"Action":"accept"}}`,
		`{"k":{"ACTION":"accept","action":"accept"}}`,
		`{"k":{"roots":[]}}`,
		`{"k":{"roots":null}}`,
		`{"k":{"roots":[null]}}`,
		`{"k":{"roots":[{"uri":"file:///a","name":"n"}]}}`,
		`{"k":{"roots":[{"uri":5}]}}`,
		`{"k":{"roots":[{"name":[]}]}}`,
		`{"k":{"roots":[{"_meta":"x"}]}}`,
		`{"k":{"roots":{}}}`,
		`{"k":{"roots":[],"_meta":5}}`,
		`{"k":{"Roots":[]}}`,
		`{"k":{"roots":[],"action":5}}`,
		`{"k":{"action":"accept","role":5}}`,
		`{"k":{"role":"assistant","model":"m"}}`,
		`{"k":{"role":"assistant","model":"m","content":null}}`,
		`{"k":{"role":"assistant","model":5,"content":{"type":"text","text":"x"}}}`,
		`{"k":{"role":5,"model":"m","content":{"type":"text","text":"x"}}}`,
		`{"k":{"role":"assistant","model":"m","stopReason":5,"content":{"type":"text","text":"x"}}}`,
		`{"k":{"role":"assistant","model":"m","_meta":5,"content":{"type":"text","text":"x"}}}`,
		`{"k":{"role":null,"content":{"type":"text"}}}`,
		`{"a":{"action":"accept"},"b":{"roots":[{"uri":5}]}}`,
		`{"a":{"action":"accept"},"b":{"roots":[]}}`,
		`{"k":{"action":"accept"},"k":5}`,
		`{"k":{"action":"accept","content":` + strings.Repeat("[", 997) + strings.Repeat("]", 997) + `}}`,
		`{"k":{"action":"accept","content":{"a":` + strings.Repeat("[", 997) + strings.Repeat("]", 997) + `}}}`,
		`{"k":{"action":"accept","content":{"a":` + strings.Repeat("[", 998) + strings.Repeat("]", 998) + `}}}`,
	}
	for _, c := range sdkContents {
		ir = append(ir, `{"k":{"role":"assistant","model":"m","content":`+c+`}}`)
	}
	return ir
}

// The param objects the gate reads: tools/call, prompts/get,
// resources/read and initialize, then their mutations.
func sdkBaseParams() []string {
	base := []string{
		`{"name":"get_issue","arguments":{"owner":"o","n":1}}`,
		`{"_meta":{"progressToken":1},"name":"x","arguments":{"a":[1,2,{"b":null}]},"requestState":"s"}`,
		`{"name":"x"}`, `{"arguments":{}}`, `{}`,
		`{"name":"p","arguments":{"a":"b"}}`,
		`{"uri":"file:///x"}`,
		`{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"c","version":"1"}}`,
		`{"protocolVersion":"2026-07-28","capabilities":{"roots":{"listChanged":true},"sampling":{"tools":{},"context":{}},"elicitation":{"form":{},"url":{}},"experimental":{"a":{}},"extensions":{"x/y":{}}},"clientInfo":{"name":"c","title":"t","description":"d","version":"1","websiteUrl":"u","icons":[{"src":"s","mimeType":"m","sizes":["1x1"],"theme":"light"}]},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}`,
	}
	for _, ir := range sdkInputResponses() {
		base = append(base, `{"name":"x","arguments":{},"inputResponses":`+ir+`}`)
	}
	for _, c := range []string{`null`, `{}`, `5`, `[]`, `{"roots":{"listChanged":true}}`, `{"roots":{"listChanged":"x"}}`,
		`{"roots":null}`, `{"roots":5}`, `{"sampling":{}}`, `{"sampling":{"tools":{}}}`, `{"sampling":{"tools":5}}`,
		`{"sampling":{"context":[]}}`, `{"sampling":5}`, `{"elicitation":{"form":{},"url":{}}}`, `{"elicitation":{"url":5}}`,
		`{"elicitation":[]}`, `{"experimental":{"a":1e400}}`, `{"experimental":5}`, `{"extensions":[]}`, `{"Roots":{"listChanged":1}}`,
		`{"rootsV2":5}`, `{"RootsV2":{"listChanged":"x"}}`, `{"x":5}`} {
		base = append(base, `{"protocolVersion":"2025-11-25","capabilities":`+c+`,"clientInfo":{"name":"c","version":"1"}}`)
	}
	for _, c := range []string{`null`, `{}`, `5`, `{"name":5}`, `{"name":"c","version":1}`, `{"icons":[{"src":"x","sizes":"a"}]}`,
		`{"icons":[5]}`, `{"icons":{}}`, `{"title":null}`, `{"websiteUrl":1}`, `{"description":[]}`, `{"icons":[{"theme":5}]}`} {
		base = append(base, `{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":`+c+`}`)
	}
	return base
}

var sdkValues = []string{`null`, `true`, `1`, `1.5`, `1e400`, `-0`, `"s"`, `""`, `[]`, `{}`, `[1]`, `{"a":1}`, `"2025-06-18"`, `"get_issue"`}

// sdkKeyVariants: spellings of a key that encoding/json matches
// case-insensitively (or not), as the gate's checks meet them.
func sdkKeyVariants(k string) []string {
	out := []string{strings.ToUpper(k), strings.ToLower(k)}
	if k != "" {
		out = append(out, strings.ToUpper(k[:1])+k[1:])
	}
	out = append(out, strings.ReplaceAll(k, "s", "ſ"), strings.ReplaceAll(k, "k", "\u212a"), strings.ReplaceAll(k, "S", "ſ"))
	if k != "" {
		out = append(out, `\u00`+hex.EncodeToString([]byte(k[:1]))+k[1:])
	}
	return out
}

// sdkTopKeys: the members of a JSON object, in order (raw key text and
// raw value), or nil when it isn't one.
func sdkTopKeys(s string) [][2]string {
	dec := json.NewDecoder(strings.NewReader(s))
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		return nil
	}
	var out [][2]string
	for dec.More() {
		k, err := dec.Token()
		if err != nil {
			return nil
		}
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return nil
		}
		ks, _ := k.(string)
		out = append(out, [2]string{ks, string(v)})
	}
	return out
}

func sdkObject(members [][2]string) string {
	var b strings.Builder
	b.WriteByte('{')
	for i, m := range members {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`"` + m[0] + `":` + m[1])
	}
	b.WriteByte('}')
	return b.String()
}

func sdkParamsCorpus(rng *rand.Rand) []string {
	seen := map[string]bool{}
	var out []string
	add := func(s string) {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	for _, s := range []string{`null`, `[]`, `"x"`, `5`, `true`, `[{"name":"x"}]`, `{"a":1}`, ` {"name" : "x" } `,
		`{"name":"x","NAME":"y"}`, `{"NAME":"y","name":"x"}`, `{"Name":"y"}`, `{"name":"x","name":"y"}`,
		`{"name":"x","arguments":{"a":1},"Arguments":{"a":2}}`, `{"name":"x","ARGUMENTS":{"a":2}}`,
		`{"name":"x","argumentſ":{"a":2}}`, `{"name":"x","arguments":{"a":1},"argumentſ":{"a":2}}`,
		`{"name":"x","AΣ":1,"aσ":2}`, `{"name":"x","aσ":1,"AΣ":2}`, `{"name":"x","aς":1,"AΣ":2}`, `{"name":"x","ǅ":1,"ǆ":2}`,
		`{"name":"x","n\u0061me":"y"}`, `{"n\u0061me":"y"}`, `{"name":"x","\u004eAME":"y"}`,
		`{"name":"x","_META":{}}`, `{"name":"x","_meta":{},"_Meta":{}}`, `{"name":"x","requestſtate":"s"}`,
		`{"name":"x","inputresponses":{}}`, `{"name":"x","INPUTRESPONSES":5}`, `{"name":"x","requeststate":5}`,
		`{"name":"x","arguments":{"a":1}} `, `{"name":"\ud800"}`, `{"name":"a\u0000b"}`, `{"name":"é"}`, "{\"name\":\"\xff\"}",
		`{"uri":"u","URI":"v"}`, `{"URI":"v"}`, `{"uri":"u","uri":"v"}`,
		`{"protocolVersion":"2025-06-18","PROTOCOLVERSION":"2024-11-05"}`, `{"PROTOCOLVERSION":"2025-06-18"}`,
		`{"protocolVersion":"bogus","protocolversion":"2025-06-18"}`, `{"protocolVerſion":"2025-06-18"}`,
		`{"name":"x","arguments":` + strings.Repeat("[", 990) + strings.Repeat("]", 990) + `}`,
	} {
		add(s)
	}
	for _, b := range sdkBaseParams() {
		add(b)
		members := sdkTopKeys(b)
		for i, m := range members {
			for _, v := range sdkValues {
				c := append([][2]string{}, members...)
				c[i] = [2]string{m[0], v}
				add(sdkObject(c))
			}
			for _, kv := range sdkKeyVariants(m[0]) {
				c := append([][2]string{}, members...)
				c[i] = [2]string{kv, m[1]}
				add(sdkObject(c))
				// The variant beside the original, before and after it.
				after := append(append([][2]string{}, members...), [2]string{kv, `"decoy"`})
				add(sdkObject(after))
				before := append([][2]string{{kv, `"decoy"`}}, members...)
				add(sdkObject(before))
			}
			dup := append(append([][2]string{}, members...), [2]string{m[0], m[1]})
			add(sdkObject(dup))
		}
	}
	// Seeded mutations: case flips and swaps across the corpus so far.
	n := len(out)
	for range 1500 {
		b := out[rng.IntN(n)]
		members := sdkTopKeys(b)
		if len(members) == 0 {
			continue
		}
		c := append([][2]string{}, members...)
		i := rng.IntN(len(c))
		switch rng.IntN(4) {
		case 0:
			k := []rune(c[i][0])
			j := rng.IntN(len(k))
			if s := strings.ToUpper(string(k[j])); s != string(k[j]) {
				k[j] = []rune(s)[0]
			} else {
				k[j] = []rune(strings.ToLower(string(k[j])))[0]
			}
			c[i][0] = string(k)
		case 1:
			c[i][1] = sdkValues[rng.IntN(len(sdkValues))]
		case 2:
			c = append(c, c[i])
		case 3:
			j := rng.IntN(len(c))
			c[i], c[j] = c[j], c[i]
		}
		add(sdkObject(c))
	}
	return out
}

func sdkBodies(params []string, rng *rand.Rand) []string {
	var out []string
	seen := map[string]bool{}
	add := func(s string) {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	for _, s := range []string{``, ` `, `{`, `}`, `[]`, `[{"jsonrpc":"2.0","id":1,"method":"tools/list"}]`, `null`, `5`, `"x"`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, `{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"1.0","id":1,"method":"x"}`, `{"id":1,"method":"x"}`, `{"jsonrpc":2,"id":1,"method":"x"}`,
		`{"jsonrpc":null,"id":1,"method":"x"}`, `{"JSONRPC":"2.0","id":1,"method":"x"}`, `{"jsonrpc":"2.0","jsonrpc":"1.0","id":1,"method":"x"}`,
		`{"jsonrpc":"2.0","id":1,"method":null}`, `{"jsonrpc":"2.0","id":1,"method":""}`, `{"jsonrpc":"2.0","id":1,"method":5}`,
		`{"jsonrpc":"2.0","id":1,"method":{}}`, `{"jsonrpc":"2.0","id":1,"METHOD":"x"}`, `{"jsonrpc":"2.0","id":1,"Method":"x","method":"y"}`,
		`{"jsonrpc":"2.0","id":"a","method":"x"}`, `{"jsonrpc":"2.0","id":null,"method":"x"}`, `{"jsonrpc":"2.0","id":1.5,"method":"x"}`,
		`{"jsonrpc":"2.0","id":1e400,"method":"x"}`, `{"jsonrpc":"2.0","id":-1e400,"method":"x"}`, `{"jsonrpc":"2.0","id":1e30,"method":"x"}`,
		`{"jsonrpc":"2.0","id":9223372036854775808,"method":"x"}`, `{"jsonrpc":"2.0","id":-0,"method":"x"}`, `{"jsonrpc":"2.0","id":true,"method":"x"}`,
		`{"jsonrpc":"2.0","id":{},"method":"x"}`, `{"jsonrpc":"2.0","id":[],"method":"x"}`,
		`{"jsonrpc":"2.0","id":1,"result":{}}`, `{"jsonrpc":"2.0","id":1,"result":null}`, `{"jsonrpc":"2.0","result":{}}`,
		`{"jsonrpc":"2.0","id":null,"result":{}}`, `{"jsonrpc":"2.0","id":1,"error":{"code":-1,"message":"m"}}`,
		`{"jsonrpc":"2.0","id":1,"error":{"code":"x"}}`, `{"jsonrpc":"2.0","id":1,"error":{"code":1.5}}`, `{"jsonrpc":"2.0","id":1,"error":5}`,
		`{"jsonrpc":"2.0","id":1,"error":null}`, `{"jsonrpc":"2.0","id":1,"error":{"message":5}}`, `{"jsonrpc":"2.0","id":1,"error":{"data":1}}`,
		`{"jsonrpc":"2.0","id":1}`, `{"jsonrpc":"2.0"}`, `{"jsonrpc":"2.0","id":1,"method":"x"} trailing`, `{"jsonrpc":"2.0","id":1,"method":"x"}{}`,
		` {"jsonrpc":"2.0","id":1,"method":"x"} `, "\xef\xbb\xbf{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"x\"}",
		`{"jsonrpc":"2.0","id":1,"method":"x","params":` + strings.Repeat("[", 998) + strings.Repeat("]", 998) + `}`,
		`{"jsonrpc":"2.0","id":1,"method":"x","params":` + strings.Repeat("[", 999) + strings.Repeat("]", 999) + `}`,
		`{"jsonrpc":"2.0","id":1,"method":"x"}` + strings.Repeat("[", 1001),
		`{"jsonrpc":"2.0","id":1,"method":"x","params":{"a":"\ud800"}}`, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"x\xff\"}",
		`{"jsonrpc":"2.0","id":1,"method":"x","params":{"a":1,}}`, `{"jsonrpc":"2.0","id":1,"method":"x","params":nul}`,
	} {
		add(s)
	}
	methods := []string{"tools/call", "prompts/get", "resources/read", "initialize", "tools/list"}
	for i, p := range params {
		if i%3 != 0 && rng.IntN(4) != 0 {
			continue
		}
		m := methods[rng.IntN(len(methods))]
		add(`{"jsonrpc":"2.0","id":1,"method":"` + m + `","params":` + p + `}`)
	}
	return out
}

type sdkDecodeOut struct {
	Body    *sdkBytes `json:"body"`
	Err     bool      `json:"err"`
	Request bool      `json:"request,omitempty"`
	Method  *sdkBytes `json:"method,omitempty"`
	Params  *sdkBytes `json:"params,omitempty"`
}

type sdkNameOut struct {
	Method string    `json:"method"`
	Params *sdkBytes `json:"params"`
	Name   *sdkBytes `json:"name"`
	OK     bool      `json:"ok"`
	Err    bool      `json:"err"`
}

type sdkInitOut struct {
	Params  *sdkBytes `json:"params"`
	Version *sdkBytes `json:"version"`
	Err     bool      `json:"err"`
}

type sdkCallOut struct {
	Params *sdkBytes `json:"params"`
	Name   *sdkBytes `json:"name,omitempty"`
	Args   *sdkBytes `json:"args,omitempty"`
	Err    bool      `json:"err"`
}

func TestOracleSDK(t *testing.T) {
	seed := oracleSeed(t)
	rng := rand.New(rand.NewPCG(seed, 0x73646b))
	params := sdkParamsCorpus(rng)
	all := append([][]byte{nil}, func() [][]byte {
		var b [][]byte
		for _, p := range params {
			b = append(b, []byte(p))
		}
		return b
	}()...)

	var dec []sdkDecodeOut
	for _, body := range sdkBodies(params, rng) {
		o := sdkDecodeOut{Body: sdkB([]byte(body))}
		msg, err := Decode([]byte(body))
		if err != nil {
			o.Err = true
		} else {
			o.Request = msg.IsRequest
			if msg.IsRequest {
				o.Method = sdkB([]byte(msg.Method))
				o.Params = sdkB(msg.Params)
			}
		}
		dec = append(dec, o)
	}

	var names []sdkNameOut
	var inits []sdkInitOut
	var calls []sdkCallOut
	for _, p := range all {
		for _, m := range []string{"tools/call", "prompts/get", "resources/read", "initialize"} {
			name, ok, err := Name(m, json.RawMessage(p))
			names = append(names, sdkNameOut{Method: m, Params: sdkB(p), Name: sdkB([]byte(name)), OK: ok, Err: err != nil})
		}
		v, err := InitializeVersion(json.RawMessage(p))
		inits = append(inits, sdkInitOut{Params: sdkB(p), Version: sdkB([]byte(v)), Err: err != nil})
		name, args, err := CallParams(json.RawMessage(p))
		o := sdkCallOut{Params: sdkB(p), Err: err != nil}
		if err == nil {
			o.Name = sdkB([]byte(name))
			o.Args = sdkB(args)
		}
		calls = append(calls, o)
	}
	writeVectors(t, "call_params.json.gz", map[string]any{
		"decode":             dec,
		"name":               names,
		"initialize_version": inits,
		"call_params":        calls,
	})
}
