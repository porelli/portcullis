package mcpsdk

// oracle_wire_test.go: mcp-gate's oracle for the go-sdk v1.9.1 wire layer
// the Rust mcpsdk ports in Task 13, through go-sdk's exported API only
// (its unexported framing is reached through its encoded output):
//
//   - jsonrpc_decode.json.gz: jsonrpc.DecodeMessage over a hostile corpus
//     (the error text, the message's parts) and jsonrpc.EncodeMessage of
//     each decoded message;
//   - protocol_encode.json.gz: the result types the gate passes through,
//     decoded as go-sdk's client does (conn.go:446: go-sdk's internal/json,
//     segmentio with exact keys and a depth limit of 1000, reached by
//     go:linkname as sdkJSONUnmarshal; it calls the types' own
//     UnmarshalJSON) and encoded as go-sdk's
//     server answers them: a real mcp.Server whose receiving middleware
//     returns the decoded value (the bridge's own mechanism), over a
//     capturing Connection, the answer through jsonrpc.EncodeMessage;
//   - sse_frames.json.gz: SSE scripts answered to a StreamableClientTransport
//     POST (scanEventsLimited + processStream: the messages delivered and
//     how the call ends), and the SSE bodies a stateless
//     StreamableHTTPHandler writes (writeEvent);
//   - cursor.json.gz: cursors sent to a real server's tools/list (page size
//     2 over t0..t9): the page, the next cursor or the refusal.
//
// Ruling MG2; replayed by mcp-gate/tests/mcpsdk_wire.rs.

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/gob"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	_ "unsafe" // go:linkname to go-sdk's internal/json.Unmarshal

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// sdkJSONUnmarshal is go-sdk's internal/json.Unmarshal, the decoder
// jsonrpc2's AsyncCall.Await uses on every result the client receives.
//
//go:linkname sdkJSONUnmarshal github.com/modelcontextprotocol/go-sdk/internal/json.Unmarshal
func sdkJSONUnmarshal(data []byte, v any) error

// ---------------------------------------------------------------- jsonrpc

type wireID struct {
	Kind  string `json:"kind"` // none, string, int64
	Value string `json:"value,omitempty"`
	// Arch: an id whose float64 lies outside int64 (int64(f) is
	// implementation-specific in Go: amd64 gives MinInt64, arm64
	// saturates); its value and the re-encoding aren't recorded.
	Arch bool `json:"arch,omitempty"`
}

type wireErrorOut struct {
	Code    int64     `json:"code"`
	Message *sdkBytes `json:"message"`
	Data    *sdkBytes `json:"data,omitempty"`
}

type wireDecodeOut struct {
	Body    *sdkBytes     `json:"body"`
	Err     *sdkBytes     `json:"err,omitempty"`
	Kind    string        `json:"kind,omitempty"` // request, response
	ID      *wireID       `json:"id,omitempty"`
	Method  *sdkBytes     `json:"method,omitempty"`
	Params  *sdkBytes     `json:"params,omitempty"`
	Result  *sdkBytes     `json:"result,omitempty"`
	Error   *wireErrorOut `json:"error,omitempty"`
	Encoded *sdkBytes     `json:"encoded,omitempty"`
}

func wireBodies(rng *rand.Rand) []string {
	var out []string
	seen := map[string]bool{}
	add := func(s string) {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	for _, s := range sdkBodies(sdkParamsCorpus(rng), rng) {
		add(s)
	}
	ids := []string{`1`, `0`, `-0`, `-1`, `1.5`, `-1.5`, `1e2`, `1E2`, `1e-2`, `0.0`, `2.9999999999999999`,
		`9223372036854775807`, `-9223372036854775808`, `9223372036854775808`, `-9223372036854775809`,
		`9.2e18`, `1e30`, `-1e30`, `1e308`, `1e309`, `"a"`, `""`, `"\u003c\u2028"`, `"<&>"`, `"\ud800"`,
		`"a\u0000b"`, "\"\xff\"", `null`, `true`, `false`, `[]`, `{}`, `[1]`, `{"a":1}`, `"1"`, ` 1 `}
	for _, id := range ids {
		add(`{"jsonrpc":"2.0","id":` + id + `,"method":"tools/list"}`)
		add(`{"jsonrpc":"2.0","id":` + id + `,"result":{}}`)
		add(`{"jsonrpc":"2.0","id":` + id + `,"error":{"code":-32602,"message":"invalid params"}}`)
	}
	for _, s := range []string{
		`{"jsonrpc":"2.0","id":1,"method":"a<b>&c\u2028","params":{"k":"<>&\u2028 é"}}`,
		"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"x\",\"params\":{\"k\":\"\xe2\x80\xa8\xe2\x80\xa9\"}}",
		`{"jsonrpc":"2.0","id":1,"method":"x","params":[ 1 , 2 , { "a" : "<" } ]}`,
		`{"jsonrpc":"2.0","id":1,"method":"x","params":null}`,
		`{"jsonrpc":"2.0","id":1,"method":"x","params":"s"}`,
		`{"jsonrpc":"2.0","id":1,"method":"x","params":5}`,
		`{"jsonrpc":"2.0","id":1,"method":"x","params":{}}`,
		`{"jsonrpc":"2.0","id":1,"method":"x","params":{"a":1e400}}`,
		`{"jsonrpc":"2.0","id":1,"method":"x","result":{"r":1}}`,
		`{"jsonrpc":"2.0","id":1,"method":"x","error":{"code":1,"message":"m"}}`,
		`{"jsonrpc":"2.0","id":1,"result":{"a":"<"},"error":{"code":1,"message":"m"}}`,
		`{"jsonrpc":"2.0","id":1,"result":{ "a" : [ 1 ] } }`,
		`{"jsonrpc":"2.0","id":1,"result":"<&>"}`,
		`{"jsonrpc":"2.0","id":1,"result":5}`,
		`{"jsonrpc":"2.0","id":1,"result":[]}`,
		`{"jsonrpc":"2.0","id":1,"error":{"code":-32603,"message":"<b>","data":{"x":"<"}}}`,
		`{"jsonrpc":"2.0","id":1,"error":{"code":-32603,"message":"m","data":null}}`,
		`{"jsonrpc":"2.0","id":1,"error":{"code":-32603,"message":"m","data":[1, 2]}}`,
		`{"jsonrpc":"2.0","id":1,"error":{"code":9223372036854775807,"message":"m"}}`,
		`{"jsonrpc":"2.0","id":1,"error":{"code":9223372036854775808,"message":"m"}}`,
		`{"jsonrpc":"2.0","id":1,"error":{"code":-1e2,"message":"m"}}`,
		`{"jsonrpc":"2.0","id":1,"error":{"code":null,"message":null}}`,
		`{"jsonrpc":"2.0","id":1,"error":{}}`,
		`{"jsonrpc":"2.0","id":1,"error":{"Code":5,"MESSAGE":"m"}}`,
		`{"jsonrpc":"2.0","id":1,"error":{"code":5,"code":6,"message":"a","message":"b"}}`,
		`{"jsonrpc":"2.0","id":1,"error":{"code":1,"message":"m","extra":true}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized","params":{"_meta":{}}}`,
		`{"jsonrpc":"2.0","id":null,"method":"x"}`,
		`{"jsonrpc":"2.0","id":"x","method":""}`,
		`{"jsonrpc":"2.0","id":"x","method":"\u0000"}`,
		`{"jsonrpc":"2.0","ID":1,"method":"x"}`,
		`{"jsonrpc":"2.0","id":1,"Result":{}}`,
		`{"jsonrpc":"2.0","id":1,"method":"x","Params":{}}`,
		`{"jsonrpc":"2.0","id":1,"id":"s","method":"x"}`,
		`{"jsonrpc":"2.0","id":1,"method":"x","method":"y"}`,
		`{"jsonrpc":"2.0","id":1,"method":"x","params":{"a":1},"params":{"b":2}}`,
		`{"jsonrpc":"2.0","id":1,"method":"x","extra":{"deep":[[[]]]}}`,
		`[]`, `[{}]`, `[1]`, `{"jsonrpc":"2.0","id":1,"method":"x"}]`, `{"jsonrpc":"2.0","id":1,"method":"x"` + "\x00",
		"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"x\"}\n\n", "\t{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"x\"}",
		`{"jsonrpc":"2.0","id":1,"method":"x","params":` + strings.Repeat(`{"a":`, 999) + `1` + strings.Repeat(`}`, 999) + `}`,
		`{"jsonrpc":"2.0","id":1,"method":"x","params":` + strings.Repeat(`{"a":`, 1000) + `1` + strings.Repeat(`}`, 1000) + `}`,
		`{"jsonrpc":"2.0","id":1,"method":"x","params":"` + strings.Repeat(`[`, 2000) + `"}`,
		`{"jsonrpc":"2.0","id":1,"method":"x","params":{"s":"\"[[["}}`,
	} {
		add(s)
	}
	return out
}

func wireIDOf(id jsonrpc.ID) *wireID {
	switch v := id.Raw().(type) {
	case nil:
		return &wireID{Kind: "none"}
	case string:
		return &wireID{Kind: "string", Value: v}
	case int64:
		return &wireID{Kind: "int64", Value: strconv.FormatInt(v, 10)}
	}
	return &wireID{Kind: fmt.Sprintf("%T", id.Raw())}
}

// archID reports whether body's id is a number Go converts with an
// implementation-specific int64(float64).
func archID(body string) bool {
	var probe struct {
		ID json.Number `json:"id"`
	}
	if json.Unmarshal([]byte(body), &probe) != nil || probe.ID == "" {
		return false
	}
	if _, err := probe.ID.Int64(); err == nil {
		return false
	}
	f, err := probe.ID.Float64()
	return err == nil && (f >= math.Exp2(63) || f < -math.Exp2(63))
}

// checkArchID asserts the id Go gave an arch-dependent float id, for the
// architecture the generator runs on (the Rust port follows its own build
// target the same way: jsonrpc.rs go_int64_of_f64): amd64's CVTTSD2SQ
// gives MinInt64 outside int64, arm64's FCVTZS saturates. Any other
// architecture is refused, so the oracle check proves one of the two.
func checkArchID(body string, msg jsonrpc.Message) {
	var probe struct {
		ID json.Number `json:"id"`
	}
	if err := json.Unmarshal([]byte(body), &probe); err != nil {
		panic(err)
	}
	f, err := probe.ID.Float64()
	if err != nil {
		panic(err)
	}
	var want int64
	switch {
	case f < 0:
		want = math.MinInt64
	case runtime.GOARCH == "amd64":
		want = math.MinInt64
	case runtime.GOARCH == "arm64":
		want = math.MaxInt64
	default:
		panic("arch-dependent ids: no expectation for GOARCH " + runtime.GOARCH)
	}
	var id jsonrpc.ID
	switch m := msg.(type) {
	case *jsonrpc.Request:
		id = m.ID
	case *jsonrpc.Response:
		id = m.ID
	}
	if got, ok := id.Raw().(int64); !ok || got != want {
		panic(fmt.Sprintf("%s: id %v on %s, want %d", body, id.Raw(), runtime.GOARCH, want))
	}
}

func wireDecodeVectors(rng *rand.Rand) []wireDecodeOut {
	var out []wireDecodeOut
	for _, body := range wireBodies(rng) {
		o := wireDecodeOut{Body: sdkB([]byte(body))}
		msg, err := jsonrpc.DecodeMessage([]byte(body))
		if err != nil {
			o.Err = sdkB([]byte(err.Error()))
			out = append(out, o)
			continue
		}
		arch := archID(body)
		switch m := msg.(type) {
		case *jsonrpc.Request:
			o.Kind = "request"
			o.ID = wireIDOf(m.ID)
			o.Method = sdkB([]byte(m.Method))
			o.Params = sdkB(m.Params)
		case *jsonrpc.Response:
			o.Kind = "response"
			o.ID = wireIDOf(m.ID)
			o.Result = sdkB(m.Result)
			if m.Error != nil {
				var we *jsonrpc.Error
				if !errors.As(m.Error, &we) {
					panic("response error is not a WireError")
				}
				o.Error = &wireErrorOut{Code: we.Code, Message: sdkB([]byte(we.Message)), Data: sdkB(we.Data)}
			}
		}
		if arch {
			checkArchID(body, msg)
			o.ID = &wireID{Kind: o.ID.Kind, Arch: true}
		} else {
			enc, err := jsonrpc.EncodeMessage(msg)
			if err != nil {
				o.Encoded = sdkB([]byte("ERROR: " + err.Error()))
			} else {
				o.Encoded = sdkB(enc)
			}
		}
		out = append(out, o)
	}
	return out
}

// ------------------------------------------------------- capturing session

// wireConn is an mcp.Connection the generator drives: what it reads is
// fed through in, what the SDK writes comes out of out.
type wireConn struct {
	in   chan jsonrpc.Message
	out  chan jsonrpc.Message
	done chan struct{}
	once sync.Once
}

func newWireConn() *wireConn {
	return &wireConn{in: make(chan jsonrpc.Message), out: make(chan jsonrpc.Message, 16), done: make(chan struct{})}
}

func (c *wireConn) Read(ctx context.Context) (jsonrpc.Message, error) {
	select {
	case m := <-c.in:
		return m, nil
	case <-c.done:
		return nil, io.EOF
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (c *wireConn) Write(ctx context.Context, m jsonrpc.Message) error {
	select {
	case c.out <- m:
		return nil
	case <-c.done:
		return io.EOF
	}
}

func (c *wireConn) Close() error    { c.once.Do(func() { close(c.done) }); return nil }
func (*wireConn) SessionID() string { return "" }

type wireTransport struct{ c *wireConn }

func (t wireTransport) Connect(context.Context) (mcp.Connection, error) { return t.c, nil }

// wireServer is a real mcp.Server on a capturing connection whose receiving
// middleware answers every method but initialize with `current`.
type wireServer struct {
	t       *testing.T
	c       *wireConn
	current mcp.Result
	next    int64
}

func newWireServer(t *testing.T) *wireServer {
	ws := &wireServer{t: t, c: newWireConn(), next: 100}
	srv := mcp.NewServer(&mcp.Implementation{Name: "oracle", Version: "1"}, nil)
	srv.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			if method == "initialize" || strings.HasPrefix(method, "notifications/") {
				return next(ctx, method, req)
			}
			return ws.current, nil
		}
	})
	if _, err := srv.Connect(context.Background(), wireTransport{ws.c}, nil); err != nil {
		t.Fatal(err)
	}
	ws.call(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"c","version":"1"}}}`, 1)
	ws.push(`{"jsonrpc":"2.0","method":"notifications/initialized","params":{}}`)
	return ws
}

func (ws *wireServer) push(body string) {
	msg, err := jsonrpc.DecodeMessage([]byte(body))
	if err != nil {
		ws.t.Fatal(err)
	}
	select {
	case ws.c.in <- msg:
	case <-time.After(5 * time.Second):
		ws.t.Fatal("server not reading")
	}
}

// call sends body and returns the encoded response with that id.
func (ws *wireServer) call(body string, id int64) []byte {
	ws.push(body)
	deadline := time.After(5 * time.Second)
	for {
		select {
		case m := <-ws.c.out:
			r, ok := m.(*jsonrpc.Response)
			if !ok || r.ID.Raw() != id {
				continue
			}
			b, err := jsonrpc.EncodeMessage(m)
			if err != nil {
				return []byte("ERROR: " + err.Error())
			}
			return b
		case <-deadline:
			ws.t.Fatalf("no answer to %s", body)
		}
	}
}

// answer returns the server's encoded answer when its middleware returns r.
func (ws *wireServer) answer(method, params string, r mcp.Result) []byte {
	ws.current = r
	ws.next++
	return ws.call(fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":%q,"params":%s}`, ws.next, method, params), ws.next)
}

// ----------------------------------------------------------- protocol encode

type protoCase struct {
	Type   string    `json:"type"`
	Input  *sdkBytes `json:"input"`
	Err    *sdkBytes `json:"err,omitempty"`
	ID     int64     `json:"id,omitempty"`
	Answer *sdkBytes `json:"answer,omitempty"`
}

type protoType struct {
	name, method, params string
	fresh                func() mcp.Result
	bases                []string
}

var protoContents = []string{
	`{"type":"text","text":"hi <b>&amp;"}`,
	`{"type":"text","text":""}`,
	`{"type":"text"}`,
	`{"type":"text","text":"x","_meta":{"n":1.0,"big":12345678901234567890,"e":1e2,"s":"<"},"annotations":{"audience":["user"],"priority":0}}`,
	`{"type":"text","text":"x","annotations":{"priority":0.25,"lastModified":"2026-01-01T00:00:00Z"}}`,
	`{"type":"text","text":"x","annotations":{}}`,
	`{"type":"text","text":"x","annotations":null}`,
	`{"type":"image","data":"aGk=","mimeType":"image/png"}`,
	`{"type":"image","data":"","mimeType":"image/png"}`,
	`{"type":"image"}`,
	`{"type":"image","data":[104,105]}`,
	`{"type":"audio","data":"aGk=","mimeType":"audio/wav","_meta":{"a":[1,"b",null,true,{}]}}`,
	`{"type":"resource_link","uri":"file:///x","name":"n","title":"t","description":"d","mimeType":"m","size":5,"icons":[{"src":"s","sizes":["1x1"],"theme":"dark"}]}`,
	`{"type":"resource_link","uri":"u","name":"n","size":0}`,
	`{"type":"resource_link","uri":"u"}`,
	`{"type":"resource","resource":{"uri":"u","text":"t","mimeType":"text/plain"}}`,
	`{"type":"resource","resource":{"uri":"u","blob":"aGk="}}`,
	`{"type":"resource","resource":{"uri":"u","blob":""}}`,
	`{"type":"resource","resource":{"uri":"u"}}`,
	`{"type":"resource"}`,
	`{"type":"tool_use","id":"1","name":"t","input":{"b":2,"a":1}}`,
	`{"type":"tool_use"}`,
	`{"type":"tool_result","toolUseId":"1","content":[{"type":"text","text":""}],"structuredContent":{"z":1,"a":[1.50]},"isError":true}`,
	`{"type":"tool_result","toolUseId":"1"}`,
	`{"type":"tool_result","content":[{"type":"tool_use"}]}`,
	`{"type":"unknown"}`,
	`{"text":"no type"}`,
	`null`,
	`5`,
}

func protoTypes() []protoType {
	tool := `{"name":"t","description":"d <&>","inputSchema":{"type":"object","properties":{"a":{"type":"number","default":1.0}}},"outputSchema":{"type":"object"},"title":"T","annotations":{"destructiveHint":false,"idempotentHint":true,"openWorldHint":true,"readOnlyHint":false,"title":"x"},"icons":[{"src":"s","mimeType":"image/png"}],"_meta":{"k":"v"}}`
	resource := `{"uri":"file:///a","name":"a","title":"A","description":"d","mimeType":"text/plain","size":12,"annotations":{"audience":["assistant"],"priority":1},"icons":[{"src":"s"}],"_meta":{"x":1}}`
	template := `{"uriTemplate":"file:///{x}","name":"a","title":"A","description":"d","mimeType":"text/plain","annotations":{"priority":0.5},"icons":[{"src":"s"}],"_meta":{"x":1}}`
	prompt := `{"name":"p","title":"P","description":"d","arguments":[{"name":"a","title":"A","description":"d","required":true},{"name":"b"}],"icons":[{"src":"s"}],"_meta":{"x":1}}`
	var callBases []string
	for _, c := range protoContents {
		callBases = append(callBases, `{"content":[`+c+`]}`, `{"content":`+c+`}`)
	}
	callBases = append(callBases,
		`{"content":[]}`, `{"content":null}`, `{}`, `{"isError":true,"content":[{"type":"text","text":"e"}]}`,
		`{"content":[],"structuredContent":{"b":1,"a":12345678901234567890,"c":1.0e2}}`,
		`{"content":[],"structuredContent":null}`, `{"content":[],"structuredContent":[1,2]}`, `{"content":[],"structuredContent":"s"}`,
		`{"content":[],"_meta":{"progressToken":1}}`,
		`{"resultType":"complete","content":[]}`, `{"resultType":"bogus","content":[]}`,
		`{"resultType":"input_required","inputRequests":{"e1":{"method":"elicitation/create","params":{"message":"m","requestedSchema":{"type":"object"}}}},"requestState":"st"}`,
		`{"resultType":"input_required","inputRequests":{"e1":{"method":"elicitation/create","params":{"mode":"url","message":"m","url":"https://x/<a>","elicitationId":"i"}}}}`,
		`{"resultType":"input_required","inputRequests":{"e1":{"method":"elicitation/create","params":{"message":"m","url":"https://x"}}}}`,
		`{"resultType":"input_required","inputRequests":{"r":{"method":"roots/list"}}}`,
		`{"resultType":"input_required","inputRequests":{"r":{"method":"roots/list","params":{"_meta":{"a":1}}}}}`,
		`{"resultType":"input_required","inputRequests":{"s":{"method":"sampling/createMessage","params":{"messages":[],"maxTokens":5}}}}`,
		`{"resultType":"input_required","inputRequests":{"x":{"method":"bogus"}}}`,
		`{"resultType":"input_required","inputRequests":{}}`,
		`{"resultType":"input_required","inputRequests":null}`,
		`{"content":[],"inputRequests":{"r":{"method":"roots/list"}},"requestState":"x"}`,
	)
	var promptMsgs []string
	for _, c := range protoContents {
		promptMsgs = append(promptMsgs, `{"messages":[{"role":"user","content":`+c+`}]}`)
	}
	promptMsgs = append(promptMsgs, `{"messages":[]}`, `{"messages":null}`, `{}`, `{"description":"d","messages":[{"role":"assistant","content":{"type":"text","text":"x"}}],"_meta":{"a":1}}`,
		`{"messages":[null]}`, `{"messages":[{"role":"user"}]}`, `{"messages":[{"content":{"type":"text","text":"x"}}]}`,
		`{"resultType":"input_required","inputRequests":{"r":{"method":"roots/list"}},"requestState":"s"}`)
	return []protoType{
		{"ListToolsResult", "tools/list", `{}`, func() mcp.Result { return new(mcp.ListToolsResult) }, []string{
			`{"tools":[` + tool + `]}`, `{"tools":[]}`, `{"tools":null}`, `{}`, `{"tools":[null]}`,
			`{"tools":[{"name":"a","inputSchema":{}}],"nextCursor":"c<>","_meta":{"a":[1.5,2]},"ttlMs":5,"cacheScope":"s"}`,
			`{"tools":[{"name":"a"}]}`, `{"tools":[{"name":"a","inputSchema":null,"outputSchema":null}]}`,
			`{"tools":[{"name":"a","inputSchema":{"z":1,"a":{"y":true,"b":null}},"annotations":{}}]}`,
			`{"tools":[{"name":"a","inputSchema":[1,"x"],"annotations":null,"icons":[]}]}`,
			`{"resultType":"complete","tools":[]}`,
		}},
		{"ListResourcesResult", "resources/list", `{}`, func() mcp.Result { return new(mcp.ListResourcesResult) }, []string{
			`{"resources":[` + resource + `]}`, `{"resources":[]}`, `{"resources":null}`, `{}`, `{"resources":[{"uri":"u","name":"n"}],"nextCursor":"n"}`,
			`{"resources":[{"uri":"u","name":"n","annotations":{"priority":null}}]}`, `{"resources":[{"uri":"u","name":"n","size":-1}]}`,
		}},
		{"ListResourceTemplatesResult", "resources/templates/list", `{}`, func() mcp.Result { return new(mcp.ListResourceTemplatesResult) }, []string{
			`{"resourceTemplates":[` + template + `]}`, `{"resourceTemplates":[]}`, `{}`, `{"resourceTemplates":[{"uriTemplate":"u","name":"n"}],"nextCursor":"n"}`,
		}},
		{"ListPromptsResult", "prompts/list", `{}`, func() mcp.Result { return new(mcp.ListPromptsResult) }, []string{
			`{"prompts":[` + prompt + `]}`, `{"prompts":[]}`, `{}`, `{"prompts":[{"name":"p","arguments":[]}],"nextCursor":"n"}`, `{"prompts":[{"name":"p","arguments":[null]}]}`,
		}},
		{"CallToolResult", "tools/call", `{"name":"x"}`, func() mcp.Result { return new(mcp.CallToolResult) }, callBases},
		{"GetPromptResult", "prompts/get", `{"name":"x"}`, func() mcp.Result { return new(mcp.GetPromptResult) }, promptMsgs},
		{"ReadResourceResult", "resources/read", `{"uri":"x"}`, func() mcp.Result { return new(mcp.ReadResourceResult) }, []string{
			`{"contents":[{"uri":"u","text":"t<"}]}`, `{"contents":[{"uri":"u","blob":"aGk=","mimeType":"m","_meta":{"a":1}}]}`,
			`{"contents":[{"uri":"u","blob":""}]}`, `{"contents":[{"uri":"u","blob":null}]}`, `{"contents":[{"uri":"u"}]}`, `{"contents":[]}`, `{"contents":null}`, `{}`,
			`{"contents":[null]}`, `{"contents":[{"uri":"u","text":"t"}],"ttlMs":1,"cacheScope":"x","_meta":{"m":true}}`,
			`{"resultType":"input_required","inputRequests":{"r":{"method":"roots/list"}},"requestState":"s"}`,
		}},
		{"InitializeResult", "ping", `{}`, func() mcp.Result { return new(mcp.InitializeResult) }, []string{
			`{"protocolVersion":"2025-11-25","capabilities":{"tools":{"listChanged":true},"prompts":{},"resources":{"subscribe":true,"listChanged":false},"logging":{},"completions":{},"experimental":{"x":{"y":1}},"extensions":{"e":{}}},"serverInfo":{"name":"s","title":"S","version":"1","websiteUrl":"https://x","icons":[{"src":"i"}],"description":"d"},"instructions":"be <nice>","_meta":{"a":1}}`,
			`{"protocolVersion":"2025-06-18","capabilities":{},"serverInfo":{"name":"s","version":"1"}}`,
			`{}`, `{"capabilities":null,"serverInfo":null}`,
		}},
		{"ElicitResult", "ping", `{}`, func() mcp.Result { return new(mcp.ElicitResult) }, []string{
			`{"action":"accept","content":{"b":"x","a":1.0,"c":[true]}}`, `{"action":"decline"}`, `{"action":"cancel","content":{}}`, `{}`, `{"action":"accept","content":null,"_meta":{"m":1}}`,
		}},
	}
}

// samplingParams: CreateMessageWithToolsParams bodies for a sampling
// input request (Task 13 fix round 1: the type and its content tree are
// ported, so each must decode and re-encode as Go does).
func samplingParams() []string {
	tool := `{"name":"t","description":"d <&>","inputSchema":{"type":"object","properties":{"a":{"default":1.0}}},"annotations":{"readOnlyHint":true},"_meta":{"k":"v"}}`
	out := []string{
		`{"messages":[],"maxTokens":5}`,
		`{"_meta":{"m":1.0,"big":12345678901234567890},"includeContext":"thisServer","maxTokens":100,` +
			`"messages":[{"role":"user","content":{"type":"text","text":"hi <&>"}},` +
			`{"role":"assistant","content":[{"type":"tool_use","id":"1","name":"t","input":{"b":2,"a":1.0}}]},` +
			`{"role":"user","content":[{"type":"tool_result","toolUseId":"1","content":[{"type":"text","text":"r"}],"structuredContent":{"z":[1.50]}},{"type":"image","data":"aGk=","mimeType":"image/png"}]}],` +
			`"metadata":{"n":1.0,"x":[1e2,"<"]},"modelPreferences":{"costPriority":0.5,"hints":[{"name":"claude"},null,{}],"intelligencePriority":1,"speedPriority":0},` +
			`"stopSequences":["\n","</s>"],"systemPrompt":"be <nice>","temperature":0.7,"tools":[` + tool + `,null],"toolChoice":{"mode":"auto"}}`,
		`{"maxTokens":1,"messages":[null]}`,
		`{"maxTokens":1,"messages":[{"role":"user"}]}`,
		`{"maxTokens":1,"messages":[{"role":"user","content":null}]}`,
		`{"maxTokens":1,"messages":[{"role":"user","content":[]}]}`,
		`{"maxTokens":1,"messages":[{"role":"user","content":[{"type":"text","text":"a"},{"type":"text","text":"b"}]}]}`,
		`{"maxTokens":1,"messages":[{"role":"user","content":[null]}]}`,
		`{"maxTokens":1,"messages":[{"role":"user","content":"x"}]}`,
		`{"maxTokens":1,"messages":[{"role":5,"content":{"type":"text","text":"x"}}]}`,
		`{"maxTokens":1,"messages":[{"ROLE":"user","CONTENT":{"type":"text","text":"x"}}]}`,
		`{"maxTokens":1,"messages":[{"role":"user","content":{"type":"text","text":"x"},"role":"assistant"}]}`,
		`{"messages":null}`, `{}`, `null`,
		`{"MAXTOKENS":5,"Messages":[]}`,
		`{"maxTokens":"5"}`, `{"maxTokens":1.5}`, `{"maxTokens":9223372036854775808}`, `{"maxTokens":-1}`,
		`{"temperature":"x"}`, `{"temperature":1e400}`, `{"temperature":0}`, `{"temperature":-0.0}`,
		`{"toolChoice":null}`, `{"toolChoice":{}}`, `{"toolChoice":{"mode":5}}`,
		`{"modelPreferences":null}`, `{"modelPreferences":{}}`, `{"modelPreferences":{"hints":null}}`, `{"modelPreferences":{"hints":[]}}`, `{"modelPreferences":{"costPriority":"x"}}`,
		`{"tools":[]}`, `{"tools":[null]}`, `{"tools":5}`,
		`{"stopSequences":null}`, `{"stopSequences":[]}`, `{"stopSequences":[5]}`,
		`{"metadata":null}`, `{"metadata":{}}`, `{"metadata":"s"}`, `{"metadata":[1,2.5]}`,
		`{"includeContext":""}`, `{"systemPrompt":"\u2028<"}`,
		`{"zz":1,"maxTokens":2}`, `[]`, `5`, `"s"`,
	}
	for _, c := range protoContents {
		out = append(out, `{"maxTokens":1,"messages":[{"role":"user","content":`+c+`}]}`,
			`{"maxTokens":1,"messages":[{"role":"assistant","content":[`+c+`]}]}`)
	}
	return out
}

// samplingTypes: the three result types that carry inputRequests, each
// with a sampling entry: without a resultType (go-sdk's NeedsInput false:
// the bridge relays a tools/call result whole and rebuilds a prompt or a
// resource without it) and marked input_required, beside the other
// methods, with no params or null params.
func samplingTypes() []protoType {
	var call, prompt, read []string
	entry := func(p string) string {
		return `{"s":{"method":"sampling/createMessage","params":` + p + `}}`
	}
	for _, p := range samplingParams() {
		call = append(call, `{"inputRequests":`+entry(p)+`}`, `{"resultType":"input_required","inputRequests":`+entry(p)+`}`)
		prompt = append(prompt, `{"messages":[],"inputRequests":`+entry(p)+`}`)
		read = append(read, `{"contents":[],"inputRequests":`+entry(p)+`}`)
	}
	more := []string{
		`{"s":{"method":"sampling/createMessage"}}`,
		`{"s":{"method":"sampling/createMessage","params":null}}`,
		`{"s":{"method":"sampling/createMessage","params":{"messages":[],"maxTokens":1}},"e":{"method":"elicitation/create","params":{"message":"m","requestedSchema":{"type":"object"}}},"r":{"method":"roots/list"}}`,
		`{"s":{"method":"sampling/createMessage","params":{"messages":[],"maxTokens":1},"method":"roots/list"}}`,
		`{"s":{"METHOD":"sampling/createMessage","params":{"messages":[],"maxTokens":1}}}`,
	}
	for _, m := range more {
		call = append(call, `{"inputRequests":`+m+`}`, `{"content":[{"type":"text","text":"c"}],"inputRequests":`+m+`}`)
		prompt = append(prompt, `{"resultType":"input_required","inputRequests":`+m+`}`)
		read = append(read, `{"resultType":"input_required","inputRequests":`+m+`}`)
	}
	return []protoType{
		{"CallToolResult", "tools/call", `{"name":"x"}`, func() mcp.Result { return new(mcp.CallToolResult) }, call},
		{"GetPromptResult", "prompts/get", `{"name":"x"}`, func() mcp.Result { return new(mcp.GetPromptResult) }, prompt},
		{"ReadResourceResult", "resources/read", `{"uri":"x"}`, func() mcp.Result { return new(mcp.ReadResourceResult) }, read},
	}
}

// protoMutations: the base, its key case variants (encoding/json folds),
// nulls, wrong types and extra or repeated keys.
func protoMutations(base string, rng *rand.Rand) []string {
	out := []string{base}
	var top map[string]json.RawMessage
	if json.Unmarshal([]byte(base), &top) != nil {
		return out
	}
	keys := make([]string, 0, len(top))
	for k := range top {
		keys = append(keys, k)
	}
	// Sorted, so the generator is deterministic.
	for i := 0; i < len(keys); i++ {
		for j := i + 1; j < len(keys); j++ {
			if keys[j] < keys[i] {
				keys[i], keys[j] = keys[j], keys[i]
			}
		}
	}
	obj := func(skip string, extra string) string {
		var b strings.Builder
		b.WriteString("{")
		first := true
		for _, k := range keys {
			if k == skip {
				continue
			}
			if !first {
				b.WriteString(",")
			}
			first = false
			kb, _ := json.Marshal(k)
			b.Write(kb)
			b.WriteString(":")
			b.Write(top[k])
		}
		if extra != "" {
			if !first {
				b.WriteString(",")
			}
			b.WriteString(extra)
		}
		b.WriteString("}")
		return b.String()
	}
	for _, k := range keys {
		kb, _ := json.Marshal(strings.ToUpper(k))
		out = append(out, obj(k, string(kb)+":"+string(top[k])))
		kb, _ = json.Marshal(k)
		out = append(out, obj(k, string(kb)+":null"))
		if rng.IntN(2) == 0 {
			out = append(out, obj(k, string(kb)+":5"), obj(k, string(kb)+`:"s"`), obj(k, string(kb)+":[]"))
		}
		out = append(out, obj("", string(kb)+":"+string(top[k])))
		out = append(out, obj(k, ""))
	}
	out = append(out, obj("", `"zzExtra":{"<":"\u2028"}`))
	return out
}

func protoVectors(t *testing.T, rng, sampRng *rand.Rand) []protoCase {
	ws := newWireServer(t)
	defer ws.c.Close()
	var out []protoCase
	seen := map[string]bool{}
	type group struct {
		types []protoType
		rng   *rand.Rand
		null  bool
	}
	// The sampling cases come last, with their own random stream, so the
	// cases before them keep their ids and the later vectors their draws.
	for _, g := range []group{{protoTypes(), rng, true}, {samplingTypes(), sampRng, false}} {
		for _, pt := range g.types {
			bases := pt.bases
			if g.null {
				// A top-level null: encoding/json hands it to a type's own
				// UnmarshalJSON, and leaves a plain struct as it is.
				bases = append(bases, "null")
			}
			out = append(out, protoTypeCases(ws, pt, bases, g.rng, seen)...)
		}
	}
	return out
}

func protoTypeCases(ws *wireServer, pt protoType, bases []string, rng *rand.Rand, seen map[string]bool) []protoCase {
	var out []protoCase
	for _, base := range bases {
		for _, in := range protoMutations(base, rng) {
			if seen[pt.name+"\x00"+in] {
				continue
			}
			seen[pt.name+"\x00"+in] = true
			c := protoCase{Type: pt.name, Input: sdkB([]byte(in))}
			r := pt.fresh()
			if err := sdkJSONUnmarshal([]byte(in), r); err != nil {
				c.Err = sdkB([]byte(err.Error()))
			} else {
				c.Answer = sdkB(ws.answer(pt.method, pt.params, r))
				c.ID = ws.next
			}
			out = append(out, c)
		}
	}
	return out
}

// ------------------------------------------------------------- SSE frames

type sseParseCase struct {
	Script   *sdkBytes   `json:"script"`
	MaxEvent int         `json:"max_event"`
	Messages []*sdkBytes `json:"messages"`
	// End: "response" (the call's answer arrived), else the call's error
	// text (EndErr).
	End    string    `json:"end"`
	EndErr *sdkBytes `json:"end_err,omitempty"`
}

type sseWriteCase struct {
	Request *sdkBytes `json:"request"`
	Status  int       `json:"status"`
	Type    string    `json:"content_type"`
	Body    *sdkBytes `json:"body"`
}

const sseCall = `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}`

func sseScripts(rng *rand.Rand) []struct {
	script string
	max    int
} {
	resp := `{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}`
	note := `{"jsonrpc":"2.0","method":"notifications/message","params":{"level":"info","data":"x"}}`
	other := `{"jsonrpc":"2.0","id":2,"result":{}}`
	srvReq := `{"jsonrpc":"2.0","id":"s1","method":"ping"}`
	type sc = struct {
		script string
		max    int
	}
	var out []sc
	add := func(s string, max int) { out = append(out, sc{s, max}) }
	ev := func(data string) string { return "event: message\ndata: " + data + "\n\n" }
	for _, nl := range []string{"\n", "\r\n", "\r\r\n", "\n\r\n"} {
		add(strings.ReplaceAll(ev(resp), "\n", nl), 0)
		add(strings.ReplaceAll(ev(note)+ev(resp), "\n", nl), 0)
	}
	for _, s := range []string{
		"data: " + resp + "\n\n",
		"data:" + resp + "\n\n",
		"data:  " + resp + "\n\n",
		"data:\t" + resp + "\n\n",
		"event:message\ndata:" + resp + "\n\n",
		"event: other\ndata: " + note + "\n\n" + ev(resp),
		"event: Message\ndata: " + note + "\n\n" + ev(resp),
		"event:\ndata: " + resp + "\n\n",
		"event\ndata: " + resp + "\n\n",
		": comment\n" + ev(resp),
		":\n\n" + ev(resp),
		"foo: bar\nfoo\n" + ev(resp),
		"DATA: " + note + "\n\n" + ev(resp),
		"\xef\xbb\xbfdata: " + note + "\n\n" + ev(resp),
		"data\ndata: " + resp + "\n\n",
		"data: {\"jsonrpc\":\"2.0\",\ndata: \"id\":1,\ndata: \"result\":{}}\n\n",
		"data: {\"jsonrpc\":\"2.0\",\"id\":1,\ndata\ndata: \"result\":{}}\n\n",
		"id: 7\n" + ev(resp),
		"id: 7\nretry: 100\n" + ev(note) + ev(resp),
		"retry: x\n" + ev(resp),
		"id: a_1\nevent: message\ndata\n\n" + ev(resp),
		"\n\n\n" + ev(resp) + "\n\n",
		ev(other) + ev(srvReq) + ev(resp),
		ev(resp) + ev(note),
		ev(resp) + "data: not json\n\n",
		"data: " + resp,
		"data: " + resp + "\n",
		"event: message\ndata: " + resp + "\r",
		"data: not json\n\n",
		"data: []\n\n",
		"data: {\"jsonrpc\":\"1.0\",\"id\":1,\"result\":{}}\n\n",
		"data: " + resp + " trailing\n\n",
		"data: " + resp + "\ndata: " + resp + "\n\n",
		ev(note),
		ev(note) + "retry: 5\n\n",
		"",
		"\n",
		"data:\n\n",
		": only a comment\n\n",
		"data: {\"jsonrpc\":\"2.0\",\"id\":\"1\",\"result\":{}}\n\n" + ev(resp),
		"data: {\"jsonrpc\":\"2.0\",\"id\":1.0,\"result\":{}}\n\n",
		"data: {\"jsonrpc\":\"2.0\",\"id\":1,\"error\":{\"code\":-32602,\"message\":\"bad <\"}}\n\n",
	} {
		add(s, 0)
	}
	// The event size cap around exact boundaries: a one-event script's
	// bytes including its blank line, and two events.
	one := "event: message\ndata: " + resp + "\n\n"
	two := ev(note) + one
	for _, d := range []int{-2, -1, 0, 1} {
		add(one, len(one)+d)
		add(two, len(one)+d)
		add(two, len(ev(note))+d)
	}
	add("data: "+strings.Repeat("x", 70)+"\n", 64)
	add(": "+strings.Repeat("c", 100)+"\n"+one, len(one)+50)
	add(strings.Repeat("data: \n", 20)+"\n"+one, 120)
	// Random framings of a note then the response.
	for i := 0; i < 120; i++ {
		var b strings.Builder
		for _, data := range []string{note, srvReq, resp} {
			nl := []string{"\n", "\r\n"}[rng.IntN(2)]
			if rng.IntN(3) == 0 {
				b.WriteString(": c" + nl)
			}
			if rng.IntN(2) == 0 {
				b.WriteString("event: message" + nl)
			}
			if rng.IntN(4) == 0 {
				b.WriteString("x-unknown: 1" + nl)
			}
			// Split the data over 1..3 lines after random commas (the
			// joining newline is JSON whitespace there); one framing in
			// eight cuts anywhere (mostly a decode failure).
			parts := 1 + rng.IntN(3)
			anywhere := rng.IntN(8) == 0
			rest := data
			for p := 0; p < parts; p++ {
				cut := len(rest)
				if p < parts-1 && len(rest) > 2 {
					cut = 1 + rng.IntN(len(rest)-1)
					if !anywhere {
						if i := strings.IndexByte(rest[cut-1:], ','); i >= 0 {
							cut += i
						} else {
							cut = len(rest)
						}
					}
				}
				sep := []string{"data: ", "data:"}[rng.IntN(2)]
				b.WriteString(sep + rest[:cut] + nl)
				rest = rest[cut:]
				if rest == "" {
					break
				}
			}
			if rest != "" {
				b.WriteString("data: " + rest + nl)
			}
			b.WriteString(nl)
		}
		max := 0
		if rng.IntN(4) == 0 {
			max = 40 + rng.IntN(200)
		}
		add(b.String(), max)
	}
	return out
}

func sseParseVectors(t *testing.T, rng *rand.Rand) []sseParseCase {
	var (
		mu     sync.Mutex
		script string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "no", http.StatusMethodNotAllowed)
			return
		}
		io.Copy(io.Discard, r.Body)
		mu.Lock()
		s := script
		mu.Unlock()
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		io.WriteString(w, s)
	}))
	defer srv.Close()
	call, err := jsonrpc.DecodeMessage([]byte(sseCall))
	if err != nil {
		t.Fatal(err)
	}
	var out []sseParseCase
	for _, sc := range sseScripts(rng) {
		mu.Lock()
		script = sc.script
		mu.Unlock()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		tr := &mcp.StreamableClientTransport{Endpoint: srv.URL, MaxEventSize: sc.max}
		if sc.max == 0 {
			tr.MaxEventSize = -1 // no cap (a non-positive cap disables it)
		}
		conn, err := tr.Connect(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err := conn.Write(ctx, call); err != nil {
			t.Fatal(err)
		}
		c := sseParseCase{Script: sdkB([]byte(sc.script)), MaxEvent: sc.max, Messages: []*sdkBytes{}}
		for {
			m, err := conn.Read(ctx)
			if err != nil {
				c.End = "read_error"
				c.EndErr = sdkB([]byte(err.Error()))
				break
			}
			if r, ok := m.(*jsonrpc.Response); ok && r.ID.Raw() == int64(1) {
				var we *jsonrpc.Error
				if r.Error != nil && !errors.As(r.Error, &we) {
					c.End = "call_error"
					c.EndErr = sdkB([]byte(r.Error.Error()))
					break
				}
				b, _ := jsonrpc.EncodeMessage(m)
				c.Messages = append(c.Messages, sdkB(b))
				c.End = "response"
				break
			}
			b, _ := jsonrpc.EncodeMessage(m)
			c.Messages = append(c.Messages, sdkB(b))
		}
		if ctx.Err() != nil {
			t.Fatalf("SSE script timed out: %q", sc.script)
		}
		conn.Close()
		cancel()
		out = append(out, c)
	}
	return out
}

func sseWriteVectors(t *testing.T) []sseWriteCase {
	server := mcp.NewServer(&mcp.Implementation{Name: "oracle", Version: "1"}, nil)
	server.AddTool(&mcp.Tool{Name: "echo", InputSchema: json.RawMessage(`{"type":"object"}`)}, func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "a <b>\n\u2028" + strings.Repeat("y", 5000)}}}, nil
	})
	h := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, &mcp.StreamableHTTPOptions{Stateless: true})
	var out []sseWriteCase
	for _, body := range []string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`,
		`{"jsonrpc":"2.0","id":"s","method":"ping","params":{}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"echo","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":3,"method":"nope","params":{}}`,
	} {
		req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set("Mcp-Protocol-Version", "2025-11-25")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		out = append(out, sseWriteCase{Request: sdkB([]byte(body)), Status: rec.Code, Type: rec.Header().Get("Content-Type"), Body: sdkB(rec.Body.Bytes())})
	}
	return out
}

// ----------------------------------------------------------------- cursors

type cursorCase struct {
	Cursor *sdkBytes `json:"cursor"`
	Code   int64     `json:"code,omitempty"` // the refusal's JSON-RPC code
	Names  []string  `json:"names,omitempty"`
	Next   string    `json:"next,omitempty"`
	// Recipe: how the case was made (for the reader).
	Recipe string `json:"recipe"`
}

type oraclePageToken struct{ LastUID string }

func gobOf(v any) []byte {
	var b bytes.Buffer
	if err := gob.NewEncoder(&b).Encode(v); err != nil {
		panic(err)
	}
	return b.Bytes()
}

// gobSafe: the local decode of c neither panics nor runs past a second
// (cursors that crash or hang Go are in gocompat's gob vectors, never sent
// to a live server here).
func gobSafe(c string) bool {
	raw, err := base64.URLEncoding.DecodeString(c)
	if err != nil {
		return true
	}
	done := make(chan bool, 1)
	go func() {
		defer func() {
			if recover() != nil {
				done <- false
			}
		}()
		var tok oraclePageToken
		_ = gob.NewDecoder(bytes.NewReader(raw)).Decode(&tok)
		done <- true
	}()
	select {
	case ok := <-done:
		return ok
	case <-time.After(time.Second):
		return false
	}
}

func cursorVectors(t *testing.T, rng *rand.Rand) []cursorCase {
	ctx := context.Background()
	server := mcp.NewServer(&mcp.Implementation{Name: "oracle", Version: "1"}, &mcp.ServerOptions{PageSize: 2})
	for i := 0; i < 10; i++ {
		server.AddTool(&mcp.Tool{Name: fmt.Sprintf("t%d", i), InputSchema: json.RawMessage(`{"type":"object"}`)}, func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return &mcp.CallToolResult{}, nil
		})
	}
	st, ct := mcp.NewInMemoryTransports()
	if _, err := server.Connect(ctx, st, nil); err != nil {
		t.Fatal(err)
	}
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "c", Version: "1"}, nil).Connect(ctx, ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cs.Close()

	type rc struct{ recipe, cursor string }
	var cases []rc
	seen := map[string]bool{}
	add := func(recipe, c string) {
		if !seen[c] {
			seen[c] = true
			cases = append(cases, rc{recipe, c})
		}
	}
	url := base64.URLEncoding.EncodeToString
	add("empty", "")
	// The server's own cursors, walking every page.
	var own []string
	for c := ""; ; {
		r, err := cs.ListTools(ctx, &mcp.ListToolsParams{Cursor: c})
		if err != nil {
			t.Fatal(err)
		}
		if r.NextCursor == "" {
			break
		}
		own = append(own, r.NextCursor)
		add("server", r.NextCursor)
		c = r.NextCursor
	}
	for _, uid := range []string{"", "t0", "t1", "t4", "t9", "t95", "a", "t", "u", "z", "\xff", "é", "t3\x00", strings.Repeat("t", 1000), "<&>"} {
		add("gob uid", url(gobOf(oraclePageToken{uid})))
	}
	add("gob other field", url(gobOf(struct{ Other string }{"t3"})))
	add("gob extra field", url(gobOf(struct {
		LastUID string
		N       int
	}{"t3", 5})))
	add("gob int", url(gobOf(struct{ LastUID int }{5})))
	add("gob bytes", url(gobOf(struct{ LastUID []byte }{[]byte("t3")})))
	add("gob string", url(gobOf("t3")))
	add("gob map", url(gobOf(map[string]string{"LastUID": "t3"})))
	two := append(gobOf(oraclePageToken{"t3"}), gobOf(oraclePageToken{"t7"})...)
	add("gob two values", url(two))
	for _, c := range own {
		raw, _ := base64.URLEncoding.DecodeString(c)
		add("unpadded", strings.TrimRight(c, "="))
		add("std alphabet", base64.StdEncoding.EncodeToString(raw))
		add("newlines", c[:4]+"\r\n"+c[4:]+"\n")
		add("space", c[:4]+" "+c[4:])
		add("extra pad", c+"=")
		add("trailing garbage", c+"AAAA")
		add("raw trailing byte", url(append(append([]byte{}, raw...), 0)))
		for n := 1; n < len(raw); n += 1 + n/4 {
			add("truncated", url(raw[:n]))
		}
		for i := 0; i < 40; i++ {
			m := append([]byte{}, raw...)
			j := rng.IntN(len(m))
			m[j] ^= byte(1 << rng.IntN(8))
			add("bit flip", url(m))
		}
		for i := 0; i < 10; i++ {
			m := append([]byte{}, raw...)
			j := rng.IntN(len(m))
			m[j] = byte(rng.IntN(256))
			add("byte set", url(m))
		}
	}
	for _, s := range []string{"=", "====", "A", "AA==", "!!!!", "AAAA", "_-_-", "\xff\xfe", strings.Repeat("A", 4096)} {
		add("junk", s)
	}

	var out []cursorCase
	for _, c := range cases {
		if !gobSafe(c.cursor) {
			continue
		}
		cc := cursorCase{Cursor: sdkB([]byte(c.cursor)), Recipe: c.recipe}
		r, err := cs.ListTools(ctx, &mcp.ListToolsParams{Cursor: c.cursor})
		if err != nil {
			var we *jsonrpc.Error
			if !errors.As(err, &we) {
				t.Fatalf("cursor %q: %v", c.cursor, err)
			}
			cc.Code = we.Code
		} else {
			cc.Names = []string{}
			for _, tl := range r.Tools {
				cc.Names = append(cc.Names, tl.Name)
			}
			cc.Next = r.NextCursor
		}
		out = append(out, cc)
	}
	return out
}

// ------------------------------------------------- relayed input requests

// relayCase: what a person's go-sdk client does when the gate's server
// relays an upstream's tools/call result whole (bridge.go callTool when
// NeedsInput is false: no resultType, or one other than input_required).
// The server is the bridge's shape: a receiving middleware added after
// NewServer (so outside go-sdk's own multi-round-trip middleware) answers
// tools/call with the decoded result and never calls next. The client is
// go-sdk's default (multi round trip on) with sampling, elicitation and
// roots handlers that count their calls.
type relayCase struct {
	Name     string `json:"name"`
	Protocol string `json:"protocol"`
	Result   string `json:"result"`
	// First: the first tools/call answer as the client read it (its
	// resultType says whether the 2026-07-28 annotation labelled it).
	First *sdkBytes `json:"first"`
	// Calls: how many tools/call requests the client sent (a retry per
	// round it fulfilled).
	Calls int `json:"calls"`
	// Handled: each client handler's count (sampling, elicitation,
	// roots), and the server-to-client requests the client read.
	Handled  map[string]int `json:"handled"`
	Incoming []string       `json:"incoming"`
	// Outcome: the CallTool error, or "result" and the result's own
	// resultType-free JSON.
	Err     string    `json:"err,omitempty"`
	Outcome *sdkBytes `json:"outcome,omitempty"`
}

// lockedBuf is LoggingTransport's writer (it writes from two goroutines).
type lockedBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuf) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func relayOne(t *testing.T, name, protocol, result string) relayCase {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	srv := mcp.NewServer(&mcp.Implementation{Name: "gate", Version: "1"}, nil)
	srv.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			if method != "tools/call" {
				return next(ctx, method, req)
			}
			r := new(mcp.CallToolResult)
			if err := json.Unmarshal([]byte(result), r); err != nil {
				return nil, err
			}
			return r, nil
		}
	})
	var mu sync.Mutex
	handled := map[string]int{"sampling": 0, "elicitation": 0, "roots": 0}
	count := func(k string) {
		mu.Lock()
		handled[k]++
		mu.Unlock()
	}
	cl := mcp.NewClient(&mcp.Implementation{Name: "person", Version: "1"}, &mcp.ClientOptions{
		CreateMessageWithToolsHandler: func(context.Context, *mcp.CreateMessageWithToolsRequest) (*mcp.CreateMessageWithToolsResult, error) {
			count("sampling")
			return &mcp.CreateMessageWithToolsResult{Model: "m", Role: "assistant", Content: []mcp.Content{&mcp.TextContent{Text: "sampled"}}}, nil
		},
		ElicitationHandler: func(context.Context, *mcp.ElicitRequest) (*mcp.ElicitResult, error) {
			count("elicitation")
			return &mcp.ElicitResult{Action: "decline"}, nil
		},
		Capabilities: &mcp.ClientCapabilities{RootsV2: &mcp.RootCapabilities{}},
	})
	cl.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			if method == "roots/list" {
				count("roots")
			}
			return next(ctx, method, req)
		}
	})
	st, ct := mcp.NewInMemoryTransports()
	ss, err := srv.Connect(ctx, st, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ss.Close()
	var log lockedBuf
	cs, err := cl.Connect(ctx, &mcp.LoggingTransport{Transport: ct, Writer: &log}, &mcp.ClientSessionOptions{ProtocolVersion: protocol})
	if err != nil {
		t.Fatalf("%s %s: connect: %v", name, protocol, err)
	}
	defer cs.Close()
	res, callErr := cs.CallTool(ctx, &mcp.CallToolParams{Name: "x"})
	c := relayCase{Name: name, Protocol: protocol, Result: result, Handled: handled}
	if callErr != nil {
		c.Err = callErr.Error()
	} else {
		b, err := json.Marshal(res)
		if err != nil {
			t.Fatal(err)
		}
		c.Outcome = sdkB(b)
	}
	mu.Lock()
	defer mu.Unlock()
	for _, line := range strings.Split(log.String(), "\n") {
		switch {
		case strings.HasPrefix(line, "write: ") && strings.Contains(line, `"method":"tools/call"`):
			c.Calls++
		case strings.HasPrefix(line, "read: "):
			msg, err := jsonrpc.DecodeMessage([]byte(strings.TrimPrefix(line, "read: ")))
			if err != nil {
				t.Fatal(err)
			}
			switch m := msg.(type) {
			case *jsonrpc.Request:
				if m.ID.IsValid() {
					c.Incoming = append(c.Incoming, m.Method)
				}
			case *jsonrpc.Response:
				if c.First == nil && bytes.Contains(m.Result, []byte(`"content"`)) && !bytes.Contains(m.Result, []byte(`"protocolVersion"`)) {
					c.First = sdkB(m.Result)
				}
			}
		}
	}
	sort.Strings(c.Incoming)
	return c
}

func relayVectors(t *testing.T) []relayCase {
	sampling := `{"s":{"method":"sampling/createMessage","params":{"messages":[{"role":"user","content":{"type":"text","text":"hi"}}],"maxTokens":5}}}`
	elicit := `{"e":{"method":"elicitation/create","params":{"message":"m","requestedSchema":{"type":"object"}}}}`
	roots := `{"r":{"method":"roots/list"}}`
	var nine []string
	for i := 0; i < 9; i++ {
		nine = append(nine, fmt.Sprintf(`"e%d":{"method":"elicitation/create","params":{"message":"m","requestedSchema":{"type":"object"}}}`, i))
	}
	results := []struct{ name, body string }{
		{"sampling_no_result_type", `{"content":[],"inputRequests":` + sampling + `}`},
		{"sampling_complete", `{"content":[],"resultType":"complete","inputRequests":` + sampling + `}`},
		{"sampling_with_content", `{"content":[{"type":"text","text":"c"}],"inputRequests":` + sampling + `}`},
		{"elicit_no_result_type", `{"content":[],"inputRequests":` + elicit + `}`},
		{"roots_no_result_type", `{"content":[],"inputRequests":` + roots + `}`},
		{"nine_elicits_no_result_type", `{"content":[],"inputRequests":{` + strings.Join(nine, ",") + `}}`},
		{"no_input_requests", `{"content":[{"type":"text","text":"c"}]}`},
		// R12 widened: what annotateResultType's asksForInput also labels.
		{"empty_input_requests", `{"content":[],"inputRequests":{}}`},
		{"request_state_only", `{"content":[],"requestState":"st"}`},
		{"null_input_requests", `{"content":[],"inputRequests":null}`},
		// Correctly labelled: Go's bridge screens it (not R12's refusal).
		{"elicit_input_required", `{"content":[],"resultType":"input_required","inputRequests":` + elicit + `}`},
	}
	var out []relayCase
	for _, r := range results {
		for _, p := range []string{"2025-11-25", "2026-07-28"} {
			out = append(out, relayOne(t, r.name, p, r.body))
		}
	}
	return out
}

func TestOracleWire(t *testing.T) {
	seed := oracleSeed(t)
	rng := rand.New(rand.NewPCG(seed, 0x77697265))
	sampRng := rand.New(rand.NewPCG(seed, 0x73616d70))
	writeVectors(t, "jsonrpc_decode.json.gz", map[string]any{"cases": wireDecodeVectors(rng)})
	writeVectors(t, "protocol_encode.json.gz", map[string]any{"cases": protoVectors(t, rng, sampRng)})
	writeVectors(t, "relay_input_requests.json.gz", map[string]any{"cases": relayVectors(t)})
	writeVectors(t, "sse_frames.json.gz", map[string]any{
		"parse": sseParseVectors(t, rng),
		"write": sseWriteVectors(t),
	})
	writeVectors(t, "cursor.json.gz", map[string]any{"cases": cursorVectors(t, rng)})
}
