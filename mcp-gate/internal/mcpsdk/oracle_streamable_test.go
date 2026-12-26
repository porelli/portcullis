package mcpsdk

// oracle_streamable_test.go: mcp-gate's oracle for the go-sdk v1.9.1
// server side the Rust mcpsdk ports in Task 14 (server.rs,
// streamable_server.rs, auth.rs): a real mcp.Server behind a real
// StreamableHTTPHandler with the gate's options (stateful with
// SessionTimeout 10 min and MaxRequestBodyBytes 8 MiB, or stateless;
// local-host protection off) behind auth.RequireBearerToken with a fixed
// verifier, driven by raw HTTP/1.1 scripts over TCP in each of the three
// protocol versions the gate speaks.
//
//   - streamable_server.json.gz: per script step the status, the header
//     (Date dropped, the session id masked as {sid}), the transfer
//     encoding and the body read (whole, or the first n SSE frames of a
//     stream left open).
//
// Every script runs several times; a step whose answer varies fails the
// generator (D3: no answer here depends on Go's map order).
//
// Ruling MG2; replayed by mcp-gate/tests/mcpsdk_server.rs.

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type ssStep struct {
	Op      string      `json:"op"`
	H       string      `json:"h,omitempty"`
	Method  string      `json:"method,omitempty"`
	Headers [][2]string `json:"headers,omitempty"`
	Body    string      `json:"body,omitempty"`
	Pad     int         `json:"pad,omitempty"`
	N       int         `json:"n,omitempty"`
	Tool    string      `json:"tool,omitempty"`

	Status int                 `json:"status,omitempty"`
	Header map[string][]string `json:"header,omitempty"`
	TE     []string            `json:"te,omitempty"`
	Close  bool                `json:"close,omitempty"` // resp.Close: the server ends the connection
	Data   string              `json:"data"`
}

// ssSlow is a run's slow tools (op addslow): slow waits 200 ms unless its
// context ends first; slowstate reports how many slow calls returned and
// how many saw their context cancelled; elicitschema asks with a real
// companion's schema (nextcloud-mcp-server's LoginConfirmation) and
// returns the answer.
type ssSlow struct {
	mu              sync.Mutex
	done, cancelled int
}

func (sl *ssSlow) add(s *mcp.Server) {
	// roots/list_changed holds the handler queue for 300 ms.
	s.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			if method == "notifications/roots/list_changed" {
				time.Sleep(300 * time.Millisecond)
			}
			return next(ctx, method, req)
		}
	})
	s.AddTool(&mcp.Tool{Name: "closeme", InputSchema: map[string]any{"type": "object"}}, func(_ context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		go func() {
			time.Sleep(50 * time.Millisecond)
			_ = req.Session.Close()
		}()
		return &mcp.CallToolResult{StructuredContent: map[string]any{"closing": true}}, nil
	})
	// closelater closes the session 150 ms after it answers.
	s.AddTool(&mcp.Tool{Name: "closelater", InputSchema: map[string]any{"type": "object"}}, func(_ context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		go func() {
			time.Sleep(150 * time.Millisecond)
			_ = req.Session.Close()
		}()
		return &mcp.CallToolResult{StructuredContent: map[string]any{"closing": true}}, nil
	})
	// hold (2 s) and mid (450 ms) are slow ones: counted with slow's.
	for name, d := range map[string]time.Duration{"hold": 2 * time.Second, "mid": 450 * time.Millisecond} {
		s.AddTool(&mcp.Tool{Name: name, InputSchema: map[string]any{"type": "object"}}, func(ctx context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			select {
			case <-time.After(d):
			case <-ctx.Done():
			}
			sl.mu.Lock()
			sl.done++
			if ctx.Err() != nil {
				sl.cancelled++
			}
			sl.mu.Unlock()
			return &mcp.CallToolResult{StructuredContent: map[string]any{"slow": true}}, nil
		})
	}
	s.AddTool(&mcp.Tool{Name: "slow", InputSchema: map[string]any{"type": "object"}}, func(ctx context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		select {
		case <-time.After(200 * time.Millisecond):
		case <-ctx.Done():
		}
		sl.mu.Lock()
		sl.done++
		if ctx.Err() != nil {
			sl.cancelled++
		}
		sl.mu.Unlock()
		return &mcp.CallToolResult{StructuredContent: map[string]any{"slow": true}}, nil
	})
	s.AddTool(&mcp.Tool{Name: "slowstate", InputSchema: map[string]any{"type": "object"}}, func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		sl.mu.Lock()
		defer sl.mu.Unlock()
		return &mcp.CallToolResult{StructuredContent: map[string]any{"done": sl.done, "cancelled": sl.cancelled}}, nil
	})
	s.AddTool(&mcp.Tool{Name: "elicitschema", InputSchema: map[string]any{"type": "object"}}, func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		var schema any
		_ = json.Unmarshal([]byte(`{"description":"Schema for login confirmation elicitation.","properties":{"acknowledged":{"default":false,"description":"Check this box after completing login at the provided URL","title":"Acknowledged","type":"boolean"}},"title":"LoginConfirmation","type":"object"}`), &schema)
		res, err := req.Session.Elicit(ctx, &mcp.ElicitParams{Message: "log in", RequestedSchema: schema})
		if err != nil {
			return nil, err
		}
		return &mcp.CallToolResult{StructuredContent: map[string]any{"action": res.Action, "content": res.Content}}, nil
	})
}

type ssCase struct {
	Name   string    `json:"name"`
	Server string    `json:"server"`
	Steps  []*ssStep `json:"steps"`
}

func ssVerifier(_ context.Context, token string, _ *http.Request) (*auth.TokenInfo, error) {
	now := time.Now()
	switch token {
	case "tok-alice":
		return &auth.TokenInfo{UserID: "alice", Expiration: now.Add(time.Hour)}, nil
	case "tok-bob":
		return &auth.TokenInfo{UserID: "bob", Expiration: now.Add(time.Hour)}, nil
	case "tok-expired":
		return &auth.TokenInfo{UserID: "alice", Expiration: now.Add(-time.Hour)}, nil
	case "tok-noexp":
		return &auth.TokenInfo{UserID: "alice"}, nil
	case "tok-invalid":
		return nil, fmt.Errorf("%w: bad signature", auth.ErrInvalidToken)
	case "tok-oauth":
		return nil, fmt.Errorf("%w: bad request", auth.ErrOAuth)
	case "tok-nil":
		return nil, nil
	}
	return nil, errors.New("no identity")
}

// ssServer is the aggregate's shape: list-changed capabilities, the
// three versions, page size 2, tools elicit, t0, t1, t2.
func ssServer() *mcp.Server {
	s := mcp.NewServer(&mcp.Implementation{Name: "portcullis-mcp-gate", Title: "All my apps on Portcullis", Version: "1"}, &mcp.ServerOptions{
		Capabilities: &mcp.ServerCapabilities{
			Tools:     &mcp.ToolCapabilities{ListChanged: true},
			Resources: &mcp.ResourceCapabilities{ListChanged: true},
			Prompts:   &mcp.PromptCapabilities{ListChanged: true},
		},
		SupportedProtocolVersions: []string{"2025-06-18", "2025-11-25", "2026-07-28"},
		PageSize:                  2,
	})
	for _, n := range []string{"t0", "t1", "t2"} {
		s.AddTool(&mcp.Tool{Name: n, Description: "tool " + n, InputSchema: map[string]any{"type": "object"}}, func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return &mcp.CallToolResult{StructuredContent: map[string]any{"tool": n}}, nil
		})
	}
	s.AddTool(&mcp.Tool{Name: "elicit", InputSchema: map[string]any{"type": "object"}}, func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		res, err := req.Session.Elicit(ctx, &mcp.ElicitParams{Message: "ok?"})
		if err != nil {
			return nil, err
		}
		return &mcp.CallToolResult{StructuredContent: map[string]any{"action": res.Action}}, nil
	})
	return s
}

func ssHandler(stateless bool) (http.Handler, *mcp.Server) {
	s := ssServer()
	opts := &mcp.StreamableHTTPOptions{DisableLocalhostProtection: true, MaxRequestBodyBytes: 8388608}
	if stateless {
		opts.Stateless = true
	} else {
		opts.SessionTimeout = 10 * time.Minute
	}
	h := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return s }, opts)
	return auth.RequireBearerToken(ssVerifier, nil)(h), s
}

// ---------------------------------------------------------------- scripts

const (
	ssInit2511 = `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{"elicitation":{}},"clientInfo":{"name":"c","version":"1"}}}`
	ssInited   = `{"jsonrpc":"2.0","method":"notifications/initialized"}`
	ssMeta26   = `"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}`
)

func ssPost(h, body, token, version string, extra ...[2]string) *ssStep {
	hs := [][2]string{{"Content-Type", "application/json"}, {"Accept", "application/json, text/event-stream"}}
	if token != "" {
		hs = append(hs, [2]string{"Authorization", "Bearer " + token})
	}
	if version != "" {
		hs = append(hs, [2]string{"Mcp-Protocol-Version", version})
	}
	hs = append(hs, extra...)
	op := "req"
	if h != "" {
		op = "open"
	}
	return &ssStep{Op: op, H: h, Method: "POST", Headers: hs, Body: body}
}

func sid() [2]string { return [2]string{"Mcp-Session-Id", "{sid}"} }

func call(id int, method, params string) string {
	if params == "" {
		return fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":%q}`, id, method)
	}
	return fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":%q,"params":%s}`, id, method, params)
}

func ssInitSteps(version, token string) []*ssStep {
	init := strings.Replace(ssInit2511, "2025-11-25", version, 1)
	return []*ssStep{
		ssPost("", init, token, ""),
		ssPost("", ssInited, token, version, sid()),
	}
}

func ssScripts() []*ssCase {
	var cases []*ssCase
	add := func(name, server string, steps ...*ssStep) {
		cases = append(cases, &ssCase{Name: name, Server: server, Steps: steps})
	}
	ping := call(2, "ping", "")

	// RequireBearerToken.
	for _, a := range []string{"", "Basic abc", "Bearer", "bearer tok-alice extra", "BEARER tok-alice"} {
		hs := [][2]string{{"Content-Type", "application/json"}, {"Accept", "application/json, text/event-stream"}}
		if a != "" {
			hs = append(hs, [2]string{"Authorization", a})
		}
		add("auth "+a, "stateless", &ssStep{Op: "req", Method: "POST", Headers: hs, Body: ping})
	}
	for _, t := range []string{"tok-expired", "tok-noexp", "tok-invalid", "tok-oauth", "tok-nil", "tok-unknown"} {
		add("auth "+t, "stateless", ssPost("", ping, t, "2025-11-25"))
	}

	// The full stateful exchange in each legacy version.
	for _, v := range []string{"2025-06-18", "2025-11-25"} {
		steps := ssInitSteps(v, "tok-alice")
		steps = append(steps,
			ssPost("", call(2, "ping", ""), "tok-alice", v, sid()),
			ssPost("", call(3, "tools/list", "{}"), "tok-alice", v, sid()),
			ssPost("", call(4, "tools/list", `{"cursor":"In8DAQEJcGFnZVRva2VuAf-AAAEBAQdMYXN0VUlEAQwAAAAH_4ABAnQwAA=="}`), "tok-alice", v, sid()),
			ssPost("", call(5, "tools/list", `{"cursor":"!!"}`), "tok-alice", v, sid()),
			ssPost("", call(6, "tools/call", `{"name":"t1","arguments":{}}`), "tok-alice", v, sid()),
			ssPost("", call(7, "tools/call", `{"name":"nope"}`), "tok-alice", v, sid()),
			ssPost("", call(8, "prompts/list", ""), "tok-alice", v, sid()),
			ssPost("", call(9, "resources/list", "null"), "tok-alice", v, sid()),
			ssPost("", call(10, "tools/list", `{"cursor":5}`), "tok-alice", v, sid()),
			ssPost("", call(11, "nope/method", "{}"), "tok-alice", v, sid()),
			ssPost("", call(12, "server/discover", "{}"), "tok-alice", v, sid()),
			ssPost("", call(13, "initialize", `{"protocolVersion":"2025-11-25"}`), "tok-alice", v, sid()),
			ssPost("", `{"jsonrpc":"2.0","method":"ping"}`, "tok-alice", v, sid()),
			ssPost("", `{"jsonrpc":"2.0","id":14,"method":"notifications/initialized"}`, "tok-alice", v, sid()),
			ssPost("", call(15, "tools/call", ""), "tok-alice", v, sid()),
			ssPost("", call(16, "tools/call", `{"name":5}`), "tok-alice", v, sid()),
			ssPost("", `[`+call(17, "ping", "")+`]`, "tok-alice", v, sid()),
			ssPost("", `{"jsonrpc":"2.0"`, "tok-alice", v, sid()),
			ssPost("", ``, "tok-alice", v, sid()),
			ssPost("", call(18, "ping", ""), "tok-alice", "1999-01-01", sid()),
			&ssStep{Op: "req", Method: "PUT", Headers: [][2]string{{"Authorization", "Bearer tok-alice"}, sid()}},
			&ssStep{Op: "req", Method: "DELETE", Headers: [][2]string{{"Authorization", "Bearer tok-alice"}, sid()}},
			ssPost("", call(19, "ping", ""), "tok-alice", v, sid()),
		)
		add("stateful "+v, "stateful", steps...)
	}

	// The other methods' default answers (the gate's middlewares answer
	// most of them first; these are the SDK's own).
	steps := ssInitSteps("2025-11-25", "tok-alice")
	for i, m := range [][2]string{
		{"resources/read", `{"uri":"x://y<z>"}`},
		{"prompts/get", `{"name":"nope"}`},
		{"completion/complete", `{"ref":{"type":"ref/prompt","name":"p"},"argument":{"name":"a","value":"b"}}`},
		{"completion/complete", `{"ref":{"type":"ref/nope"},"argument":{"name":"a","value":"b"}}`},
		{"completion/complete", `{"argument":{"name":"a"}}`},
		{"completion/complete", `{"ref":null,"argument":{"name":"a"}}`},
		{"completion/complete", `{"ref":{"type":"ref/resource","uri":"x://y"},"argument":{}}`},
		{"resources/subscribe", `{"uri":"x://y"}`},
		{"resources/unsubscribe", `{"uri":"x://y"}`},
		{"logging/setLevel", `{"level":"info"}`},
		{"logging/setLevel", `{"level":"loud"}`},
		{"resources/templates/list", `{}`},
		{"notifications/cancelled", `{"requestId":99}`},
		{"tools/call", `{"name":"t0","arguments":[]}`},
		{"tools/call", `{"name":"t0","arguments":{"a":1},"_meta":{"progressToken":"p"}}`},
	} {
		body := call(20+i, m[0], m[1])
		if strings.HasPrefix(m[0], "notifications/") {
			body = fmt.Sprintf(`{"jsonrpc":"2.0","method":%q,"params":%s}`, m[0], m[1])
		}
		steps = append(steps, ssPost("", body, "tok-alice", "2025-11-25", sid()))
	}
	add("other methods", "stateful", steps...)

	// The elicitation round trip on a call's stream.
	steps = ssInitSteps("2025-11-25", "tok-alice")
	steps = append(steps,
		ssPost("a", call(2, "tools/call", `{"name":"elicit","arguments":{}}`), "tok-alice", "2025-11-25", sid()),
		&ssStep{Op: "frames", H: "a", N: 1},
		ssPost("", `{"jsonrpc":"2.0","id":1,"result":{"action":"decline"}}`, "tok-alice", "2025-11-25", sid()),
		&ssStep{Op: "rest", H: "a"},
	)
	add("elicit", "stateful", steps...)

	// The GET stream and the list-changed notification on it.
	steps = ssInitSteps("2025-11-25", "tok-alice")
	get := func(h string, hs ...[2]string) *ssStep {
		auth := [2]string{"Authorization", "Bearer tok-alice"}
		var rest [][2]string
		for _, x := range hs {
			if x[0] == "Authorization" {
				auth = x
			} else {
				rest = append(rest, x)
			}
		}
		hs = rest
		base := [][2]string{{"Accept", "text/event-stream"}, auth}
		op := "req"
		if h != "" {
			op = "open"
		}
		return &ssStep{Op: op, H: h, Method: "GET", Headers: append(base, hs...)}
	}
	steps = append(steps,
		&ssStep{Op: "req", Method: "GET", Headers: [][2]string{{"Authorization", "Bearer tok-alice"}, sid()}},
		get(""),
		get("", [2]string{"Mcp-Session-Id", "nope"}),
		get("", sid(), [2]string{"Last-Event-ID", "x"}),
		get("", sid(), [2]string{"Last-Event-ID", "abc_1"}),
		get("g", sid()),
		&ssStep{Op: "frames", H: "g", N: 1},
		get("", sid()),
		&ssStep{Op: "addtool", Tool: "t9"},
		&ssStep{Op: "frames", H: "g", N: 1},
		&ssStep{Op: "removetool", Tool: "t9"},
		&ssStep{Op: "removetool", Tool: "t1"},
		&ssStep{Op: "frames", H: "g", N: 1},
		ssPost("", call(5, "tools/list", `{"cursor":"In8DAQEJcGFnZVRva2VuAf-AAAEBAQdMYXN0VUlEAQwAAAAH_4ABAnQwAA=="}`), "tok-alice", "2025-11-25", sid()),
	)
	add("get stream", "stateful", steps...)

	// Sessions: unknown ids, another user, before initialize, oversize.
	add("unknown session", "stateful",
		ssPost("", ping, "tok-alice", "2025-11-25", [2]string{"Mcp-Session-Id", "nope"}),
		&ssStep{Op: "req", Method: "DELETE", Headers: [][2]string{{"Authorization", "Bearer tok-alice"}, {"Mcp-Session-Id", "nope"}}},
		&ssStep{Op: "req", Method: "DELETE", Headers: [][2]string{{"Authorization", "Bearer tok-alice"}}},
	)
	steps = ssInitSteps("2025-11-25", "tok-alice")
	steps = append(steps,
		ssPost("", ping, "tok-bob", "2025-11-25", sid()),
		get("", sid(), [2]string{"Authorization", "Bearer tok-bob"}),
		&ssStep{Op: "req", Method: "DELETE", Headers: [][2]string{{"Authorization", "Bearer tok-bob"}, sid()}},
		ssPost("", ping, "tok-alice", "2025-11-25", sid()),
	)
	add("wrong binding", "stateful", steps...)
	add("before initialize", "stateful",
		ssPost("", call(1, "tools/list", "{}"), "tok-alice", "2025-11-25"),
		ssPost("", ssInited, "tok-alice", "2025-11-25"),
		ssPost("", call(1, "ping", ""), "tok-alice", "2025-11-25"),
	)
	add("media types", "stateful",
		&ssStep{Op: "req", Method: "POST", Headers: [][2]string{{"Authorization", "Bearer tok-alice"}, {"Content-Type", "text/plain"}, {"Accept", "application/json, text/event-stream"}}, Body: ping},
		&ssStep{Op: "req", Method: "POST", Headers: [][2]string{{"Authorization", "Bearer tok-alice"}, {"Content-Type", "application/json; charset=utf-8"}, {"Accept", "application/json"}}, Body: ping},
		&ssStep{Op: "req", Method: "POST", Headers: [][2]string{{"Authorization", "Bearer tok-alice"}, {"Content-Type", "application/json;;"}, {"Accept", "*/*"}}, Body: ssInit2511},
	)
	big := ssPost("", `{"jsonrpc":"2.0","id":1,"method":"ping","params":{"x":"`, "tok-alice", "2025-11-25")
	big.Pad = 8388608
	add("oversize stateful", "stateful", big)
	bigs := ssPost("", `{"jsonrpc":"2.0","id":1,"method":"ping","params":{"x":"`, "tok-alice", "2025-11-25")
	bigs.Pad = 8388608
	add("oversize stateless", "stateless", bigs)

	// 2026-07-28 on the stateful server: refused.
	steps = ssInitSteps("2025-11-25", "tok-alice")
	steps = append(steps,
		ssPost("", call(2, "tools/list", `{`+ssMeta26+`}`), "tok-alice", "2026-07-28", sid()),
		ssPost("", call(3, "server/discover", `{`+ssMeta26+`}`), "tok-alice", "2026-07-28", sid()),
	)
	add("stateful 2026-07-28", "stateful", steps...)
	add("stateful initialize 2026-07-28", "stateful", ssPost("", strings.Replace(ssInit2511, "2025-11-25", "2026-07-28", 1), "tok-alice", ""))

	// Stateless, every version.
	for _, v := range []string{"", "2025-06-18", "2025-11-25"} {
		add("stateless "+v, "stateless",
			ssPost("", ping, "tok-alice", v),
			ssPost("", call(3, "tools/list", ""), "tok-alice", v),
			ssPost("", call(4, "tools/call", `{"name":"elicit"}`), "tok-alice", v),
			ssPost("", call(5, "tools/call", `{"name":"t0"}`), "tok-alice", v),
			ssPost("", ssInit2511, "tok-alice", v),
			ssPost("", ssInited, "tok-alice", v),
			&ssStep{Op: "req", Method: "GET", Headers: [][2]string{{"Authorization", "Bearer tok-alice"}, {"Accept", "text/event-stream"}}},
		)
	}
	v := "2026-07-28"
	m := func(method string, h ...[2]string) [][2]string {
		return append([][2]string{{"Mcp-Method", method}}, h...)
	}
	add("stateless 2026-07-28", "stateless",
		ssPost("", call(1, "server/discover", `{`+ssMeta26+`}`), "tok-alice", v, m("server/discover")...),
		ssPost("", call(2, "tools/list", `{`+ssMeta26+`}`), "tok-alice", v, m("tools/list")...),
		ssPost("", call(3, "tools/list", `{`+ssMeta26+`,"cursor":"!!"}`), "tok-alice", v, m("tools/list")...),
		ssPost("", call(4, "tools/call", `{`+ssMeta26+`,"name":"t2","arguments":{}}`), "tok-alice", v, m("tools/call", [2]string{"Mcp-Name", "t2"})...),
		ssPost("", call(5, "tools/call", `{`+ssMeta26+`,"name":"t2"}`), "tok-alice", v, m("tools/call")...),
		ssPost("", call(6, "tools/call", `{`+ssMeta26+`,"name":"t2"}`), "tok-alice", v, m("tools/call", [2]string{"Mcp-Name", "t1"})...),
		ssPost("", call(7, "tools/call", `{`+ssMeta26+`,"name":"nope"}`), "tok-alice", v, m("tools/call", [2]string{"Mcp-Name", "nope"})...),
		ssPost("", call(8, "tools/list", `{`+ssMeta26+`}`), "tok-alice", v),
		ssPost("", call(9, "tools/list", `{`+ssMeta26+`}`), "tok-alice", v, m("ping")...),
		ssPost("", call(10, "tools/list", `{`+ssMeta26+`}`), "tok-alice", "", m("tools/list")...),
		ssPost("", call(11, "tools/list", `{}`), "tok-alice", v, m("tools/list")...),
		ssPost("", call(12, "tools/list", `{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}`), "tok-alice", v, m("tools/list")...),
		ssPost("", call(13, "tools/list", `{"_meta":{"io.modelcontextprotocol/protocolVersion":"2025-11-25"}}`), "tok-alice", v, m("tools/list")...),
		ssPost("", call(14, "initialize", `{`+ssMeta26+`,"protocolVersion":"2026-07-28"}`), "tok-alice", v, m("initialize")...),
		ssPost("", call(15, "nope/x", `{`+ssMeta26+`}`), "tok-alice", v, m("nope/x")...),
		ssPost("", call(16, "ping", `{`+ssMeta26+`}`), "tok-alice", v, m("ping")...),
		ssPost("", call(17, "tools/list", `{"_meta":{"io.modelcontextprotocol/protocolVersion":"2027-01-01"}}`), "tok-alice", "2027-01-01", m("tools/list")...),
		ssPost("", call(18, "tools/list", `{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{},"io.modelcontextprotocol/clientInfo":5}}`), "tok-alice", v, m("tools/list")...),
		ssPost("", `{"jsonrpc":"2.0","method":"notifications/initialized"}`, "tok-alice", v, m("notifications/initialized")...),
		ssPost("l", call(19, "subscriptions/listen", `{`+ssMeta26+`,"notifications":{"toolsListChanged":true,"resourceSubscriptions":["x"]}}`), "tok-alice", v, m("subscriptions/listen")...),
		&ssStep{Op: "frames", H: "l", N: 1},
		&ssStep{Op: "close", H: "l"},
		ssPost("", call(20, "subscriptions/listen", `{`+ssMeta26+`}`), "tok-alice", v, m("subscriptions/listen")...),
		ssPost("", call(21, "subscriptions/listen", `{`+ssMeta26+`,"notifications":{}}`), "tok-alice", v, m("subscriptions/listen")...),
	)

	// A client that goes away mid-call: the handler runs to its end, its
	// context never cancelled (jsonrpc2's is detached from the request).
	slow := func(id int, h, version string, extra ...[2]string) *ssStep {
		s := ssPost(h, call(id, "tools/call", `{"name":"slow","arguments":{}}`), "tok-alice", version, extra...)
		s.Op = "send"
		return s
	}
	state := func(id int, version string, extra ...[2]string) *ssStep {
		return ssPost("", call(id, "tools/call", `{"name":"slowstate","arguments":{}}`), "tok-alice", version, extra...)
	}
	steps = append([]*ssStep{{Op: "addslow"}}, ssInitSteps("2025-11-25", "tok-alice")...)
	steps = append(steps,
		slow(2, "a", "2025-11-25", sid()),
		&ssStep{Op: "close", H: "a"},
		&ssStep{Op: "sleep", N: 300},
		state(3, "2025-11-25", sid()),
		ssPost("", call(4, "tools/call", `{"name":"slow","arguments":{}}`), "tok-alice", "2025-11-25", sid()),
		state(5, "2025-11-25", sid()),
	)
	add("disconnect mid-call", "stateful", steps...)
	add("disconnect mid-call stateless", "stateless",
		&ssStep{Op: "addslow"},
		slow(2, "a", "2025-11-25"),
		&ssStep{Op: "close", H: "a"},
		&ssStep{Op: "sleep", N: 300},
		state(3, "2025-11-25"),
	)

	// notifications/cancelled: go-sdk's canceller decodes CancelledParams
	// (segmentio, UseNumber) and MakeID; a decode or ID error cancels
	// nothing.
	for _, p := range []string{
		`{"requestId":2}`,
		`{"requestId":2.0}`,
		`{"requestId":2.5}`,
		`{"requestId":2e0}`,
		`{"requestId":"2"}`,
		`{"requestId":2,"reason":5}`,
		`{"requestId":2,"_meta":1}`,
		`{"requestId":2,"reason":"r","_meta":{}}`,
		`{"requestId":2,"REQUESTID":3}`,
		`{"requestId":true}`,
		`{"requestId":null}`,
		`null`,
		``,
	} {
		body := `{"jsonrpc":"2.0","method":"notifications/cancelled"}`
		if p != "" {
			body = `{"jsonrpc":"2.0","method":"notifications/cancelled","params":` + p + `}`
		}
		steps = append([]*ssStep{{Op: "addslow"}}, ssInitSteps("2025-11-25", "tok-alice")...)
		steps = append(steps,
			slow(2, "a", "2025-11-25", sid()),
			ssPost("", body, "tok-alice", "2025-11-25", sid()),
			&ssStep{Op: "sleep", N: 300},
			state(3, "2025-11-25", sid()),
		)
		add("cancelled "+p, "stateful", steps...)
	}

	// Elicitation answers with a schema: accepted (defaults applied),
	// refused content, cancel.
	for _, answer := range []string{
		`{"action":"accept","content":{}}`,
		`{"action":"accept","content":{"acknowledged":true,"x":"y"}}`,
		`{"action":"accept","content":{"acknowledged":"yes"}}`,
		`{"action":"accept"}`,
		`{"action":"cancel"}`,
	} {
		steps = append([]*ssStep{{Op: "addslow"}}, ssInitSteps("2025-11-25", "tok-alice")...)
		steps = append(steps,
			ssPost("a", call(2, "tools/call", `{"name":"elicitschema","arguments":{}}`), "tok-alice", "2025-11-25", sid()),
			&ssStep{Op: "frames", H: "a", N: 1},
			ssPost("", `{"jsonrpc":"2.0","id":1,"result":`+answer+`}`, "tok-alice", "2025-11-25", sid()),
			&ssStep{Op: "rest", H: "a"},
		)
		add("elicit schema "+answer, "stateful", steps...)
	}

	// jsonrpc2 conn.go against the read loop (Task 15's M5 audit).
	// A duplicate id inside one batch (2025-03-26: no version header):
	// acceptRequest clears the second's id, so nothing answers it and
	// the first's result is the stream's.
	t0 := call(2, "tools/call", `{"name":"t0","arguments":{}}`)
	steps = append([]*ssStep{}, ssInitSteps("2025-11-25", "tok-alice")...)
	steps = append(steps,
		ssPost("", `[`+t0+`,`+t0+`]`, "tok-alice", "", sid()),
	)
	add("duplicate id in a batch", "stateful", steps...)
	// A call queued behind a notification whose handler is still
	// running (handleAsync runs notifications to their end), cancelled
	// by the peer while it waits: answered with the cause, never run.
	for _, p := range []string{`{"requestId":2}`, `{"requestId":2,"reason":"stop"}`} {
		steps = append([]*ssStep{{Op: "addslow"}}, ssInitSteps("2025-11-25", "tok-alice")...)
		steps = append(steps,
			ssPost("", `{"jsonrpc":"2.0","method":"notifications/roots/list_changed"}`, "tok-alice", "2025-11-25", sid()),
			slow(2, "a", "2025-11-25", sid()),
			ssPost("", `{"jsonrpc":"2.0","method":"notifications/cancelled","params":`+p+`}`, "tok-alice", "2025-11-25", sid()),
			&ssStep{Op: "recv", H: "a"},
			state(3, "2025-11-25", sid()),
		)
		add("queued call cancelled "+p, "stateful", steps...)
	}
	// notifications/cancelled sent as a call: the canceller's decode or
	// MakeID error is the call's answer; valid params go on.
	for _, p := range []string{`{"requestId":true}`, `{"requestId":2,"reason":5}`, `{"requestId":99}`} {
		steps = append([]*ssStep{}, ssInitSteps("2025-11-25", "tok-alice")...)
		steps = append(steps,
			ssPost("", call(5, "notifications/cancelled", p), "tok-alice", "2025-11-25", sid()),
		)
		add("cancelled as a call "+p, "stateful", steps...)
	}
	// Close begun while a call runs (closeme closes the session 50 ms
	// later): a new call is refused unanswered, the running call's
	// answer is dropped (jsonrpc2's write during shutdown).
	steps = append([]*ssStep{{Op: "addslow"}}, ssInitSteps("2025-11-25", "tok-alice")...)
	steps = append(steps,
		slow(2, "a", "2025-11-25", sid()),
		ssPost("", call(3, "tools/call", `{"name":"closeme","arguments":{}}`), "tok-alice", "2025-11-25", sid()),
		&ssStep{Op: "sleep", N: 60},
		ssPost("", call(4, "tools/call", `{"name":"t0","arguments":{}}`), "tok-alice", "2025-11-25", sid()),
		&ssStep{Op: "recv", H: "a"},
		state(5, "2025-11-25", sid()),
	)
	add("close while a call runs", "stateful", steps...)
	// jsonrpc2's writeErr (polish 2): Close begins (closelater) with
	// hold running and another hold queued behind the 300 ms
	// notification; the call that arrives during the close is refused,
	// and that refused write cancels both (cause `connection is closing:
	// connection is closing`): the running hold returns cancelled, the
	// queued one never runs. A second session reads the counts.
	hold := func(id int, h string) *ssStep {
		s := ssPost(h, call(id, "tools/call", `{"name":"hold","arguments":{}}`), "tok-alice", "2025-11-25", sid())
		s.Op = "send"
		return s
	}
	steps = append([]*ssStep{{Op: "addslow"}}, ssInitSteps("2025-11-25", "tok-alice")...)
	steps = append(steps,
		hold(2, "a"),
		ssPost("", call(3, "tools/call", `{"name":"closelater","arguments":{}}`), "tok-alice", "2025-11-25", sid()),
		ssPost("", `{"jsonrpc":"2.0","method":"notifications/roots/list_changed"}`, "tok-alice", "2025-11-25", sid()),
		hold(4, "b"),
		&ssStep{Op: "sleep", N: 150},
		ssPost("", call(5, "tools/call", `{"name":"t0","arguments":{}}`), "tok-alice", "2025-11-25", sid()),
		&ssStep{Op: "recv", H: "a"},
		&ssStep{Op: "recv", H: "b"},
	)
	steps = append(steps, ssInitSteps("2025-11-25", "tok-alice")...)
	steps = append(steps, state(2, "2025-11-25", sid()))
	add("close cancels the running and the queued calls", "stateful", steps...)
	// Close begins with a call queued and nothing written until it
	// runs: Go runs it (its answer is dropped); Rust never starts it
	// (R16, accepted/server_r16_queued_call.json).
	steps = append([]*ssStep{{Op: "addslow"}}, ssInitSteps("2025-11-25", "tok-alice")...)
	steps = append(steps,
		ssPost("", call(2, "tools/call", `{"name":"closelater","arguments":{}}`), "tok-alice", "2025-11-25", sid()),
		ssPost("", `{"jsonrpc":"2.0","method":"notifications/roots/list_changed"}`, "tok-alice", "2025-11-25", sid()),
		slow(3, "b", "2025-11-25", sid()),
		&ssStep{Op: "recv", H: "b"},
	)
	steps = append(steps, ssInitSteps("2025-11-25", "tok-alice")...)
	steps = append(steps, state(2, "2025-11-25", sid()))
	add("close with a call queued (R16)", "stateful", steps...)
	// R16's ordering (polish 3): mid (450 ms) runs, Close begins, slow
	// is queued behind the notification until ~345 ms. Go starts slow
	// unwritten; mid ends first, uncancelled, and its refused answer
	// cancels slow (done 2, cancelled 1). Rust refuses slow at dequeue,
	// and that refused write cancels mid (done 1, cancelled 1; the
	// second case of accepted/server_r16_queued_call.json).
	mid := ssPost("a", call(2, "tools/call", `{"name":"mid","arguments":{}}`), "tok-alice", "2025-11-25", sid())
	mid.Op = "send"
	steps = append([]*ssStep{{Op: "addslow"}}, ssInitSteps("2025-11-25", "tok-alice")...)
	steps = append(steps,
		mid,
		ssPost("", call(3, "tools/call", `{"name":"closelater","arguments":{}}`), "tok-alice", "2025-11-25", sid()),
		ssPost("", `{"jsonrpc":"2.0","method":"notifications/roots/list_changed"}`, "tok-alice", "2025-11-25", sid()),
		slow(4, "b", "2025-11-25", sid()),
		&ssStep{Op: "recv", H: "a"},
		&ssStep{Op: "recv", H: "b"},
	)
	steps = append(steps, ssInitSteps("2025-11-25", "tok-alice")...)
	steps = append(steps, state(2, "2025-11-25", sid()))
	add("close with a call running and one queued (R16 ordering)", "stateful", steps...)
	return cases
}

// ----------------------------------------------------------------- runner

type ssConn struct {
	c    net.Conn
	r    *bufio.Reader
	resp *http.Response
	br   *bufio.Reader
}

func ssRequest(step *ssStep, sid string) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "%s /mcp HTTP/1.1\r\nHost: gate.test\r\n", step.Method)
	for _, h := range step.Headers {
		v := strings.ReplaceAll(h[1], "{sid}", sid)
		fmt.Fprintf(&b, "%s: %s\r\n", h[0], v)
	}
	body := step.Body
	if step.Pad > 0 {
		body += strings.Repeat("x", step.Pad) + `"}}`
	}
	if step.Method == "POST" || body != "" {
		fmt.Fprintf(&b, "Content-Length: %d\r\n", len(body))
	}
	b.WriteString("\r\n")
	b.WriteString(body)
	return []byte(b.String())
}

func ssRecord(step *ssStep, resp *http.Response, sid *string) {
	step.Status = resp.StatusCode
	step.Header = map[string][]string{}
	for k, vs := range resp.Header {
		if k == "Date" {
			continue
		}
		if k == "Mcp-Session-Id" {
			*sid = vs[0]
			vs = []string{"{sid}"}
		}
		step.Header[k] = vs
	}
	step.TE = resp.TransferEncoding
	step.Close = resp.Close
}

// ssFrames reads n SSE frames (each ends with a blank line).
func ssFrames(br *bufio.Reader, n int) (string, error) {
	var out []byte
	for got := 0; got < n; {
		line, err := br.ReadBytes('\n')
		out = append(out, line...)
		if err != nil {
			return string(out), err
		}
		if len(line) == 1 {
			got++
		}
	}
	return string(out), nil
}

func ssRun(t *testing.T, c *ssCase) []*ssStep {
	h, srv := ssHandler(c.Server == "stateless")
	ts := httptest.NewServer(h)
	defer ts.Close()
	addr := ts.Listener.Addr().String()
	conns := map[string]*ssConn{}
	sid := ""
	var out []*ssStep
	for i, s0 := range c.Steps {
		s := *s0
		if testing.Verbose() {
			t.Logf("%s step %d %s %s", c.Name, i, s.Op, s.Method)
		}
		switch s.Op {
		case "req", "open":
			nc, err := net.Dial("tcp", addr)
			if err != nil {
				t.Fatal(err)
			}
			// Before ts.Close (deferred first): a stream left open on a
			// failed step would hold Close forever.
			defer nc.Close()
			_ = nc.SetDeadline(time.Now().Add(10 * time.Second))
			if _, err := nc.Write(ssRequest(&s, sid)); err != nil {
				t.Fatal(err)
			}
			r := bufio.NewReader(nc)
			resp, err := http.ReadResponse(r, nil)
			if err != nil {
				t.Fatalf("%s: %v", c.Name, err)
			}
			ssRecord(&s, resp, &sid)
			if s.Op == "req" {
				b, err := io.ReadAll(resp.Body)
				if err != nil {
					t.Fatalf("%s: %v", c.Name, err)
				}
				s.Data = string(b)
				nc.Close()
			} else {
				conns[s.H] = &ssConn{c: nc, r: r, resp: resp, br: bufio.NewReader(resp.Body)}
			}
		case "frames":
			sc := conns[s.H]
			d, err := ssFrames(sc.br, s.N)
			if err != nil {
				t.Fatalf("%s: frames: %v (%q)", c.Name, err, d)
			}
			s.Data = d
		case "rest":
			sc := conns[s.H]
			b, err := io.ReadAll(sc.br)
			if err != nil {
				t.Fatalf("%s: rest: %v", c.Name, err)
			}
			s.Data = string(b)
			sc.c.Close()
		case "send":
			// The request alone: nothing is read (the answer may never
			// come before the client goes).
			nc, err := net.Dial("tcp", addr)
			if err != nil {
				t.Fatal(err)
			}
			defer nc.Close()
			if _, err := nc.Write(ssRequest(&s, sid)); err != nil {
				t.Fatal(err)
			}
			conns[s.H] = &ssConn{c: nc}
		case "recv":
			// The answer to a "send", read now.
			sc := conns[s.H]
			_ = sc.c.SetDeadline(time.Now().Add(10 * time.Second))
			resp, err := http.ReadResponse(bufio.NewReader(sc.c), nil)
			if err != nil {
				t.Fatalf("%s: recv: %v", c.Name, err)
			}
			ssRecord(&s, resp, &sid)
			b, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatalf("%s: recv: %v", c.Name, err)
			}
			s.Data = string(b)
			sc.c.Close()
		case "close":
			conns[s.H].c.Close()
			time.Sleep(50 * time.Millisecond)
		case "sleep":
			time.Sleep(time.Duration(s.N) * time.Millisecond)
		case "addslow":
			(&ssSlow{}).add(srv)
		case "addtool":
			srv.AddTool(&mcp.Tool{Name: s.Tool, InputSchema: map[string]any{"type": "object"}}, func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
				return &mcp.CallToolResult{}, nil
			})
		case "removetool":
			srv.RemoveTools(s.Tool)
		}
		// Let the server settle (a 202's message is handled after the
		// answer).
		time.Sleep(20 * time.Millisecond)
		out = append(out, &s)
	}
	for _, sc := range conns {
		sc.c.Close()
	}
	return out
}

func TestOracleStreamable(t *testing.T) {
	oracleSeed(t)
	cases := ssScripts()
	for _, c := range cases {
		first := ssRun(t, c)
		for run := 0; run < 4; run++ {
			again := ssRun(t, c)
			for i := range first {
				a, b := first[i], again[i]
				if a.Status != b.Status || a.Data != b.Data || fmt.Sprint(sortedHeader(a.Header)) != fmt.Sprint(sortedHeader(b.Header)) {
					t.Fatalf("%s step %d varies between runs:\n%+v\n%+v", c.Name, i, a, b)
				}
			}
		}
		c.Steps = first
	}
	writeVectors(t, "streamable_server.json.gz", map[string]any{"cases": cases, "add_tool": ssAddTool(t)})
}

// ssAddToolCase is one AddTool: the input schema as the gate has it (an
// upstream's JSON decoded into any; absent = nil) and every panic text
// seen over the runs (map order picks among several bad properties).
type ssAddToolCase struct {
	Schema *string  `json:"schema"`
	Errs   []string `json:"errs"`
}

func ssAddTool(t *testing.T) []*ssAddToolCase {
	schemas := []string{
		``, `null`, `"x"`, `5`, `true`, `[]`, `{}`, `{"type":"string"}`, `{"type":5}`,
		`{"type":["object"]}`, `{"type":{"a":1}}`, `{"type":null}`, `{"type":"object"}`,
		`{"type":"object","x-mcp-header":"A"}`,
		`{"type":"object","properties":{"a":{"type":"string","x-mcp-header":"Region"}}}`,
		`{"type":"object","properties":{"a":{"type":"object","x-mcp-header":"Region"}}}`,
		`{"type":"object","properties":{"a":{"x-mcp-header":"Region"}}}`,
		`{"type":"object","properties":{"a":{"type":"string","x-mcp-header":""}}}`,
		`{"type":"object","properties":{"a":{"type":"string","x-mcp-header":5}}}`,
		`{"type":"object","properties":{"a":{"type":"string","x-mcp-header":"Bad Name"}}}`,
		`{"type":"object","properties":{"a":{"type":"string","x-mcp-header":"Ré"}}}`,
		`{"type":"object","properties":{"a":{"type":"integer","x-mcp-header":"X"},"b":{"type":"boolean","x-mcp-header":"x"}}}`,
		`{"type":"object","properties":{"a":{"type":"object","properties":{"b":{"type":"string","x-mcp-header":"Deep"}}}}}`,
		`{"type":"object","properties":{"a":{"type":"object","properties":{"b":{"type":"array","x-mcp-header":"Deep"}}}}}`,
		`{"type":"object","items":{"x-mcp-header":"I"}}`,
		`{"type":"object","properties":{"a":{"type":"array","items":{"type":"string","x-mcp-header":"I"}}}}`,
		`{"type":"object","$defs":{"d":{"type":"string","x-mcp-header":"D"}}}`,
		`{"type":"object","anyOf":[{"type":"string","x-mcp-header":"D"}]}`,
		`{"type":"object","properties":{"a":{"type":["string","null"],"x-mcp-header":"U"}}}`,
		`{"type":"object","properties":{"a":{"type":"number","x-mcp-header":"N"}}}`,
		`{"type":"object","properties":{"a":{"type":"string","x-mcp-header":"A"},"b":{"type":"string","x-mcp-header":"a"},"c":{"type":"object","x-mcp-header":"C"}}}`,
		`{"type":"object","properties":5}`,
		`{"type":"object","properties":{"a":5}}`,
	}
	var out []*ssAddToolCase
	for _, src := range schemas {
		c := &ssAddToolCase{}
		var schema any
		if src != "" {
			s := src
			c.Schema = &s
			if err := json.Unmarshal([]byte(src), &schema); err != nil {
				t.Fatal(err)
			}
		}
		seen := map[string]bool{}
		for run := 0; run < 200; run++ {
			s := mcp.NewServer(&mcp.Implementation{Name: "x", Version: "1"}, nil)
			func() {
				defer func() {
					if r := recover(); r != nil {
						seen[fmt.Sprint(r)] = true
					}
				}()
				s.AddTool(&mcp.Tool{Name: "t", InputSchema: schema}, func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
					return &mcp.CallToolResult{}, nil
				})
				seen[""] = true
			}()
		}
		for e := range seen {
			c.Errs = append(c.Errs, e)
		}
		sort.Strings(c.Errs)
		out = append(out, c)
	}
	return out
}

func sortedHeader(h map[string][]string) []string {
	var out []string
	for k, vs := range h {
		out = append(out, k+": "+strings.Join(vs, ","))
	}
	sort.Strings(out)
	return out
}
