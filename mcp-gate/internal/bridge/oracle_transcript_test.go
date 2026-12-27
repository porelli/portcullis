package bridge

// oracle_transcript_test.go: mcp-gate's oracle for what the bridge
// (bridge.go) sends the person, Task 17. One vector, bridge_transcripts:
//
//   - elicit: a 2025-11-25 companion (go-sdk) asks the person through
//     Elicit (form mode) with a requested schema (the source decoded into
//     an `any`, as a Go companion builds one); the person's go-sdk client
//     (2025-11-25) declines or accepts with the case's content. Recorded:
//     every SSE data payload of the person's tools/call answer as the
//     gate wrote it (the forwarded elicitation/create request with the
//     schema as ss.Elicit re-encodes it, then the result), the
//     companion's view of the answer, and the call's events. Task 14's M4:
//     the forwarded schema's bytes.
//   - results: a raw 2025-11-25 companion (initialize, tools/list with
//     tool "t", tools/call answering the case's raw result) for both
//     client versions: the person's tools/call answer (the JSON body or
//     the SSE data payloads) and the events. The mislabelled-input shapes
//     (R12) record what Go does with them (relayed, allow); the others are
//     allowed answers the Rust bridge must write byte for byte.
//
// Every case runs on a fresh harness twice and must not vary. Ruling MG2;
// replayed by mcp-gate/tests/bridge_transcripts.rs.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/portcullis/mcp-gate/internal/config"
)

// otTee: the person's round tripper, recording each request body and the
// bytes of its answer the client read.
type otTee struct {
	inner http.RoundTripper
	mu    sync.Mutex
	seen  []*otExchange
}

type otExchange struct {
	req  string
	ct   string
	mu   sync.Mutex
	resp bytes.Buffer
}

type otBody struct {
	r io.ReadCloser
	x *otExchange
}

func (b *otBody) Read(p []byte) (int, error) {
	n, err := b.r.Read(p)
	b.x.mu.Lock()
	b.x.resp.Write(p[:n])
	b.x.mu.Unlock()
	return n, err
}

func (b *otBody) Close() error { return b.r.Close() }

func (o *otTee) RoundTrip(r *http.Request) (*http.Response, error) {
	x := &otExchange{}
	if r.Body != nil {
		b, err := io.ReadAll(r.Body)
		if err != nil {
			return nil, err
		}
		r.Body.Close()
		x.req = string(b)
		r.Body = io.NopCloser(bytes.NewReader(b))
	}
	resp, err := o.inner.RoundTrip(r)
	if err != nil {
		return nil, err
	}
	x.ct = resp.Header.Get("Content-Type")
	resp.Body = &otBody{r: resp.Body, x: x}
	o.mu.Lock()
	o.seen = append(o.seen, x)
	o.mu.Unlock()
	return resp, nil
}

// calls: the answers to the person's tools/call POSTs, as messages (an
// SSE answer's data payloads, a JSON answer's body).
func (o *otTee) calls() [][]string {
	o.mu.Lock()
	defer o.mu.Unlock()
	var out [][]string
	for _, x := range o.seen {
		if !strings.Contains(x.req, `"method":"tools/call"`) {
			continue
		}
		x.mu.Lock()
		body := x.resp.String()
		x.mu.Unlock()
		var msgs []string
		if strings.HasPrefix(x.ct, "text/event-stream") {
			sc := bufio.NewScanner(strings.NewReader(body))
			sc.Buffer(nil, 1<<20)
			for sc.Scan() {
				if d, ok := strings.CutPrefix(sc.Text(), "data: "); ok {
					msgs = append(msgs, d)
				}
			}
		} else {
			msgs = append(msgs, strings.TrimSuffix(body, "\n"))
		}
		out = append(out, msgs)
	}
	return out
}

// otConnect: the person's go-sdk client through the tee.
func otConnect(t *testing.T, h *harness, version string, opts *sdk.ClientOptions) (*sdk.ClientSession, *otTee) {
	t.Helper()
	tee := &otTee{inner: &clientRT{host: "gitea.example.com", user: "alice"}}
	c := sdk.NewClient(&sdk.Implementation{Name: "person", Version: "1"}, opts)
	tr := &sdk.StreamableClientTransport{Endpoint: h.gate.URL + "/mcp", HTTPClient: &http.Client{Transport: tee}, MaxRetries: -1}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cs, err := c.Connect(ctx, tr, &sdk.ClientSessionOptions{ProtocolVersion: version})
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	return cs, tee
}

func otEvents(h *harness) []string {
	var out []string
	for _, e := range h.eventList() {
		out = append(out, fmt.Sprintf("%s %s %s %d", e.Method, e.Tool, e.Decision, e.UpstreamStatus))
	}
	return out
}

type otElicitCase struct {
	name, schema, answer string // answer: "decline" or a content JSON object (accept)
}

func otElicitCases() []otElicitCase {
	return []otElicitCase{
		{"string", `{"type":"object","properties":{"name":{"type":"string"}}}`, "decline"},
		{"string accepted", `{"type":"object","properties":{"name":{"type":"string"}}}`, `{"name":"Al"}`},
		{"numbers", `{"type":"object","properties":{"n":{"type":"number","minimum":1.0,"maximum":1e3,"default":0.000001}}}`, "decline"},
		{"numbers accepted", `{"type":"object","properties":{"n":{"type":"number","minimum":1.0,"maximum":1e3,"default":0.000001}}}`, `{"n":5}`},
		{"big integers", `{"type":"object","properties":{"n":{"type":"integer","maximum":12345678901234567890,"minimum":-9007199254740993,"default":3}}}`, "decline"},
		{"exponents", `{"type":"object","properties":{"n":{"type":"number","default":1e21,"maximum":1.5e-7,"minimum":-0.0}}}`, "decline"},
		{"escapes", `{"type":"object","title":"<b>&amp;\u2028\u2029</b>","description":"q \"x\" \\ / \u00e9 \ud83d\ude00 \u001f","properties":{"name":{"type":"string","title":"<i>","description":"a&b"}}}`, "decline"},
		{"enum", `{"type":"object","properties":{"c":{"type":"string","enum":["a","<b>"],"enumNames":["A","B"]}}}`, "decline"},
		{"key order and defaults", `{"properties":{"z":{"type":"boolean","default":true},"a":{"type":"string","format":"email","minLength":1,"maxLength":64}},"type":"object","required":["a"]}`, "decline"},
		{"key order and defaults accepted", `{"properties":{"z":{"type":"boolean","default":true},"a":{"type":"string","format":"email","minLength":1,"maxLength":64}},"type":"object","required":["a"]}`, `{"a":"a@b.example"}`},
		{"bare object", `{"type":"object"}`, "decline"},
		{"oneOf titles", `{"$schema":"http://json-schema.org/draft-07/schema#","type":"object","properties":{"o":{"type":"string","oneOf":[{"const":"x","title":"X"},{"const":"y","title":"Y<"}]}}}`, "decline"},
		{"date-time default", `{"type":"object","properties":{"d":{"type":"string","format":"date-time","default":"2026-01-01T00:00:00Z"}}}`, "decline"},
	}
}

func otElicit(t *testing.T, c otElicitCase) map[string]any {
	var schema any
	if err := json.Unmarshal([]byte(c.schema), &schema); err != nil {
		t.Fatalf("%s: %v", c.name, err)
	}
	extra := func(u *upstream, s *sdk.Server) {
		s.AddTool(&sdk.Tool{Name: "ask", InputSchema: map[string]any{"type": "object"}}, func(ctx context.Context, req *sdk.CallToolRequest) (*sdk.CallToolResult, error) {
			er, err := req.Session.Elicit(ctx, &sdk.ElicitParams{Message: "m", RequestedSchema: schema})
			if err != nil {
				return textResult("error"), nil
			}
			b, _ := json.Marshal(er.Content)
			return textResult(er.Action + ":" + string(b)), nil
		})
	}
	up := newUpstream(t, []string{"2025-11-25"}, extra)
	h := newHarness(t, baseSnapshot(t, nil), map[string]*upstream{giteaUp: up}, nil)
	opts := &sdk.ClientOptions{
		ElicitationHandler: func(_ context.Context, req *sdk.ElicitRequest) (*sdk.ElicitResult, error) {
			if c.answer == "decline" {
				return &sdk.ElicitResult{Action: "decline"}, nil
			}
			var content map[string]any
			if err := json.Unmarshal([]byte(c.answer), &content); err != nil {
				return nil, err
			}
			return &sdk.ElicitResult{Action: "accept", Content: content}, nil
		},
		Capabilities: &sdk.ClientCapabilities{Elicitation: &sdk.ElicitationCapabilities{Form: &sdk.FormElicitationCapabilities{}}},
	}
	cs, tee := otConnect(t, h, "2025-11-25", opts)
	defer cs.Close()
	r, err := call(t, cs, "ask", nil)
	companion := "error: " + fmt.Sprint(err)
	if err == nil {
		companion = resultText(r)
	}
	return map[string]any{
		"name":       c.name,
		"schema":     c.schema,
		"answer":     c.answer,
		"person_saw": tee.calls(),
		"companion":  companion,
		"events":     otEvents(h),
	}
}

// otRawCompanion: a 2025-11-25 companion written by hand, so a tools/call
// answers exactly the case's bytes (go-sdk's server would relabel some).
func otRawCompanion(t *testing.T, result string) *upstream {
	u := &upstream{t: t}
	u.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u.record(r)
		switch r.Method {
		case http.MethodDelete:
			w.WriteHeader(http.StatusNoContent)
			return
		case http.MethodPost:
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		b, _ := io.ReadAll(r.Body)
		var m struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		if err := json.Unmarshal(b, &m); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if len(m.ID) == 0 {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		var res string
		switch m.Method {
		case "initialize":
			res = `{"protocolVersion":"2025-11-25","capabilities":{"tools":{}},"serverInfo":{"name":"raw","version":"1"}}`
			w.Header().Set("Mcp-Session-Id", "raw-session")
		case "tools/list":
			res = `{"tools":[{"name":"t","inputSchema":{"type":"object"}}]}`
		case "tools/call":
			u.called("t")
			res = result
		default:
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"error":{"code":-32601,"message":"no"}}`, m.ID)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":%s}`, m.ID, res)
	}))
	t.Cleanup(u.srv.Close)
	return u
}

type otResultCase struct {
	name, result string
	r12          bool
}

func otResultCases() []otResultCase {
	el := `{"q":{"method":"elicitation/create","params":{"mode":"form","message":"q","requestedSchema":{"type":"object"}}}}`
	return []otResultCase{
		{"mislabelled complete", `{"content":[],"inputRequests":` + el + `,"requestState":"s","resultType":"complete"}`, true},
		{"mislabelled no resultType", `{"content":[],"inputRequests":` + el + `}`, true},
		{"mislabelled empty inputRequests", `{"content":[],"inputRequests":{},"resultType":"complete"}`, true},
		{"mislabelled requestState only", `{"content":[{"type":"text","text":"x"}],"requestState":"s","resultType":"complete"}`, true},
		{"mislabelled requestState no resultType", `{"content":[{"type":"text","text":"x"}],"requestState":"s"}`, true},
		{"text", `{"content":[{"type":"text","text":"hello <&> \u2028"}]}`, false},
		{"structured and meta", `{"_meta":{"k":[1,2.50,"<"]},"content":[{"type":"text","text":"{}"}],"structuredContent":{"n":1.5e300,"m":12345678901234567890,"s":"<&>","z":null,"a":[true,{}]}}`, false},
		{"is error", `{"content":[{"type":"text","text":"boom"}],"isError":true}`, false},
		{"other contents", `{"content":[{"type":"image","data":"aGk=","mimeType":"image/png"},{"type":"audio","data":"aGk=","mimeType":"audio/wav","annotations":{"audience":["user"],"priority":0.5}},{"type":"resource_link","uri":"https://gitea.example.com/x","name":"x","title":"X","size":3},{"type":"resource","resource":{"uri":"file:///a","mimeType":"text/plain","text":"a"}}]}`, false},
		{"unknown fields", `{"content":[{"type":"text","text":"t","extra":1}],"extra":{"deep":[1]},"resultType":"complete"}`, false},
		{"empty content", `{"content":[]}`, false},
		{"input_required labelled", `{"content":[],"inputRequests":` + el + `,"requestState":"s","resultType":"input_required"}`, false},
	}
}

func otResult(t *testing.T, c otResultCase, version string) map[string]any {
	up := otRawCompanion(t, c.result)
	sn := baseSnapshot(t, func(f *config.File) { resOf(f, "gitea").Protocol = []string{"2025-11-25"} })
	h := newHarness(t, sn, map[string]*upstream{giteaUp: up}, nil)
	opts := &sdk.ClientOptions{Capabilities: &sdk.ClientCapabilities{Elicitation: &sdk.ElicitationCapabilities{Form: &sdk.FormElicitationCapabilities{}}},
		ElicitationHandler: func(context.Context, *sdk.ElicitRequest) (*sdk.ElicitResult, error) {
			return &sdk.ElicitResult{Action: "decline"}, nil
		}}
	noMRTR(opts)
	cs, tee := otConnect(t, h, version, opts)
	defer cs.Close()
	_, err := call(t, cs, "t", nil)
	client := "ok"
	if err != nil {
		client = "error"
	}
	return map[string]any{
		"name":       c.name,
		"result":     c.result,
		"r12":        c.r12,
		"version":    version,
		"person_saw": tee.calls(),
		"client":     client,
		"events":     otEvents(h),
	}
}

func TestOracleTranscript(t *testing.T) {
	oracleSeed(t)
	twice := func(name string, f func() map[string]any) map[string]any {
		a := f()
		b := f()
		ja, _ := json.Marshal(a)
		jb, _ := json.Marshal(b)
		if !bytes.Equal(ja, jb) {
			t.Fatalf("%s varies:\n%s\n%s", name, ja, jb)
		}
		return a
	}
	var elicit []map[string]any
	for _, c := range otElicitCases() {
		elicit = append(elicit, twice(c.name, func() map[string]any { return otElicit(t, c) }))
	}
	var results []map[string]any
	for _, c := range otResultCases() {
		for _, v := range []string{"2025-11-25", "2026-07-28"} {
			results = append(results, twice(c.name+" "+v, func() map[string]any { return otResult(t, c, v) }))
		}
	}
	writeVectors(t, "bridge_transcripts", map[string]any{"elicit": elicit, "results": results})
}
