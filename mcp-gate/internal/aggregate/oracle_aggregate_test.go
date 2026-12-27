package aggregate

// oracle_aggregate_test.go: mcp-gate's oracle for the aggregate's names
// (names.go), Task 18. Three vectors: aggregate_prompts and
// aggregate_access_lines (below, fix round 1: the listing of a prompt
// whose name is cut mid-rune; each step's access-log lines as multisets)
// and tool_names:
//
//   - names: ToolName on (instance, tool) pairs, seeded plus the 64-byte
//     edge (63, 64, 65 and longer), multi-byte runes and a cut inside one
//     (the shortened name is Go's byte cut, so it may not be UTF-8: every
//     output is hex);
//   - tables: BuildTable on item lists — case folds (Kelvin sign, sharp
//     s, dotted I), a name twice from one upstream, two long names that
//     shorten alike, a short name equal to another's shortened one —
//     recorded as the table (sorted by name, hex) and dropped (hex).
//
// Nothing depends on Go's map order: BuildTable sorts dropped and the
// table is written sorted. Ruling MG2; replayed by mcp-gate/tests/
// aggregate.rs (tool_names_vectors).

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

type oaName struct {
	Instance string `json:"instance"`
	Tool     string `json:"tool"`
	WantHex  string `json:"want_hex"`
}

type oaItem struct {
	Prefix string `json:"prefix"`
	URL    string `json:"url"`
	Name   string `json:"name"`
}

type oaTarget struct {
	NameHex string `json:"name_hex"`
	URL     string `json:"url"`
	Target  string `json:"target"`
}

type oaTable struct {
	Items      []oaItem   `json:"items"`
	Table      []oaTarget `json:"table"`
	DroppedHex []string   `json:"dropped_hex"`
}

var oaPieces = []string{"a", "b", "z", "Z", "_", "-", "0", "list", "issues", "é", "\u212a", "k", "K", "ß", "\u0130", "i", "世"}

func oaWord(rng *rand.Rand, max int) string {
	var b strings.Builder
	for n := 1 + rng.IntN(max); n > 0; n-- {
		b.WriteString(oaPieces[rng.IntN(len(oaPieces))])
	}
	return b.String()
}

func oaNames(rng *rand.Rand) []oaName {
	var pairs [][2]string
	for _, inst := range []string{"gitea", "grafana-b", PortcullisPrefix} {
		for _, total := range []int{62, 63, 64, 65, 66, 80, 200} {
			pairs = append(pairs, [2]string{inst, strings.Repeat("t", total-len(inst)-2)})
		}
	}
	// A cut inside a two-byte and a three-byte rune at byte 55.
	pairs = append(pairs, [2]string{"gitea", strings.Repeat("x", 47) + "é" + strings.Repeat("y", 20)})
	pairs = append(pairs, [2]string{"gitea", strings.Repeat("x", 47) + "世" + strings.Repeat("y", 20)})
	pairs = append(pairs, [2]string{"gitea", ""}, [2]string{"", "tool"}, [2]string{"a", "b"})
	for i := 0; i < 60; i++ {
		pairs = append(pairs, [2]string{oaWord(rng, 4), oaWord(rng, 30)})
	}
	out := make([]oaName, 0, len(pairs))
	for _, p := range pairs {
		out = append(out, oaName{Instance: p[0], Tool: p[1], WantHex: hex.EncodeToString([]byte(ToolName(p[0], p[1])))})
	}
	return out
}

func oaBuild(items []oaItem) oaTable {
	in := make([]Item, len(items))
	for i, it := range items {
		in[i] = Item{Prefix: it.Prefix, URL: it.URL, Name: it.Name}
	}
	t, dropped := BuildTable(in)
	tab := oaTable{Items: items, Table: []oaTarget{}, DroppedHex: []string{}}
	for n, tg := range t {
		tab.Table = append(tab.Table, oaTarget{NameHex: hex.EncodeToString([]byte(n)), URL: tg.URL, Target: tg.Name})
	}
	sort.Slice(tab.Table, func(i, j int) bool { return tab.Table[i].NameHex < tab.Table[j].NameHex })
	for _, d := range dropped {
		tab.DroppedHex = append(tab.DroppedHex, hex.EncodeToString([]byte(d)))
	}
	return tab
}

func oaTables(rng *rand.Rand) []oaTable {
	ga, gb, pp := "https://gitea.example.com/mcp", "https://gitea-b.example.com/mcp", "https://people.example.com/mcp"
	long := strings.Repeat("l", 70)
	short := ToolName("gitea", long)[len("gitea__"):] // a 57-byte tool whose full name is long's shortened one
	fixed := [][]oaItem{
		{},
		{{"gitea", ga, "list_issues"}, {"gitea-b", gb, "list_issues"}, {PortcullisPrefix, pp, "my_apps"}},
		{{"gitea", ga, "List_Issues"}, {"gitea", ga, "list_issues"}, {"gitea-b", gb, "x"}},
		{{"gitea", ga, "dup"}, {"gitea", ga, "dup"}},
		{{"gitea", ga, "\u212aelvin"}, {"gitea", ga, "kelvin"}},
		{{"gitea", ga, "stra\u00dfe"}, {"gitea", ga, "STRA\u00dfE"}, {"gitea", ga, "strasse"}},
		{{"gitea", ga, "\u0130d"}, {"gitea", ga, "id"}, {"gitea", ga, "i\u0307d"}},
		{{"gitea", ga, long}, {"gitea", ga, long}},
		{{"gitea", ga, long}, {"gitea", ga, short}},
		{{"gitea", ga, long}, {"gitea", ga, strings.ToUpper(short)}},
		{{"gitea", ga, long + "a"}, {"gitea", ga, long + "b"}},
		{{"a", ga, "b__c"}, {"a__b", gb, "c"}},
	}
	out := make([]oaTable, 0, len(fixed)+40)
	for _, f := range fixed {
		out = append(out, oaBuild(f))
	}
	prefixes := [][2]string{{"gitea", ga}, {"gitea-b", gb}, {PortcullisPrefix, pp}}
	for i := 0; i < 40; i++ {
		var items []oaItem
		for n := rng.IntN(9); n > 0; n-- {
			p := prefixes[rng.IntN(len(prefixes))]
			name := oaWord(rng, 3)
			if rng.IntN(5) == 0 {
				name = strings.Repeat(name, 1+64/len(name))
			}
			items = append(items, oaItem{p[0], p[1], name})
		}
		if len(items) > 1 && rng.IntN(2) == 0 {
			c := items[rng.IntN(len(items))]
			c.Name = strings.ToUpper(c.Name)
			items = append(items, c)
		}
		if items == nil {
			items = []oaItem{}
		}
		out = append(out, oaBuild(items))
	}
	return out
}

func TestOracleAggregate(t *testing.T) {
	seed := oracleSeed(t)
	rng := rand.New(rand.NewPCG(seed, 0x6167677265673138))
	writeVectors(t, "tool_names", map[string]any{
		"names":  oaNames(rng),
		"tables": oaTables(rng),
	})
	writeVectors(t, "aggregate_prompts", map[string]any{"cases": oaPrompts(t)})
	writeVectors(t, "aggregate_access_lines", map[string]any{"cases": oaLines(t)})
}

// ---- aggregate_access_lines (Task 18 fix round 1, m6) ----
//
// Each step's access-log lines as a multiset (D3: the fan-out's order is
// racy, so every step's lines are written sorted): the initialize's
// refresh, a tools/list (cached), a routed call and an unknown name, on
// both client versions, with both companions up and with Grafana down.

type oaLineStep struct {
	Step  string   `json:"step"`
	Lines []string `json:"lines"`
}

type oaLineCase struct {
	Name    string       `json:"name"`
	Version string       `json:"version"`
	Steps   []oaLineStep `json:"steps"`
}

func oaLines(t *testing.T) []oaLineCase {
	var out []oaLineCase
	for _, name := range []string{"two_apps", "grafana_down"} {
		for _, v := range []string{"2025-11-25", "2026-07-28"} {
			ups := twoApps(t)
			if name == "grafana_down" {
				ups[grafanaUp] = nil
			}
			h := newHarness(t, vectorFile(t, nil), ups, nil)
			rec := oaLineCase{Name: name, Version: v}
			n := 0
			step := func(s string) {
				evs := h.eventList()
				var ls []string
				for _, e := range evs[n:] {
					ls = append(ls, fmt.Sprintf("%s %s %s %s %s %d", e.Via, e.Resource, e.Method, e.Tool, e.Decision, e.UpstreamStatus))
				}
				sort.Strings(ls)
				n = len(evs)
				rec.Steps = append(rec.Steps, oaLineStep{Step: s, Lines: ls})
			}
			cs := h.connect("alice", v, "", nil)
			step("initialize")
			toolMap(t, cs)
			step("tools/list")
			if _, err := cs.CallTool(ctx20(t), &sdk.CallToolParams{Name: "gitea__list_issues"}); err != nil {
				t.Fatalf("oracle: %s %s: call: %v", name, v, err)
			}
			step("tools/call gitea__list_issues")
			_, _ = cs.CallTool(ctx20(t), &sdk.CallToolParams{Name: "nope"})
			step("tools/call nope")
			cs.Close()
			out = append(out, rec)
		}
	}
	return out
}

// ---- aggregate_prompts (Task 18 fix round 1, I1) ----
//
// The aggregate's prompts/list answer through the real Aggregate (the
// test harness above: real bridge, fake companions) when a companion's
// prompt name is cut mid-rune at byte 55, so the aggregate's name isn't
// UTF-8: Go registers it under those bytes (go-sdk sorts and pages by
// them) and encoding/json writes each invalid byte as U+FFFD. Recorded
// per case and protocol version: the answer's `result` as the gate sent
// it (hex, json.RawMessage of the JSON-RPC message), and a prompts/get
// of every listed name (as the client decoded it): the JSON-RPC error or
// none, and the access-log decision. Replayed by mcp-gate/tests/
// aggregate.rs (aggregate_prompts_vectors).

type oaPromptGet struct {
	NameHex  string `json:"name_hex"`
	Code     int64  `json:"code"`
	Message  string `json:"message"`
	Decision string `json:"decision"`
}

type oaPromptCase struct {
	Name          string        `json:"name"`
	Version       string        `json:"version"`
	Prompts       []string      `json:"prompts"`
	ListResultHex string        `json:"list_result_hex"`
	Gets          []oaPromptGet `json:"gets"`
}

// oaTap records the response body of each prompts/list POST.
type oaTap struct {
	inner http.RoundTripper
	mu    sync.Mutex
	lists [][]byte
}

func (o *oaTap) RoundTrip(r *http.Request) (*http.Response, error) {
	var body []byte
	if r.Body != nil {
		b, err := io.ReadAll(r.Body)
		if err != nil {
			return nil, err
		}
		body = b
		r.Body = io.NopCloser(bytes.NewReader(b))
	}
	resp, err := o.inner.RoundTrip(r)
	if err != nil || !bytes.Contains(body, []byte(`"method":"prompts/list"`)) {
		return resp, err
	}
	b, rerr := io.ReadAll(resp.Body)
	resp.Body.Close()
	if rerr != nil {
		return nil, rerr
	}
	resp.Body = io.NopCloser(bytes.NewReader(b))
	o.mu.Lock()
	o.lists = append(o.lists, b)
	o.mu.Unlock()
	return resp, nil
}

// oaResult: the `result` of the JSON-RPC answer in a JSON or SSE body.
func oaResult(t *testing.T, body []byte) []byte {
	t.Helper()
	cands := [][]byte{bytes.TrimSpace(body)}
	for _, l := range bytes.Split(body, []byte("\n")) {
		if d, ok := bytes.CutPrefix(l, []byte("data: ")); ok {
			cands = append(cands, d)
		}
	}
	for _, c := range cands {
		var m struct {
			Result json.RawMessage `json:"result"`
		}
		if json.Unmarshal(c, &m) == nil && len(m.Result) > 0 {
			return m.Result
		}
	}
	t.Fatalf("oracle: no result in %q", body)
	return nil
}

func oaPrompts(t *testing.T) []oaPromptCase {
	a47 := strings.Repeat("a", 47)
	cases := []struct {
		name    string
		prompts []string
	}{
		// é (2 bytes) at the cut: one invalid byte, C3.
		{"cut_2byte", []string{"summary", a47 + "é" + "_tail_of_the_name"}},
		// 世 (3 bytes) cut after its first byte, and after its second.
		{"cut_3byte_1", []string{a47 + "世" + "_tail_of_the_name"}},
		{"cut_3byte_2", []string{strings.Repeat("a", 46) + "世" + "_tail_of_the_name"}},
		// A cut name (C3 at byte 54) beside an uncut 64-byte one with E4
		// there: by bytes the cut one is first, by its U+FFFD (EF) last.
		{"order_by_bytes", []string{a47 + "é" + "_tail_of_the_name", a47 + "世" + "bbbbbbb"}},
		// An uncut name holding U+FFFD itself beside a cut one.
		{"fffd_neighbour", []string{"x\ufffdy", a47 + "é" + "_tail_of_the_name"}},
	}
	var out []oaPromptCase
	for _, c := range cases {
		for _, v := range []string{"2025-11-25", "2026-07-28"} {
			out = append(out, oaPromptRun(t, c.name, c.prompts, v))
		}
	}
	return out
}

func oaPromptRun(t *testing.T, name string, prompts []string, version string) oaPromptCase {
	ups := twoApps(t)
	ups[giteaUp] = newUpstream(t, false, giteaTools, func(s *sdk.Server) {
		for _, p := range prompts {
			s.AddPrompt(&sdk.Prompt{Name: p, Description: "prompt " + p}, func(ctx context.Context, req *sdk.GetPromptRequest) (*sdk.GetPromptResult, error) {
				return &sdk.GetPromptResult{Messages: []*sdk.PromptMessage{{Role: "user", Content: &sdk.TextContent{Text: "p"}}}}, nil
			})
		}
	})
	h := newHarness(t, vectorFile(t, nil), ups, nil)
	tap := &oaTap{inner: &clientRT{user: "alice"}}
	c := sdk.NewClient(&sdk.Implementation{Name: "person", Version: "1"}, nil)
	cs, err := c.Connect(ctx20(t), &sdk.StreamableClientTransport{Endpoint: h.gate.URL + "/mcp", HTTPClient: &http.Client{Transport: tap}, MaxRetries: -1}, &sdk.ClientSessionOptions{ProtocolVersion: version})
	if err != nil {
		t.Fatalf("oracle: connect: %v", err)
	}
	defer cs.Close()
	lr, err := cs.ListPrompts(ctx20(t), &sdk.ListPromptsParams{})
	if err != nil {
		t.Fatalf("oracle: %s %s: prompts/list: %v", name, version, err)
	}
	tap.mu.Lock()
	if len(tap.lists) != 1 {
		t.Fatalf("oracle: %s %s: %d prompts/list answers", name, version, len(tap.lists))
	}
	res := oaResult(t, tap.lists[0])
	tap.mu.Unlock()
	rec := oaPromptCase{Name: name, Version: version, Prompts: prompts, ListResultHex: hex.EncodeToString(res)}
	for _, p := range lr.Prompts {
		g := oaPromptGet{NameHex: hex.EncodeToString([]byte(p.Name))}
		_, err := cs.GetPrompt(ctx20(t), &sdk.GetPromptParams{Name: p.Name})
		if err != nil {
			var je *jsonrpc.Error
			if !errors.As(err, &je) {
				t.Fatalf("oracle: %s %s: prompts/get %q: %v", name, version, p.Name, err)
			}
			g.Code, g.Message = je.Code, je.Message
		}
		for _, e := range h.eventList() {
			if e.Method == "prompts/get" {
				g.Decision = e.Decision
			}
		}
		rec.Gets = append(rec.Gets, g)
	}
	return rec
}
