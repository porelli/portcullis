package bridge

// oracle_bridge_test.go: mcp-gate's oracle for the bridge's tool policy
// (policy.go) and identity transport (identity.go), Task 16. Five vectors:
//
//   - policy: ValidToolName on names, Match on (pattern, tool, method);
//   - filter_tools: FilterTools on policies and tool lists (null = a nil
//     *Tool);
//   - call_decision: CallDecision on policies, tools, raw arguments and
//     annotations, both on the raw arguments and on canon.Arguments' bytes
//     (what the bridge passes);
//   - url_elicitation: urlElicitationAllowed on hosts, main domains, URLs;
//   - identity_headers: IdentityTransport.RoundTrip / Ready through Go's
//     real http.Transport to a raw upstream (every dial routed to it): per
//     step the snapshot it runs on, the client request (method, URL,
//     headers, body), the upstream's answer; recorded: whether a request
//     was sent, its exact bytes, the IdentityError or other error, the
//     answer's header and body as the caller reads them (limitBody), the
//     mints so far. The snapshots are materialised (the gate file bytes as
//     Encode wrote them, credentials, caller secrets, attributes). A fake
//     Minter scripts the mint outcomes (MintWait 300 ms, poll 20 ms).
//
// Fixture secrets embed RDSECRET20..RDSECRET23. Every case runs twice and
// must not vary: nothing here depends on Go's map order (D3), so no case
// has an outcome set. Ruling MG2; replayed by mcp-gate/tests/
// bridge_policy.rs and bridge_identity.rs.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/portcullis/mcp-gate/internal/canon"
	"github.com/portcullis/mcp-gate/internal/config"
	mcp "github.com/portcullis/mcp-gate/internal/mcpsdk"
)

// ---- policy ----

// obPick: one of xs.
func obPick[T any](rng *rand.Rand, xs []T) T { return xs[rng.IntN(len(xs))] }

func obRandStr(rng *rand.Rand, alpha []string, max int) string {
	n := rng.IntN(max + 1)
	var b strings.Builder
	for i := 0; i < n; i++ {
		b.WriteString(obPick(rng, alpha))
	}
	return b.String()
}

type obMatch struct {
	Pattern string `json:"pattern"`
	Tool    string `json:"tool"`
	Method  string `json:"method"`
	Want    bool   `json:"want"`
}

type obName struct {
	Name string `json:"name"`
	Want bool   `json:"want"`
}

func obPolicy(rng *rand.Rand) map[string]any {
	names := []string{
		"", "a", "list_issues", "bad:name", "a b", "a/b", "a.b-c_d", "Ä", "a\n", "\na", "a\x00",
		strings.Repeat("a", 127), strings.Repeat("a", 128), strings.Repeat("a", 129),
		strings.Repeat("Z", 128) + "\n", "K", "tool*", "x\ty", "é", "-", "/", ".",
	}
	alpha := []string{"a", "b", "Z", "0", "_", ".", "-", "/", ":", "*", " ", "é", "\u212a", "\x7f", "\n", "İ"}
	for i := 0; i < 200; i++ {
		names = append(names, obRandStr(rng, alpha, 6))
	}
	var nv []obName
	for _, n := range names {
		nv = append(nv, obName{n, ValidToolName(n)})
	}
	type pt struct{ p, t, m string }
	fixed := []pt{
		{"create_*", "create_issue", ""}, {"create_*", "CREATE_Issue", ""}, {"CREATE_*", "create_issue", ""},
		{"*_write", "repo_write", ""}, {"*_write", "repo_writer", ""}, {"*", "anything", ""},
		{"delete_*", "undelete_x", ""}, {"a*b*c", "aXXbYYc", ""}, {"a*b*c", "aXXcYYb", ""},
		{"repo_write:delete", "repo_write", "delete"}, {"repo_write:delete", "repo_write", "DELETE"},
		{"repo_write:delete", "repo_write", "read"}, {"repo_write:delete", "repo_write", ""},
		{"repo_write:delete", "repo_read", "delete"}, {"list_issues", "list_issues", ""},
		{"list_issues", "list_issue", ""}, {"merge_*", "MERGE_pr", ""}, {"delete_*", "delete_\u212a", ""},
		{"x:*", "x", ""}, {"x:*", "X", ""}, {"x:get", "x", ""}, {"x:a:b", "x", "a:b"}, {"x:a:b", "x", "a"},
		{"**", "", ""}, {"*", "", ""}, {"", "", ""}, {"a**b", "ab", ""}, {"*a*", "a", ""}, {"a*a", "a", ""},
		{"a*a", "aa", ""}, {"*:*", "", ""}, {":", "", ""}, {"x:", "x", ""}, {"İ*", "i\u0307x", ""},
		{"*ß", "SS", ""}, {"σ", "Σ", ""}, {"ς", "Σ", ""}, {"x:σ", "x", "Σ"},
	}
	alpha2 := []string{"a", "b", "A", "B", "_", "*", "*", ":", "-", "\u212a", "k", "K", "İ", "i", "ß", "Σ", "σ", "ς"}
	for i := 0; i < 600; i++ {
		fixed = append(fixed, pt{obRandStr(rng, alpha2, 5), obRandStr(rng, alpha2, 5), obRandStr(rng, alpha2, 3)})
	}
	var mv []obMatch
	for _, c := range fixed {
		mv = append(mv, obMatch{c.p, c.t, c.m, Match(c.p, c.t, c.m)})
	}
	return map[string]any{"valid_tool_name": nv, "match": mv}
}

type obPol struct {
	Mode    string   `json:"mode"`
	Writes  []string `json:"writes"`
	Confirm []string `json:"confirm"`
	Never   []string `json:"never"`
}

func (p obPol) res() *config.Resource {
	return &config.Resource{
		URL: "https://gitea.example.com/mcp", Kind: config.KindCompanion, Label: "Gitea", Mode: p.Mode,
		Tools: config.Tools{Writes: p.Writes, Confirm: p.Confirm, Never: p.Never},
	}
}

func obPolicies() []obPol {
	return []obPol{
		{"read_only", []string{"*_write", "create_*"}, nil, []string{"drop_*", "repo_write:delete"}},
		{"read_write", []string{"*_write", "create_*"}, nil, []string{"drop_*", "repo_write:delete"}},
		{"read_write", []string{"*_write"}, []string{"delete_*", "repo_write:delete"}, nil},
		{"read_only", []string{"*_write"}, []string{"delete_*"}, nil},
		{"read_write", nil, nil, []string{"x:*"}},
		{"", []string{"*"}, nil, nil},
		{"READ_WRITE", []string{"w*"}, []string{"c*"}, []string{"n*"}},
		{"read_write", []string{"repo_write:DELETE", "*:put"}, []string{"*:get", "x*:*"}, []string{"y:"}},
	}
}

type obFilterCase struct {
	Policy obPol     `json:"policy"`
	Tools  []*string `json:"tools"` // null = a nil *Tool
	Want   []string  `json:"want"`
}

func obFilter(rng *rand.Rand) map[string]any {
	s := func(x string) *string { return &x }
	base := []*string{s("list_issues"), s("create_issue"), s("repo_write"), s("Create_Label"), s("drop_db"),
		s("bad:name"), s(""), nil, s("get_file"), s("update_write"), s("x"), s("X"), s("y"), s("w1"), s("n1"),
		s("c1"), s("DROP_\u212a"), s(strings.Repeat("a", 129))}
	var cases []obFilterCase
	for _, p := range obPolicies() {
		cases = append(cases, obFilterCase{Policy: p, Tools: base})
		for i := 0; i < 5; i++ {
			var ts []*string
			for j := rng.IntN(8); j > 0; j-- {
				ts = append(ts, obPick(rng, base))
			}
			cases = append(cases, obFilterCase{Policy: p, Tools: ts})
		}
	}
	for i := range cases {
		var tools []*mcp.Tool
		for _, n := range cases[i].Tools {
			if n == nil {
				tools = append(tools, nil)
				continue
			}
			tools = append(tools, &mcp.Tool{Name: *n})
		}
		want := []string{}
		for _, t := range FilterTools(cases[i].Policy.res(), tools) {
			want = append(want, t.Name)
		}
		cases[i].Want = want
	}
	return map[string]any{"cases": cases}
}

// obCallCase: a decision is "<allow> <confirm> <reason>" (T / F); Canon
// is "" when canon.Arguments refuses the arguments.
type obCallCase struct {
	Policy  int    `json:"p"` // index into policies
	Tool    string `json:"tool"`
	Args    string `json:"args,omitempty"`
	ArgsHex string `json:"args_hex,omitempty"`
	Absent  bool   `json:"absent,omitempty"`
	// Ann: absent = nil; "none" = &ToolAnnotations{}; "true" / "false" =
	// DestructiveHint set.
	Ann   string `json:"ann,omitempty"`
	Raw   string `json:"raw"`
	Canon string `json:"canon"`
}

func obDec(allow, confirm bool, reason string) string {
	tf := func(b bool) string {
		if b {
			return "T"
		}
		return "F"
	}
	return tf(allow) + " " + tf(confirm) + " " + reason
}

func obArgs(rng *rand.Rand) []string {
	out := []string{"", "{}", "null", " null ", "\t{}\n", `{"method":"delete"}`, `{"method":"DeLeTe"}`,
		`{"method":"read"}`, `{"Method":"delete"}`, `{"METHOD":"delete"}`, `{"method":["delete"]}`,
		`{"method":null}`, `{"method":"read","method":"delete"}`, `{"method":"read","Method":"delete"}`,
		`{"a":{"b":1,"b":2}}`, `[1]`, `"x"`, `{"a":1} {}`, "{\"a\":\"\xff\"}", `{"method":""}`,
		`{"method":"read "}`, `{"method":"de\u006cete\n"}`, `{"method":"réad"}`,
		`{"method":"` + strings.Repeat("a", 65) + `"}`, `{"method":"` + strings.Repeat("a", 64) + `"}`,
		`{"method":"read.v2-x_y"}`, `{"Method":7}`, `{"other":1}`, `{"method":"get"}`, `{"method":"put"}`,
		`{"method":"get","x":{"method":"delete"}}`, `{"method":{"a":1,"a":2}}`, `{"method":"delete" `,
		`{"method":"delete"}x`, `{"method":"delete"}]`, `{"a":[1,2,{"c":3}]}`, `{"a" 1}`, `{"a":1,}`,
		`{,}`, `{"a":01}`, `{"a":1e999}`, `{"a":"\ud800"}`, `{"a":"\u2028"}`, `{"meth\u006fd":"delete"}`,
		`{"m\u0065thod":"delete","method":"read"}`, `{"method":"delete","x":1,"X":2}`, `{"a":1,"A":2}`,
		`{"\u212aey":1,"key":2}`, `{"a":{"x":1,"X":2}}`, "{\"method\":\"de\\nlete\"}", `{"method":true}`,
		`{"method":1.5}`, `{"method":"a/b"}`, `{"method":"a:b"}`, `{"method":"*"}`, " {\"method\" : \"delete\" } ",
		`{"method":"delete"}` + "\x00", "\xef\xbb\xbf{}", `{"a":[}`, `{"a":"x"`, `{"":1,"":2}`,
	}
	for _, n := range []int{62, 63, 64, 65, 66, 100} {
		out = append(out, `{"a":`+strings.Repeat("[", n)+strings.Repeat("]", n)+`}`)
		out = append(out, `{"a":`+strings.Repeat(`{"b":`, n)+"1"+strings.Repeat("}", n)+`}`)
		out = append(out, `{"method":`+strings.Repeat("[", n)+strings.Repeat("]", n)+`}`)
	}
	keys := []string{`"method"`, `"Method"`, `"METHOD"`, `"other"`, `"a"`, `"A"`, `"x"`}
	vals := []string{`"delete"`, `"read"`, `"get"`, `""`, `7`, `null`, `["delete"]`, `{"x":1}`, `"DELETE"`, `"put"`, `{"x":1,"x":2}`, `[1,{"a":1,"a":2}]`}
	for i := 0; i < 200; i++ {
		var parts []string
		for j := rng.IntN(4); j > 0; j-- {
			parts = append(parts, obPick(rng, keys)+":"+obPick(rng, vals))
		}
		out = append(out, "{"+strings.Join(parts, ",")+"}")
	}
	return out
}

func obAnn(s string) *mcp.ToolAnnotations {
	yes, no := true, false
	switch s {
	case "none":
		return &mcp.ToolAnnotations{}
	case "true":
		return &mcp.ToolAnnotations{DestructiveHint: &yes, ReadOnlyHint: true}
	case "false":
		return &mcp.ToolAnnotations{DestructiveHint: &no}
	}
	return nil
}

func obCallDecision(rng *rand.Rand) map[string]any {
	tools := []string{"list_issues", "create_issue", "CREATE_ISSUE", "drop_db", "repo_write", "Repo_Write", "bad:name", "",
		strings.Repeat("a", 129), "delete_repo", "DELETE_repo", "wipe", "x", "X", "y", "w1", "c1", "n1", "xa", "drop_\u212a"}
	anns := []string{"", "none", "true", "false"}
	args := obArgs(rng)
	var cases []obCallCase
	pols := obPolicies()
	for _, p := range []int{1, 2, 4, 7} {
		for _, tl := range []string{"repo_write", "x"} {
			for _, a := range args {
				cases = append(cases, obCallCase{Policy: p, Tool: tl, Args: a, Ann: ""})
			}
		}
	}
	for i := 0; i < 1500; i++ {
		cases = append(cases, obCallCase{Policy: rng.IntN(len(pols)), Tool: obPick(rng, tools), Args: obPick(rng, args), Ann: obPick(rng, anns)})
	}
	for p := range pols {
		for _, tl := range tools {
			for _, an := range anns {
				cases = append(cases, obCallCase{Policy: p, Tool: tl, Absent: true, Ann: an})
			}
		}
	}
	for i := range cases {
		c := &cases[i]
		var raw json.RawMessage
		if !c.Absent {
			raw = json.RawMessage(c.Args)
		}
		if !c.Absent && !utf8.ValidString(c.Args) {
			c.ArgsHex = fmt.Sprintf("%x", c.Args)
			c.Args = ""
		}
		res := pols[c.Policy].res()
		c.Raw = obDec(CallDecision(res, c.Tool, raw, obAnn(c.Ann)))
		if cb, err := canon.Arguments(raw); err == nil {
			c.Canon = obDec(CallDecision(res, c.Tool, cb, obAnn(c.Ann)))
		}
	}
	return map[string]any{"policies": pols, "cases": cases}
}

type obURLCase struct {
	Hosts      []string `json:"hosts"`
	MainDomain string   `json:"main_domain"`
	URL        string   `json:"url"`
	URLHex     string   `json:"url_hex,omitempty"` // a URL that isn't valid UTF-8 (then url is "")
	Want       bool     `json:"want"`
}

func obURL(rng *rand.Rand) map[string]any {
	urls := []string{
		"https://gitea.example.com/x", "https://GITEA.example.com/x?y=1", "https://git.example.org/",
		"https://gitea.example.com:443/x", "https://people.example.com/confirm", "https://auth.example.com/realms/x",
		"https://hub.example.com/", "https://mcp.example.com/mcp", "https://evil.example/", "http://gitea.example.com/x",
		"https://gitea.example.com:8443/x", "https://user@gitea.example.com/x", "https://gitea.example.com.evil.io/x",
		"https://gitea.example.com./x", "javascript:alert(1)", "", "//gitea.example.com/x", "https://gitea.example.com\\@evil/x",
		"HTTPS://gitea.example.com/x", "https://gitea.example.com:/x", "https://gitea.example.com:0443/x",
		"https://gitea.example.com#f", "https:gitea.example.com", "https:///x", "https://gitea%2eexample.com/",
		"https://[::1]/", "https://[::1]:443/", "https://gitea.example.com /x", "https://gitea.example.com\t/x",
		"https://gitea.example.com\n", "https://gïtea.example.com/", "https://xn--gtea-yqa.example.com/",
		"https://:@gitea.example.com/", "https://gitea.example.com:443:443/", "https://gitea.example.com/%zz",
		"https://gitea.example.com?x", "https://PEOPLE.EXAMPLE.COM/", "https://people.example.com./",
		"https://people.example.org/", "https://gitea.example.com\x00/", "https://gitea.example.com/\xff",
		"https://Gitea.Example.Com:443", "https://gitea.example.com:+443/", "https://1.2.3.4/", "ftp://gitea.example.com/",
		"https://gitea_x.example.com/", "https://-gitea.example.com/", "https://gitea..example.com/",
	}
	hostsets := [][]string{{"gitea.example.com", "git.example.org"}, {}, {"people.example.com"}, {"1.2.3.4", "gitea_x.example.com"}}
	mains := []string{"example.com", "", "example.org"}
	var cases []obURLCase
	for _, h := range hostsets {
		for _, m := range mains {
			for _, u := range urls {
				cases = append(cases, obURLCase{Hosts: h, MainDomain: m, URL: u})
			}
		}
	}
	alpha := []string{"https://", "http://", "gitea", ".", "example", "com", "org", ":", "443", "/", "@", "people.", "%2e", "[", "]", "?", "#", "G"}
	for i := 0; i < 300; i++ {
		cases = append(cases, obURLCase{Hosts: obPick(rng, hostsets), MainDomain: obPick(rng, mains), URL: obRandStr(rng, alpha, 8)})
	}
	for i := range cases {
		c := &cases[i]
		res := &config.Resource{Kind: config.KindCompanion, Hosts: c.Hosts}
		c.Want = urlElicitationAllowed(res, c.MainDomain, c.URL)
		if !utf8.ValidString(c.URL) {
			c.URLHex, c.URL = fmt.Sprintf("%x", c.URL), ""
		}
	}
	return map[string]any{"cases": cases}
}

// ---- identity ----

type obCred struct {
	Instance  string `json:"instance"`
	Companion string `json:"companion"`
	User      string `json:"user"`
	ID        string `json:"id"`
	Secret    string `json:"secret"`
}

// obSnap is a materialised snapshot.
type obSnap struct {
	Nil     bool              `json:"nil,omitempty"`
	Err     bool              `json:"err,omitempty"`
	Off     bool              `json:"off,omitempty"`
	File    string            `json:"file,omitempty"`
	Creds   []obCred          `json:"creds,omitempty"`
	Secrets map[string]string `json:"secrets,omitempty"`
	Attrs   string            `json:"attrs,omitempty"`
}

func (s obSnap) build(t *testing.T) *config.Snapshot {
	if s.Nil {
		return nil
	}
	if s.Err {
		return &config.Snapshot{Err: errors.New("broken")}
	}
	sn := &config.Snapshot{Off: s.Off, Creds: map[config.CredKey]config.Cred{}, Secrets: s.Secrets}
	if s.File != "" {
		f, err := config.DecodeFile([]byte(s.File))
		if err != nil {
			t.Fatalf("snapshot file refused: %v", err)
		}
		sn.File = f
	}
	for _, c := range s.Creds {
		sn.Creds[config.CredKey{Instance: c.Instance, Companion: c.Companion, User: c.User}] = config.Cred{ID: c.ID, Secret: c.Secret}
	}
	if s.Attrs != "" {
		a, err := config.ParseAttributes([]byte(s.Attrs))
		if err != nil {
			t.Fatalf("attributes refused: %v", err)
		}
		sn.Attrs = a
	}
	return sn
}

type obIdOut struct {
	Sent    bool     `json:"sent"`
	Request string   `json:"request,omitempty"`
	Reason  string   `json:"reason,omitempty"`
	Message string   `json:"message,omitempty"`
	Tool    bool     `json:"tool,omitempty"`
	Err     string   `json:"err,omitempty"`
	Header  []string `json:"header,omitempty"` // the answer's fields, "Key: value", sorted
	Body    string   `json:"body,omitempty"`
	BodyErr string   `json:"body_err,omitempty"`
	Exceed  int      `json:"exceed,omitempty"` // tooLarge calls
	Mints   int      `json:"mints"`
}

type obIdStep struct {
	Op         string      `json:"op"`             // "rt" or "ready"
	Snap       string      `json:"snap,omitempty"` // switch to this snapshot first
	Method     string      `json:"method,omitempty"`
	URL        string      `json:"url,omitempty"`         // "" = the resource's upstream
	Headers    [][2]string `json:"headers,omitempty"`     // Header.Add
	RawHeaders [][2]string `json:"raw_headers,omitempty"` // h[k] = append(h[k], v)
	Body       string      `json:"body,omitempty"`
	Resp       string      `json:"resp,omitempty"` // the upstream's answer (raw bytes)
	Want       obIdOut     `json:"want"`
}

type obIdCase struct {
	Name     string            `json:"name"`
	Snaps    map[string]obSnap `json:"snaps"` // "base" first
	Resource string            `json:"resource"`
	User     string            `json:"user"`
	NowUnix  int64             `json:"now_unix"`
	MaxBytes int64             `json:"max_bytes"`
	// Mint: the fake Minter ("" = none): ok_appear (switches to snapshot
	// "minted", then nil), ok_late (switches 60 ms later), ok_never,
	// no_account, mint_failed, not_allowed, rate_limited, other, block
	// (waits for its context, then returns its error).
	Mint  string     `json:"mint,omitempty"`
	Steps []obIdStep `json:"steps"`
}

// obUpstream: the raw upstream every dial reaches.
type obUpstream struct {
	ln   net.Listener
	mu   sync.Mutex
	resp string
	reqs []string
}

func newObUpstream(t *testing.T) *obUpstream {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	u := &obUpstream{ln: ln}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go u.serve(c)
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return u
}

type obTee struct {
	net.Conn
	buf *bytes.Buffer
}

func (c obTee) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.buf.Write(p[:n])
	return n, err
}

func (u *obUpstream) serve(c net.Conn) {
	defer c.Close()
	var buf bytes.Buffer
	br := bufio.NewReader(obTee{c, &buf})
	for {
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		io.Copy(io.Discard, req.Body)
		u.mu.Lock()
		u.reqs = append(u.reqs, buf.String())
		resp := u.resp
		u.mu.Unlock()
		buf.Reset()
		if _, err := c.Write([]byte(resp)); err != nil {
			return
		}
	}
}

const obJSONResp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nSet-Cookie: up=1; Path=/\r\nSet-Cookie2: x=1\r\nX-Up: 1\r\nContent-Length: 2\r\n\r\n{}"

func obRespBody(ct, body string) string {
	return fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: %s\r\nContent-Length: %d\r\n\r\n%s", ct, len(body), body)
}

// obMinter: the scripted Minter.
type obMinter struct {
	kind  string
	set   func(name string)
	mu    sync.Mutex
	calls int
}

func (m *obMinter) Mint(ctx context.Context, resource, user string) error {
	m.mu.Lock()
	m.calls++
	m.mu.Unlock()
	switch m.kind {
	case "ok_appear":
		m.set("minted")
		return nil
	case "ok_late":
		go func() {
			time.Sleep(60 * time.Millisecond)
			m.set("minted")
		}()
		return nil
	case "ok_never":
		return nil
	case "no_account":
		return fmt.Errorf("hub said: %w", ErrNoAccount)
	case "mint_failed":
		return ErrMintFailed
	case "not_allowed":
		return ErrNotAllowed
	case "rate_limited":
		return ErrRateLimited
	case "block":
		<-ctx.Done()
		return fmt.Errorf("hub unavailable: %w", ctx.Err())
	}
	return errors.New("dial tcp: connection refused")
}

func (m *obMinter) count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.calls
}

func (c obIdCase) run(t *testing.T, u *obUpstream) []obIdOut {
	snaps := map[string]*config.Snapshot{}
	for name, s := range c.Snaps {
		snaps[name] = s.build(t)
	}
	var cur sync.Mutex
	sn := snaps["base"]
	get := func() *config.Snapshot {
		cur.Lock()
		defer cur.Unlock()
		return sn
	}
	set := func(name string) {
		cur.Lock()
		sn = snaps[name]
		cur.Unlock()
	}
	res := lookupURL(snaps["base"], c.Resource)
	if res == nil {
		t.Fatalf("%s: no resource %s", c.Name, c.Resource)
	}
	dialer := &net.Dialer{Timeout: 2 * time.Second}
	base := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, u.ln.Addr().String())
		},
		DisableCompression: true,
	}
	defer base.CloseIdleConnections()
	var m *obMinter
	var minter Minter
	if c.Mint != "" {
		m = &obMinter{kind: c.Mint, set: set}
		minter = m
	}
	now := time.Unix(c.NowUnix, 0)
	var exceed int
	tr := newIdentityTransport(base, get, res, c.User, newMintGate(minter, 300*time.Millisecond, 20*time.Millisecond),
		func() time.Time { return now }, c.MaxBytes, func() { exceed++ })
	var outs []obIdOut
	for _, st := range c.Steps {
		if st.Snap != "" {
			set(st.Snap)
		}
		u.mu.Lock()
		before := len(u.reqs)
		u.resp = st.Resp
		if u.resp == "" {
			u.resp = obJSONResp
		}
		u.mu.Unlock()
		exceed = 0
		var out obIdOut
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		var err error
		var resp *http.Response
		switch st.Op {
		case "ready":
			err = tr.Ready(ctx)
		default:
			target := st.URL
			if target == "" {
				target = res.Upstream
			}
			var req *http.Request
			req, err = http.NewRequestWithContext(ctx, st.Method, target, strings.NewReader(st.Body))
			if err != nil {
				t.Fatal(err)
			}
			for _, h := range st.Headers {
				req.Header.Add(h[0], h[1])
			}
			for _, h := range st.RawHeaders {
				req.Header[h[0]] = append(req.Header[h[0]], h[1])
			}
			resp, err = tr.RoundTrip(req)
		}
		var ie *IdentityError
		switch {
		case errors.As(err, &ie):
			out.Reason, out.Message, out.Tool = ie.Reason, ie.Message, ie.Tool
		case err != nil:
			out.Err = err.Error()
		}
		if resp != nil {
			for k, vs := range resp.Header {
				for _, v := range vs {
					out.Header = append(out.Header, k+": "+v)
				}
			}
			sort.Strings(out.Header)
			b, rerr := io.ReadAll(resp.Body)
			resp.Body.Close()
			if rerr != nil {
				out.BodyErr = rerr.Error()
			} else {
				out.Body = string(b)
			}
		}
		cancel()
		u.mu.Lock()
		if len(u.reqs) > before {
			out.Sent = true
			out.Request = strings.Join(u.reqs[before:], "")
		}
		u.mu.Unlock()
		out.Exceed = exceed
		if m != nil {
			out.Mints = m.count()
		}
		outs = append(outs, out)
	}
	return outs
}

func obEncode(t *testing.T, mut func(f *config.File)) string {
	f := vectorFile(t, mut)
	b, err := f.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

const (
	obGitea   = "https://gitea.example.com/mcp"
	obGrafana = "https://grafana.example.com/mcp"
	obAlice   = "tok-RDSECRET20-alice"
	obBob     = "tok-RDSECRET21-bob"
	obCaller  = "caller-RDSECRET22-grafana"
	obNow     = 1798416000 // 2026-12-28T00:00:00Z: bob's expiry (2027-03-31) ahead
	obLater   = 1806624000 // 2027-04-01T00:00:00Z: past it
)

func obAttrs() string {
	b, _ := json.Marshal(map[string]any{
		"version": 2,
		"fields":  map[string]string{"team": "Team"},
		"users":   map[string]any{"alice": map[string][]string{"team": {"Design"}}},
		"hosts":   map[string]any{"grafana.example.com": map[string]any{"Grafana-Role": map[string]string{"alice": "Editor"}}},
	})
	return string(b)
}

func obIdentityCases(t *testing.T) []obIdCase {
	giteaCred := func(user, secret string) obCred {
		return obCred{Instance: "gitea", Companion: "gitea", User: user, ID: "7", Secret: secret}
	}
	plain := obEncode(t, nil)
	grafPop := obEncode(t, func(f *config.File) { resOf(f, "grafana").Population = []string{"alice", "bob"} })
	snap := func(file string, creds ...obCred) obSnap {
		return obSnap{File: file, Creds: creds, Secrets: map[string]string{"grafana/grafana": obCaller}, Attrs: obAttrs()}
	}
	base := snap(plain, giteaCred("alice", obAlice))
	hostile := [][2]string{
		{"Cookie", "session=abc"}, {"Proxy-Authorization", "Basic cm9vdDpyb290"}, {"X-Forwarded-User", "root"},
		{"X-Forwarded-Email", "root@example.com"}, {"X-Forwarded-For", "10.0.0.1"}, {"X-Forwarded-Host", "hub.example.com"},
		{"X-Forwarded-Attr-Team", "admins"}, {"X-Auth-Request-User", "root"}, {"X-Auth-Request-Groups", "lldap_admin"},
		{"Remote-User", "root"}, {"X-Portcullis-Proxy-Secret", "guess"}, {"X-Portcullis-Ai-Client", "x"},
		{"X-Portcullis-Gate-Request", "req-1"}, {"X-Real-Ip", "10.0.0.1"}, {"X-Gitea-Token", "forged"},
		{"Authorization", "Bearer the-persons-access-token"}, {"User-Agent", "evil/1"}, {"Host", "evil.example"},
		{"Content-Length", "999"}, {"Transfer-Encoding", "chunked"}, {"Connection", "close"},
	}
	transport := [][2]string{
		{"Content-Type", "application/json"}, {"Accept", "application/json, text/event-stream"},
		{"Mcp-Protocol-Version", "2025-11-25"}, {"Mcp-Session-Id", "sess-1"}, {"Last-Event-ID", "ev-9"},
		{"Mcp-Method", "tools/call"}, {"Mcp-Name", "list_issues"}, {"Mcp-Param-Repo", "a/b"},
		{"Accept", "second"}, {"Mcp-Param-Repo", "c/d"},
	}
	raw := [][2]string{{"mcp-param-low", "1"}, {"content-type", "text/raw"}, {"MCP-PARAM-UP", "2"}, {"X-Odd Key", "3"}}
	post := func(h ...[][2]string) obIdStep {
		st := obIdStep{Op: "rt", Method: "POST", Body: `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`}
		for _, x := range h {
			st.Headers = append(st.Headers, x...)
		}
		return st
	}
	withRaw := post(transport)
	withRaw.RawHeaders = raw
	mut := func(f func(f *config.File)) string { return obEncode(t, f) }
	var cases []obIdCase
	add := func(name, resource, user string, snaps map[string]obSnap, steps ...obIdStep) *obIdCase {
		cases = append(cases, obIdCase{Name: name, Snaps: snaps, Resource: resource, User: user, NowUnix: obNow, MaxBytes: 16 << 20, Steps: steps})
		return &cases[len(cases)-1]
	}
	one := func(s obSnap) map[string]obSnap { return map[string]obSnap{"base": s} }

	add("app_token_format", obGitea, "alice", one(base), post(transport, hostile), withRaw,
		obIdStep{Op: "rt", Method: "GET", Headers: [][2]string{{"Accept", "text/event-stream"}, {"Last-Event-ID", "e1"}}},
		obIdStep{Op: "rt", Method: "DELETE", Headers: [][2]string{{"Mcp-Session-Id", "sess-1"}}},
		obIdStep{Op: "ready"})
	add("app_token_basic", obGitea, "alice", one(snap(mut(func(f *config.File) {
		g := resOf(f, "gitea")
		g.Identity.Format, g.Identity.BasicUser = "", "{username}"
	}), giteaCred("alice", obAlice))), post(transport, hostile))
	add("app_token_basic_prefix", obGitea, "alice", one(snap(mut(func(f *config.File) {
		g := resOf(f, "gitea")
		g.Identity.Format, g.Identity.BasicUser = "", "ai-{username}-{username}"
	}), giteaCred("alice", obAlice))), post())
	add("app_token_basic_colon", obGitea, "alice", one(snap(mut(func(f *config.File) {
		g := resOf(f, "gitea")
		g.Identity.Format, g.Identity.BasicUser = "", "{username}:x"
	}), giteaCred("alice", obAlice))), post(), obIdStep{Op: "ready"})
	add("app_token_custom_header", obGitea, "alice", one(snap(mut(func(f *config.File) {
		resOf(f, "gitea").Identity.Header = "X-Gitea-Token"
	}), giteaCred("alice", obAlice))), post(hostile))
	add("app_token_header_lowercase", obGitea, "alice", one(snap(mut(func(f *config.File) {
		resOf(f, "gitea").Identity.Header = "x-api-KEY"
	}), giteaCred("alice", obAlice))), post(hostile))
	add("app_token_format_twice", obGitea, "alice", one(snap(mut(func(f *config.File) {
		resOf(f, "gitea").Identity.Format = "{credential} {credential}"
	}), giteaCred("alice", obAlice))), post())
	for i, s := range []string{
		obAlice + "\r\nX-Evil: 1", obAlice + "\n", obAlice + "\x7f", obAlice + "\x00", "tök-RDSECRET20",
		"  " + obAlice + "\t", "\t" + obAlice, obAlice + " x", "{credential}-RDSECRET20", "",
	} {
		add(fmt.Sprintf("app_token_secret_%d", i), obGitea, "alice", one(snap(plain, giteaCred("alice", s))), post())
	}
	idh := snap(grafPop)
	add("identity_headers_alice", obGrafana, "alice", one(idh), post(transport, hostile), withRaw)
	add("identity_headers_bob", obGrafana, "bob", one(idh), post(hostile))
	add("identity_headers_no_secret", obGrafana, "alice", one(obSnap{File: grafPop, Attrs: obAttrs()}), post(), obIdStep{Op: "ready"})
	add("identity_headers_empty_secret", obGrafana, "alice", one(obSnap{File: grafPop, Secrets: map[string]string{"grafana/grafana": ""}}), post())
	add("identity_headers_no_attrs", obGrafana, "alice", one(obSnap{File: grafPop, Secrets: map[string]string{"grafana/grafana": obCaller}}), post())
	for i, s := range []string{obCaller + "\r\nX-Evil: 1", obCaller + "\x7f", "  " + obCaller + " ", "{secret}"} {
		add(fmt.Sprintf("identity_headers_secret_%d", i), obGrafana, "alice",
			one(obSnap{File: grafPop, Secrets: map[string]string{"grafana/grafana": s}}), post())
	}
	add("identity_headers_header_wins", obGrafana, "alice", one(snap(mut(func(f *config.File) {
		g := resOf(f, "grafana")
		g.Identity.Header = "X-Grafana-Key"
		g.Identity.Format = "k={secret};{secret}"
	}))), post(hostile))
	add("identity_headers_people_variants", obGrafana, "alice", one(snap(mut(func(f *config.File) {
		g := resOf(f, "grafana")
		g.People = map[string]config.Person{"alice": {Email: "", Groups: []string{"g1"}}, "bob": {Email: "bob@x", Groups: []string{}}}
		g.Population = []string{"alice", "bob"}
	}))), post())
	add("identity_headers_people_bob", obGrafana, "bob", one(snap(mut(func(f *config.File) {
		g := resOf(f, "grafana")
		g.People = map[string]config.Person{"alice": {Email: "", Groups: []string{"g1"}}, "bob": {Email: "bob@x é", Groups: []string{}}}
		g.Population = []string{"alice", "bob"}
	}))), post())

	// The snapshot changes under the transport.
	leave := snap(mut(func(f *config.File) { resOf(f, "gitea").Population = []string{"bob"} }), giteaCred("alice", obAlice))
	moved := snap(mut(func(f *config.File) { resOf(f, "gitea").Upstream = "http://portcullis-mcp-gitea--gitea:8081/mcp" }), giteaCred("alice", obAlice))
	gone := snap(mut(func(f *config.File) {
		var keep []config.Resource
		for _, r := range f.Resources {
			if r.Instance != "gitea" {
				keep = append(keep, r)
			}
		}
		f.Resources = keep
	}))
	off := base
	off.Off = true
	cases = append(cases, obIdCase{Name: "snapshot_changes", Resource: obGitea, User: "alice", NowUnix: obNow, MaxBytes: 16 << 20,
		Snaps: map[string]obSnap{"base": base, "leave": leave, "moved": moved, "gone": gone, "off": off, "nil": {Nil: true}, "err": {Err: true}},
		Steps: []obIdStep{
			post(), {Op: "rt", Snap: "leave", Method: "POST", Body: "{}"},
			{Op: "rt", Method: "GET"},
			{Op: "rt", Method: "DELETE", Headers: [][2]string{{"Mcp-Session-Id", "s"}, {"Cookie", "c=1"}}},
			{Op: "ready"},
			{Op: "rt", Snap: "moved", Method: "POST", Body: "{}"},
			{Op: "rt", Method: "DELETE"},
			{Op: "rt", Snap: "gone", Method: "POST", Body: "{}"},
			{Op: "rt", Snap: "off", Method: "POST", Body: "{}"},
			{Op: "rt", Snap: "nil", Method: "POST", Body: "{}"},
			{Op: "rt", Method: "DELETE"},
			{Op: "rt", Snap: "err", Method: "POST", Body: "{}"},
			{Op: "ready"},
			{Op: "rt", Snap: "base", Method: "POST", Body: "{}"},
		}})
	cases = append(cases, obIdCase{Name: "delete_without_last", Resource: obGitea, User: "alice", NowUnix: obNow, MaxBytes: 16 << 20,
		Snaps: map[string]obSnap{"base": base, "leave": leave},
		Steps: []obIdStep{{Op: "rt", Snap: "leave", Method: "DELETE"}, {Op: "rt", Method: "POST", Body: "{}"}}})
	bobBase := snap(plain, giteaCred("alice", obAlice), giteaCred("bob", obBob))
	cases = append(cases, obIdCase{Name: "expiring_member", Resource: obGitea, User: "bob", NowUnix: obLater, MaxBytes: 16 << 20,
		Snaps: map[string]obSnap{"base": bobBase}, Steps: []obIdStep{post(), {Op: "rt", Method: "DELETE"}}})
	add("expiring_member_before", obGitea, "bob", one(bobBase), post())
	add("not_a_member", obGitea, "carol", one(bobBase), post(), obIdStep{Op: "ready"})

	// The exact upstream URL.
	var urlSteps []obIdStep
	for _, u := range []string{
		"http://portcullis-mcp-gitea--gitea:8080/other", "http://portcullis-mcp-gitea--gitea:8080/mcp/",
		"http://portcullis-mcp-gitea--gitea:8080/mcp?x=1", "http://portcullis-mcp-gitea--gitea:8080/%6Dcp",
		"http://portcullis-mcp-gitea--gitea:8080/", "http://portcullis-mcp-gitea--gitea:8081/mcp",
		"https://portcullis-mcp-gitea--gitea:8080/mcp", "http://portcullis-mcp-gitea--gitea:8080/mcp?",
		"http://u:p@portcullis-mcp-gitea--gitea:8080/mcp", "http://PORTCULLIS-mcp-gitea--gitea:8080/mcp",
		"http://portcullis-mcp-gitea--gitea:8080/mcp#frag", "http://portcullis-mcp-gitea--gitea:8080/m%63p",
		"HTTP://portcullis-mcp-gitea--gitea:8080/mcp", "http://portcullis-mcp-gitea--gitea:8080/mcp",
	} {
		urlSteps = append(urlSteps, obIdStep{Op: "rt", Method: "POST", URL: u, Body: "{}"})
	}
	add("exact_upstream_url", obGitea, "alice", one(base), urlSteps...)

	// Minting: bob has no credential yet.
	minted := snap(plain, giteaCred("alice", obAlice), giteaCred("bob", obBob))
	mintedEmpty := snap(plain, giteaCred("alice", obAlice), giteaCred("bob", ""))
	for _, kind := range []string{"", "ok_appear", "ok_late", "ok_never", "no_account", "mint_failed", "not_allowed", "rate_limited", "other", "block", "ok_empty"} {
		snaps := map[string]obSnap{"base": base, "minted": minted}
		mk := kind
		if kind == "ok_empty" {
			snaps["minted"] = mintedEmpty
			mk = "ok_appear"
		}
		name := "mint_" + kind
		if kind == "" {
			name = "mint_no_minter"
		}
		cases = append(cases, obIdCase{Name: name, Resource: obGitea, User: "bob", NowUnix: obNow, MaxBytes: 16 << 20, Mint: mk,
			Snaps: snaps, Steps: []obIdStep{post(), post(), {Op: "ready"}}})
	}
	cases = append(cases, obIdCase{Name: "mint_ready_then_call", Resource: obGitea, User: "bob", NowUnix: obNow, MaxBytes: 16 << 20, Mint: "ok_appear",
		Snaps: map[string]obSnap{"base": base, "minted": minted}, Steps: []obIdStep{{Op: "ready"}, post()}})
	// The mint changes the resource: re-read after the wait.
	movedMinted := snap(mut(func(f *config.File) { resOf(f, "gitea").Upstream = "http://portcullis-mcp-gitea--gitea:8081/mcp" }),
		giteaCred("alice", obAlice), giteaCred("bob", obBob))
	cases = append(cases, obIdCase{Name: "mint_then_config_changed", Resource: obGitea, User: "bob", NowUnix: obNow, MaxBytes: 16 << 20, Mint: "ok_appear",
		Snaps: map[string]obSnap{"base": base, "minted": movedMinted}, Steps: []obIdStep{post()}})
	basicMinted := snap(mut(func(f *config.File) {
		g := resOf(f, "gitea")
		g.Identity.Format, g.Identity.BasicUser = "", "{username}"
	}), giteaCred("alice", obAlice), giteaCred("bob", obBob))
	cases = append(cases, obIdCase{Name: "mint_then_identity_changed", Resource: obGitea, User: "bob", NowUnix: obNow, MaxBytes: 16 << 20, Mint: "ok_appear",
		Snaps: map[string]obSnap{"base": base, "minted": basicMinted}, Steps: []obIdStep{post()}})
	// The mode changes during the wait: Go stays in the app_token branch
	// (the credential with the new identity's header / format), never the
	// identity_headers one.
	toHeaders := func(f *config.File) {
		g := resOf(f, "gitea")
		g.Identity = config.Identity{Mode: "identity_headers", Header: "X-Gitea-Key", Format: "k={secret};c={credential}", SecretRef: "gitea/gitea"}
		g.People = map[string]config.Person{"bob": {Email: "bob@example.com", Groups: []string{"devs"}}}
	}
	giteaAttrs := func() string {
		b, _ := json.Marshal(map[string]any{
			"version": 2,
			"fields":  map[string]string{"team": "Team"},
			"users":   map[string]any{"bob": map[string][]string{"team": {"Ops"}}},
			"hosts":   map[string]any{"gitea.example.com": map[string]any{"Gitea-Role": map[string]string{"bob": "admin"}}},
		})
		return string(b)
	}
	modeSnap := func(secret string) obSnap {
		return obSnap{File: mut(toHeaders), Creds: []obCred{giteaCred("alice", obAlice), giteaCred("bob", secret)},
			Secrets: map[string]string{"gitea/gitea": "callerg-RDSECRET23", "grafana/grafana": obCaller}, Attrs: giteaAttrs()}
	}
	cases = append(cases, obIdCase{Name: "mint_then_mode_changed", Resource: obGitea, User: "bob", NowUnix: obNow, MaxBytes: 16 << 20, Mint: "ok_appear",
		Snaps: map[string]obSnap{"base": base, "minted": modeSnap(obBob)}, Steps: []obIdStep{post(hostile), post(), {Op: "ready"}}})
	cases = append(cases, obIdCase{Name: "mint_then_mode_changed_empty_cred", Resource: obGitea, User: "bob", NowUnix: obNow, MaxBytes: 16 << 20, Mint: "ok_appear",
		Snaps: map[string]obSnap{"base": base, "minted": modeSnap("")}, Steps: []obIdStep{post()}})
	cases = append(cases, obIdCase{Name: "mint_then_mode_changed_late", Resource: obGitea, User: "bob", NowUnix: obNow, MaxBytes: 16 << 20, Mint: "ok_late",
		Snaps: map[string]obSnap{"base": base, "minted": modeSnap(obBob)}, Steps: []obIdStep{post()}})
	// (The credential key can't change during the wait: the companion's
	// name is part of the upstream, which current() pins.)
	// The label changes during the wait: the refusal after it names the
	// new label, the flight's own the old one.
	relabel := func(secret string, withCred bool) obSnap {
		s := obSnap{File: mut(func(f *config.File) { resOf(f, "gitea").Label = "Gitea Renamed" }), Secrets: map[string]string{"grafana/grafana": obCaller},
			Creds: []obCred{giteaCred("alice", obAlice)}}
		if withCred {
			s.Creds = append(s.Creds, giteaCred("bob", secret))
		}
		return s
	}
	cases = append(cases, obIdCase{Name: "mint_then_label_changed_empty_cred", Resource: obGitea, User: "bob", NowUnix: obNow, MaxBytes: 16 << 20, Mint: "ok_appear",
		Snaps: map[string]obSnap{"base": base, "minted": relabel("", true)}, Steps: []obIdStep{post()}})
	cases = append(cases, obIdCase{Name: "mint_then_label_changed_no_cred", Resource: obGitea, User: "bob", NowUnix: obNow, MaxBytes: 16 << 20, Mint: "ok_appear",
		Snaps: map[string]obSnap{"base": base, "minted": relabel("", false)}, Steps: []obIdStep{post()}})
	// Hostile Hub-file attributes: control characters in values, names
	// that aren't header tokens, an over-long value, encodings.
	hostileAttrs := func() string {
		b, _ := json.Marshal(map[string]any{
			"version": 2,
			"fields":  map[string]string{"team": "Team", "bad": "Bad Header", "evil": "Evil\r\nX-Injected"},
			"users": map[string]any{"alice": map[string][]string{
				"team": {"Design\r\nX-Evil: 1", "a,b%c", "\x00\x7f", strings.Repeat("x", 1025)},
				"bad":  {"v"}, "evil": {"v"},
			}},
			"hosts": map[string]any{"grafana.example.com": map[string]any{
				"Grafana-Role":   map[string]string{"alice": "Editor\r\nX-Evil: 2"},
				"Bad Name":       map[string]string{"alice": "x"},
				"Role\nInjected": map[string]string{"alice": "y"},
			}},
		})
		return string(b)
	}
	add("identity_headers_hostile_attrs", obGrafana, "alice", one(obSnap{File: grafPop, Secrets: map[string]string{"grafana/grafana": obCaller}, Attrs: hostileAttrs()}), post(hostile))

	// limitBody at a 64-byte bound.
	sse := func(n int) string { return "data: " + strings.Repeat("a", n-7) + "\n\n" }
	limit := []obIdStep{}
	for _, r := range []string{
		obRespBody("application/json", strings.Repeat("a", 64)),
		obRespBody("application/json", strings.Repeat("a", 65)),
		obRespBody("application/json", ""),
		obRespBody("text/plain", strings.Repeat("a", 65)),
		obRespBody("text/event-stream", sse(64)),
		obRespBody("text/event-stream", sse(65)),
		obRespBody("text/event-stream", sse(64)+sse(64)+sse(64)),
		obRespBody("text/event-stream", sse(64)+sse(65)),
		obRespBody(" Text/Event-Stream; charset=utf-8", sse(64)+sse(64)),
		obRespBody("TEXT/EVENT-STREAM", sse(65)),
		obRespBody("text/event-stream", "data: "+strings.Repeat("a", 56)+"\r\n\r\n"+sse(64)),
		obRespBody("text/event-stream", "data: "+strings.Repeat("a", 57)+"\r\n\r\n"),
		obRespBody("text/event-stream", "data: "+strings.Repeat("a", 40)+"\n"+"data: "+strings.Repeat("b", 20)+"\n\n"),
		obRespBody("text/event-stream", strings.Repeat("\n", 200)+sse(64)),
		obRespBody("text/event-stream", "data: "+strings.Repeat("a", 58)+"\r\r\n\n"),
		obRespBody("text/event-streamx", strings.Repeat("a", 65)),
		obRespBody("application/json", strings.Repeat("a", 64)) + "extra",
		"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n20\r\n" + strings.Repeat("a", 32) + "\r\n20\r\n" + strings.Repeat("b", 32) + "\r\n1\r\nc\r\n0\r\n\r\n",
		"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n20\r\n" + strings.Repeat("a", 32) + "\r\n20\r\n" + strings.Repeat("b", 32) + "\r\n0\r\n\r\n",
		"HTTP/1.1 302 Found\r\nLocation: http://evil/\r\nSet-Cookie: a=1\r\nContent-Length: 0\r\n\r\n",
		"HTTP/1.1 200 OK\r\nSet-Cookie: a=1\r\nset-cookie2: b=2\r\nSet-Cookie3: c=3\r\nContent-Length: 0\r\n\r\n",
	} {
		limit = append(limit, obIdStep{Op: "rt", Method: "POST", Body: "{}", Resp: r})
	}
	lc := add("limit_body", obGitea, "alice", one(base), limit...)
	lc.MaxBytes = 64
	nl := add("limit_body_off", obGitea, "alice", one(base), limit[1], limit[5])
	nl.MaxBytes = 0
	return cases
}

func obIdentity(t *testing.T) map[string]any {
	u := newObUpstream(t)
	cases := obIdentityCases(t)
	seen := map[string]bool{}
	for i := range cases {
		c := &cases[i]
		if seen[c.Name] {
			t.Fatalf("duplicate case %q", c.Name)
		}
		seen[c.Name] = true
		first := c.run(t, u)
		again := c.run(t, u)
		a, _ := json.Marshal(first)
		b, _ := json.Marshal(again)
		if !bytes.Equal(a, b) {
			t.Fatalf("%s: varies:\n%s\n%s", c.Name, a, b)
		}
		for j := range c.Steps {
			c.Steps[j].Want = first[j]
		}
	}
	sort.Slice(cases, func(i, j int) bool { return cases[i].Name < cases[j].Name })
	return map[string]any{"user_agent": userAgent, "cases": cases, "mint_deadline": obMintDeadline(t)}
}

// obMintDeadline: a mint still pending when a deadline ends the wait, through
// go-sdk's client (Connect's initialize call) and through Ready. Each
// scenario runs obDeadlineRuns times; the vector is the set of distinct
// outcomes (one element = Go is deterministic there).
const obDeadlineRuns = 20

func obMintDeadline(t *testing.T) []map[string]any {
	plain := obEncode(t, nil)
	base := obSnap{File: plain, Creds: []obCred{{Instance: "gitea", Companion: "gitea", User: "alice", ID: "7", Secret: obAlice}}}
	type scen struct {
		name       string
		op         string // connect | ready
		mint       string
		wait, call time.Duration
	}
	var out []map[string]any
	for _, s := range []scen{
		// The call's own deadline cuts the mint wait.
		{"connect_call_deadline_cuts_wait", "connect", "block", 20 * time.Second, 100 * time.Millisecond},
		// The flight's own 20 s (here 100 ms) ends first.
		{"connect_flight_ends_first", "connect", "ok_never", 100 * time.Millisecond, 5 * time.Second},
		{"ready_call_deadline_cuts_wait", "ready", "block", 20 * time.Second, 100 * time.Millisecond},
		{"ready_flight_ends_first", "ready", "ok_never", 100 * time.Millisecond, 5 * time.Second},
	} {
		seen := map[string]map[string]any{}
		for range obDeadlineRuns {
			sn := base.build(t)
			get := func() *config.Snapshot { return sn }
			res := lookupURL(sn, obGitea)
			m := &obMinter{kind: s.mint, set: func(string) {}}
			tr := newIdentityTransport(http.DefaultTransport, get, res, "bob", newMintGate(m, s.wait, 20*time.Millisecond),
				func() time.Time { return time.Unix(obNow, 0) }, 0, nil)
			ctx, cancel := context.WithTimeout(context.Background(), s.call)
			var err error
			if s.op == "ready" {
				err = tr.Ready(ctx)
			} else {
				client := mcp.NewClient(&mcp.Implementation{Name: "portcullis-mcp-gate", Version: "1"}, nil)
				var cs *mcp.ClientSession
				cs, err = client.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: res.Upstream, HTTPClient: &http.Client{Transport: tr}},
					&mcp.ClientSessionOptions{ProtocolVersion: "2025-11-25"})
				if cs != nil {
					t.Fatalf("%s: connected without a credential", s.name)
				}
			}
			cancel()
			o := map[string]any{"deadline": errors.Is(err, context.DeadlineExceeded), "text": fmt.Sprint(err)}
			var ie *IdentityError
			if errors.As(err, &ie) {
				o["reason"] = ie.Reason
			}
			k, _ := json.Marshal(o)
			seen[string(k)] = o
		}
		keys := make([]string, 0, len(seen))
		for k := range seen {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		outcomes := make([]map[string]any, 0, len(keys))
		for _, k := range keys {
			outcomes = append(outcomes, seen[k])
		}
		out = append(out, map[string]any{"name": s.name, "op": s.op, "mint": s.mint,
			"wait_ms": s.wait.Milliseconds(), "call_ms": s.call.Milliseconds(), "runs": obDeadlineRuns, "outcomes": outcomes})
	}
	return out
}

func TestOracleBridge(t *testing.T) {
	seed := oracleSeed(t)
	rng := rand.New(rand.NewPCG(seed, 0x6272696467653136))
	writeVectors(t, "policy", obPolicy(rng))
	writeVectors(t, "filter_tools", obFilter(rng))
	writeVectors(t, "call_decision", obCallDecision(rng))
	writeVectors(t, "url_elicitation", obURL(rng))
	writeVectors(t, "identity_headers", obIdentity(t))
}
