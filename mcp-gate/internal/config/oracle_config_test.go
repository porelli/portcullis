package config

// oracle_config_test.go: the config oracle (Task 8). Three vectors:
//
//   - config_file: DecodeFile over the shared vector and its mutations —
//     every key of every object dropped, nulled, duplicated, case-varied
//     (ASCII and the Unicode folds K / ſ) or given each other JSON type,
//     every list element nulled, dropped, repeated or retyped, every
//     validation rule ± 1 (value cases), the main domain swapped, and the
//     file-level shapes (trailing data, BOM, invalid UTF-8, …) → the error
//     text, or Encode's bytes and each resource's path; plus NormalizeHost,
//     ValidHostname and ValidUsername over host / user strings;
//   - creds_file: DecodeCredFile over the credentials vector the same way,
//     then build() (the store's whole read: off / error / credentials /
//     caller secrets / attributes, and its log lines) over gate,
//     credentials and attributes files with ciphertexts made here from
//     seeded randomness to the gate identity (or another one);
//   - user_attributes: ParseAttributes over documents → the error text, or
//     Headers(host, user) for every query, and its log lines.
//
// Go's map iteration is random where several faults compete (checkShape's
// missing fields, the limits loop, the attribute maps): such cases run
// many times and record every outcome seen (sorted), so Rust's one
// deterministic outcome must be among them (design D3). Every other case
// runs twice and must agree.
//
// Inputs are ageSeg lists (text or hex). Plaintexts never appear in a
// vector, only their sha256; fixture secrets embed RDSECRET<n>.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log"
	"math/rand/v2"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"filippo.io/age"
)

// --- an ordered JSON tree, for mutations ------------------------------------

type ojv struct {
	kind byte // '{', '[' or 0 (a scalar: raw)
	raw  []byte
	keys []string
	vals []*ojv
}

func ojParse(t *testing.T, b []byte) *ojv {
	t.Helper()
	b = bytes.TrimSpace(b)
	if len(b) > 0 && b[0] == '{' {
		dec := json.NewDecoder(bytes.NewReader(b))
		if _, err := dec.Token(); err != nil {
			t.Fatal(err)
		}
		v := &ojv{kind: '{'}
		for dec.More() {
			tok, err := dec.Token()
			if err != nil {
				t.Fatal(err)
			}
			var raw json.RawMessage
			if err := dec.Decode(&raw); err != nil {
				t.Fatal(err)
			}
			v.keys = append(v.keys, tok.(string))
			v.vals = append(v.vals, ojParse(t, raw))
		}
		return v
	}
	if len(b) > 0 && b[0] == '[' {
		var items []json.RawMessage
		if err := json.Unmarshal(b, &items); err != nil {
			t.Fatal(err)
		}
		v := &ojv{kind: '['}
		for _, it := range items {
			v.vals = append(v.vals, ojParse(t, it))
		}
		return v
	}
	return &ojv{raw: bytes.Clone(b)}
}

func (v *ojv) clone() *ojv {
	c := &ojv{kind: v.kind, raw: bytes.Clone(v.raw), keys: append([]string(nil), v.keys...)}
	for _, x := range v.vals {
		c.vals = append(c.vals, x.clone())
	}
	return c
}

func ojKey(k string) []byte {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	_ = e.Encode(k)
	return bytes.TrimSuffix(b.Bytes(), []byte("\n"))
}

func (v *ojv) enc(b *bytes.Buffer) {
	switch v.kind {
	case '{':
		b.WriteByte('{')
		for i, k := range v.keys {
			if i > 0 {
				b.WriteByte(',')
			}
			b.Write(ojKey(k))
			b.WriteByte(':')
			v.vals[i].enc(b)
		}
		b.WriteByte('}')
	case '[':
		b.WriteByte('[')
		for i, x := range v.vals {
			if i > 0 {
				b.WriteByte(',')
			}
			x.enc(b)
		}
		b.WriteByte(']')
	default:
		b.Write(v.raw)
	}
}

func (v *ojv) bytes() []byte {
	var b bytes.Buffer
	v.enc(&b)
	return b.Bytes()
}

// ojKind: the JSON kind of a value ('s'tring, 'n'umber, 'b'ool, null 'z', '{', '[').
func (v *ojv) ojKind() byte {
	if v.kind != 0 {
		return v.kind
	}
	switch c := v.raw[0]; {
	case c == '"':
		return 's'
	case c == 't' || c == 'f':
		return 'b'
	case c == 'n':
		return 'z'
	}
	return 'n'
}

// ojAt walks a dotted path ("resources.0.identity.header").
func ojAt(t *testing.T, v *ojv, path string) *ojv {
	t.Helper()
	if path == "" {
		return v
	}
	for _, step := range strings.Split(path, ".") {
		switch v.kind {
		case '{':
			i := slicesIndex(v.keys, step)
			if i < 0 {
				t.Fatalf("oracle: no key %q in %s", step, path)
			}
			v = v.vals[i]
		case '[':
			n := 0
			for _, c := range step {
				n = n*10 + int(c-'0')
			}
			if n >= len(v.vals) {
				t.Fatalf("oracle: no index %s in %s", step, path)
			}
			v = v.vals[n]
		default:
			t.Fatalf("oracle: %s: a scalar on the way", path)
		}
	}
	return v
}

func slicesIndex(s []string, x string) int {
	for i, y := range s {
		if y == x {
			return i
		}
	}
	return -1
}

// ojSet: a copy of root with the value at path replaced by raw JSON.
func ojSet(t *testing.T, root *ojv, path, raw string) []byte {
	t.Helper()
	c := root.clone()
	dir, last := "", path
	if i := strings.LastIndexByte(path, '.'); i >= 0 {
		dir, last = path[:i], path[i+1:]
	}
	p := ojAt(t, c, dir)
	nv := ojParse(t, []byte(raw))
	switch p.kind {
	case '{':
		i := slicesIndex(p.keys, last)
		if i < 0 {
			p.keys = append(p.keys, last)
			p.vals = append(p.vals, nv)
		} else {
			p.vals[i] = nv
		}
	case '[':
		*ojAt(t, c, path) = *nv
	default:
		t.Fatalf("oracle: %s: not in a container", path)
	}
	return c.bytes()
}

// ojDel: a copy of root without the member at path.
func ojDel(t *testing.T, root *ojv, path string) []byte {
	t.Helper()
	c := root.clone()
	dir, last := "", path
	if i := strings.LastIndexByte(path, '.'); i >= 0 {
		dir, last = path[:i], path[i+1:]
	}
	p := ojAt(t, c, dir)
	i := slicesIndex(p.keys, last)
	if p.kind != '{' || i < 0 {
		t.Fatalf("oracle: ojDel %s", path)
	}
	p.keys = append(p.keys[:i], p.keys[i+1:]...)
	p.vals = append(p.vals[:i], p.vals[i+1:]...)
	return c.bytes()
}

// ojMutations: every member and element of root mutated one at a time.
func ojMutations(t *testing.T, root *ojv) []cfgCase {
	t.Helper()
	var out []cfgCase
	others := []string{`"x"`, `7`, `1.5`, `true`, `[]`, `{}`}
	var walk func(path []int, name string)
	walk = func(path []int, name string) {
		node := root
		for _, i := range path {
			node = node.vals[i]
		}
		for i := range node.vals {
			at := func(c *ojv) *ojv {
				for _, j := range path {
					c = c.vals[j]
				}
				return c
			}
			var child string
			if node.kind == '{' {
				child = name + "." + node.keys[i]
			} else {
				child = name + "[" + itoa(i) + "]"
			}
			mut := func(what string, f func(p *ojv)) {
				c := root.clone()
				f(at(c))
				out = append(out, cfgCase{name: child + " " + what, in: c.bytes()})
			}
			mut("null", func(p *ojv) { p.vals[i] = &ojv{raw: []byte("null")} })
			mut("dropped", func(p *ojv) {
				if p.kind == '{' {
					p.keys = append(p.keys[:i:i], p.keys[i+1:]...)
				}
				p.vals = append(p.vals[:i:i], p.vals[i+1:]...)
			})
			mut("repeated", func(p *ojv) {
				if p.kind == '{' {
					p.keys = append(p.keys[:i+1:i+1], p.keys[i:]...)
				}
				p.vals = append(p.vals[:i+1:i+1], p.vals[i:]...)
				p.vals[i+1] = p.vals[i].clone()
			})
			if node.kind == '{' {
				k := node.keys[i]
				if k != "" && k[0] >= 'a' && k[0] <= 'z' {
					mut("key upper", func(p *ojv) { p.keys[i] = strings.ToUpper(k[:1]) + k[1:] })
					mut("key all upper", func(p *ojv) { p.keys[i] = strings.ToUpper(k) })
				}
				if strings.Contains(k, "k") {
					mut("key kelvin", func(p *ojv) { p.keys[i] = strings.Replace(k, "k", "\u212a", 1) })
				}
				if strings.Contains(k, "s") {
					mut("key long s", func(p *ojv) { p.keys[i] = strings.Replace(k, "s", "\u017f", 1) })
				}
			}
			kind := node.vals[i].ojKind()
			for _, o := range others {
				ov := ojParse(t, []byte(o))
				if ov.ojKind() == kind && !(kind == 'n' && o == "1.5" && !bytes.ContainsAny(node.vals[i].raw, ".eE")) {
					continue
				}
				mut("as "+o, func(p *ojv) { p.vals[i] = ov.clone() })
			}
			if kind == 'n' {
				mut(`as "7"`, func(p *ojv) { p.vals[i] = &ojv{raw: []byte(`"` + string(node.vals[i].raw) + `"`)} })
			}
			if node.vals[i].kind != 0 {
				walk(append(append([]int(nil), path...), i), child)
			}
		}
	}
	walk(nil, "$")
	return out
}

// --- outcomes ----------------------------------------------------------------

type cfgCase struct {
	name  string
	in    []byte
	multi bool // several faults compete: run many times
}

func oracleJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// outcomes runs f 50 times (all equal, or a failure: a D3 case not
// marked multi), or 1000 times for a multi case, and returns the distinct
// outcomes, sorted.
func outcomes(t *testing.T, name string, multi bool, f func() map[string]any) []map[string]any {
	return outcomesN(t, name, multi, 50, f)
}

// outcomesN is outcomes with n runs for a case not marked multi.
func outcomesN(t *testing.T, name string, multi bool, n int, f func() map[string]any) []map[string]any {
	t.Helper()
	if multi {
		n = 1000
	}
	seen := map[string]map[string]any{}
	for range n {
		o := f()
		seen[oracleJSON(t, o)] = o
	}
	if !multi && len(seen) != 1 {
		t.Fatalf("oracle: %s: Go's outcome varies; mark it multi", name)
	}
	keys := make([]string, 0, len(seen))
	for k := range seen {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]map[string]any, 0, len(keys))
	for _, k := range keys {
		out = append(out, seen[k])
	}
	return out
}

func gateOutcome(b []byte) map[string]any {
	f, err := DecodeFile(b)
	if err != nil {
		return map[string]any{"err": err.Error()}
	}
	enc, err := f.Encode()
	if err != nil {
		return map[string]any{"encode_err": err.Error()}
	}
	paths := []string{}
	for i := range f.Resources {
		paths = append(paths, f.Resources[i].Path())
	}
	return map[string]any{"encoded": string(enc), "paths": paths}
}

func credOutcome(b []byte) map[string]any {
	c, err := DecodeCredFile(b)
	if err != nil {
		return map[string]any{"err": err.Error()}
	}
	enc, err := c.Encode()
	if err != nil {
		return map[string]any{"encode_err": err.Error()}
	}
	return map[string]any{"encoded": string(enc)}
}

func runCases(t *testing.T, cases []cfgCase, f func([]byte) map[string]any) []map[string]any {
	t.Helper()
	// Sorted by name: several case tables are map literals, whose order
	// varies from run to run.
	cases = append([]cfgCase(nil), cases...)
	sort.SliceStable(cases, func(i, j int) bool { return cases[i].name < cases[j].name })
	seen := map[string]bool{}
	var out []map[string]any
	for _, c := range cases {
		if seen[c.name] {
			t.Fatalf("oracle: case %q twice", c.name)
		}
		seen[c.name] = true
		in := c.in
		out = append(out, map[string]any{
			"name":     c.name,
			"in":       ageSegs(in),
			"outcomes": outcomes(t, c.name, c.multi, func() map[string]any { return f(in) }),
		})
	}
	return out
}

// --- config_file ---------------------------------------------------------------

func gateValueCases(t *testing.T, base []byte) []cfgCase {
	t.Helper()
	root := ojParse(t, base)
	var out []cfgCase
	set := func(name, path, raw string) {
		out = append(out, cfgCase{name: name, in: ojSet(t, root, path, raw)})
	}
	del := func(name, path string) {
		out = append(out, cfgCase{name: name, in: ojDel(t, root, path)})
	}
	str := func(s string) string { return string(ojKey(s)) }
	list := func(s ...string) string {
		var b []string
		for _, x := range s {
			b = append(b, str(x))
		}
		return "[" + strings.Join(b, ",") + "]"
	}
	ints := []string{"0", "-1", "1", "-0", "2147483647", "2147483648", "9223372036854775807", "9223372036854775808", "-9223372036854775808", "-9223372036854775809", "1.0", "1e2", "1E2", "0.5", "100000000000000000000000"}

	// version, enabled, issuer, main_domain
	for _, v := range append([]string{"2", "3", "2.0", "2e0", `"2"`, "20"}, ints...) {
		set("version "+v, "version", v)
	}
	for _, v := range []string{"false", "0", `"true"`, "1"} {
		set("enabled "+v, "enabled", v)
	}
	for _, v := range []string{"https://auth.example.com/realms/portcullis/", "http://auth.example.com/realms/portcullis", "https://AUTH.example.com/realms/portcullis", "", "https://auth.example.com/realms/Portcullis", "https://auth.example.com./realms/portcullis", " https://auth.example.com/realms/portcullis"} {
		set("issuer "+v, "issuer", str(v))
	}
	for _, v := range []string{"", "EXAMPLE.com", "example.com.", "example..com", "-example.com", "example-.com", "exa_mple.com", "ex\u212ample.com", "localhost"} {
		set("main_domain "+v, "main_domain", str(v))
	}

	// clients
	cl := []string{"ai-chat-mcp", "portcullis-ai-claude", "portcullis-ai-claude-code", "portcullis-ai-generic"}
	add := func(l []string, x ...string) []string { return append(append([]string(nil), l...), x...) }
	for name, l := range map[string][]string{
		"extra last":           add(cl, "zz"),
		"unsorted":             {"portcullis-ai-claude", "ai-chat-mcp", "portcullis-ai-claude-code", "portcullis-ai-generic"},
		"repeated":             add(cl, "portcullis-ai-generic"),
		"empty id":             append([]string{""}, cl...),
		"leading space":        append([]string{" a"}, cl...),
		"trailing space":       add(cl, "zz "),
		"nul":                  add(cl, "zz\x00"),
		"del":                  add(cl, "zz\x7f"),
		"tab inside":           add(cl, "z\tz"),
		"nel":                  add(cl, "zz\u0085"),
		"nbsp lead":            add(cl, "\u00a0zz"),
		"line sep":             add(cl, "zz\u2028"),
		"unicode":              add(cl, "zz\u00e9"),
		"forward-auth":         add(cl, "portcullis-forward-auth"),
		"forward-auth sorted":  {"ai-chat-mcp", "portcullis-ai-claude", "portcullis-ai-claude-code", "portcullis-ai-generic", "portcullis-forward-auth"},
		"fresh-auth sorted":    {"ai-chat-mcp", "portcullis-ai-claude", "portcullis-ai-claude-code", "portcullis-ai-generic", "portcullis-fresh-auth"},
		"fresh-auth case":      add(cl, "portcullis-fresh-auth2"),
		"forward-auth upper":   {"Portcullis-forward-auth", "ai-chat-mcp", "portcullis-ai-claude", "portcullis-ai-claude-code", "portcullis-ai-generic"},
		"missing a resource's": {"ai-chat-mcp", "portcullis-ai-claude", "portcullis-ai-claude-code"},
		"empty":                {},
	} {
		set("clients "+name, "clients", list(l...))
	}

	// allowed_origins
	for _, o := range []string{"https://claude.ai", "https://claude.ai:443", "https://claude.ai:0", "https://claude.ai:1", "https://claude.ai:65535", "https://claude.ai:65536", "https://claude.ai:00443", "https://claude.ai:0443", "https://claude.ai:443x", "https://claude.ai/", "https://Claude.ai", "http://claude.ai", "https://claude.ai.", "https://", "https://[::1]", "https://127.0.0.1", "https://user@claude.ai", "https://claude.ai:", "https://claude.ai:123456", "https://claude.ai:99999", "HTTPS://claude.ai", "https://claude.ai?x", "https://cl\u212aude.ai", "https://-claude.ai", " https://claude.ai"} {
		set("allowed_origins "+o, "allowed_origins", list(o))
	}
	set("allowed_origins repeated", "allowed_origins", list("https://a.example", "https://a.example"))
	set("allowed_origins unsorted", "allowed_origins", list("https://b.example", "https://a.example"))
	set("allowed_origins two", "allowed_origins", list("https://a.example", "https://b.example:8443"))

	// methods
	ms := []string{"passkey_device", "passkey_synced", "security_key", "yubikey_cert"}
	for name, l := range map[string][]string{
		"with password":   {"passkey_device", "passkey_synced", "password", "security_key", "yubikey_cert"},
		"with totp":       {"passkey_device", "passkey_synced", "security_key", "totp", "yubikey_cert"},
		"with browser":    {"browser_cert", "passkey_device", "passkey_synced", "security_key", "yubikey_cert"},
		"all seven":       {"browser_cert", "passkey_device", "passkey_synced", "password", "security_key", "totp", "yubikey_cert"},
		"unknown":         add(ms, "zz"),
		"amr":             append([]string{"hwk"}, ms...),
		"upper":           {"Passkey_device", "passkey_device", "passkey_synced", "security_key", "yubikey_cert"},
		"repeated":        add(ms, "yubikey_cert"),
		"unsorted":        {"passkey_synced", "passkey_device", "security_key", "yubikey_cert"},
		"empty":           {},
		"no yubikey_cert": {"passkey_device", "passkey_synced", "security_key"},
		"family":          append([]string{"family:passkey"}, ms...),
		"empty id":        append([]string{""}, ms...),
	} {
		set("methods "+name, "methods", list(l...))
	}

	// limits
	for _, k := range []string{"resource_rpm", "resource_burst", "person_rpm", "tool_calls_rpm", "confirmations_per_hour", "mints_per_minute", "fanout", "max_request_bytes", "max_result_bytes", "upstream_timeout_s"} {
		for _, v := range ints {
			set("limits."+k+" "+v, "limits."+k, v)
		}
		set("limits."+k+" string", "limits."+k, `"1"`)
		set("limits."+k+" bool", "limits."+k, `true`)
	}
	for _, v := range []string{"3", "4", "5", "8"} {
		set("limits.fanout "+v, "limits.fanout", v)
	}
	for _, kv := range [][2]string{{"max_request_bytes", "8388607"}, {"max_request_bytes", "8388609"}, {"max_result_bytes", "16777215"}, {"max_result_bytes", "16777217"}, {"upstream_timeout_s", "119"}, {"upstream_timeout_s", "121"}, {"max_request_bytes", "8388608.0"}} {
		set("limits."+kv[0]+" "+kv[1], "limits."+kv[0], kv[1])
	}

	// core_hosts
	ch := []string{"auth.example.com", "directory.example.com", "enroll.example.com", "example.com", "hub.example.com", "mcp.example.com", "metrics.example.com", "people.example.com", "traefik.example.com"}
	for i := range ch {
		l := append(append([]string(nil), ch[:i]...), ch[i+1:]...)
		set("core_hosts without "+ch[i], "core_hosts", list(l...))
	}
	set("core_hosts minimal", "core_hosts", list("auth.example.com", "example.com", "hub.example.com", "mcp.example.com", "people.example.com"))
	set("core_hosts extra", "core_hosts", list(add(ch, "zz.example.com")...))
	set("core_hosts upper", "core_hosts", list(append([]string{"A.example.com"}, ch...)...))
	set("core_hosts repeated", "core_hosts", list(add(ch, "traefik.example.com")...))
	set("core_hosts unsorted", "core_hosts", list(append([]string{"example.com"}, ch...)...))
	set("core_hosts trailing dot", "core_hosts", list(add(ch, "zz.example.com.")...))
	set("core_hosts companion's", "core_hosts", list("auth.example.com", "directory.example.com", "enroll.example.com", "example.com", "gitea.example.com", "hub.example.com", "mcp.example.com", "metrics.example.com", "people.example.com", "traefik.example.com"))

	// resources as a whole
	set("resources empty", "resources", `[]`)
	res := ojAt(t, root, "resources")
	swap := root.clone()
	r := ojAt(t, swap, "resources")
	r.vals[0], r.vals[1] = r.vals[1], r.vals[0]
	out = append(out, cfgCase{name: "resources unsorted", in: swap.bytes()})
	dup := root.clone()
	r = ojAt(t, dup, "resources")
	r.vals = append([]*ojv{r.vals[0].clone()}, r.vals...)
	out = append(out, cfgCase{name: "resources repeated", in: dup.bytes()})
	_ = res

	// The companion resources[0] (gitea, app_token) and resources[1]
	// (grafana, identity_headers).
	g := "resources.0."
	gf := "resources.1."
	for _, v := range []string{"Gitea.example.com", "gitea.example.com.", "", "-gitea.example.com", strings.Repeat("a", 63) + ".example.com", strings.Repeat("a", 64) + ".example.com", "gitea.example.com:443", "gi\u212atea.example.com", "gitea"} {
		set("gitea host "+v, g+"host", str(v))
	}
	for _, v := range []string{"https://gitea.example.com/mcp?x=1", "https://gitea.example.com/mcp?", "https://gitea.example.com/mcp#f", "https://gitea.example.com/mcp#", "https://u@gitea.example.com/mcp", "https://u:p@gitea.example.com/mcp", "https://gitea.example.com:443/mcp", "https://gitea.example.com", "https://gitea.example.com/", "https://gitea.example.com/a%2Fb", "https://gitea.example.com/a%20b", "https://gitea.example.com/m%63p", "https://gitea.example.com/mcp/../x", "HTTPS://gitea.example.com/mcp", "https://GITEA.example.com/mcp", "http://gitea.example.com/mcp", "https://gitea.example.com/MCP", "https://gitea.example.com/m cp", "https://gitea.example.com/mcp\u00e9", "https://gitea.example.com/mcp\x00", "https://gitea.example.com/mcp\x7f", "https://gitea.example.com//mcp", "https://gitea.example.com/mcp%", "https://gitea.example.com/mcp%zz", "//gitea.example.com/mcp", "https:gitea.example.com/mcp", "https://gitea.example.com:/mcp", "https://gitea.example.com/a;b", "https://gitea.example.com/a b%20"} {
		set("gitea url "+v, g+"url", str(v))
	}
	for _, v := range []string{"", " Gitea", "Gitea ", "Gi\ttea", "Gi\ntea", "Gitea\u0085", "\u00a0Gitea", "Gitea\u2028", "Gitea\u200b", "G", "Gitea\x7f", "Gitea\u00e9"} {
		set("gitea label "+v, g+"label", str(v))
	}
	for name, v := range map[string]string{
		"not in top":   list("zz"),
		"unsorted":     list("portcullis-ai-claude", "ai-chat-mcp"),
		"repeated":     list("ai-chat-mcp", "ai-chat-mcp"),
		"empty":        list(),
		"one":          list("portcullis-ai-generic"),
		"forward-auth": list("portcullis-forward-auth"),
	} {
		set("gitea clients "+name, g+"clients", v)
	}
	for name, v := range map[string]string{
		"empty":       list(),
		"upper":       list("Alice", "bob"),
		"at":          list("a@b", "bob"),
		"underscore":  list("_a", "bob"),
		"dot lead":    list(".a", "bob"),
		"dash lead":   list("-a", "bob"),
		"digit lead":  list("0x", "bob"),
		"trailing _":  list("a_", "bob"),
		"64 chars":    list(strings.Repeat("a", 64), "bob"),
		"65 chars":    list(strings.Repeat("a", 65), "bob"),
		"unsorted":    list("bob", "alice"),
		"repeated":    list("alice", "bob", "bob"),
		"kelvin":      list("alice", "bob", "\u212aim"),
		"empty user":  list("", "bob"),
		"without bob": list("alice"),
		"space":       list("al ice", "bob"),
	} {
		set("gitea population "+name, g+"population", v)
	}
	for _, v := range []string{"2027-03-31T23:59:59.5Z", "2027-03-31T23:59:59.123456789Z", "2027-03-31T23:59:59.1234567891Z", "2027-03-31T23:59:59+00:00", "2027-03-31T23:59:59+02:00", "2027-03-31T23:59:59-00:00", "2027-03-31T23:59:59z", "2027-03-31t23:59:59Z", "2027-03-31T23:59:60Z", "2027-02-29T00:00:00Z", "2028-02-29T00:00:00Z", "0000-01-01T00:00:00Z", "0001-01-01T00:00:00Z", "9999-12-31T23:59:59Z", "2027-03-31 23:59:59Z", "2027-03-31T23:59:59.Z", "2027-03-31T24:00:00Z", "2027-3-31T23:59:59Z", "2027-03-31T23:59Z", "2027-03-31Z", "Z", "", "2027-03-31T23:59:59ZZ", "2027-03-31T23:59:59.5+00:00Z", " 2027-03-31T23:59:59Z", "2027-03-31T23:59:59,5Z", "+2027-03-31T23:59:59Z", "2027-03-31T23:59:59.000000000Z", "2027-13-01T00:00:00Z", "2027-00-10T00:00:00Z", "2027-03-00T00:00:00Z"} {
		set("gitea expiring "+v, g+"expiring.bob", str(v))
	}
	for _, v := range []string{"7", "true", "[]", "{}", `"2027"`} {
		set("gitea expiring as "+v, g+"expiring.bob", v)
	}
	set("gitea expiring outside", g+"expiring", `{"carol":"2027-03-31T23:59:59Z"}`)
	set("gitea expiring alice", g+"expiring", `{"alice":"2027-03-31T23:59:59Z","bob":"2027-03-31T23:59:59Z"}`)
	set("gitea expiring upper", g+"expiring", `{"Bob":"2027-03-31T23:59:59Z"}`)
	set("gitea expiring empty", g+"expiring", `{}`)
	for name, v := range map[string]string{
		"writes empty pattern":   `{"writes":[""],"confirm":[],"never":[]}`,
		"writes space":           `{"writes":[" a"],"confirm":[],"never":[]}`,
		"confirm control":        `{"writes":[],"confirm":["a\u0001"],"never":[]}`,
		"never trailing space":   `{"writes":[],"confirm":[],"never":["a "]}`,
		"never ok":               `{"writes":[],"confirm":[],"never":["*"]}`,
		"unsorted repeated ok":   `{"writes":["b","a","a"],"confirm":[],"never":[]}`,
		"unicode ok":             `{"writes":["\u00e9"],"confirm":[],"never":[]}`,
		"missing never":          `{"writes":[],"confirm":[]}`,
		"extra key":              `{"writes":[],"confirm":[],"never":[],"ask":[]}`,
		"duplicate writes":       `{"writes":[],"writes":[],"confirm":[],"never":[]}`,
		"writes null element":    `{"writes":[null],"confirm":[],"never":[]}`,
		"writes number element":  `{"writes":[1],"confirm":[],"never":[]}`,
		"writes object element":  `{"writes":[{}],"confirm":[],"never":[]}`,
		"writes nested list":     `{"writes":[[]],"confirm":[],"never":[]}`,
		"never nel":              `{"writes":[],"confirm":[],"never":["\u0085a"]}`,
		"writes a list of lists": `{"writes":[["a"]],"confirm":[],"never":[]}`,
	} {
		set("gitea tools "+name, g+"tools", v)
	}
	set("gitea people empty", g+"people", `{}`)
	set("gitea people alice", g+"people", `{"alice":{"email":"a@b","groups":[]}}`)
	for name, v := range map[string]string{
		"empty":           `{}`,
		"outside":         `{"zed":{"email":"z@b","groups":[]}}`,
		"email newline":   `{"alice":{"email":"a\nb","groups":[]}}`,
		"email del":       `{"alice":{"email":"a\u007f","groups":[]}}`,
		"email empty":     `{"alice":{"email":"","groups":[]}}`,
		"email space":     `{"alice":{"email":" a ","groups":[]}}`,
		"email nel":       `{"alice":{"email":"a\u0085","groups":[]}}`,
		"groups unsorted": `{"alice":{"email":"a@b","groups":["b","a"]}}`,
		"groups repeated": `{"alice":{"email":"a@b","groups":["a","a"]}}`,
		"groups empty id": `{"alice":{"email":"a@b","groups":[""]}}`,
		"groups space":    `{"alice":{"email":"a@b","groups":[" a"]}}`,
		"groups null":     `{"alice":{"email":"a@b","groups":null}}`,
		"missing groups":  `{"alice":{"email":"a@b"}}`,
		"missing email":   `{"alice":{"groups":[]}}`,
		"extra":           `{"alice":{"email":"a@b","groups":[],"name":"A"}}`,
		"upper user":      `{"Alice":{"email":"a@b","groups":[]}}`,
		"person null":     `{"alice":null}`,
		"person list":     `{"alice":[]}`,
		"person string":   `{"alice":"a"}`,
		"email number":    `{"alice":{"email":1,"groups":[]}}`,
		"groups string":   `{"alice":{"email":"a@b","groups":"a"}}`,
		"repeated user":   `{"alice":{"email":"a@b","groups":[]},"alice":{"email":"a@b","groups":[]}}`,
	} {
		set("grafana people "+name, gf+"people", v)
	}
	del("grafana people dropped", gf+"people")
	for _, v := range []string{"authorization", "Cookie", "COOKIE", "cookie", "Host", "X-Forwarded-For", "x-forwarded-", "X-Forwarded", "X-Auth-Request-User", "X-Auth-Request", "Remote-User", "Remote", "X-Portcullis-Foo", "X-Portcullis", "Mcp-Session-Id", "Mcp", "Content-Type", "Accept", "Accept-Encoding", "TE", "Te", "Trailer", "Upgrade", "Connection", "Transfer-Encoding", "Content-Length", "X Foo", "", "X-Foo\u00e9", "X-Foo:", "X-Foo!#$%&'*+.^_|~-", "X-Foo\"", "X-Foo(", "X-Foo/", "X-Foo@", "X-Foo\u212a", "Proxy-Authorization", "X-Real-Ip", "Forwarded"} {
		set("gitea identity.header "+v, g+"identity.header", str(v))
	}
	for name, v := range map[string][2]string{
		"no credential":       {"token", ""},
		"credential only":     {"{credential}", ""},
		"credential upper":    {"{Credential}", ""},
		"control in format":   {"x\x00{credential}", ""},
		"newline in format":   {"x\n{credential}", ""},
		"basic":               {"", "u"},
		"basic control":       {"", "u\x01"},
		"basic and format":    {"token {credential}", "u"},
		"neither":             {"", ""},
		"secret placeholder":  {"token {secret}", ""},
		"nel in format":       {"x\u0085{credential}", ""},
		"del in basic":        {"", "u\x7f"},
		"basic space":         {"", " "},
		"format and basic {}": {"{credential}", "{credential}"},
	} {
		set("gitea identity "+name, g+"identity", `{"mode":"app_token","header":"Authorization","format":`+str(v[0])+`,"basic_user":`+str(v[1])+`,"secret_ref":""}`)
	}
	set("gitea identity secret_ref set", g+"identity", `{"mode":"app_token","header":"Authorization","format":"token {credential}","basic_user":"","secret_ref":"gitea/gitea"}`)
	set("gitea identity identity_headers", g+"identity", `{"mode":"identity_headers","header":"Authorization","format":"Bearer {secret}","basic_user":"","secret_ref":"gitea/gitea"}`)
	for _, v := range []string{"none", "", "App_token", "APP_TOKEN", "identity_header", "basic"} {
		set("gitea identity.mode "+v, g+"identity.mode", str(v))
	}
	for name, v := range map[string][3]string{
		"no secret":        {"Bearer", "", "grafana/grafana"},
		"secret upper":     {"Bearer {Secret}", "", "grafana/grafana"},
		"basic set":        {"Bearer {secret}", "x", "grafana/grafana"},
		"ref other":        {"Bearer {secret}", "", "gitea/gitea"},
		"ref instance":     {"Bearer {secret}", "", "grafana"},
		"ref empty":        {"Bearer {secret}", "", ""},
		"ref upper":        {"Bearer {secret}", "", "Grafana/grafana"},
		"ref trailing":     {"Bearer {secret}", "", "grafana/grafana/"},
		"secret only":      {"{secret}", "", "grafana/grafana"},
		"both placeholder": {"{secret} {credential}", "", "grafana/grafana"},
		"control":          {"Bearer {secret}\x1f", "", "grafana/grafana"},
	} {
		set("grafana identity "+name, gf+"identity", `{"mode":"identity_headers","header":"Authorization","format":`+str(v[0])+`,"basic_user":`+str(v[1])+`,"secret_ref":`+str(v[2])+`}`)
	}
	set("grafana identity app_token", gf+"identity", `{"mode":"app_token","header":"Authorization","format":"token {credential}","basic_user":"","secret_ref":""}`)
	for _, kv := range [][2]string{{"instance", "Gitea"}, {"instance", "gitea-"}, {"instance", "-gitea"}, {"instance", "gi--tea"}, {"instance", ""}, {"instance", "gi-tea"}, {"instance", "gitea2"}, {"companion", "Gitea"}, {"companion", "gi_tea"}, {"companion", ""}, {"companion", "gitea2"}} {
		set("gitea "+kv[0]+" "+kv[1], g+kv[0], str(kv[1]))
	}
	for _, v := range []string{"mcp:gitea.gitea2", "mcp:gitea", "mcp:Gitea.gitea", "mcp:all", "mcp:gitea.gitea ", "", "gitea.gitea"} {
		set("gitea scope "+v, g+"scope", str(v))
	}
	for name, l := range map[string][]string{
		"empty":        {},
		"extra":        {"gitea.example.com", "git.example.com"},
		"extra sorted": {"git.example.com", "gitea.example.com"},
		"repeated":     {"gitea.example.com", "gitea.example.com"},
		"upper":        {"Gitea.example.com"},
		"other only":   {"git.example.com"},
		"apex":         {"example.com", "gitea.example.com"},
		"auth":         {"auth.example.com", "gitea.example.com"},
		"traefik":      {"gitea.example.com", "traefik.example.com"},
		"hub":          {"gitea.example.com", "hub.example.com"},
		"directory":    {"directory.example.com", "gitea.example.com"},
		"enroll":       {"enroll.example.com", "gitea.example.com"},
		"people":       {"gitea.example.com", "people.example.com"},
		"mcp":          {"gitea.example.com", "mcp.example.com"},
		"metrics":      {"gitea.example.com", "metrics.example.com"},
		"other domain": {"gitea.example.com", "gitea.example.org"},
		"trailing dot": {"gitea.example.com", "gitea.example.com."},
	} {
		set("gitea hosts "+name, g+"hosts", list(l...))
	}
	for _, v := range []string{"https://gitea.example.com/", "http://gitea.example.com", "https://git.example.com", "https://gitea.example.com:443", "https://u@gitea.example.com", "", "https://GITEA.example.com", "https://gitea.example.com?x", "https://gitea.example.com#x", "gitea.example.com", "https://gitea.example.com/x", "https://gitea.example.com\x00", "https://gitea.example.com."} {
		set("gitea app_url "+v, g+"app_url", str(v))
	}
	for _, v := range []string{"http://portcullis-mcp-gitea--gitea:0/mcp", "http://portcullis-mcp-gitea--gitea:1/mcp", "http://portcullis-mcp-gitea--gitea:65535/mcp", "http://portcullis-mcp-gitea--gitea:65536/mcp", "http://portcullis-mcp-gitea--gitea:08080/mcp", "http://portcullis-mcp-gitea--gitea:99999/mcp", "http://portcullis-mcp-gitea--gitea:123456/mcp", "http://portcullis-mcp-gitea--gitea:8080", "http://portcullis-mcp-gitea--gitea:8080/", "http://portcullis-mcp-gitea--gitea:8080/mcp?x", "http://portcullis-mcp-gitea--gitea:8080/a b", "http://portcullis-mcp-gitea--gitea:8080/~._-AZaz09/", "http://portcullis-mcp-gitea--gitea:8080/mcp\n", "http://portcullis-mcp-gitea--gitea:8080/mcp%20", "http://portcullis-mcp-gitea--grafana:8080/mcp", "http://portcullis-mcp-grafana--gitea:8080/mcp", "https://portcullis-mcp-gitea--gitea:8080/mcp", "http://portcullis-mcp-gitea--gitea/mcp", "http://portcullis-mcp-gitea-gitea:8080/mcp", "http://portcullis-mcp-gitea--gitea--x:8080/mcp", "HTTP://portcullis-mcp-gitea--gitea:8080/mcp", "http://Portcullis-mcp-gitea--gitea:8080/mcp", "", "http://169.254.169.254/latest", "http://portcullis-mcp-gitea--gitea:8080/mcp\u00e9", "http://portcullis-mcp-gitea--gitea:8080/mcp:x"} {
		set("gitea upstream "+v, g+"upstream", str(v))
	}
	for name, l := range map[string][]string{
		"empty":       {},
		"2025-06-18":  {"2025-06-18"},
		"2025-03-26":  {"2025-03-26"},
		"repeated":    {"2025-11-25", "2025-11-25"},
		"all three":   {"2026-07-28", "2025-11-25", "2025-06-18"},
		"sorted":      {"2025-06-18", "2025-11-25", "2026-07-28"},
		"empty id":    {""},
		"trailing sp": {"2025-11-25 "},
	} {
		set("gitea protocol "+name, g+"protocol", list(l...))
	}
	for _, v := range []string{"read", "", "READ_ONLY", "read_only", "read-write", " read_write"} {
		set("gitea mode "+v, g+"mode", str(v))
	}
	for _, v := range []string{"aggregate", "portcullis_admin", "portcullis_people", "", "Companion", "app"} {
		set("gitea kind "+v, g+"kind", str(v))
	}
	set("gitea aggregate false", g+"aggregate", "false")
	for name, v := range map[string]string{
		"needs certificate": `{"op":"all","items":["security_key","yubikey_cert"]}`,
		"certificate only":  `{"op":"any","items":["yubikey_cert"]}`,
		"cert or key":       `{"op":"any","items":["yubikey_cert","security_key"]}`,
		"leaf not on":       `{"op":"any","items":["password"]}`,
		"totp off":          `{"op":"all","items":["totp","security_key"]}`,
		"a leaf":            `"security_key"`,
		"empty group":       `{"op":"any","items":[]}`,
		"nested certs":      `{"op":"any","items":[{"op":"all","items":["yubikey_cert","passkey_device"]},"yubikey_cert"]}`,
		"nested ok":         `{"op":"all","items":[{"op":"any","items":["yubikey_cert","passkey_device"]},"security_key"]}`,
		"redundant cert":    `{"op":"any","items":["security_key",{"op":"all","items":["security_key","yubikey_cert"]}]}`,
		"number":            `2`,
		"string empty":      `""`,
		"list":              `["security_key"]`,
	} {
		set("gitea rule "+name, g+"rule", v)
	}

	// The Portcullis resources: resources[2] (admin), [3] (aggregate), [4] (people).
	for i, kind := range []string{"admin", "aggregate", "people"} {
		p := "resources." + itoa(2+i) + "."
		for _, kv := range [][2]string{{"instance", `"x"`}, {"companion", `"x"`}, {"app_url", `"https://x.example.com"`}, {"upstream", `"http://portcullis-mcp-x--x:1/"`}, {"mode", `"read_only"`}, {"hosts", `["x.example.com"]`}, {"protocol", `["2025-11-25"]`}, {"identity", `{"mode":"app_token","header":"","format":"","basic_user":"","secret_ref":""}`}, {"identity", `{"mode":"none","header":"x","format":"","basic_user":"","secret_ref":""}`}, {"identity", `{"mode":"none","header":"","format":"","basic_user":"","secret_ref":"x"}`}, {"identity", `{"mode":"","header":"","format":"","basic_user":"","secret_ref":""}`}, {"tools", `{"writes":["x"],"confirm":[],"never":[]}`}, {"tools", `{"writes":[],"confirm":[],"never":["x"]}`}, {"people", `{}`}, {"aggregate", `true`}, {"aggregate", `false`}, {"scope", `"mcp:all"`}, {"scope", `"mcp:portcullis.admin"`}, {"scope", `"mcp:portcullis.people"`}, {"kind", `"companion"`}, {"kind", `"aggregate"`}, {"kind", `"portcullis_admin"`}, {"kind", `"portcullis_people"`}, {"kind", `"Aggregate"`}, {"population", `[]`}, {"clients", `[]`}, {"label", `"x"`}, {"rule", `{"op":"all","items":["security_key","yubikey_cert"]}`}, {"rule", `{"op":"any","items":["yubikey_cert"]}`}, {"rule", `{"op":"any","items":["password"]}`}} {
			set(kind+" "+kv[0]+" "+kv[1], p+kv[0], kv[1])
		}
	}
	set("admin url wrong", "resources.2.url", `"https://hub.example.com/mcp2"`)
	set("aggregate url wrong", "resources.3.url", `"https://mcp.example.com/mcp/"`)
	set("people url path", "resources.4.url", `"https://people.example.com/x"`)
	return out
}

// domainCases: the vector with example.com replaced everywhere.
func domainCases(base []byte) []cfgCase {
	var out []cfgCase
	for _, d := range []string{"example.org", "a.b.c.example.com", "x", "EXAMPLE.com", "example.com.", "ex-ample.com", "-example.com", "example-.com", strings.Repeat("a", 63) + ".com", strings.Repeat("a", 64) + ".com", strings.Repeat("a.", 120) + "example.com", strings.Repeat("a.", 121) + "example.com", "xn--bcher-kva.example", "ex\u212ample.com", "example..com", "123.com", "1.2.3.4", "localhost", "a_b.com", "exam\u00e9ple.com"} {
		out = append(out, cfgCase{name: "domain " + d, in: bytes.ReplaceAll(base, []byte("example.com"), []byte(d))})
	}
	return out
}

func gateShapeCases(t *testing.T, base []byte) []cfgCase {
	t.Helper()
	trimmed := bytes.TrimRight(base, "\n")
	label := []byte(`"label": "Gitea"`)
	cases := []cfgCase{
		{name: "vector", in: base},
		{name: "compact", in: ojParse(t, base).bytes()},
		{name: "no trailing newline", in: trimmed},
		{name: "trailing spaces", in: append(bytes.Clone(base), " \t\r\n "...)},
		{name: "leading spaces", in: append([]byte(" \n\t\r"), base...)},
		{name: "trailing data", in: append(bytes.Clone(base), "{}"...)},
		{name: "trailing comma", in: append(bytes.Clone(trimmed), ","...)},
		{name: "trailing garbage", in: append(bytes.Clone(base), "x"...)},
		{name: "trailing nul", in: append(bytes.Clone(base), 0)},
		{name: "trailing nbsp", in: append(bytes.Clone(base), "\u00a0"...)},
		{name: "bom", in: append([]byte("\xef\xbb\xbf"), base...)},
		{name: "empty", in: []byte{}},
		{name: "spaces only", in: []byte("  \n")},
		{name: "null", in: []byte("null")},
		{name: "null spaced", in: []byte(" null \n")},
		{name: "object", in: []byte("{}"), multi: true},
		{name: "list", in: []byte("[]")},
		{name: "string", in: []byte(`"x"`)},
		{name: "number", in: []byte(`2`)},
		{name: "true", in: []byte(`true`)},
		{name: "truncated", in: base[:len(base)/2]},
		{name: "label invalid utf-8", in: bytes.Replace(base, label, []byte("\"label\": \"Gi\xfftea\""), 1)},
		{name: "label lone surrogate", in: bytes.Replace(base, label, []byte(`"label": "Gi\ud800tea"`), 1)},
		{name: "label overlong", in: bytes.Replace(base, label, []byte("\"label\": \"Gi\xc0\xaftea\""), 1)},
		{name: "label escaped", in: bytes.Replace(base, label, []byte(`"label": "\u0047itea"`), 1)},
		{name: "key escaped", in: bytes.Replace(base, label, []byte(`"\u006cabel": "Gitea"`), 1)},
		{name: "top key escaped", in: bytes.Replace(base, []byte(`"version": 2`), []byte(`"versio\u006e": 2`), 1)},
		{name: "key escaped twice", in: bytes.Replace(base, label, []byte(`"label": "Gitea", "\u006cabel": "Gitea"`), 1)},
		{name: "key escaped solidus", in: bytes.Replace(base, label, []byte(`"label": "Gitea", "a\/b": 1`), 1)},
		{name: "key with quote", in: bytes.Replace(base, label, []byte(`"label": "Gitea", "a\"b": 1`), 1)},
		{name: "map key escaped", in: bytes.Replace(base, []byte(`"bob": "2027-03-31T23:59:59Z"`), []byte(`"b\u006fb": "2027-03-31T23:59:59Z"`), 1)},
		{name: "map key invalid utf-8", in: bytes.Replace(base, []byte(`"bob": "2027-03-31T23:59:59Z"`), []byte("\"bob\": \"2027-03-31T23:59:59Z\", \"\xff\": \"2027-03-31T23:59:59Z\""), 1)},
		{name: "label raw control", in: bytes.Replace(base, label, []byte("\"label\": \"Gi\x01tea\""), 1)},
		{name: "key invalid utf-8", in: bytes.Replace(base, label, []byte("\"label\": \"Gitea\", \"l\xffabel\": 1"), 1)},
		{name: "two invalid keys", in: bytes.Replace(base, label, []byte("\"label\": \"Gitea\", \"\xff\": 1, \"\xfe\": 1"), 1)},
		{name: "deep unknown", in: bytes.Replace(base, label, []byte(`"label": "Gitea", "x": `+strings.Repeat("[", 10001)+strings.Repeat("]", 10001)), 1)},
		{name: "deep label", in: bytes.Replace(base, label, []byte(`"label": `+strings.Repeat("[", 500)+strings.Repeat("]", 500)), 1)},
		{name: "invalid escape", in: bytes.Replace(base, label, []byte(`"label": "Gi\xtea"`), 1)},
		{name: "single quotes", in: bytes.Replace(base, label, []byte(`'label': 'Gitea'`), 1)},
		{name: "comment", in: bytes.Replace(base, label, []byte(`"label": "Gitea" /* x */`), 1)},
		{name: "number leading zero", in: bytes.Replace(base, []byte(`"fanout": 4`), []byte(`"fanout": 04`), 1)},
		{name: "number plus", in: bytes.Replace(base, []byte(`"fanout": 4`), []byte(`"fanout": +4`), 1)},
		{name: "NaN", in: bytes.Replace(base, []byte(`"fanout": 4`), []byte(`"fanout": NaN`), 1)},
	}
	// Several faults compete (Go's map order picks one).
	root := ojParse(t, base)
	two := root.clone()
	for _, k := range []string{"issuer", "methods"} {
		i := slicesIndex(two.keys, k)
		two.keys = append(two.keys[:i], two.keys[i+1:]...)
		two.vals = append(two.vals[:i], two.vals[i+1:]...)
	}
	cases = append(cases, cfgCase{name: "two missing fields", in: two.bytes(), multi: true})
	three := ojParse(t, ojDel(t, ojParse(t, ojDel(t, root, "resources.0.label")), "resources.0.mode"))
	cases = append(cases, cfgCase{name: "two missing resource fields", in: ojDel(t, three, "resources.0.kind"), multi: true})
	lim := ojParse(t, ojSet(t, root, "limits.person_rpm", "0"))
	cases = append(cases, cfgCase{name: "two zero limits", in: ojSet(t, lim, "limits.fanout", "-1"), multi: true})
	cases = append(cases, cfgCase{name: "two expiring outside", in: ojSet(t, root, "resources.0.expiring", `{"carol":"2027-03-31T23:59:59Z","dave":"2027-03-31T23:59:59Z"}`), multi: true})
	cases = append(cases, cfgCase{name: "two people outside", in: ojSet(t, root, "resources.1.people", `{"zed":{"email":"z","groups":[]},"zoe":{"email":"z","groups":[]}}`), multi: true})
	cases = append(cases, cfgCase{name: "people outside and bad email", in: ojSet(t, root, "resources.1.people", `{"alice":{"email":"a\n","groups":[]},"zed":{"email":"z","groups":[]}}`), multi: true})
	cases = append(cases, cfgCase{name: "unknown and missing", in: ojSet(t, ojParse(t, ojDel(t, root, "issuer")), "zz", "1"), multi: true})
	return cases
}

func hostCases() []map[string]any {
	var out []map[string]any
	for _, h := range []string{"", "a", "A", "example.com", "Example.COM", "example.com.", "example.com..", "example.com:443", "example.com:", "example.com:0", "example.com:65536", "example.com:123456", "example.com:x", "example.com:+1", "example.com: 1", "[::1]", "[::1]:443", "1.2.3.4", "1.2.3.4:80", "a..b", ".a", "a.", "-a", "a-", "a-b", "a_b", "a b", strings.Repeat("a", 63), strings.Repeat("a", 64), strings.Repeat("a.", 126) + "a", strings.Repeat("a.", 126) + "ab", strings.Repeat("a.", 127) + "a", "\u212aey.example.com", "\u212aEY.EXAMPLE.COM:8443", "gİtea.example.com", "\u017fome.example.com", "ex\u00e9.com", "EX\u00c9.com", "a:1:2", ":80", "...", ".", "x\x00.com", "Gitea.Example.COM.:443", "gitea.example.com:8443", "a\xff.com", "xn--a.com", "XN--A.COM", "0", "0.0"} {
		out = append(out, map[string]any{
			"in":        ageSegs([]byte(h)),
			"normalize": NormalizeHost(h),
			"hostname":  ValidHostname(h),
			"username":  ValidUsername(h),
		})
	}
	for _, u := range []string{"alice", "a.b-c_d", "0x", strings.Repeat("a", 64), strings.Repeat("a", 65), "a@b", "a+b", ".a", "-a", "_a", "Alice", "", "\u212aim", "b\u00f6b", "a\n", "a ", "ab\x00"} {
		out = append(out, map[string]any{
			"in":        ageSegs([]byte(u)),
			"normalize": NormalizeHost(u),
			"hostname":  ValidHostname(u),
			"username":  ValidUsername(u),
		})
	}
	return out
}

// --- creds_file ---------------------------------------------------------------

func credValueCases(t *testing.T, base []byte) []cfgCase {
	t.Helper()
	root := ojParse(t, base)
	var out []cfgCase
	set := func(name, path, raw string) {
		out = append(out, cfgCase{name: name, in: ojSet(t, root, path, raw)})
	}
	str := func(s string) string { return string(ojKey(s)) }
	for _, v := range []string{"0", "2", `"1"`, "1.0", "-1", "9223372036854775808"} {
		set("version "+v, "version", v)
	}
	c := "credentials.0."
	for _, kv := range [][2]string{{"instance", "Gitea"}, {"instance", ""}, {"instance", "gi--tea"}, {"instance", "zz"}, {"companion", "Gitea"}, {"companion", "gitea-"}, {"companion", "a"}, {"user", "Alice"}, {"user", "a@b"}, {"user", ""}, {"user", strings.Repeat("a", 65)}, {"user", strings.Repeat("a", 64)}, {"user", "\u212aim"}} {
		set("credentials[0] "+kv[0]+" "+kv[1], c+kv[0], str(kv[1]))
	}
	for _, v := range []string{"", "a b", "a/b", ":._-", "A-Z.a_z:0-9", strings.Repeat("x", 128), strings.Repeat("x", 129), "\u00e9", "7\n", "a+b", "a@b", "x\x00"} {
		set("credentials[0] id "+v, c+"id", str(v))
	}
	for _, v := range []string{"2026-11-05T09:30:00.5Z", "2026-11-05T09:30:00+01:00", "2026-11-05T09:30:00", "2026-11-05", "", "2026-11-05T09:30:60Z", "0000-01-01T00:00:00Z"} {
		set("credentials[0] minted_at "+v, c+"minted_at", str(v))
	}
	set("credentials[0] minted_at number", c+"minted_at", "1")
	for _, st := range []string{"active", "revoking", "Active", "", "revoked"} {
		for _, a := range []string{"", "x"} {
			set("credentials[0] state "+st+" age "+a, c+"state", str(st))
			if a == "" {
				out[len(out)-1] = cfgCase{name: "credentials[0] state " + st + " age empty", in: ojSet(t, ojParse(t, ojSet(t, root, c+"state", str(st))), c+"age", `""`)}
			} else {
				out[len(out)-1] = cfgCase{name: "credentials[0] state " + st + " age x", in: ojSet(t, ojParse(t, ojSet(t, root, c+"state", str(st))), c+"age", `"x"`)}
			}
		}
	}
	entry := func(in, co, u, id, st, a string) string {
		return `{"instance":` + str(in) + `,"companion":` + str(co) + `,"user":` + str(u) + `,"id":` + str(id) + `,"minted_at":"2026-11-05T09:30:00Z","state":` + str(st) + `,"age":` + str(a) + `}`
	}
	for name, l := range map[string][]string{
		"same key":           {entry("gitea", "gitea", "alice", "7", "revoking", ""), entry("gitea", "gitea", "alice", "8", "revoking", "")},
		"user order":         {entry("gitea", "gitea", "bob", "7", "revoking", ""), entry("gitea", "gitea", "alice", "8", "revoking", "")},
		"companion order":    {entry("gitea", "zz", "alice", "7", "revoking", ""), entry("gitea", "gitea", "bob", "8", "revoking", "")},
		"instance order":     {entry("zz", "gitea", "alice", "7", "revoking", ""), entry("gitea", "gitea", "bob", "8", "revoking", "")},
		"sorted":             {entry("gitea", "gitea", "alice", "7", "revoking", ""), entry("gitea", "gitea", "bob", "8", "revoking", ""), entry("gitea", "zz", "alice", "9", "revoking", ""), entry("zz", "a", "a", "1", "revoking", "")},
		"empty":              {},
		"same id different":  {entry("gitea", "gitea", "alice", "7", "revoking", ""), entry("gitea", "gitea", "bob", "7", "revoking", "")},
		"prefix instance":    {entry("a", "b-c", "d", "1", "revoking", ""), entry("a-b", "c", "d", "2", "revoking", "")},
		"tuple not text":     {entry("a-b", "c", "d", "1", "revoking", ""), entry("a", "b-c", "d", "2", "revoking", "")},
		"bad second invalid": {entry("gitea", "gitea", "alice", "7", "revoking", ""), entry("gitea", "gitea", "Bob", "8", "revoking", "")},
	} {
		set("credentials "+name, "credentials", "["+strings.Join(l, ",")+"]")
	}
	for _, v := range []string{"grafana", "grafana/", "/grafana", "a/b/c", "Grafana/grafana", "grafana/Grafana", "", "/", "gra fana/x", "a/b"} {
		set("caller_secrets[0] ref "+v, "caller_secrets.0.ref", str(v))
	}
	set("caller_secrets[0] age empty", "caller_secrets.0.age", `""`)
	for name, l := range map[string]string{
		"unsorted": `[{"ref":"b/b","age":"x"},{"ref":"a/a","age":"x"}]`,
		"repeated": `[{"ref":"a/a","age":"x"},{"ref":"a/a","age":"x"}]`,
		"sorted":   `[{"ref":"a-b/a","age":"x"},{"ref":"a/b","age":"x"}]`,
		"empty":    `[]`,
	} {
		set("caller_secrets "+name, "caller_secrets", l)
	}
	return out
}

// buildCase is one store read: the three files (nil = missing; a
// directory where dir is set) and the identity.
type buildCase struct {
	name                string
	gate, creds, attrs  []byte
	gateDir, credsDir   bool
	attrsDir            bool
	noIdentity, other   bool
	gateSegs, credsSegs []ageSeg // instead of gate / creds when set (the large files)
	multi               bool     // Go's outcome depends on map order (D3)
}

// buildOutcomes lays the files out once and runs build on them 50 times
// (2 for the 64 MiB files), 1000 for a multi case: the distinct outcomes,
// sorted.
func buildOutcomes(t *testing.T, c buildCase, k ageKeys) []map[string]any {
	t.Helper()
	n := 50
	if c.gateSegs != nil || c.credsSegs != nil {
		n = 2
	}
	run := buildRunner(t, c, k)
	return outcomesN(t, c.name, c.multi, n, run)
}

func buildRunner(t *testing.T, c buildCase, k ageKeys) func() map[string]any {
	t.Helper()
	dir := t.TempDir()
	p := [3]string{filepath.Join(dir, GateFile), filepath.Join(dir, CredsFile), filepath.Join(dir, AttrsFile)}
	write := func(path string, b []byte, segs []ageSeg, isDir bool) {
		if isDir {
			if err := os.Mkdir(path, 0o750); err != nil {
				t.Fatal(err)
			}
			return
		}
		if segs != nil {
			b = ageJoin(t, segs)
		}
		if b == nil {
			return
		}
		if err := os.WriteFile(path, b, 0o640); err != nil {
			t.Fatal(err)
		}
	}
	write(p[0], c.gate, c.gateSegs, c.gateDir)
	write(p[1], c.creds, c.credsSegs, c.credsDir)
	write(p[2], c.attrs, nil, c.attrsDir)
	var id age.Identity = k.gate
	if c.noIdentity {
		id = nil
	} else if c.other {
		id = k.other
	}
	return func() map[string]any { return buildOnce(t, p, id) }
}

func buildOnce(t *testing.T, p [3]string, id age.Identity) map[string]any {
	t.Helper()
	var buf bytes.Buffer
	log.SetOutput(&buf)
	flags := log.Flags()
	log.SetFlags(0)
	sn := build(p, id)
	log.SetFlags(flags)
	log.SetOutput(os.Stderr)
	o := map[string]any{"off": sn.Off, "file": sn.File != nil, "attrs": sn.Attrs != nil}
	if sn.Err != nil {
		o["err"] = sn.Err.Error()
	}
	if sn.File != nil {
		enc, err := sn.File.Encode()
		if err != nil {
			t.Fatal(err)
		}
		o["file_sha256"] = hex.EncodeToString(sha256Sum(enc))
	}
	var creds []map[string]any
	for key, cr := range sn.Creds {
		creds = append(creds, map[string]any{
			"instance": key.Instance, "companion": key.Companion, "user": key.User,
			"id": cr.ID, "minted_at": cr.MintedAt.Format(time.RFC3339Nano),
			"secret_sha256": hex.EncodeToString(sha256Sum([]byte(cr.Secret))),
			"string":        cr.String(),
		})
	}
	sort.Slice(creds, func(i, j int) bool {
		a, b := creds[i], creds[j]
		return a["instance"].(string)+"\x00"+a["companion"].(string)+"\x00"+a["user"].(string) < b["instance"].(string)+"\x00"+b["companion"].(string)+"\x00"+b["user"].(string)
	})
	o["creds"] = append([]map[string]any{}, creds...)
	secrets := map[string]any{}
	for ref, s := range sn.Secrets {
		secrets[ref] = hex.EncodeToString(sha256Sum([]byte(s)))
	}
	o["secrets"] = secrets
	if sn.Attrs != nil {
		o["headers"] = attrQueries(sn.Attrs, [][2]string{{"gitea.example.com", "alice"}, {"grafana.example.com", "alice"}, {"grafana.example.com", "bob"}})
	}
	lines := []string{}
	if buf.Len() > 0 {
		lines = strings.Split(strings.TrimSuffix(buf.String(), "\n"), "\n")
	}
	o["log"] = lines
	return o
}

func sha256Sum(b []byte) []byte {
	s := sha256.Sum256(b)
	return s[:]
}

func buildCases(t *testing.T, rng *rand.Rand, k ageKeys, gate, creds []byte) []buildCase {
	t.Helper()
	enc := func(pub []byte, pt []byte) string {
		f := ageFile{fileKey: ageBytes(rng, 16), nonce: ageBytes(rng, 16), pt: pt}
		f.stanzas = []ageStanza{ageX25519(t, rng, pub, f.fileKey, nil)}
		return ageArmor(t, f.build(t))
	}
	pt := func(n int, tag string) []byte {
		b := []byte("RDSECRET6-" + tag + "-")
		for len(b) < n {
			b = append(b, "abcdefghijklmnopqrstuvwxyz0123456789"[rng.IntN(36)])
		}
		return b[:n]
	}
	type ce struct{ in, co, u, id, st, age string }
	type se struct{ ref, age string }
	file := func(cs []ce, ss []se) []byte {
		cf := CredFile{Version: 1, Credentials: []CredEntry{}, CallerSecrets: []SecretEntry{}}
		for _, c := range cs {
			tm, err := time.Parse(time.RFC3339Nano, "2026-11-05T09:30:00.25Z")
			if err != nil {
				t.Fatal(err)
			}
			cf.Credentials = append(cf.Credentials, CredEntry{Instance: c.in, Companion: c.co, User: c.u, ID: c.id, MintedAt: Time{tm}, State: c.st, Age: c.age})
		}
		for _, s := range ss {
			cf.CallerSecrets = append(cf.CallerSecrets, SecretEntry{Ref: s.ref, Age: s.age})
		}
		b, err := cf.Encode()
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	gp, op := k.gatePub, k.otherP
	alice := enc(gp, pt(40, "alice"))
	caller := enc(gp, pt(48, "caller"))
	good := file([]ce{{"gitea", "gitea", "alice", "7", "active", alice}, {"gitea", "gitea", "carol", "4", "revoking", ""}}, []se{{"grafana/grafana", caller}})
	disabled := bytes.Replace(gate, []byte(`"enabled": true`), []byte(`"enabled": false`), 1)
	attrs := []byte(`{"version":2,"fields":{"team":"Team","Bad":"Bad"},"users":{"alice":{"team":["A, B","100%"]}},"hosts":{"grafana.example.com":{"Grafana-Role":{"Alice":"Admin"}},"Bad.example.com":{}}}`)
	one := func(name string, ptx []byte, toOther bool, callerSecret bool) buildCase {
		pub := gp
		if toOther {
			pub = op
		}
		if callerSecret {
			return buildCase{name: name, gate: gate, creds: file(nil, []se{{"grafana/grafana", enc(pub, ptx)}})}
		}
		return buildCase{name: name, gate: gate, creds: file([]ce{{"gitea", "gitea", "alice", "7", "active", enc(pub, ptx)}}, nil)}
	}
	cases := []buildCase{
		{name: "all missing"},
		{name: "gate only", gate: gate},
		{name: "gate disabled", gate: disabled},
		{name: "gate disabled, bad creds", gate: disabled, creds: []byte("{")},
		{name: "gate is a directory", gateDir: true},
		{name: "gate truncated", gate: gate[:len(gate)/2]},
		{name: "gate and creds", gate: gate, creds: good},
		{name: "gate and creds, no identity", gate: gate, creds: good, noIdentity: true},
		{name: "gate and creds, other identity", gate: gate, creds: good, other: true},
		{name: "no identity, nothing to decrypt", gate: gate, creds: file([]ce{{"gitea", "gitea", "carol", "4", "revoking", ""}}, nil), noIdentity: true},
		{name: "creds missing", gate: gate},
		{name: "creds is a directory", gate: gate, credsDir: true},
		{name: "creds corrupt", gate: gate, creds: []byte("{")},
		{name: "creds vector", gate: gate, creds: creds},
		{name: "creds empty object", gate: gate, creds: []byte("{}"), multi: true},
		{name: "creds empty file", gate: gate, creds: []byte{}},
		{name: "second entry other recipient", gate: gate, creds: file([]ce{{"gitea", "gitea", "alice", "7", "active", alice}, {"gitea", "gitea", "bob", "8", "active", enc(op, pt(40, "bob"))}}, nil)},
		{name: "unknown resource ignored", gate: gate, creds: file([]ce{{"gitea", "gitea", "alice", "7", "active", alice}, {"nextcloud", "nextcloud", "alice", "9", "active", enc(op, pt(20, "nc"))}}, []se{{"wiki/wiki", enc(op, pt(20, "wiki"))}})},
		{name: "unknown resource garbage age", gate: gate, creds: file([]ce{{"nextcloud", "nextcloud", "alice", "9", "active", "garbage"}}, []se{{"wiki/wiki", "garbage"}})},
		{name: "non-companion ref ignored", gate: gate, creds: file(nil, []se{{"portcullis/admin", "garbage"}})},
		{name: "caller secret of app_token ignored", gate: gate, creds: file(nil, []se{{"gitea/gitea", "garbage"}})},
		{name: "caller secret of identity_headers", gate: gate, creds: file(nil, []se{{"grafana/grafana", caller}})},
		{name: "caller secret garbage", gate: gate, creds: file(nil, []se{{"grafana/grafana", "garbage"}})},
		{name: "caller secret other recipient", gate: gate, creds: file(nil, []se{{"grafana/grafana", enc(op, pt(30, "x"))}})},
		{name: "caller secret no identity", gate: gate, creds: file(nil, []se{{"grafana/grafana", caller}}), noIdentity: true},
		{name: "credential of identity_headers companion", gate: gate, creds: file([]ce{{"grafana", "grafana", "alice", "3", "active", enc(gp, pt(30, "gf"))}}, nil)},
		{name: "credential garbage age", gate: gate, creds: file([]ce{{"gitea", "gitea", "alice", "7", "active", "garbage"}}, nil)},
		{name: "credential revoking with no age", gate: gate, creds: file([]ce{{"gitea", "gitea", "alice", "7", "revoking", ""}}, nil)},
		{name: "credential for user outside population", gate: gate, creds: file([]ce{{"gitea", "gitea", "zed", "7", "active", alice}}, nil)},
		{name: "two credentials", gate: gate, creds: file([]ce{{"gitea", "gitea", "alice", "7", "active", alice}, {"gitea", "gitea", "bob", "8", "active", enc(gp, pt(33, "bob"))}}, nil)},
		{name: "gate fine, attrs", gate: gate, creds: good, attrs: attrs},
		{name: "attrs corrupt", gate: gate, attrs: []byte("{")},
		{name: "attrs version 1", gate: gate, attrs: []byte(`{"version":1}`)},
		{name: "attrs is a directory", gate: gate, attrsDir: true},
		{name: "attrs with gate disabled", gate: disabled, attrs: attrs},
		{name: "attrs with creds error", gate: gate, creds: []byte("{"), attrs: []byte("{")},
		{name: "attrs two fields one header", gate: gate, attrs: []byte(`{"version":2,"fields":{"a":"X","b":"x"}}`)},
		{name: "gate exactly 64 MiB", gateSegs: []ageSeg{{Text: string(trimmedTo(gate))}, {Text: " ", Count: 64<<20 - len(trimmedTo(gate))}}},
		{name: "gate 64 MiB + 1", gateSegs: []ageSeg{{Text: string(trimmedTo(gate))}, {Text: " ", Count: 64<<20 + 1 - len(trimmedTo(gate))}}},
		{name: "creds 64 MiB + 1", gate: gate, credsSegs: []ageSeg{{Text: string(good)}, {Text: " ", Count: 64<<20 + 1 - len(good)}}},
	}
	for _, p := range []struct {
		name string
		b    []byte
	}{
		{"empty", []byte{}},
		{"one byte", []byte("a")},
		{"newline", []byte("RDSECRET6-a\nb")},
		{"carriage return", []byte("RDSECRET6-a\r")},
		{"nul", []byte("RDSECRET6-\x00")},
		{"tab", []byte("RDSECRET6-\t")},
		{"unit separator", []byte("RDSECRET6-\x1f")},
		{"del", []byte("RDSECRET6-\x7f")},
		{"space", []byte(" RDSECRET6 ")},
		{"nel", []byte("RDSECRET6-\u0085")},
		{"line separator", []byte("RDSECRET6-\u2028")},
		{"unicode", []byte("RDSECRET6-\u00e9\u4e16")},
		{"invalid utf-8", []byte("RDSECRET6-\xff")},
		{"cut rune", []byte("RDSECRET6-\xe4\xb8")},
		{"surrogate bytes", []byte("RDSECRET6-\xed\xa0\x80")},
		{"bom", []byte("\xef\xbb\xbfRDSECRET6")},
		{"64 KiB", pt(64<<10, "max")},
		{"64 KiB + 1", pt(64<<10+1, "over")},
	} {
		cases = append(cases, one("credential plaintext "+p.name, p.b, false, false))
		cases = append(cases, one("caller secret plaintext "+p.name, p.b, false, true))
	}
	return cases
}

// trimmedTo: the vector without its trailing newline (padding follows).
func trimmedTo(b []byte) []byte { return bytes.TrimRight(b, "\n") }

// --- user_attributes -----------------------------------------------------------

func attrQueries(a *Attributes, qs [][2]string) [][][2]string {
	out := [][][2]string{}
	for _, q := range qs {
		hs := [][2]string{}
		for _, h := range a.Headers(q[0], q[1]) {
			hs = append(hs, [2]string{h.Name, h.Value})
		}
		out = append(out, hs)
	}
	return out
}

func attrCaseQueries(doc []byte) [][2]string {
	hosts := map[string]bool{"gitea.example.com": true, "grafana.example.com": true, "other.example.com": true}
	users := map[string]bool{"alice": true, "bob": true, "nobody": true, "": true}
	var loose struct {
		Users map[string]json.RawMessage            `json:"users"`
		Hosts map[string]map[string]json.RawMessage `json:"hosts"`
	}
	if json.Unmarshal(doc, &loose) == nil {
		for u := range loose.Users {
			users[u] = true
			users[strings.ToLower(strings.TrimSpace(u))] = true
		}
		for h, byHdr := range loose.Hosts {
			hosts[h] = true
			for _, raw := range byHdr {
				var m map[string]json.RawMessage
				if json.Unmarshal(raw, &m) == nil {
					for u := range m {
						users[u] = true
						users[strings.ToLower(strings.TrimSpace(u))] = true
					}
				}
			}
		}
	}
	var hl, ul []string
	for h := range hosts {
		hl = append(hl, h)
	}
	for u := range users {
		ul = append(ul, u)
	}
	sort.Strings(hl)
	sort.Strings(ul)
	var out [][2]string
	for _, h := range hl {
		for _, u := range ul {
			out = append(out, [2]string{h, u})
		}
	}
	return out
}

func attrOutcome(doc []byte, qs [][2]string) map[string]any {
	var buf bytes.Buffer
	log.SetOutput(&buf)
	flags := log.Flags()
	log.SetFlags(0)
	a, err := ParseAttributes(doc)
	log.SetFlags(flags)
	log.SetOutput(os.Stderr)
	lines := []string{}
	if buf.Len() > 0 {
		lines = strings.Split(strings.TrimSuffix(buf.String(), "\n"), "\n")
	}
	// Go logs in map order: compared as a sorted list.
	sort.Strings(lines)
	o := map[string]any{"log": lines}
	if err != nil {
		o["err"] = err.Error()
		return o
	}
	o["headers"] = attrQueries(a, qs)
	return o
}

func attrDocs(t *testing.T, rng *rand.Rand) []cfgCase {
	t.Helper()
	base := `{"version":2,"fields":{"team":"Team","cost_center":"Cost-Center","Bad":"Bad"},"users":{"alice":{"team":["A, B","100%"],"cost_center":["CC-1"],"Bad":["x"]}},"hosts":{"grafana.example.com":{"Grafana-Role":{"Alice":"Admin"},"Team":{}}}}`
	docs := map[string]string{
		"go test":                     base,
		"version 1":                   `{"version":1}`,
		"version 3":                   `{"version":3}`,
		"version missing":             `{"fields":{}}`,
		"version null":                `{"version":null}`,
		"version string":              `{"version":"2"}`,
		"version float":               `{"version":2.0}`,
		"version 2e0":                 `{"version":2e0}`,
		"version upper key":           `{"VERSION":2}`,
		"version repeated":            `{"version":1,"version":2}`,
		"version repeated back":       `{"version":2,"version":1}`,
		"version folded twice":        `{"version":2,"Version":1}`,
		"version kelvin-free fold":    `{"verſion":2}`,
		"only version":                `{"version":2}`,
		"empty object":                `{}`,
		"null":                        `null`,
		"list":                        `[]`,
		"string":                      `"x"`,
		"empty":                       ``,
		"truncated":                   `{"version":2`,
		"trailing data":               `{"version":2}{}`,
		"trailing space":              "{\"version\":2}\n ",
		"invalid utf-8":               "{\"version\":2,\"fields\":{\"team\":\"T\xffeam\"}}",
		"unknown top key":             `{"version":2,"extra":[1,2]}`,
		"fields null":                 `{"version":2,"fields":null,"users":{"alice":{"team":["x"]}}}`,
		"fields wrong type":           `{"version":2,"fields":[]}`,
		"field value null":            `{"version":2,"fields":{"team":null},"users":{"alice":{"team":["x"]}}}`,
		"field value number":          `{"version":2,"fields":{"team":1}}`,
		"field name 31":               `{"version":2,"fields":{"` + strings.Repeat("a", 31) + `":"A"},"users":{"alice":{"` + strings.Repeat("a", 31) + `":["x"]}}}`,
		"field name 32":               `{"version":2,"fields":{"` + strings.Repeat("a", 32) + `":"A"},"users":{"alice":{"` + strings.Repeat("a", 32) + `":["x"]}}}`,
		"field name shapes":           `{"version":2,"fields":{"a_b":"A","a__b":"B","a_":"C","1a":"D","a1_2":"E","_a":"F","A":"G","a-b":"H","\u212a":"I"},"users":{"alice":{"a_b":["1"],"a__b":["2"],"a_":["3"],"1a":["4"],"a1_2":["5"],"_a":["6"],"A":["7"],"a-b":["8"],"\u212a":["9"]}}}`,
		"header shapes":               `{"version":2,"fields":{"a":"A-","b":"-B","c":"C--D","d":"D_E","e":"E.F","f":"","g":"G1-2h","h":"\u212a","i":"` + strings.Repeat("A-", 30) + `A","j":"` + strings.Repeat("A-", 31) + `A"},"users":{"alice":{"a":["1"],"b":["2"],"c":["3"],"d":["4"],"e":["5"],"f":["6"],"g":["7"],"h":["8"],"i":["9"],"j":["10"]}}}`,
		"two fields one header":       `{"version":2,"fields":{"a":"Team","b":"team"}}`,
		"two fields one header + bad": `{"version":2,"fields":{"a":"Team","b":"team","C":"X","D":"Y"}}`,
		"one field repeated":          `{"version":2,"fields":{"a":"Team","a":"Other"},"users":{"alice":{"a":["x"]}}}`,
		"field folded key":            `{"version":2,"Fields":{"a":"Team"},"users":{"alice":{"a":["x"]}}}`,
		"users null":                  `{"version":2,"fields":{"a":"A"},"users":null}`,
		"user null":                   `{"version":2,"fields":{"a":"A"},"users":{"alice":null}}`,
		"user values null":            `{"version":2,"fields":{"a":"A"},"users":{"alice":{"a":null}}}`,
		"user value null element":     `{"version":2,"fields":{"a":"A"},"users":{"alice":{"a":[null,"x"]}}}`,
		"user value number element":   `{"version":2,"fields":{"a":"A"},"users":{"alice":{"a":[1]}}}`,
		"user value string":           `{"version":2,"fields":{"a":"A"},"users":{"alice":{"a":"x"}}}`,
		"user unknown field":          `{"version":2,"fields":{"a":"A"},"users":{"alice":{"b":["x"]}}}`,
		"user values cleaned":         `{"version":2,"fields":{"a":"A","b":"B"},"users":{"alice":{"a":["x\u0000y","\u001f","\u007f","a\tb","\n","é,%"],"b":["\u0001"]}}}`,
		"user value 1024":             `{"version":2,"fields":{"a":"A"},"users":{"alice":{"a":["` + strings.Repeat("v", 1024) + `","w"]}}}`,
		"user value 1025":             `{"version":2,"fields":{"a":"A"},"users":{"alice":{"a":["` + strings.Repeat("v", 1025) + `","w"]}}}`,
		"user value 1025 cleaned":     `{"version":2,"fields":{"a":"A"},"users":{"alice":{"a":["` + strings.Repeat("v", 1024) + `\u0001"]}}}`,
		"user value 1024 runes":       `{"version":2,"fields":{"a":"A"},"users":{"alice":{"a":["` + strings.Repeat("\u00e9", 512) + `","` + strings.Repeat("\u00e9", 513) + `"]}}}`,
		"user value nel kept":         `{"version":2,"fields":{"a":"A"},"users":{"alice":{"a":["x\u0085y"]}}}`,
		"user value empty list":       `{"version":2,"fields":{"a":"A"},"users":{"alice":{"a":[]}}}`,
		"user value empty string":     `{"version":2,"fields":{"a":"A"},"users":{"alice":{"a":[""]}}}`,
		"user key folded":             `{"version":2,"fields":{"a":"A"},"users":{" Alice ":{"a":["x"]}}}`,
		"user key kelvin":             `{"version":2,"fields":{"a":"A"},"users":{"\u212aim":{"a":["x"]}}}`,
		"user key nbsp":               `{"version":2,"fields":{"a":"A"},"users":{"\u00a0alice\u3000":{"a":["x"]}}}`,
		"user keys collide":           `{"version":2,"fields":{"a":"A"},"users":{"Alice":{"a":["1"]},"alice":{"a":["2"]}}}`,
		"user keys collide one empty": `{"version":2,"fields":{"a":"A"},"users":{"Alice":{"a":[]},"alice":{"a":["2"]}}}`,
		"user key repeated":           `{"version":2,"fields":{"a":"A"},"users":{"alice":{"a":["1"]},"alice":{"a":["2"]}}}`,
		"user field repeated":         `{"version":2,"fields":{"a":"A"},"users":{"alice":{"a":["1"],"a":["2"]}}}`,
		"user many fields":            `{"version":2,"fields":{"b":"Zeta","a":"Alpha","c":"Mid"},"users":{"alice":{"a":["1"],"b":["2"],"c":["3"]}}}`,
		"hosts null":                  `{"version":2,"hosts":null}`,
		"host null":                   `{"version":2,"hosts":{"gitea.example.com":null}}`,
		"host header null":            `{"version":2,"hosts":{"gitea.example.com":{"X":null}}}`,
		"host value null":             `{"version":2,"hosts":{"gitea.example.com":{"X":{"alice":null}}}}`,
		"host value number":           `{"version":2,"hosts":{"gitea.example.com":{"X":{"alice":1}}}}`,
		"host invalid":                `{"version":2,"hosts":{"Gitea.example.com":{"X":{"alice":"1"}},"gitea.example.com.":{"X":{"alice":"1"}},"gitea.example.com":{"Y":{"alice":"2"}}}}`,
		"host header invalid":         `{"version":2,"hosts":{"gitea.example.com":{"X_Y":{"alice":"1"},"Z":{"alice":"2"}}}}`,
		"host header twice":           `{"version":2,"hosts":{"gitea.example.com":{"X":{"alice":"1"},"x":{"bob":"2"}}}}`,
		"host header repeated":        `{"version":2,"hosts":{"gitea.example.com":{"X":{"alice":"1"},"X":{"bob":"2"}}}}`,
		"host user twice":             `{"version":2,"hosts":{"gitea.example.com":{"X":{"alice":"1","Alice":"2"}}}}`,
		"host user twice spaces":      `{"version":2,"hosts":{"gitea.example.com":{"X":{"alice":"1"," alice":"2"}}}}`,
		"host user repeated":          `{"version":2,"hosts":{"gitea.example.com":{"X":{"alice":"1","alice":"2"}}}}`,
		"host both errors":            `{"version":2,"hosts":{"a.example.com":{"X":{"alice":"1"},"x":{"bob":"2"}},"b.example.com":{"Y":{"alice":"1","ALICE":"2"}}}}`,
		"host value cleaned":          `{"version":2,"hosts":{"gitea.example.com":{"X":{"alice":"a\u0000b","bob":"\u0001","carol":"` + strings.Repeat("v", 1025) + `","dave":"a,b%"}}}}`,
		"host declares field header":  `{"version":2,"fields":{"team":"Team","role":"Role"},"users":{"alice":{"team":["t"],"role":["r"]}},"hosts":{"gitea.example.com":{"TEAM":{"bob":"x"}}}}`,
		"host declares, user missing": `{"version":2,"fields":{"team":"Team"},"users":{"alice":{"team":["t"]}},"hosts":{"gitea.example.com":{"Team":{}}}}`,
		"host headers sorted":         `{"version":2,"hosts":{"gitea.example.com":{"Zed":{"alice":"1"},"Alpha":{"alice":"2"},"mid":{"alice":"3"}}}}`,
		"host and field same name":    `{"version":2,"fields":{"x":"Role"},"users":{"alice":{"x":["f"]}},"hosts":{"gitea.example.com":{"Role":{"alice":"h"}}}}`,
		"host kelvin":                 `{"version":2,"hosts":{"\u212a.example.com":{"X":{"alice":"1"}}}}`,
		"host user kelvin":            `{"version":2,"hosts":{"gitea.example.com":{"X":{"\u212aim":"1"}}}}`,
		"case-insensitive keys":       `{"Version":2,"FIELDS":{"a":"A"},"Users":{"alice":{"a":["x"]}},"HOSTS":{"gitea.example.com":{"X":{"alice":"1"}}}}`,
		"type error late":             `{"version":2,"fields":{"a":"A"},"users":{"alice":{"a":["x"]}},"hosts":5}`,
		"deep":                        `{"version":2,"x":` + strings.Repeat("[", 10001) + strings.Repeat("]", 10001) + `}`,
	}
	var out []cfgCase
	for name, d := range docs {
		out = append(out, cfgCase{name: name, in: []byte(d), multi: true})
	}
	// Seeded documents: random fields, users and hosts from small pools.
	names := []string{"team", "cost_center", "Bad", "a", "role", "x_y", "z"}
	headers := []string{"Team", "TEAM", "Cost-Center", "Role", "Bad_H", "X", "x", "Z-1"}
	users := []string{"alice", "Alice", " bob", "bob", "carol", "\u212aim", "kim"}
	vals := []string{"v", "a,b", "100%", "\u0001", "", "x\ny", "\u00e9"}
	hosts := []string{"gitea.example.com", "grafana.example.com", "Bad.example.com", "x.example.com"}
	pick := func(l []string) string { return l[rng.IntN(len(l))] }
	for i := range 60 {
		var b strings.Builder
		b.WriteString(`{"version":2,"fields":{`)
		for j := range rng.IntN(4) {
			if j > 0 {
				b.WriteByte(',')
			}
			b.WriteString(string(ojKey(pick(names))) + ":" + string(ojKey(pick(headers))))
		}
		b.WriteString(`},"users":{`)
		for j := range rng.IntN(4) {
			if j > 0 {
				b.WriteByte(',')
			}
			b.WriteString(string(ojKey(pick(users))) + ":{")
			for k := range rng.IntN(3) {
				if k > 0 {
					b.WriteByte(',')
				}
				b.WriteString(string(ojKey(pick(names))) + ":[" + string(ojKey(pick(vals))) + "," + string(ojKey(pick(vals))) + "]")
			}
			b.WriteByte('}')
		}
		b.WriteString(`},"hosts":{`)
		for j := range rng.IntN(3) {
			if j > 0 {
				b.WriteByte(',')
			}
			b.WriteString(string(ojKey(pick(hosts))) + ":{")
			for k := range rng.IntN(3) {
				if k > 0 {
					b.WriteByte(',')
				}
				b.WriteString(string(ojKey(pick(headers))) + ":{" + string(ojKey(pick(users))) + ":" + string(ojKey(pick(vals))) + "}")
			}
			b.WriteByte('}')
		}
		b.WriteString(`}}`)
		out = append(out, cfgCase{name: "seeded " + itoa(i), in: []byte(b.String()), multi: true})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].name < out[j].name })
	return out
}

// --- the generator ---------------------------------------------------------------

func TestOracleConfig(t *testing.T) {
	seed := oracleSeed(t)
	rng := rand.New(rand.NewPCG(seed, 0x636f6e666967))
	gate := vector(t, "mcp-gate.json")
	creds := vector(t, "mcp-credentials.json")
	if !utf8.Valid(gate) || !utf8.Valid(creds) {
		t.Fatal("oracle: the vectors are UTF-8")
	}

	var gc []cfgCase
	gc = append(gc, gateShapeCases(t, gate)...)
	gc = append(gc, ojMutations(t, ojParse(t, gate))...)
	gc = append(gc, gateValueCases(t, gate)...)
	gc = append(gc, domainCases(gate)...)
	writeVectors(t, "config_file.json.gz", map[string]any{
		"seed":  seed,
		"cases": runCases(t, gc, gateOutcome),
		"hosts": hostCases(),
	})

	var cc []cfgCase
	cc = append(cc, cfgCase{name: "vector", in: creds})
	cc = append(cc, ojMutations(t, ojParse(t, creds))...)
	cc = append(cc, credValueCases(t, creds)...)
	k := ageIdentities(t, rng)
	var builds []map[string]any
	for _, b := range buildCases(t, rng, k, gate, creds) {
		in := map[string]any{"name": b.name, "gate_dir": b.gateDir, "creds_dir": b.credsDir, "attrs_dir": b.attrsDir, "identity": "gate"}
		if b.noIdentity {
			in["identity"] = "none"
		} else if b.other {
			in["identity"] = "other"
		}
		for _, f := range []struct {
			key  string
			b    []byte
			segs []ageSeg
		}{{"gate", b.gate, b.gateSegs}, {"creds", b.creds, b.credsSegs}, {"attrs", b.attrs, nil}} {
			if f.segs != nil {
				in[f.key] = f.segs
			} else if f.b != nil {
				in[f.key] = ageSegs(f.b)
				if len(f.b) == 0 {
					in[f.key] = []ageSeg{{Text: ""}}
				}
			}
		}
		in["outcomes"] = buildOutcomes(t, b, k)
		builds = append(builds, in)
	}
	writeVectors(t, "creds_file.json.gz", map[string]any{
		"seed":           seed,
		"gate_identity":  k.gateS,
		"other_identity": k.otherS,
		"cases":          runCases(t, cc, credOutcome),
		"build":          builds,
	})

	var ac []map[string]any
	for _, c := range attrDocs(t, rng) {
		qs := attrCaseQueries(c.in)
		doc := c.in
		ac = append(ac, map[string]any{
			"name":     c.name,
			"in":       ageSegs(doc),
			"queries":  qs,
			"outcomes": outcomes(t, c.name, true, func() map[string]any { return attrOutcome(doc, qs) }),
		})
	}
	writeVectors(t, "user_attributes.json.gz", map[string]any{
		"seed":  seed,
		"cases": ac,
	})
}
