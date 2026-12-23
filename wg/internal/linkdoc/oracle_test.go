package linkdoc

// oracle_test.go: the in-package oracle of the link.json reader for the
// Rust port (wg/src/linkdoc.rs). It writes wg/tests/vectors/
// linkdoc_parse.json and linkdoc_patterns.json (oracle.InPackage; the frame
// in wg/oracle_test.go lists both in oracleInPackage), replayed by
// wg/tests/linkdoc.rs.
//
// linkdoc_parse: Parse over the shared vectors (tests/link_json_vectors.json,
// the bytes TestLinkDocVectors parses), the Go tests' documents, hand-written
// bounds (version, written_at forms and zones, subnet forms, server ids,
// keys, worker addresses .9/.10/.250/.251, states, token hashes, instance
// ids, relay servers, the 250 peer / 4096 relay caps ±1, the 1 MiB size cap
// ±1, nulls at every value, keys case-folded / escaped / duplicated /
// unknown / missing, nesting near the limit, every truncation of a document,
// leading and trailing bytes) and 6000 seeded mutations of those documents
// (a key dropped, wrong-typed, nulled, case-folded or duplicated; a number,
// an address or a time moved by one; array items removed or repeated; a
// truncation, junk around the document, invalid UTF-8). Each case: the
// input ("in", "in_b64" when not UTF-8, "pad" spaces appended) and Go's
// answer: the error text, or the document with every derived value (the
// parsed keys and addresses, the three indexes) and lookups (PeerByID,
// PeerByAddr, RelayByToken over probes: the index found, -1 = nil).
//
// With several keys of one object missing Go names one in map order
// (random): the case records the smallest text over 200 runs (the Rust
// port names the alphabetically first key, D3).
//
// linkdoc_patterns: IDRe, ValidInstance, tokenRe and PeerAddr over a corpus,
// and TokenSHA256 of a few digests.

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/portcullis/wg/internal/oracle"
)

func TestOracle(t *testing.T) {
	ctx := oracle.InPackage(t, filepath.Join("..", ".."))
	t.Run("linkdoc_parse", func(t *testing.T) { generateParse(t, ctx) })
	t.Run("linkdoc_patterns", func(t *testing.T) { generatePatterns(t, ctx) })
	if len(ctx.Written) != 2 {
		t.Fatalf("oracle: wrote %d vector files, want 2", len(ctx.Written))
	}
}

// --- an order-keeping JSON tree (raw scalars, raw keys) ---

type jnode struct {
	kind byte     // '{', '[' or 'v' (a scalar, raw)
	raw  string   // scalar literal
	keys []string // raw quoted key literals
	vals []*jnode
}

type jparser struct {
	s   string
	i   int
	bad bool
}

func jparse(s string) (*jnode, bool) {
	p := &jparser{s: s}
	n := p.value()
	p.ws()
	return n, !p.bad && p.i == len(p.s)
}

func (p *jparser) ws() {
	for p.i < len(p.s) && strings.IndexByte(" \t\r\n", p.s[p.i]) >= 0 {
		p.i++
	}
}

func (p *jparser) str() string {
	st := p.i
	p.i++
	for p.i < len(p.s) {
		switch p.s[p.i] {
		case '\\':
			p.i += 2
			continue
		case '"':
			p.i++
			return p.s[st:p.i]
		}
		p.i++
	}
	p.bad = true
	return p.s[st:]
}

func (p *jparser) value() *jnode {
	p.ws()
	if p.i >= len(p.s) {
		p.bad = true
		return &jnode{kind: 'v', raw: "null"}
	}
	switch c := p.s[p.i]; c {
	case '{', '[':
		n := &jnode{kind: c}
		p.i++
		p.ws()
		end := byte('}')
		if c == '[' {
			end = ']'
		}
		if p.i < len(p.s) && p.s[p.i] == end {
			p.i++
			return n
		}
		for !p.bad {
			if c == '{' {
				p.ws()
				if p.i >= len(p.s) || p.s[p.i] != '"' {
					p.bad = true
					break
				}
				n.keys = append(n.keys, p.str())
				p.ws()
				if p.i >= len(p.s) || p.s[p.i] != ':' {
					p.bad = true
					break
				}
				p.i++
			}
			n.vals = append(n.vals, p.value())
			p.ws()
			if p.i >= len(p.s) {
				p.bad = true
				break
			}
			if p.s[p.i] == ',' {
				p.i++
				continue
			}
			if p.s[p.i] == end {
				p.i++
				break
			}
			p.bad = true
		}
		return n
	case '"':
		return &jnode{kind: 'v', raw: p.str()}
	default:
		st := p.i
		for p.i < len(p.s) && strings.IndexByte(",}] \t\r\n", p.s[p.i]) < 0 {
			p.i++
		}
		return &jnode{kind: 'v', raw: p.s[st:p.i]}
	}
}

func (n *jnode) String() string {
	var b strings.Builder
	n.write(&b)
	return b.String()
}

func (n *jnode) write(b *strings.Builder) {
	switch n.kind {
	case 'v':
		b.WriteString(n.raw)
	case '[':
		b.WriteByte('[')
		for i, v := range n.vals {
			if i > 0 {
				b.WriteByte(',')
			}
			v.write(b)
		}
		b.WriteByte(']')
	case '{':
		b.WriteByte('{')
		for i, v := range n.vals {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(n.keys[i])
			b.WriteByte(':')
			v.write(b)
		}
		b.WriteByte('}')
	}
}

func (n *jnode) clone() *jnode {
	c := &jnode{kind: n.kind, raw: n.raw, keys: append([]string(nil), n.keys...)}
	for _, v := range n.vals {
		c.vals = append(c.vals, v.clone())
	}
	return c
}

// get follows object keys (unquoted names) and array indexes ("0").
func (n *jnode) get(path ...string) *jnode {
	cur := n
	for _, k := range path {
		if cur == nil {
			return nil
		}
		var next *jnode
		switch cur.kind {
		case '{':
			for i, kk := range cur.keys {
				if kk == strconv.Quote(k) {
					next = cur.vals[i]
				}
			}
		case '[':
			i, err := strconv.Atoi(k)
			if err == nil && i >= 0 && i < len(cur.vals) {
				next = cur.vals[i]
			}
		}
		cur = next
	}
	return cur
}

// set replaces (or adds) key k of an object.
func (n *jnode) set(k string, v *jnode) {
	q := strconv.Quote(k)
	for i, kk := range n.keys {
		if kk == q {
			n.vals[i] = v
			return
		}
	}
	n.keys = append(n.keys, q)
	n.vals = append(n.vals, v)
}

func (n *jnode) del(k string) {
	q := strconv.Quote(k)
	for i, kk := range n.keys {
		if kk == q {
			n.keys = append(n.keys[:i:i], n.keys[i+1:]...)
			n.vals = append(n.vals[:i:i], n.vals[i+1:]...)
			return
		}
	}
}

func lit(raw string) *jnode { return &jnode{kind: 'v', raw: raw} }
func jstr(s string) *jnode  { return lit(strconv.Quote(s)) }

func mustTree(t *testing.T, s string) *jnode {
	t.Helper()
	n, ok := jparse(s)
	if !ok {
		t.Fatalf("oracle: not JSON: %.80s", s)
	}
	return n
}

type nodeRef struct {
	parent *jnode
	i      int
}

func (r nodeRef) node() *jnode { return r.parent.vals[r.i] }

func refs(n *jnode, out *[]nodeRef) {
	for i, v := range n.vals {
		*out = append(*out, nodeRef{n, i})
		refs(v, out)
	}
}

func objects(n *jnode, out *[]*jnode) {
	if n.kind == '{' {
		*out = append(*out, n)
	}
	for _, v := range n.vals {
		objects(v, out)
	}
}

// --- the results ---

func tval(t time.Time) string {
	_, off := t.Zone()
	return fmt.Sprintf("%d.%09d%+d", t.Unix(), t.Nanosecond(), off)
}

func docJSON(d *Doc) map[string]any {
	peers := []any{}
	for i := range d.Peers {
		p := &d.Peers[i]
		k := p.Key()
		peers = append(peers, map[string]any{"id": p.ID, "public_key": p.PublicKey, "ip": p.IP, "state": p.State,
			"key": hex.EncodeToString(k[:]), "addr": p.Addr().String()})
	}
	relays := []any{}
	for _, r := range d.Relays {
		relays = append(relays, map[string]any{"token_sha256": r.TokenSHA256, "instance": r.Instance, "server": r.Server})
	}
	byAddr := map[string]int{}
	for a, i := range d.byAddr {
		byAddr[a.String()] = i
	}
	return map[string]any{"version": d.Version, "written_at": tval(d.WrittenAt), "subnet": d.Subnet, "peers": peers,
		"relays": relays, "by_id": d.byID, "by_addr": byAddr, "by_token": d.byToken}
}

func peerIndex(d *Doc, p *Peer) int {
	for i := range d.Peers {
		if p == &d.Peers[i] {
			return i
		}
	}
	return -1
}

func relayIndex(d *Doc, r *Relay) int {
	for i := range d.Relays {
		if r == &d.Relays[i] {
			return i
		}
	}
	return -1
}

// lookups: PeerByID / PeerByAddr / RelayByToken over probes.
func lookups(d *Doc) map[string]any {
	ids := []string{"", "primary", "nope", "W1", "w1 "}
	addrs := []string{"10.214.0.1", "10.214.0.9", "10.214.0.10", "10.214.0.250", "10.214.0.251", "::ffff:10.214.0.10", "fe80::1%eth0", "::"}
	toks := []string{"", strings.Repeat("a", 63), strings.Repeat("A", 64)}
	for i := range d.Peers {
		if i >= 12 {
			break
		}
		p := &d.Peers[i]
		ids = append(ids, p.ID, strings.ToUpper(p.ID))
		addrs = append(addrs, p.IP, "::ffff:"+p.IP)
	}
	for i := range d.Relays {
		if i >= 12 {
			break
		}
		r := &d.Relays[i]
		toks = append(toks, r.TokenSHA256, strings.ToUpper(r.TokenSHA256))
		ids = append(ids, r.Server)
	}
	var byID, byAddr, byTok []any
	for _, id := range ids {
		byID = append(byID, []any{id, peerIndex(d, d.PeerByID(id))})
	}
	for _, a := range addrs {
		byAddr = append(byAddr, []any{a, peerIndex(d, d.PeerByAddr(netip.MustParseAddr(a)))})
	}
	for _, s := range toks {
		byTok = append(byTok, []any{s, relayIndex(d, d.RelayByToken(s))})
	}
	return map[string]any{"peer_by_id": byID, "peer_by_addr": byAddr, "relay_by_token": byTok}
}

// parseCase runs Parse and records it. pad spaces follow in.
func parseCase(name string, in []byte, pad int) (map[string]any, *Doc) {
	full := in
	if pad > 0 {
		full = append(append([]byte(nil), in...), bytes.Repeat([]byte(" "), pad)...)
	}
	d, err := Parse(full)
	m := map[string]any{"name": name}
	if utf8.Valid(in) {
		m["in"] = string(in)
	} else {
		m["in_b64"] = base64.StdEncoding.EncodeToString(in)
	}
	if pad > 0 {
		m["pad"] = pad
	}
	if err != nil {
		e := err.Error()
		if strings.Contains(e, "missing key") {
			// Go's map order picks the key: keep the smallest text.
			for range 200 {
				if _, err2 := Parse(full); err2 != nil && err2.Error() < e {
					e = err2.Error()
				}
			}
		}
		m["error"] = e
		return m, nil
	}
	m["doc"] = docJSON(d)
	m["lookups"] = lookups(d)
	return m, d
}

// --- the corpus ---

type sharedVector struct {
	Name  string          `json:"name"`
	Doc   json.RawMessage `json:"doc"`
	Valid bool            `json:"valid"`
	Error string          `json:"error"`
}

// sharedInputs: the bytes TestLinkDocVectors parses for each vector.
func sharedInputs(t *testing.T) ([]sharedVector, [][]byte) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "tests", "link_json_vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vs []sharedVector
	if err := json.Unmarshal(b, &vs); err != nil {
		t.Fatal(err)
	}
	var ins [][]byte
	for _, v := range vs {
		raw := []byte(v.Doc)
		var s string
		if json.Unmarshal(v.Doc, &s) == nil {
			raw = []byte(s)
		}
		ins = append(ins, raw)
	}
	return vs, ins
}

const key1 = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="
const key2 = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI="

// docOK: two peers (ready, enrolling) and two relays.
const docOK = `{"version":1,"written_at":"2026-11-15T10:00:00Z","subnet":"10.214.0.0/24","peers":[` +
	`{"id":"w1","public_key":"` + key1 + `","ip":"10.214.0.10","state":"ready"},` +
	`{"id":"nas-2","public_key":"` + key2 + `","ip":"10.214.0.250","state":"enrolling"}],"relays":[` +
	`{"token_sha256":"` + "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" + `","instance":"gitea","server":"w1"},` +
	`{"token_sha256":"` + "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" + `","instance":"a-1-b","server":"w1"}]}`

// marshal: the Go tests' mustJSON (goodDoc is linkdoc_test.go's).
func marshal(t *testing.T, v any) string {
	t.Helper()
	return string(mustJSON(t, v))
}

// keyOf: a distinct non-zero key per i.
func keyOf(i int) string {
	var k [32]byte
	for j := range k {
		k[j] = byte(i + 1)
	}
	k[0] = byte(i >> 8)
	k[1] = byte(i)
	k[31] = 0x5a
	return base64.StdEncoding.EncodeToString(k[:])
}

// manyPeers: n peers w0..; addresses cycle over .10–.250 (n > 241 repeats).
func manyPeers(n int) string {
	var ps []string
	for i := 0; i < n; i++ {
		ps = append(ps, fmt.Sprintf(`{"id":"w%d","public_key":%q,"ip":"10.214.0.%d","state":"ready"}`, i, keyOf(i), 10+i%241))
	}
	return `{"version":1,"written_at":"2026-11-15T10:00:00Z","subnet":"10.214.0.0/24","peers":[` + strings.Join(ps, ",") + `],"relays":[]}`
}

// manyRelays: the Go TestReasons shape (%064x tokens on w1).
func manyRelays(n int) string {
	var rs []string
	for i := 0; i < n; i++ {
		rs = append(rs, fmt.Sprintf(`{"token_sha256":"%064x","instance":"gitea","server":"w1"}`, i))
	}
	return `{"version":1,"written_at":"2026-11-15T10:00:00Z","subnet":"10.214.0.0/24","peers":[` +
		`{"id":"w1","public_key":"` + key1 + `","ip":"10.214.0.10","state":"ready"}],"relays":[` + strings.Join(rs, ",") + `]}`
}

type pcase struct {
	name string
	in   []byte
	pad  int
}

func handCases(t *testing.T) []pcase {
	var cs []pcase
	add := func(name, in string) { cs = append(cs, pcase{name, []byte(in), 0}) }
	add("docOK", docOK)
	add("goodDoc", marshal(t, goodDoc()))
	tree := mustTree(t, docOK)
	peer := func(n *jnode, i int) *jnode { return n.get("peers", strconv.Itoa(i)) }
	relay := func(n *jnode, i int) *jnode { return n.get("relays", strconv.Itoa(i)) }
	// The Go tests' documents.
	{
		g := goodDoc()
		g["relays"] = []any{map[string]any{"token_sha256": strings.Repeat("a", 64), "instance": "gitea", "server": "w1"}}
		add("go/lookups", marshal(t, g))
		g = goodDoc()
		g["peers"].([]any)[0].(map[string]any)["public_key"] = "c2VjcmV0LXZhbHVl"
		add("go/errors-carry-no-values", marshal(t, g))
		for _, id := range []string{strings.Repeat("a", 64), "0gitea", "1-app-2", strings.Repeat("a", 32) + "-" + strings.Repeat("b", 31), "a--b"} {
			g = goodDoc()
			g["relays"] = []any{map[string]any{"token_sha256": strings.Repeat("a", 64), "instance": id, "server": "w1"}}
			add("go/instance/"+id, marshal(t, g))
		}
		for _, kv := range [][2]string{{"version", "2"}, {"subnet", `"10.214.1.0/24"`}, {"x", "1"}, {"peers", "null"}} {
			n := mustTree(t, marshal(t, goodDoc()))
			n.set(kv[0], lit(kv[1]))
			add("go/reasons/"+kv[0], n.String())
		}
		n := mustTree(t, marshal(t, goodDoc()))
		n.del("relays")
		add("go/reasons/missing-relays", n.String())
		g = goodDoc()
		g["relays"] = []any{map[string]any{"token_sha256": strings.Repeat("a", 64), "instance": "x", "server": "nope"}}
		add("go/reasons/relay-server", marshal(t, g))
		add("go/watcher/invalid", `{"version":1}`)
	}
	// version
	for _, v := range []string{`1`, `1.0`, `1e0`, `-0`, `0`, `01`, `"1"`, `true`, `[1]`, `{}`, `null`, `2`, `-1`, `9223372036854775807`,
		`9223372036854775808`, `-9223372036854775809`, `1e400`, `0x1`, `+1`, `1.5`, `10`} {
		n := tree.clone()
		n.set("version", lit(v))
		add("version/"+v, n.String())
	}
	// written_at forms and zones
	for _, v := range []string{`"2026-11-15T10:00:00Z"`, `"2026-11-15t10:00:00z"`, `"2026-11-15 10:00:00Z"`, `"2026-11-15T10:00:00+00:00"`,
		`"2026-11-15T10:00:00-00:00"`, `"2026-11-15T11:00:00+01:00"`, `"2026-11-15T10:00:00+00:01"`, `"2026-11-15T10:00:00.5Z"`,
		`"2026-11-15T10:00:00,5Z"`, `"2026-11-15T10:00:00.Z"`, `"2026-11-15T10:00:00.123456789123Z"`, `"2026-11-15T10:00:00"`,
		`"2026-11-15T10:00Z"`, `"2026-11-15T1:00:00Z"`, `"2026-11-15T24:00:00Z"`, `"2026-11-15T10:60:00Z"`, `"2026-11-31T10:00:00Z"`,
		`"2026-02-29T10:00:00Z"`, `"2028-02-29T10:00:00Z"`, `"2026-11-15T10:00:00+24:00"`, `"2026-11-15T10:00:00+23:59"`,
		`"2026-11-15T10:00:00+0100"`, `"2026-11-15T10\u003a00:00Z"`, `"\u0032026-11-15T10:00:00Z"`, `"2026-11-15T10:00:00Z "`,
		`" 2026-11-15T10:00:00Z"`, `""`, `"0001-01-01T00:00:00Z"`, `"0001-01-01T00:00:00.000000001Z"`, `"0001-01-01T01:00:00+01:00"`,
		`"0000-12-31T23:59:59Z"`, `"9999-12-31T23:59:59Z"`, `"10000-01-01T00:00:00Z"`, `"２026-11-15T10:00:00Z"`, `2026`, `true`, `[]`,
		`{}`, `null`, `"x"`} {
		n := tree.clone()
		n.set("written_at", lit(v))
		add("written_at/"+v, n.String())
	}
	// subnet forms
	for _, s := range []string{"10.214.0.0/24", "10.214.0.1/24", "10.214.0.0/23", "10.214.0.0/25", "10.214.0.0/024", "10.214.0.0/ 24",
		" 10.214.0.0/24", "10.214.0.0", "10.214.00.0/24", "::ffff:10.214.0.0/120", "10.215.0.0/24", "", "10.214.0.0/24\n"} {
		n := tree.clone()
		n.set("subnet", jstr(s))
		add("subnet/"+s, n.String())
	}
	// server ids
	for _, id := range []string{"w", "a" + strings.Repeat("x", 30), "a" + strings.Repeat("x", 31), "primary", "Primary", "primary-1", "0w", "-w",
		"w-", "w--1", "W1", "w_1", "w.1", "", "w1\n", "\nw1", "wé", "w\u212a", "w\x00", "\xffw"} {
		n := tree.clone()
		peer(n, 0).set("id", jstr(id))
		relay(n, 0).set("server", jstr(id))
		add("id/"+id, n.String())
		n = tree.clone()
		peer(n, 1).set("id", jstr(id))
		add("id2/"+id, n.String())
	}
	{
		n := tree.clone()
		peer(n, 1).set("id", jstr("w1"))
		add("id/duplicate", n.String())
	}
	// keys
	zero := base64.StdEncoding.EncodeToString(make([]byte, 32))
	for _, k := range []string{key1, key1[:43], key1 + "=", key1[:42] + "F=", key1[:42] + "G=", key1[:20] + "\n" + key1[20:],
		key1[:20] + "\r\n" + key1[20:], "\n" + key1 + "\n", key1[:20] + " " + key1[20:], "-_v7-_v7-_v7-_v7-_v7-_v7-_v7-_v7-_v7-_v7-_s=",
		"", "AAAA", zero, base64.StdEncoding.EncodeToString(make([]byte, 31)), base64.StdEncoding.EncodeToString(make([]byte, 33)),
		base64.URLEncoding.EncodeToString(bytes.Repeat([]byte{0xfa}, 32)), "c2VjcmV0LXZhbHVl"} {
		n := tree.clone()
		peer(n, 1).set("public_key", jstr(k))
		add("key/"+k, n.String())
	}
	// two peers whose keys differ only by newlines (same bytes)
	{
		n := tree.clone()
		peer(n, 1).set("public_key", jstr(key1[:10]+"\n"+key1[10:]))
		add("key/same-bytes-newline", n.String())
		peer(n, 1).set("public_key", jstr(key1[:10]+"\r\n"+key1[10:]))
		add("key/same-bytes-crlf", n.String())
		peer(n, 1).set("public_key", jstr(key1))
		add("key/duplicate", n.String())
	}
	// worker addresses
	for _, a := range []string{"10.214.0.0", "10.214.0.1", "10.214.0.9", "10.214.0.10", "10.214.0.11", "10.214.0.249", "10.214.0.250",
		"10.214.0.251", "10.214.0.255", "10.214.1.10", "10.215.0.10", "010.214.0.10", "10.214.0.010", "::ffff:10.214.0.10", "fe80::1",
		"fe80::1%eth0", "10.214.0.10/32", " 10.214.0.10", "10.214.0.10 ", "10.214.0.250\n", "", "0.0.0.0", "10.214.0.10%eth0"} {
		n := tree.clone()
		peer(n, 1).set("ip", jstr(a))
		add("ip/"+a, n.String())
	}
	{
		n := tree.clone()
		peer(n, 1).set("ip", jstr("10.214.0.10"))
		add("ip/duplicate", n.String())
	}
	// states
	for _, s := range []string{"ready", "enrolling", "offline", "revoked", "Ready", "ready ", "", "READY", "enrolling\n"} {
		n := tree.clone()
		peer(n, 0).set("state", jstr(s))
		add("state/"+s, n.String())
	}
	// token hashes
	h := strings.Repeat("a", 64)
	for _, s := range []string{h, h[:63], h + "a", strings.ToUpper(h), h[:63] + "g", h[:63] + "A", h + "\n", "\n" + h[1:], h[:32] + " " + h[33:],
		"", "0x" + h[2:], strings.Repeat("0", 64), strings.Repeat("f", 64), h[:63] + "é"} {
		n := tree.clone()
		relay(n, 0).set("token_sha256", jstr(s))
		add("token/"+s, n.String())
	}
	{
		n := tree.clone()
		relay(n, 1).set("token_sha256", jstr(h))
		add("token/duplicate", n.String())
	}
	// instance ids
	for _, s := range []string{"a", "0", "gitea", "a-b", "a--b", "-a", "a-", "A", "a_b", "a.b", "", strings.Repeat("a", 64), strings.Repeat("a", 65),
		strings.Repeat("a", 62) + "-b", strings.Repeat("a", 63) + "-b", "a\n", "\na", "aé", "a b", "a\x00"} {
		n := tree.clone()
		relay(n, 0).set("instance", jstr(s))
		add("instance/"+s, n.String())
	}
	// relay servers
	for _, s := range []string{"w1", "nas-2", "primary", "nope", "", "W1", "w1 "} {
		n := tree.clone()
		relay(n, 1).set("server", jstr(s))
		add("server/"+s, n.String())
	}
	// the caps ±1
	for _, k := range []int{0, 1, 240, 241, 242, 249, 250, 251} {
		add(fmt.Sprintf("peers/%d", k), manyPeers(k))
	}
	for _, k := range []int{0, 1, 4095, 4096, 4097} {
		add(fmt.Sprintf("relays/%d", k), manyRelays(k))
	}
	// the size cap ±1 (spaces after the document)
	for _, d := range []int{-1, 0, 1} {
		cs = append(cs, pcase{fmt.Sprintf("size/%+d", d), []byte(docOK), MaxSize - len(docOK) + d})
	}
	// nulls at every value of docOK
	var rs []nodeRef
	refs(tree, &rs)
	for i := range rs {
		n := tree.clone()
		var rs2 []nodeRef
		refs(n, &rs2)
		rs2[i].parent.vals[rs2[i].i] = lit("null")
		add(fmt.Sprintf("null/%d", i), n.String())
	}
	// keys: case, escapes, duplicates, unknown, invalid UTF-8
	for _, k := range []string{`"Version"`, `"VERSION"`, `"version "`, `"\u0076ersion"`, `"versio\u006e"`, `"ver\u0000sion"`, `"x"`, `""`,
		"\"\xff\"", `"\ud800"`, `"written_at"`, `"\u017fubnet"`, `"peers"`} {
		n := tree.clone()
		n.keys = append(n.keys, k)
		n.vals = append(n.vals, lit("1"))
		add("key-top/"+k, n.String())
		n = tree.clone()
		n.keys[0] = k
		add("key-replace-version/"+k, n.String())
		n = tree.clone()
		p := peer(n, 0)
		p.keys = append(p.keys, strings.Replace(k, "ersion", "tate", 1))
		p.vals = append(p.vals, jstr("ready"))
		add("key-peer/"+k, n.String())
	}
	// missing keys: one, several (Go names one in map order)
	for _, ks := range [][]string{{"version"}, {"written_at"}, {"subnet", "peers"}, {"version", "written_at", "subnet", "peers", "relays"}} {
		n := tree.clone()
		for _, k := range ks {
			n.del(k)
		}
		add("missing/"+strings.Join(ks, ","), n.String())
	}
	for _, ks := range [][]string{{"state"}, {"id", "ip"}, {"id", "public_key", "ip", "state"}} {
		n := tree.clone()
		for _, k := range ks {
			peer(n, 1).del(k)
		}
		add("missing-peer/"+strings.Join(ks, ","), n.String())
	}
	for _, ks := range [][]string{{"server"}, {"token_sha256", "instance", "server"}} {
		n := tree.clone()
		for _, k := range ks {
			relay(n, 0).del(k)
		}
		add("missing-relay/"+strings.Join(ks, ","), n.String())
	}
	add("missing/empty-object", `{}`)
	// strings with escapes and invalid UTF-8 (values)
	for _, s := range []string{`"w\u0031"`, "\"w\xff\"", `"\ud800"`, `"\ud83d\ude00"`, `"a\"b"`, `"\/"`, "\"a\x01\""} {
		n := tree.clone()
		peer(n, 0).set("id", lit(s))
		relay(n, 0).set("server", lit(s))
		add("string/id/"+s, n.String())
		n = tree.clone()
		peer(n, 0).set("state", lit(strings.Replace(s, "w", "ready", 1)))
		add("string/state/"+s, n.String())
	}
	// lists: types and nulls inside
	for _, kv := range [][2]string{{"peers", `{}`}, {"peers", `"x"`}, {"peers", `[null]`}, {"peers", `[1]`}, {"peers", `[[]]`}, {"peers", `[{}]`},
		{"relays", `[{}]`}, {"relays", `[null]`}, {"relays", `{"a":1}`}, {"relays", `[]`}, {"peers", `[]`}} {
		n := tree.clone()
		n.set(kv[0], lit(kv[1]))
		add("list/"+kv[0]+"="+kv[1], n.String())
	}
	// nesting near the limit
	for _, depth := range []int{9997, 9998, 9999, 10000, 10001} {
		arr := strings.Repeat("[", depth) + strings.Repeat("]", depth)
		obj := strings.Repeat(`{"a":`, depth) + "1" + strings.Repeat("}", depth)
		for _, kv := range [][2]string{{"arr", arr}, {"obj", obj}} {
			n := tree.clone()
			n.set("x", lit(kv[1]))
			add(fmt.Sprintf("depth/x/%s/%d", kv[0], depth), n.String())
			n = tree.clone()
			peer(n, 0).set("id", lit(kv[1]))
			add(fmt.Sprintf("depth/id/%s/%d", kv[0], depth), n.String())
		}
	}
	// every truncation of docOK
	for i := 0; i < len(docOK); i++ {
		add(fmt.Sprintf("trunc/%d", i), docOK[:i])
	}
	// leading and trailing bytes
	for _, x := range []string{" ", "\n", "\t", "\r\n", "\u00a0", "\ufeff", "\x00", "\xff", "{}", " {}", "}", "]", "]]", "}}", " }", "\n]",
		"]x", "}{}", "]null", "x", "null", " 1", ",", "\"", "/", "\x0b", "\x0c"} {
		add("trailing/"+x, docOK+x)
		add("leading/"+x, x+docOK)
	}
	// trailing close after a document Go refuses in validate
	{
		n := tree.clone()
		n.set("version", lit("2"))
		add("trailing-invalid/}", n.String()+"}")
		add("trailing-invalid/]", n.String()+"]")
	}
	add("empty", "")
	add("null", "null")
	add("null-space", " null ")
	add("array", "[]")
	add("string", `"x"`)
	add("number", `1`)
	return cs
}

// --- mutations ---

var wrongValues = []string{`"x"`, `""`, `0`, `1`, `-1`, `1.5`, `1.0`, `1e3`, `9223372036854775808`, `true`, `false`, `[]`, `{}`, `[1]`,
	`{"a":1}`, `["x"]`, `"2026-11-15T10:00:00Z"`, `"10.214.0.10"`, `"10.214.0.0/24"`, `[null]`, `"ready"`, `"enrolling"`, `"w1"`,
	`"` + key1 + `"`, `"` + strings.Repeat("a", 64) + `"`, `2`}

func foldKey(r *rand.Rand, k string) string {
	s, err := strconv.Unquote(k)
	if err != nil || s == "" {
		return k
	}
	switch r.IntN(6) {
	case 0:
		return strconv.Quote(strings.ToUpper(s[:1]) + s[1:])
	case 1:
		return strconv.Quote(strings.ToUpper(s))
	case 2:
		return strconv.Quote(strings.Replace(s, "s", "ſ", 1))
	case 3:
		return strconv.Quote(strings.Replace(s, "k", "\u212a", 1))
	case 4:
		return `"\u00` + hex.EncodeToString([]byte{s[0]}) + s[1:] + `"`
	default:
		return strconv.Quote(s + " ")
	}
}

// moveScalar moves a number, an address, a time or a hex digit by one.
func moveScalar(r *rand.Rand, raw string) string {
	if n, err := strconv.ParseInt(raw, 10, 64); err == nil {
		return strconv.FormatInt(n+int64(r.IntN(3))-1, 10)
	}
	s, err := strconv.Unquote(raw)
	if err != nil {
		return raw
	}
	if tm, err := time.Parse(time.RFC3339Nano, s); err == nil {
		steps := []time.Duration{time.Nanosecond, -time.Nanosecond, time.Hour, -time.Hour}
		if r.IntN(3) == 0 {
			return strconv.Quote(tm.In(time.FixedZone("", 3600*(r.IntN(3)-1))).Format(time.RFC3339Nano))
		}
		return strconv.Quote(tm.Add(steps[r.IntN(len(steps))]).UTC().Format(time.RFC3339Nano))
	}
	if p, err := netip.ParsePrefix(s); err == nil && p.Addr().Is4() {
		return strconv.Quote(fmt.Sprintf("%s/%d", p.Addr(), p.Bits()+r.IntN(3)-1))
	}
	if a, err := netip.ParseAddr(s); err == nil && a.Is4() {
		b := a.As4()
		switch r.IntN(4) {
		case 0:
			b[3]++
		case 1:
			b[3]--
		case 2:
			b[3] = 9
		default:
			b[3] = 251
		}
		return strconv.Quote(netip.AddrFrom4(b).String())
	}
	if len(s) == 64 {
		bs := []byte(s)
		bs[r.IntN(64)] = "0123456789abcdefA"[r.IntN(17)]
		return strconv.Quote(string(bs))
	}
	return raw
}

func mutateTree(r *rand.Rand, n *jnode) string {
	var rs []nodeRef
	refs(n, &rs)
	var objs []*jnode
	objects(n, &objs)
	if len(rs) == 0 {
		return "none"
	}
	pick := rs[r.IntN(len(rs))]
	switch op := r.IntN(10); op {
	case 0: // drop a key
		o := objs[r.IntN(len(objs))]
		if len(o.keys) == 0 {
			return "none"
		}
		i := r.IntN(len(o.keys))
		o.keys = append(o.keys[:i:i], o.keys[i+1:]...)
		o.vals = append(o.vals[:i:i], o.vals[i+1:]...)
		return "drop"
	case 1: // wrong type
		pick.parent.vals[pick.i] = lit(wrongValues[r.IntN(len(wrongValues))])
		return "type"
	case 2: // null
		pick.parent.vals[pick.i] = lit("null")
		return "null"
	case 3: // case-fold a key
		o := objs[r.IntN(len(objs))]
		if len(o.keys) == 0 {
			return "none"
		}
		i := r.IntN(len(o.keys))
		o.keys[i] = foldKey(r, o.keys[i])
		return "fold"
	case 4: // duplicate a key
		o := objs[r.IntN(len(objs))]
		if len(o.keys) == 0 {
			return "none"
		}
		i := r.IntN(len(o.keys))
		v := o.vals[i].clone()
		if r.IntN(2) == 0 {
			v = lit(wrongValues[r.IntN(len(wrongValues))])
		}
		at := r.IntN(len(o.keys) + 1)
		o.keys = append(o.keys[:at:at], append([]string{o.keys[i]}, o.keys[at:]...)...)
		o.vals = append(o.vals[:at:at], append([]*jnode{v}, o.vals[at:]...)...)
		return "dup"
	case 5, 6: // bounds ±1 on a scalar
		var sc []nodeRef
		for _, x := range rs {
			if x.node().kind == 'v' {
				sc = append(sc, x)
			}
		}
		if len(sc) == 0 {
			return "none"
		}
		x := sc[r.IntN(len(sc))]
		x.parent.vals[x.i] = lit(moveScalar(r, x.node().raw))
		return "move"
	case 7: // array item removed
		var arrs []*jnode
		for _, x := range rs {
			if x.node().kind == '[' && len(x.node().vals) > 0 {
				arrs = append(arrs, x.node())
			}
		}
		if len(arrs) == 0 {
			return "none"
		}
		a := arrs[r.IntN(len(arrs))]
		i := r.IntN(len(a.vals))
		a.vals = append(a.vals[:i:i], a.vals[i+1:]...)
		return "rmitem"
	case 8: // array item repeated
		var arrs []*jnode
		for _, x := range rs {
			if x.node().kind == '[' && len(x.node().vals) > 0 {
				arrs = append(arrs, x.node())
			}
		}
		if len(arrs) == 0 {
			return "none"
		}
		a := arrs[r.IntN(len(arrs))]
		a.vals = append(a.vals, a.vals[r.IntN(len(a.vals))].clone())
		return "repeat"
	default: // a string value replaced by another string of the doc
		var ss []nodeRef
		for _, x := range rs {
			if x.node().kind == 'v' && strings.HasPrefix(x.node().raw, `"`) {
				ss = append(ss, x)
			}
		}
		if len(ss) < 2 {
			return "none"
		}
		a, b := ss[r.IntN(len(ss))], ss[r.IntN(len(ss))]
		a.parent.vals[a.i] = lit(b.node().raw)
		return "swap"
	}
}

var junk = []string{" ", "\u00a0", "{}", "}", "]", "x", "\xff", "\x00", ",", "null", "\ufeff"}

func mutateBytes(r *rand.Rand, s string) (string, string) {
	switch r.IntN(8) {
	case 0:
		if len(s) == 0 {
			return s, "none"
		}
		return s[:r.IntN(len(s))], "trunc"
	case 1:
		return s + junk[r.IntN(len(junk))], "trail"
	case 2:
		return junk[r.IntN(len(junk))] + s, "lead"
	case 3: // invalid UTF-8 inside a string
		if i := strings.Index(s, `":"`); i >= 0 {
			j := i + 3 + r.IntN(2)
			if j <= len(s) {
				return s[:j] + "\xc3" + s[j:], "utf8"
			}
		}
		return s, "none"
	case 4: // whitespace between tokens
		if len(s) == 0 {
			return s, "none"
		}
		st := r.IntN(len(s))
		i := strings.IndexByte(s[st:], ',')
		if i < 0 {
			return s, "none"
		}
		k := st + i + 1
		return s[:k] + " \n\t " + s[k:], "ws"
	default:
		return s, "none"
	}
}

func generateParse(t *testing.T, ctx *oracle.Context) {
	r := ctx.Rand("linkdoc_parse")
	var out []map[string]any
	var bases []string
	vs, ins := sharedInputs(t)
	for i, v := range vs {
		m, _ := parseCase("shared/"+v.Name, ins[i], 0)
		out = append(out, m)
		if n, ok := jparse(string(ins[i])); ok && n.kind == '{' && len(ins[i]) < 4096 {
			bases = append(bases, n.String())
		}
	}
	for _, c := range handCases(t) {
		m, _ := parseCase(c.name, c.in, c.pad)
		out = append(out, m)
		if n, ok := jparse(string(c.in)); ok && n.kind == '{' && len(c.in) < 4096 && c.pad == 0 {
			bases = append(bases, n.String())
		}
	}
	accepted := 0
	for i := 0; i < 6000; i++ {
		n, _ := jparse(bases[r.IntN(len(bases))])
		var ops []string
		for k := 0; k < 1+r.IntN(3); k++ {
			ops = append(ops, mutateTree(r, n))
		}
		s := n.String()
		if r.IntN(6) == 0 {
			var op string
			s, op = mutateBytes(r, s)
			ops = append(ops, op)
		}
		m, d := parseCase(fmt.Sprintf("mut/%d/%s", i, strings.Join(ops, "+")), []byte(s), 0)
		if d != nil {
			accepted++
		}
		out = append(out, m)
	}
	t.Logf("linkdoc_parse: %d cases, %d accepted mutations", len(out), accepted)
	ctx.WriteVectors(t, "linkdoc_parse", out)
}

// --- the patterns ---

func generatePatterns(t *testing.T, ctx *oracle.Context) {
	r := ctx.Rand("linkdoc_patterns")
	alphabet := []string{"a", "z", "0", "9", "-", "_", ".", "A", "Z", " ", "\n", "\r", "\t", "\x00", "é", "\u212a", "ſ", "\xff", "\xc3", "--", "f", "g"}
	corpus := []string{"", "a", "0", "-", "a-", "-a", "a-b", "a--b", "w1\n", "\nw1", "w1\r\n", "primary", strings.Repeat("a", 31), strings.Repeat("a", 32),
		strings.Repeat("a", 64), strings.Repeat("a", 65), strings.Repeat("a", 63) + "é", strings.Repeat("f", 64), strings.Repeat("f", 64) + "\n",
		strings.Repeat("0", 63) + "\u212a", strings.Repeat("a", 32) + "-" + strings.Repeat("b", 31), strings.Repeat("a-", 32), "a\xffb"}
	for i := 0; i < 1500; i++ {
		var b strings.Builder
		n := r.IntN(70)
		for j := 0; j < n; j++ {
			b.WriteString(alphabet[r.IntN(len(alphabet))])
		}
		corpus = append(corpus, b.String())
	}
	for i := 0; i < 300; i++ {
		var b strings.Builder
		for j := 0; j < 60+r.IntN(8); j++ {
			b.WriteByte("0123456789abcdefA\n"[r.IntN(18)])
		}
		corpus = append(corpus, b.String())
	}
	var strs []any
	for _, s := range corpus {
		// The reader only ever matches decoded JSON strings: an invalid
		// byte is U+FFFD there (as string([]rune(s)) makes it).
		s = string([]rune(s))
		strs = append(strs, map[string]any{"s": s, "id": IDRe.MatchString(s), "instance": ValidInstance(s), "token": tokenRe.MatchString(s)})
	}
	var addrs []any
	for _, a := range []string{"10.214.0.0", "10.214.0.1", "10.214.0.9", "10.214.0.10", "10.214.0.250", "10.214.0.251", "10.214.0.255",
		"10.214.1.10", "10.213.0.10", "::ffff:10.214.0.10", "::", "fe80::1%eth0", "0.0.0.0", "255.255.255.255"} {
		addrs = append(addrs, []any{a, PeerAddr(netip.MustParseAddr(a))})
	}
	for i := 0; i < 256; i++ {
		a := netip.AddrFrom4([4]byte{10, 214, 0, byte(i)})
		addrs = append(addrs, []any{a.String(), PeerAddr(a)})
	}
	var sums []any
	for _, in := range []string{"", "token", strings.Repeat("x", 100)} {
		s := sha256.Sum256([]byte(in))
		sums = append(sums, []any{hex.EncodeToString(s[:]), TokenSHA256(s)})
	}
	var zero [32]byte
	sums = append(sums, []any{hex.EncodeToString(zero[:]), TokenSHA256(zero)})
	out := map[string]any{"strings": strs, "peer_addr": addrs, "token_sha256": sums,
		"link_addr": LinkAddr.String(), "subnet": Subnet.String(), "id_pattern": IDRe.String(), "instance_pattern": InstanceRe.String(),
		"token_pattern": tokenRe.String()}
	t.Logf("linkdoc_patterns: %d strings", len(strs))
	ctx.WriteVectors(t, "linkdoc_patterns", out)
}
