package vpndoc

// oracle_test.go: the in-package oracle of the vpn.json reader for the
// Rust port (wg/src/vpndoc.rs). It writes wg/tests/vectors/
// vpndoc_parse.json and vpndoc_lookup.json (oracle.InPackage; the frame
// in wg/oracle_test.go lists both in oracleInPackage), replayed by
// wg/tests/vpndoc.rs.
//
// vpndoc_parse: ParseAt over the shared vectors (tests/vpn_json_vectors.json,
// the bytes Go's TestVectors parses), hand-written bounds (version, edge
// ports, prefix lengths, the builtin subnet's special addresses, range
// counts, the stale window, valid_until / refreshed_at around now, keys,
// times, nulls, the nesting limit, every truncation of docOK, leading and
// trailing bytes) and 6000 seeded mutations of those documents (a key
// dropped, wrong-typed, nulled, case-folded or duplicated; a number, a
// prefix length, an address or a time moved by one; a range overlapping
// another or a reserved one; array items removed or repeated; a truncation,
// junk around the document, invalid UTF-8). Each case: the input ("in", or
// "in_b64" when not UTF-8), now ("<unix>.<ns>"), the extra reserved core
// prefixes (Reserve), and Go's answer: the error text, or the document
// with every derived value (the parsed prefixes, gateway, device address,
// the address index).
//
// vpndoc_lookup: accepted documents × addresses × times → Valid,
// ProviderOf, Fresh, Device (the index of the device returned, -1 = nil)
// and BuiltinPeers (ip, key hex, device_id).

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/portcullis/wg/internal/oracle"
)

func TestOracle(t *testing.T) {
	ctx := oracle.InPackage(t, filepath.Join("..", ".."))
	t.Run("vpndoc_parse", func(t *testing.T) { generateParse(t, ctx) })
	t.Run("vpndoc_lookup", func(t *testing.T) { generateLookup(t, ctx) })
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

// nodeRef is a value inside the tree: parent and index (key name when an
// object).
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

func tstr(t *time.Time) any {
	if t == nil {
		return nil
	}
	return tval(*t)
}

func tval(t time.Time) string { return fmt.Sprintf("%d.%09d", t.Unix(), t.Nanosecond()) }

func strs(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func docJSON(d *Doc) map[string]any {
	out := map[string]any{"version": d.Version, "valid_until": tstr(d.ValidUntil), "builtin": nil}
	if b := d.Builtin; b != nil {
		peers := []any{}
		for _, p := range b.Peers {
			peers = append(peers, map[string]any{"ip": p.IP, "public_key": p.PublicKey, "device_id": p.DeviceID, "expires": tstr(p.Expires)})
		}
		out["builtin"] = map[string]any{"subnet": b.Subnet, "server_public_key": b.ServerPublicKey, "domains": strs(b.Domains),
			"peers": peers, "subnet_prefix": b.subnet.String()}
	}
	provs := []any{}
	for i := range d.Providers {
		p := &d.Providers[i]
		pf := []string{}
		for _, x := range p.prefixes {
			pf = append(pf, x.String())
		}
		gw := ""
		if p.gateway.IsValid() {
			gw = p.gateway.String()
		}
		provs = append(provs, map[string]any{"id": p.ID, "source": p.Source, "label": p.Label, "ranges": strs(p.Ranges),
			"edge_port": p.EdgePort, "gateway_ip": p.GatewayIP, "refreshed_at": tstr(p.RefreshedAt), "stale_after": tstr(p.StaleAfter),
			"stale": p.Stale, "prefixes": pf, "gateway": gw})
	}
	out["providers"] = provs
	devs := []any{}
	for i := range d.Devices {
		v := &d.Devices[i]
		devs = append(devs, map[string]any{"ip": v.IP, "provider": v.Provider, "user": v.User, "device_id": v.DeviceID,
			"name": v.Name, "expires": tstr(v.Expires), "addr": v.addr.String()})
	}
	out["devices"] = devs
	idx := map[string]int{}
	for a, i := range d.byAddr {
		idx[a.String()] = i
	}
	out["by_addr"] = idx
	return out
}

func inField(m map[string]any, in []byte) {
	if utf8.Valid(in) {
		m["in"] = string(in)
	} else {
		m["in_b64"] = base64.StdEncoding.EncodeToString(in)
	}
}

// parseCase runs ParseAt with the extra reserved prefixes and records it.
func parseCase(name string, in []byte, now time.Time, reserve []string) (map[string]any, *Doc) {
	saved := reserved
	defer func() { reserved = saved }()
	reserved = append([]netip.Prefix(nil), saved...)
	for _, r := range reserve {
		Reserve(netip.MustParsePrefix(r))
	}
	d, err := ParseAt(in, now)
	m := map[string]any{"name": name, "now": tval(now)}
	inField(m, in)
	if len(reserve) > 0 {
		m["reserve"] = reserve
	}
	if err != nil {
		m["error"] = err.Error()
		return m, nil
	}
	m["doc"] = docJSON(d)
	return m, d
}

// --- the corpus ---

type base struct {
	name string
	text string
	now  time.Time
}

type sharedVector struct {
	Name string          `json:"name"`
	Doc  json.RawMessage `json:"doc"`
	Raw  string          `json:"raw"`
	Now  time.Time       `json:"now"`
	Want string          `json:"want"`
}

// sharedInputs: the bytes TestVectors parses for each shared vector.
func sharedInputs(t *testing.T) ([]sharedVector, [][]byte) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "tests", "vpn_json_vectors.json"))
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
		if v.Raw != "" {
			raw = []byte(v.Raw)
		}
		ins = append(ins, raw)
	}
	return vs, ins
}

var fixNow = time.Date(2026, 11, 13, 10, 0, 0, 0, time.UTC)

const okKey = "HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw="
const okPeerKey = "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg="

// docStatic: one static provider over the given ranges with one device.
func docStatic(ranges []string, port, gw, devIP string) string {
	q := make([]string, len(ranges))
	for i, r := range ranges {
		q[i] = strconv.Quote(r)
	}
	return `{"version":2,"valid_until":"2026-11-13T11:00:00Z","providers":[{"id":"p","source":"static","label":"l","ranges":[` +
		strings.Join(q, ",") + `],"edge_port":` + port + `,"gateway_ip":` + strconv.Quote(gw) + `,"stale":false}],"devices":[{"ip":` +
		strconv.Quote(devIP) + `,"provider":"p","user":"alice","device_id":"1","name":"a","expires":null}]}`
}

// docBuiltin: the built-in section and provider over subnet, one peer.
func docBuiltin(subnet, peerIP, peerKey, serverKey string) string {
	return `{"version":2,"valid_until":"2026-11-13T11:00:00Z","builtin":{"subnet":` + strconv.Quote(subnet) + `,"server_public_key":` +
		strconv.Quote(serverKey) + `,"domains":["example.org"],"peers":[{"ip":` + strconv.Quote(peerIP) + `,"public_key":` + strconv.Quote(peerKey) +
		`,"device_id":"d1","expires":null}]},"providers":[{"id":"builtin","source":"builtin","ranges":[` + strconv.Quote(subnet) +
		`],"edge_port":0,"gateway_ip":"","stale":false}],"devices":[{"ip":` + strconv.Quote(peerIP) +
		`,"provider":"builtin","user":"bob","device_id":"d1","name":"n","expires":null}]}`
}

// docHook: one hook provider with the given times.
func docHook(refreshed, staleAfter, validUntil string) string {
	return `{"version":2,"valid_until":"` + validUntil + `","providers":[{"id":"hs","source":"hook","label":"t","ranges":["100.64.0.0/10"],"edge_port":9001,"gateway_ip":"172.31.254.16","refreshed_at":"` +
		refreshed + `","stale_after":"` + staleAfter + `","stale":false}],"devices":[{"ip":"100.64.0.7","provider":"hs","user":"alice","device_id":"1","name":"a","expires":null}]}`
}

func rfc(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

type pcase struct {
	name    string
	in      []byte
	now     time.Time
	reserve []string
}

func handCases(t *testing.T) []pcase {
	var cs []pcase
	seen := map[string]int{}
	add := func(name, in string, now time.Time, reserve ...string) {
		// Names are unique: a repeated one (two list entries that are the
		// same value) gets "#<n>".
		seen[name]++
		if n := seen[name]; n > 1 {
			name = fmt.Sprintf("%s#%d", name, n)
		}
		cs = append(cs, pcase{name, []byte(in), now, reserve})
	}
	// The Go tests' documents.
	add("docOK", docOK, fixNow)
	add("docOK/reserve-tailnet", docOK, fixNow, "100.64.0.0/10")
	add("docOK/reserve-other", docOK, fixNow, "10.99.0.0/16")
	add("docOK/reserve-builtin", docOK, fixNow, "10.213.0.0/24")
	tree := mustTree(t, docOK)
	// version
	for _, v := range []string{`2`, `2.0`, `2e0`, `-0`, `02`, `"2"`, `true`, `[2]`, `{}`, `null`, `1`, `3`, `20`, `-2`,
		`9223372036854775807`, `9223372036854775808`, `-9223372036854775809`, `1e400`, `2 `, `0x2`, `+2`, `2.5`} {
		n := tree.clone()
		n.set("version", lit(v))
		add("version/"+v, n.String(), fixNow)
	}
	// edge_port of the hook provider
	for _, v := range []string{`9000`, `9001`, `9046`, `9047`, `9048`, `0`, `-9001`, `9001.0`, `"9001"`, `null`, `9223372036854775807`, `1e3`} {
		n := tree.clone()
		n.get("providers", "1").set("edge_port", lit(v))
		add("edge_port/"+v, n.String(), fixNow)
	}
	// builtin edge_port, gateway, times
	for _, kv := range [][2]string{{"edge_port", `9001`}, {"edge_port", `1`}, {"gateway_ip", `"172.31.254.16"`}, {"gateway_ip", `" "`},
		{"refreshed_at", `"2026-11-13T10:00:00Z"`}, {"refreshed_at", `null`}, {"stale_after", `null`}, {"stale_after", `"2026-11-13T10:03:00Z"`},
		{"stale", `true`}, {"label", `"b"`}, {"id", `"Builtin"`}, {"source", `"Builtin"`}} {
		n := tree.clone()
		n.get("providers", "0").set(kv[0], lit(kv[1]))
		add("builtin-provider/"+kv[0]+"="+kv[1], n.String(), fixNow)
	}
	// gateway_ip forms
	for _, g := range []string{"172.31.254.16", "172.31.254.016", "::ffff:172.31.254.16", "fd00::1", "1.2.3", "0.0.0.0", "255.255.255.255",
		"172.31.254.16/32", " 172.31.254.16", "172.31.254.16%eth0", ""} {
		n := tree.clone()
		n.get("providers", "1").set("gateway_ip", jstr(g))
		add("gateway/"+g, n.String(), fixNow)
	}
	// subnet / range prefix lengths and forms
	for _, s := range []string{"10.0.0.0/7", "10.0.0.0/8", "10.213.0.0/30", "10.213.0.0/31", "10.213.0.0/32", "0.0.0.0/0", "10.213.0.0/22",
		"10.213.0.1/22", "10.213.0.0/022", "10.213.0.0/+22", "10.213.0.0/ 22", "::ffff:10.213.0.0/118", "10.213.0.0", "10.213.00.0/22"} {
		add("subnet/"+s, docBuiltin(s, "10.213.0.2", okPeerKey, okKey), fixNow)
		add("range/"+s, docStatic([]string{s}, "9001", "172.31.254.16", "10.213.0.2"), fixNow)
	}
	// the builtin subnet's special addresses
	for _, sub := range []string{"10.213.0.0/22", "10.213.0.0/30", "10.213.0.0/29", "10.0.0.0/8"} {
		p := netip.MustParsePrefix(sub)
		bc := broadcast(p)
		for _, a := range []string{p.Addr().String(), p.Addr().Next().String(), p.Addr().Next().Next().String(), bc.String(),
			prevAddr(bc).String(), bc.Next().String(), prevAddr(p.Addr()).String()} {
			add("peer/"+sub+"/"+a, docBuiltin(sub, a, okPeerKey, okKey), fixNow)
		}
	}
	// keys
	for _, k := range []string{okKey, okKey[:43], okKey + "=", okKey[:42] + "x=", okKey[:42] + "w=", okKey[:20] + "\n" + okKey[20:],
		okKey[:20] + "\r\n" + okKey[20:], "\n" + okKey + "\n", okKey[:20] + " " + okKey[20:], strings.ReplaceAll(okKey, "+", "-"),
		"", "AAAA", base64.StdEncoding.EncodeToString(make([]byte, 31)), base64.StdEncoding.EncodeToString(make([]byte, 33)),
		base64.RawStdEncoding.EncodeToString(make([]byte, 32)), base64.StdEncoding.EncodeToString(make([]byte, 32))} {
		add("server_key/"+k, docBuiltin("10.213.0.0/22", "10.213.0.2", okPeerKey, k), fixNow)
		add("peer_key/"+k, docBuiltin("10.213.0.0/22", "10.213.0.2", k, okKey), fixNow)
	}
	// two peers whose keys differ only by newlines (same bytes)
	{
		n := mustTree(t, docBuiltin("10.213.0.0/22", "10.213.0.2", okPeerKey, okKey))
		pe := n.get("builtin", "peers", "0").clone()
		pe.set("ip", jstr("10.213.0.3"))
		pe.set("public_key", jstr(okPeerKey[:10]+"\n"+okPeerKey[10:]))
		pe.set("device_id", jstr("d2"))
		peers := n.get("builtin", "peers")
		peers.vals = append(peers.vals, pe)
		add("peer_key/same-bytes-newline", n.String(), fixNow)
		pe.set("public_key", jstr(okPeerKey[:10]+"\r\n"+okPeerKey[10:]))
		add("peer_key/same-bytes-crlf", n.String(), fixNow)
		pe.set("public_key", jstr(okPeerKey+"\r"))
		add("peer_key/same-bytes-trailing-cr", n.String(), fixNow)
		// a third peer with a bad address after the same-bytes one: Go
		// refuses at peers[2].ip, past the duplicate it doesn't see
		third := pe.clone()
		third.set("ip", jstr("10.9.0.1"))
		third.set("public_key", jstr(okKey))
		third.set("device_id", jstr("d3"))
		peers.vals = append(peers.vals, third)
		add("peer_key/same-bytes-then-bad-ip", n.String(), fixNow)
		peers.vals = peers.vals[:2]
		pe.set("public_key", jstr(okPeerKey))
		add("peer_key/duplicate", n.String(), fixNow)
	}
	// range counts
	for _, k := range []int{0, 1, 2, 7, 8, 9} {
		var rs []string
		for i := 0; i < k; i++ {
			rs = append(rs, fmt.Sprintf("100.%d.0.0/16", 64+i))
		}
		add(fmt.Sprintf("ranges/%d", k), docStatic(rs, "9001", "172.31.254.16", "100.64.0.7"), fixNow)
	}
	// overlaps and the reserved ranges
	for _, rs := range [][]string{{"100.64.0.0/16", "100.64.0.0/16"}, {"100.64.0.0/10", "100.64.1.0/24"}, {"100.64.1.0/24", "100.64.0.0/10"},
		{"100.64.0.0/16", "100.65.0.0/16"}, {"172.15.0.0/16"}, {"172.16.0.0/12"}, {"172.32.0.0/16"}, {"172.0.0.0/8"}, {"192.167.0.0/16"},
		{"192.168.255.0/24"}, {"192.169.0.0/16"}, {"10.214.1.0/24"}, {"10.214.0.0/23"}, {"10.213.255.252/30"}, {"10.215.0.0/30"}} {
		add("overlap/"+strings.Join(rs, ","), docStatic(rs, "9001", "172.31.254.16", "100.64.0.7"), fixNow)
		add("overlap-reserved/"+strings.Join(rs, ","), docStatic(rs, "9001", "172.31.254.16", "100.64.0.7"), fixNow, "100.64.0.0/24", "10.215.0.0/16")
	}
	// a second provider overlapping the first, named in the error
	{
		n := tree.clone()
		p := n.get("providers", "1").clone()
		p.set("id", jstr("second"))
		p.set("edge_port", lit("9002"))
		p.set("ranges", mustTree(t, `["100.127.0.0/16"]`))
		provs := n.get("providers")
		provs.vals = append(provs.vals, p)
		add("overlap/second-provider", n.String(), fixNow)
		p.set("ranges", mustTree(t, `["10.213.1.0/24"]`))
		add("overlap/second-provider-builtin", n.String(), fixNow)
		p.set("ranges", mustTree(t, `["100.128.0.0/16"]`))
		add("overlap/second-provider-ok", n.String(), fixNow)
		p.set("edge_port", lit("9001"))
		add("overlap/second-provider-same-port", n.String(), fixNow)
		p.set("id", jstr("hs"))
		add("overlap/second-provider-same-id", n.String(), fixNow)
	}
	// the stale window and the clock bounds
	ref := time.Date(2026, 11, 13, 10, 0, 0, 0, time.UTC)
	for _, span := range []time.Duration{0, -time.Nanosecond, time.Nanosecond, 3 * time.Minute, MaxStaleSpan - time.Nanosecond, MaxStaleSpan,
		MaxStaleSpan + time.Nanosecond, MaxStaleSpan + time.Second, 365 * 24 * time.Hour} {
		add("span/"+span.String(), docHook(rfc(ref), rfc(ref.Add(span)), "2026-11-13T11:00:00Z"), fixNow)
	}
	add("span/far", docHook("0001-01-01T00:00:00Z", "9999-12-31T23:59:59.999999999Z", "2026-11-13T11:00:00Z"), fixNow)
	add("span/far-negative", docHook("9999-12-31T23:59:59.999999999Z", "0001-01-01T00:00:00Z", "2026-11-13T11:00:00Z"), fixNow)
	for _, d := range []time.Duration{-time.Hour, 0, MaxValidAhead - time.Nanosecond, MaxValidAhead, MaxValidAhead + time.Nanosecond, MaxValidAhead + time.Second, 100 * 24 * time.Hour} {
		add("valid_ahead/"+d.String(), docHook(rfc(ref), rfc(ref.Add(3*time.Minute)), rfc(fixNow.Add(d))), fixNow)
	}
	for _, d := range []time.Duration{-time.Hour, 0, MaxClockSkew - time.Nanosecond, MaxClockSkew, MaxClockSkew + time.Nanosecond, MaxClockSkew + time.Second} {
		r := fixNow.Add(d)
		add("skew/"+d.String(), docHook(rfc(r), rfc(r.Add(3*time.Minute)), "2026-11-13T11:00:00Z"), fixNow)
	}
	// time forms in valid_until (raw JSON values)
	for _, v := range []string{`"2026-11-13T11:00:00Z"`, `"2026-11-13t11:00:00Z"`, `"2026-11-13T11:00:00z"`, `"2026-11-13 11:00:00Z"`,
		`"2026-11-13T11:00:00+00:00"`, `"2026-11-13T12:00:00+01:00"`, `"2026-11-13T05:00:00-06:00"`, `"2026-11-13T11:00:00-00:00"`,
		`"2026-11-13T11:00:00.5Z"`, `"2026-11-13T11:00:00,5Z"`, `"2026-11-13T11:00:00.Z"`, `"2026-11-13T11:00:00.123456789123Z"`,
		`"2026-11-13T11:00:00"`, `"2026-11-13T11:00Z"`, `"2026-11-13T1:00:00Z"`, `"2026-11-13T24:00:00Z"`, `"2026-11-13T11:60:00Z"`,
		`"2026-11-13T11:00:60Z"`, `"2026-11-31T11:00:00Z"`, `"2026-02-29T11:00:00Z"`, `"2028-02-29T11:00:00Z"`, `"2026-13-13T11:00:00Z"`,
		`"2026-11-13T11:00:00+24:00"`, `"2026-11-13T11:00:00+23:59"`, `"2026-11-13T11:00:00+01:60"`, `"2026-11-13T11:00:00+0100"`,
		`"2026-11-13T11\u003a00:00Z"`, `"\u0032026-11-13T11:00:00Z"`, `"2026-11-13T11:00:00Z "`, `" 2026-11-13T11:00:00Z"`, `""`,
		`"0000-01-01T00:00:00Z"`, `"9999-12-31T23:59:59Z"`, `"10000-01-01T00:00:00Z"`, `"+2026-11-13T11:00:00Z"`, `"２026-11-13T11:00:00Z"`,
		`2026`, `true`, `[]`, `{}`, `null`} {
		n := tree.clone()
		n.set("valid_until", lit(v))
		add("time/valid_until/"+v, n.String(), fixNow)
		n = tree.clone()
		n.get("devices", "0").set("expires", lit(v))
		add("time/expires/"+v, n.String(), fixNow)
	}
	// nulls at every key of docOK
	var rs []nodeRef
	refs(tree, &rs)
	for i := range rs {
		n := tree.clone()
		var rs2 []nodeRef
		refs(n, &rs2)
		rs2[i].parent.vals[rs2[i].i] = lit("null")
		add(fmt.Sprintf("null/%d", i), n.String(), fixNow)
	}
	// keys: case, escapes, duplicates, unknown, invalid UTF-8
	for _, k := range []string{`"Version"`, `"VERSION"`, `"version "`, `"\u0076ersion"`, `"versio\u006e"`, `"ver\u0000sion"`, `"vers\u0130on"`,
		`"\u017fource"`, `"x"`, `""`, "\"\xff\"", `"\ud800"`, `"valid_until"`} {
		n := tree.clone()
		n.keys = append(n.keys, k)
		n.vals = append(n.vals, lit("2"))
		add("key/top/"+k, n.String(), fixNow)
		n = tree.clone()
		n.keys[0] = k
		add("key/replace-version/"+k, n.String(), fixNow)
		n = tree.clone()
		dv := n.get("devices", "0")
		dv.keys = append(dv.keys, strings.Replace(k, "ersion", "ser", 1))
		dv.vals = append(dv.vals, jstr("eve"))
		add("key/device/"+k, n.String(), fixNow)
	}
	{
		n := tree.clone()
		n.keys = append([]string{`"x"`}, n.keys...)
		n.vals = append([]*jnode{lit("1")}, n.vals...)
		n.keys = append(n.keys, `"version"`)
		n.vals = append(n.vals, lit("2"))
		add("key/unknown-before-duplicate", n.String(), fixNow)
		n = tree.clone()
		n.del("version")
		add("key/missing-version", n.String(), fixNow)
		n = tree.clone()
		n.del("version")
		n.keys = append(n.keys, `"x"`)
		n.vals = append(n.vals, lit("1"))
		add("key/missing-version-unknown", n.String(), fixNow)
		add("key/empty-object", `{}`, fixNow)
		add("key/only-version", `{"version":2}`, fixNow)
		add("key/only-version-valid", `{"version":2,"valid_until":"2026-11-13T11:00:00Z"}`, fixNow)
	}
	// strings with escapes and invalid UTF-8 (values)
	for _, s := range []string{`"al\u0069ce"`, "\"al\xffce\"", `"\ud800"`, `"\ud83d\ude00"`, `"a\"b"`, `"\/"`, "\"a\x01\""} {
		n := tree.clone()
		n.get("devices", "0").set("user", lit(s))
		add("string/user/"+s, n.String(), fixNow)
		n = tree.clone()
		n.get("devices", "0").set("ip", lit(strings.Replace(s, "al", "100.64.0.", 1)))
		add("string/ip/"+s, n.String(), fixNow)
	}
	// nesting near the limit
	for _, depth := range []int{9997, 9998, 9999, 10000, 10001} {
		arr := strings.Repeat("[", depth) + strings.Repeat("]", depth)
		obj := strings.Repeat(`{"a":`, depth) + "1" + strings.Repeat("}", depth)
		for _, at := range []string{"version", "x", "label"} {
			for _, kv := range [][2]string{{"arr", arr}, {"obj", obj}} {
				kind, v := kv[0], kv[1]
				n := tree.clone()
				if at == "label" {
					n.get("providers", "1").set("label", lit(v))
				} else {
					n.set(at, lit(v))
				}
				add(fmt.Sprintf("depth/%s/%s/%d", at, kind, depth), n.String(), fixNow)
			}
		}
	}
	// every truncation of docOK
	for i := 0; i < len(docOK); i++ {
		add(fmt.Sprintf("trunc/%d", i), docOK[:i], fixNow)
	}
	// leading and trailing bytes
	for _, x := range []string{" ", "\n", "\t", "\r\n", "\u00a0", "\u2028", "\ufeff", "\u0085", "\x00", "\xff", "{}", " {}", "}", "]", "]]",
		"}}", "x", "null", " 1", ",", "\"", "/", "\x0b", "\x0c"} {
		add("trailing/"+x, docOK+x, fixNow)
		add("leading/"+x, x+docOK, fixNow)
	}
	// a closing delimiter after the document, then anything
	for _, x := range []string{" }", "\n]", "]x", "}{}", "]null", "} ", "]\xff"} {
		add("trailing/"+x, docOK+x, fixNow)
	}
	// ...also after a document Go refuses in validate
	add("trailing-invalid/}", strings.Replace(docOK, `"version":2`, `"version":3`, 1)+"}", fixNow)
	add("trailing-invalid/]", strings.Replace(docOK, `"version":2`, `"version":3`, 1)+"]", fixNow)
	add("empty", "", fixNow)
	add("null", "null", fixNow)
	add("null-space", " null ", fixNow)
	add("array", "[]", fixNow)
	add("string", `"x"`, fixNow)
	add("number", `2`, fixNow)
	// lists: types and nulls inside
	for _, kv := range [][2]string{{"providers", `{}`}, {"providers", `"x"`}, {"providers", `[null]`}, {"providers", `[1]`}, {"providers", `[[]]`},
		{"devices", `[{}]`}, {"devices", `[null]`}, {"devices", `{"a":1}`}, {"builtin", `[]`}, {"builtin", `"x"`}, {"builtin", `null`}} {
		n := tree.clone()
		n.set(kv[0], lit(kv[1]))
		add("list/"+kv[0]+"="+kv[1], n.String(), fixNow)
	}
	for _, v := range []string{`[null]`, `[1]`, `["a",null]`, `{}`, `"x"`, `[]`} {
		n := tree.clone()
		n.get("builtin").set("domains", lit(v))
		add("domains/"+v, n.String(), fixNow)
		n = tree.clone()
		n.get("providers", "1").set("ranges", lit(v))
		add("ranges-value/"+v, n.String(), fixNow)
		n = tree.clone()
		n.get("builtin").set("peers", lit(v))
		add("peers-value/"+v, n.String(), fixNow)
	}
	// device and peer combinations
	{
		n := tree.clone()
		d := n.get("devices", "0").clone()
		devs := n.get("devices")
		devs.vals = append(devs.vals, d)
		add("device/duplicate-ip", n.String(), fixNow)
		d.set("ip", jstr("100.64.0.8"))
		d.set("user", jstr(""))
		add("device/empty-user", n.String(), fixNow)
		d.set("user", jstr("bob"))
		d.set("device_id", jstr(""))
		add("device/empty-device-id", n.String(), fixNow)
		d.set("device_id", jstr("x"))
		d.set("provider", jstr("builtin"))
		add("device/wrong-provider", n.String(), fixNow)
		d.set("ip", jstr("10.213.0.9"))
		add("device/builtin-no-peer", n.String(), fixNow)
		d.set("provider", jstr("nope"))
		add("device/unknown-provider", n.String(), fixNow)
		d.set("provider", jstr(""))
		add("device/empty-provider", n.String(), fixNow)
		d.set("provider", jstr("builtin"))
		d.set("ip", jstr("::ffff:10.213.0.9"))
		add("device/mapped", n.String(), fixNow)
		d.set("ip", jstr("10.213.0.9 "))
		add("device/space", n.String(), fixNow)
	}
	// providers with ids, sources
	for _, kv := range [][2]string{{"id", `""`}, {"id", `"builtin"`}, {"source", `"static"`}, {"source", `"Hook"`}, {"source", `""`}, {"source", `"builtin"`}} {
		n := tree.clone()
		n.get("providers", "1").set(kv[0], lit(kv[1]))
		add("provider/"+kv[0]+"="+kv[1], n.String(), fixNow)
	}
	{
		n := tree.clone()
		n.set("builtin", lit("null"))
		add("builtin/null-with-provider", n.String(), fixNow)
		n = tree.clone()
		provs := n.get("providers")
		provs.vals = provs.vals[1:]
		add("builtin/without-provider", n.String(), fixNow)
		n = tree.clone()
		n.get("providers", "0").set("ranges", mustTree(t, `["10.213.0.0/22","10.99.0.0/16"]`))
		add("builtin/two-ranges", n.String(), fixNow)
		n = tree.clone()
		n.get("providers", "0").set("ranges", mustTree(t, `["10.213.0.0/23"]`))
		add("builtin/other-range", n.String(), fixNow)
	}
	return cs
}

func prevAddr(a netip.Addr) netip.Addr { return a.Prev() }

// --- mutations ---

var wrongValues = []string{`"x"`, `""`, `0`, `1`, `-1`, `1.5`, `2.0`, `1e3`, `9223372036854775808`, `true`, `false`, `[]`, `{}`, `[1]`,
	`{"a":1}`, `["x"]`, `"2026-11-13T10:00:00Z"`, `"10.213.0.5"`, `"100.64.0.0/10"`, `[null]`, `"builtin"`, `"hook"`, `"static"`, `2`, `9001`}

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

// moveScalar moves a number, an address, a prefix length or a time by one.
func moveScalar(r *rand.Rand, raw string) string {
	if n, err := strconv.ParseInt(raw, 10, 64); err == nil {
		return strconv.FormatInt(n+int64(r.IntN(3))-1, 10)
	}
	s, err := strconv.Unquote(raw)
	if err != nil {
		return raw
	}
	if tm, err := time.Parse(time.RFC3339Nano, s); err == nil {
		steps := []time.Duration{time.Nanosecond, -time.Nanosecond, time.Second, -time.Second, time.Minute, -time.Minute,
			30 * time.Minute, -30 * time.Minute, 65 * time.Minute, -65 * time.Minute, time.Hour, -time.Hour, 2 * time.Minute, -2 * time.Minute}
		return strconv.Quote(rfc(tm.Add(steps[r.IntN(len(steps))])))
	}
	if p, err := netip.ParsePrefix(s); err == nil && p.Addr().Is4() {
		switch r.IntN(3) {
		case 0:
			return strconv.Quote(fmt.Sprintf("%s/%d", p.Addr(), p.Bits()+r.IntN(3)-1))
		case 1:
			return strconv.Quote(netip.PrefixFrom(p.Addr().Next(), p.Bits()).String())
		default:
			return strconv.Quote(fmt.Sprintf("%s/%d", p.Masked().Addr(), max(0, p.Bits()-r.IntN(4))))
		}
	}
	if a, err := netip.ParseAddr(s); err == nil && a.Is4() {
		b := a.As4()
		switch r.IntN(4) {
		case 0:
			b[3]++
		case 1:
			b[3]--
		case 2:
			b[3] = 0
		default:
			b[3] = 255
		}
		return strconv.Quote(netip.AddrFrom4(b).String())
	}
	return raw
}

var mutationRanges = []string{"172.16.0.0/12", "172.31.0.0/16", "192.168.1.0/24", "10.214.0.0/24", "10.213.0.0/22", "10.213.0.0/16",
	"100.64.0.0/10", "100.64.0.0/16", "10.0.0.0/8", "100.0.0.0/8", "10.99.0.0/16", "100.127.255.252/30"}

func mutateTree(r *rand.Rand, n *jnode) string {
	var rs []nodeRef
	refs(n, &rs)
	var objs []*jnode
	objects(n, &objs)
	if len(rs) == 0 {
		return "none"
	}
	pick := rs[r.IntN(len(rs))]
	switch op := r.IntN(11); op {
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
	case 7: // a range to an overlapping / reserved one
		var rr []nodeRef
		for _, x := range rs {
			if s, err := strconv.Unquote(x.node().raw); err == nil {
				if _, err := netip.ParsePrefix(s); err == nil {
					rr = append(rr, x)
				}
			}
		}
		if len(rr) == 0 {
			return "none"
		}
		x := rr[r.IntN(len(rr))]
		x.parent.vals[x.i] = jstr(mutationRanges[r.IntN(len(mutationRanges))])
		return "overlap"
	case 8: // array item removed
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
	case 9: // array item repeated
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

func docTimes(n *jnode) []time.Time {
	var out []time.Time
	var walk func(x *jnode)
	walk = func(x *jnode) {
		if x.kind == 'v' {
			if s, err := strconv.Unquote(x.raw); err == nil {
				if tm, err := time.Parse(time.RFC3339Nano, s); err == nil {
					out = append(out, tm)
				}
			}
		}
		for _, v := range x.vals {
			walk(v)
		}
	}
	walk(n)
	return out
}

func pickNow(r *rand.Rand, b base, n *jnode) time.Time {
	ts := docTimes(n)
	if len(ts) == 0 || r.IntN(2) == 0 {
		return b.now
	}
	t := ts[r.IntN(len(ts))]
	offs := []time.Duration{0, time.Nanosecond, -time.Nanosecond, -MaxValidAhead, -MaxValidAhead - time.Nanosecond, -MaxValidAhead + time.Nanosecond,
		-MaxClockSkew, -MaxClockSkew - time.Nanosecond, -MaxClockSkew + time.Nanosecond, time.Minute, -time.Minute}
	return t.Add(offs[r.IntN(len(offs))])
}

func generateParse(t *testing.T, ctx *oracle.Context) {
	r := ctx.Rand("vpndoc_parse")
	var out []map[string]any
	vs, ins := sharedInputs(t)
	var bases []base
	for i, v := range vs {
		m, _ := parseCase("shared/"+v.Name, ins[i], v.Now, nil)
		out = append(out, m)
		if n, ok := jparse(string(ins[i])); ok && n.kind == '{' {
			bases = append(bases, base{"shared/" + v.Name, n.String(), v.Now})
		}
	}
	for _, c := range handCases(t) {
		m, _ := parseCase(c.name, c.in, c.now, c.reserve)
		out = append(out, m)
		if n, ok := jparse(string(c.in)); ok && n.kind == '{' && len(c.in) < 4096 {
			bases = append(bases, base{c.name, n.String(), c.now})
		}
	}
	accepted := 0
	for i := 0; i < 6000; i++ {
		b := bases[r.IntN(len(bases))]
		n, _ := jparse(b.text)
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
		now := pickNow(r, b, n)
		var reserve []string
		if r.IntN(10) == 0 {
			reserve = []string{mutationRanges[r.IntN(len(mutationRanges))]}
		}
		m, d := parseCase(fmt.Sprintf("mut/%d/%s", i, strings.Join(ops, "+")), []byte(s), now, reserve)
		if d != nil {
			accepted++
		}
		out = append(out, m)
	}
	t.Logf("vpndoc_parse: %d cases, %d accepted mutations", len(out), accepted)
	ctx.WriteVectors(t, "vpndoc_parse", out)
}

// --- lookups ---

func generateLookup(t *testing.T, ctx *oracle.Context) {
	r := ctx.Rand("vpndoc_lookup")
	type src struct {
		in  []byte
		now time.Time
	}
	var srcs []src
	vs, ins := sharedInputs(t)
	for i, v := range vs {
		srcs = append(srcs, src{ins[i], v.Now})
	}
	for _, c := range handCases(t) {
		if len(c.reserve) == 0 && len(c.in) < 4096 {
			srcs = append(srcs, src{c.in, c.now})
		}
	}
	// accepted mutations of the accepted ones
	var docs []src
	for _, s := range srcs {
		if _, err := ParseAt(s.in, s.now); err == nil {
			docs = append(docs, s)
		}
	}
	n0 := len(docs)
	for i := 0; i < 4000 && len(docs) < n0+120; i++ {
		b := docs[r.IntN(n0)]
		n, _ := jparse(string(b.in))
		mutateTree(r, n)
		in := []byte(n.String())
		if _, err := ParseAt(in, b.now); err == nil {
			docs = append(docs, src{in, b.now})
		}
	}
	var out []map[string]any
	for di, s := range docs {
		d, err := ParseAt(s.in, s.now)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, lookupRecord(r, fmt.Sprintf("doc/%d", di), s.in, s.now, d))
	}
	t.Logf("vpndoc_lookup: %d documents", len(out))
	ctx.WriteVectors(t, "vpndoc_lookup", out)
}

func lookupRecord(r *rand.Rand, name string, in []byte, now time.Time, d *Doc) map[string]any {
	// times
	tset := map[time.Time]bool{now: true}
	addT := func(tp *time.Time) {
		if tp != nil {
			for _, o := range []time.Duration{-time.Nanosecond, 0, time.Nanosecond} {
				tset[tp.Add(o)] = true
			}
		}
	}
	addT(d.ValidUntil)
	for i := range d.Providers {
		addT(d.Providers[i].StaleAfter)
	}
	for i := range d.Devices {
		addT(d.Devices[i].Expires)
	}
	if d.Builtin != nil {
		for i := range d.Builtin.Peers {
			addT(d.Builtin.Peers[i].Expires)
		}
	}
	var times []time.Time
	for tm := range tset {
		times = append(times, tm)
	}
	sort.Slice(times, func(i, j int) bool { return times[i].Before(times[j]) })
	for len(times) > 14 {
		i := r.IntN(len(times))
		times = append(times[:i:i], times[i+1:]...)
	}
	// addresses
	aset := map[string]bool{"203.0.113.9": true, "::1": true, "fe80::1%eth0": true, "0.0.0.0": true}
	for _, v := range d.Devices {
		aset[v.IP] = true
		aset["::ffff:"+v.IP] = true
	}
	if d.Builtin != nil {
		for _, p := range d.Builtin.Peers {
			aset[p.IP] = true
		}
	}
	for i := range d.Providers {
		p := &d.Providers[i]
		if p.gateway.IsValid() {
			aset[p.gateway.String()] = true
		}
		for _, pf := range p.prefixes {
			bc := broadcast(pf)
			for _, a := range []netip.Addr{pf.Addr(), pf.Addr().Next(), bc, bc.Next(), pf.Addr().Prev()} {
				if a.IsValid() {
					aset[a.String()] = true
				}
			}
			b := pf.Addr().As4()
			v := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
			v += uint32(r.Uint64N(uint64(1) << (32 - pf.Bits())))
			aset[netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}).String()] = true
		}
	}
	var addrs []string
	for a := range aset {
		addrs = append(addrs, a)
	}
	sort.Strings(addrs)
	for len(addrs) > 28 {
		i := r.IntN(len(addrs))
		addrs = append(addrs[:i:i], addrs[i+1:]...)
	}
	pset := map[string]bool{"": true, "nope": true, BuiltinID: true, "BUILTIN": true}
	for i := range d.Providers {
		pset[d.Providers[i].ID] = true
	}
	var provs []string
	for p := range pset {
		provs = append(provs, p)
	}
	sort.Strings(provs)

	var valid, of, fresh, peers, devs []any
	for _, tm := range times {
		valid = append(valid, []any{tval(tm), d.Valid(tm)})
		ps := []any{}
		for _, p := range d.BuiltinPeers(tm) {
			ps = append(ps, []any{p.IP.String(), hex.EncodeToString(p.PublicKey[:]), p.DeviceID})
		}
		peers = append(peers, []any{tval(tm), ps})
		for i := range d.Providers {
			fresh = append(fresh, []any{d.Providers[i].ID, tval(tm), d.Providers[i].Fresh(tm)})
		}
	}
	for _, a := range addrs {
		ad := netip.MustParseAddr(a)
		var id any
		if p := d.ProviderOf(ad); p != nil {
			id = p.ID
		}
		of = append(of, []any{a, id})
	}
	devIdx := func(p string, a string, tm time.Time) []any {
		dv := d.Device(p, netip.MustParseAddr(a), tm)
		idx := -1
		for i := range d.Devices {
			if dv == &d.Devices[i] {
				idx = i
			}
		}
		return []any{p, a, tval(tm), idx}
	}
	for i := range d.Devices {
		if i >= 10 {
			break
		}
		for _, tm := range times {
			devs = append(devs, devIdx(d.Devices[i].Provider, d.Devices[i].IP, tm))
		}
	}
	for k := 0; k < 120; k++ {
		devs = append(devs, devIdx(provs[r.IntN(len(provs))], addrs[r.IntN(len(addrs))], times[r.IntN(len(times))]))
	}
	m := map[string]any{"name": name, "now": tval(now), "valid": valid, "provider_of": of, "fresh": fresh,
		"builtin_peers": peers, "device": devs}
	inField(m, in)
	return m
}
