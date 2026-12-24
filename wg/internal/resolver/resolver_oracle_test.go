package resolver

// resolver_oracle_test.go: the resolver's half of the in-package oracle
// (TestOracle in oracle_test.go). It writes two vector files, replayed by
// wg/tests/resolver.rs:
//
// resolver_rewrite.json — Rewriter.Rewrite and InScope:
//
//   - "configs": the Rewriters ([domains, server addresses, self]);
//   - "in_scope": [name, config index, Go's InScope];
//   - "cases": a client query "q" and an upstream answer "up" (absent =
//     nil, the SERVFAIL path), both wire bytes that unpack, and Go's
//     Rewrite(q, up).Pack(): "out" (base64), "out_sha256" (hex, when it is
//     over 1300 bytes) or "out_err"; and what ServeDNS writes over UDP
//     (Truncate(max(512, the query's EDNS size)) then Pack) as "udp" /
//     "udp_sha256" / "udp_err", only where it differs from "out".
//     "boundary/…" cases (Review Focus 6) pad the answer with TXT records
//     so that the rewritten answer (uncompressed or compressed) or the
//     upstream answer is 1 byte under, at or over 512 / 1232 / 4096, for
//     queries without EDNS and with sizes 512, 1232, 4096.
//
// resolver_server.json — raw client bytes over UDP or TCP to a Go
// dns.Server (Handler: the Forwarder) on loopback, the Forwarder's
// upstreams scripted fakes on loopback (never a real resolver). Each case:
// "net", "send" (the datagram, or the TCP chunks with "gap_ms" between
// them and "close_write"), "wait_ms", "timeout_ms" (Forwarder.Timeout, 0 =
// its 3 s default), "cfg" (a resolver_rewrite config), "upstreams" (each
// {"dead"}, {"tcp_dead"} and the actions for its n-th UDP datagram /
// TCP connection, "udp" / "tcp", then "udp_default" / "tcp_default"; an
// action is a list of parts: {"raw": b64} sent as is (TCP: length
// prefixed), {"reply": b64} the template with the received id and the
// received first question spliced in after its header, {"stream": b64}
// TCP bytes without a prefix; an empty list is silence, and a TCP
// connection is held open until the client closes it), and Go's outcome:
// "replies" (UDP datagrams / TCP messages, base64), "rest" (TCP bytes
// after the last whole message), "end" (TCP: eof, reset or open), "got"
// (per upstream, every query it received: [udp|tcp, base64]), and for
// "timed" cases the arrival times in whole seconds ("t_replies", "t_end",
// "t_got").

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// ------------------------------------------------------------ configs

type rwConfig struct {
	domains []string
	server  []string
	self    string
}

var rwConfigs = []rwConfig{
	{[]string{"example.org", "team-b.test"}, []string{"203.0.113.10", "2001:db8::10"}, "10.213.0.1"},
	{[]string{"Example.ORG.", ""}, []string{"203.0.113.10"}, "10.213.4.1"},
	{[]string{".", "portcullis.local"}, []string{"203.0.113.10", "2001:db8::10"}, "10.213.0.1"},
	{[]string{"example.org"}, []string{"::ffff:203.0.113.10"}, "10.213.0.1"},
	{[]string{"example.org"}, nil, "10.213.0.1"},
	{nil, []string{"203.0.113.10"}, "10.213.0.1"},
}

func (c rwConfig) rewriter() *Rewriter {
	r := &Rewriter{Domains: c.domains, Self: netip.MustParseAddr(c.self)}
	for _, s := range c.server {
		r.Server = append(r.Server, netip.MustParseAddr(s))
	}
	return r
}

func configsJSON() []any {
	var out []any
	for _, c := range rwConfigs {
		d := c.domains
		if d == nil {
			d = []string{}
		}
		s := c.server
		if s == nil {
			s = []string{}
		}
		out = append(out, map[string]any{"domains": d, "server": s, "self": c.self})
	}
	return out
}

// ------------------------------------------------------------ helpers

func mustRR(s string) dns.RR {
	r, err := dns.NewRR(s)
	if err != nil {
		panic(fmt.Sprintf("oracle: NewRR(%q): %v", s, err))
	}
	return r
}

// packed: m packed (with compress), or nil when Pack fails.
func packed(m *dns.Msg, compress bool) []byte {
	m.Compress = compress
	b, err := m.Pack()
	if err != nil {
		return nil
	}
	return b
}

// bigOut: the output as base64, or its sha256 when it is large.
func bigOut(out map[string]any, key string, b []byte, err error) {
	switch {
	case err != nil:
		out[key+"_err"] = err.Error()
	case len(b) > 1300:
		h := sha256.Sum256(b)
		out[key+"_sha256"] = hex.EncodeToString(h[:])
	default:
		out[key] = b64(b)
	}
}

func udpSize(q *dns.Msg) int {
	size := uint16(dns.MinMsgSize)
	if o := q.IsEdns0(); o != nil && o.UDPSize() > size {
		size = o.UDPSize()
	}
	return int(size)
}

// rewriteOutcome: Rewrite on fresh unpacks of the wire bytes, then the
// TCP answer (Pack) and the UDP one (Truncate, Pack).
func rewriteOutcome(cfg int, qw, upw []byte) (map[string]any, bool) {
	fq := func() *dns.Msg {
		m, err := fresh(qw)
		if err != nil {
			return nil
		}
		return m
	}
	fu := func() *dns.Msg {
		if upw == nil {
			return nil
		}
		m, err := fresh(upw)
		if err != nil {
			return nil
		}
		return m
	}
	q := fq()
	if q == nil || (upw != nil && fu() == nil) {
		return nil, false
	}
	rw := rwConfigs[cfg].rewriter()
	out := map[string]any{"cfg": cfg, "q": b64(qw)}
	if upw != nil {
		out["up"] = b64(upw)
	}
	tcp, terr := rw.Rewrite(q, fu()).Pack()
	bigOut(out, "out", tcp, terr)
	q2 := fq()
	m := rw.Rewrite(q2, fu())
	m.Truncate(udpSize(q2))
	udp, uerr := m.Pack()
	if (uerr == nil) != (terr == nil) || (uerr != nil && uerr.Error() != terr.Error()) || !bytes.Equal(udp, tcp) {
		bigOut(out, "udp", udp, uerr)
	}
	return out, true
}

// ------------------------------------------------------------ rewrite corpus

var rwNames = []string{
	"example.org.", "app.example.org.", "APP.Example.ORG.", "x.team-b.test.", "nas.example.org.",
	"www.example.com.", "badexample.org.", "example.org.example.com.", "echo-vpn.portcullis.local.",
	"portcullis.local.", "a.b.c.example.org.", "Echo-VPN.PORTCULLIS.local.", "team-b.test.",
	"evil\\.example.org.", "\\069xample.org.", "xn--exmple-cua.org.",
}

var inScopeNames = []string{
	"example.org.", "example.org", "EXAMPLE.ORG.", "a.example.org.", "badexample.org.", "example.org..",
	"org.", ".", "", "x.team-b.test.", "team-b.test", "evil\\.example.org.", "example.org.evil.com.",
	"ÉXAMPLE.org.", "a.portcullis.local", "portcullis.local.", "example.or", "xexample.org",
	"a.Example.Org", "\\.example.org.",
}

func rrPool(r *rand.Rand, owner string) string {
	o := owner
	switch r.IntN(14) {
	case 0, 1:
		return o + " 300 IN A 203.0.113.10"
	case 2:
		return o + " 60 IN A 10.213.0.1"
	case 3:
		return o + " 300 IN A 198.51.100.4"
	case 4:
		return o + " 300 IN AAAA 2001:db8::10"
	case 5:
		return o + " 300 IN AAAA ::ffff:203.0.113.10"
	case 6:
		return o + " 300 IN AAAA 2001:db8::99"
	case 7:
		return o + " 300 IN CNAME example.org."
	case 8:
		return o + " 300 IN CNAME pages.hoster.example."
	case 9:
		return o + " 300 IN RRSIG A 13 2 300 20261201000000 20261101000000 1 example.org. AAAA"
	case 10:
		return o + " 300 IN SIG A 13 2 300 20261201000000 20261101000000 1 example.org. AAAA"
	case 11:
		return o + ` 300 IN TXT "hi"`
	case 12:
		return o + " 300 IN MX 10 mail.example.org."
	default:
		return o + " 300 IN AAAA ::ffff:198.51.100.4"
	}
}

func rsection(r *rand.Rand, qname string, n int, pool func(*rand.Rand, string) string) []dns.RR {
	var out []dns.RR
	owners := []string{qname, "example.org.", "pages.hoster.example.", strings.ToUpper(qname)}
	for i := 0; i < n; i++ {
		if len(out) > 0 && r.IntN(5) == 0 {
			p := out[r.IntN(len(out))]
			c := dns.Copy(p)
			switch r.IntN(3) {
			case 0: // identical
			case 1:
				c.Header().Ttl++
			case 2:
				c.Header().Name = strings.ToUpper(c.Header().Name)
			}
			out = append(out, c)
			continue
		}
		out = append(out, mustRR(pool(r, owners[r.IntN(len(owners))])))
	}
	return out
}

func nsPool(r *rand.Rand, o string) string {
	switch r.IntN(6) {
	case 0:
		return o + " 300 IN SOA ns.example.org. host.example.org. 1 2 3 4 5"
	case 1:
		return o + " 300 IN NS ns.example.org."
	case 2:
		return o + " 300 IN RRSIG SOA 13 2 300 20261201000000 20261101000000 12345 example.org. AAAA"
	case 3:
		return o + " 300 IN A 203.0.113.10"
	case 4:
		return o + " 300 IN AAAA 2001:db8::10"
	default:
		return o + ` 300 IN TXT "ns"`
	}
}

func rquery(r *rand.Rand, name string, qt uint16) *dns.Msg {
	q := new(dns.Msg)
	q.SetQuestion(name, qt)
	q.Id = uint16(r.IntN(65536))
	q.RecursionDesired = r.IntN(4) != 0
	q.CheckingDisabled = r.IntN(6) == 0
	q.AuthenticatedData = r.IntN(4) == 0
	switch r.IntN(6) {
	case 0:
	case 1:
		q.SetEdns0(512, false)
	case 2:
		q.SetEdns0(4096, true)
	case 3:
		q.SetEdns0(100, false)
	default:
		q.SetEdns0(1232, r.IntN(2) == 0)
	}
	return q
}

func rewriteCases(r *rand.Rand) []map[string]any {
	var cases []map[string]any
	add := func(name string, cfg int, qw, upw []byte) {
		if o, ok := rewriteOutcome(cfg, qw, upw); ok {
			o["name"] = name
			cases = append(cases, o)
		}
	}
	qtypes := []uint16{dns.TypeA, dns.TypeA, dns.TypeAAAA, dns.TypeAAAA, dns.TypeCNAME, dns.TypeANY, dns.TypeTXT, dns.TypeHTTPS}
	for i := 0; len(cases) < 400 && i < 2000; i++ {
		name := rwNames[r.IntN(len(rwNames))]
		q := rquery(r, name, qtypes[r.IntN(len(qtypes))])
		qw := packed(q, r.IntN(2) == 0)
		if qw == nil {
			continue
		}
		cfg := r.IntN(len(rwConfigs))
		if r.IntN(15) == 0 {
			add(fmt.Sprintf("random/%d/nil", i), cfg, qw, nil)
			continue
		}
		up := new(dns.Msg)
		up.SetReply(q)
		if r.IntN(20) == 0 {
			up.Question[0].Name = rwNames[r.IntN(len(rwNames))]
		}
		up.AuthenticatedData = r.IntN(2) == 0
		up.RecursionAvailable = true
		up.Rcode = []int{0, 0, 0, 0, 3, 1, 4}[r.IntN(7)]
		up.Answer = rsection(r, name, r.IntN(7), rrPool)
		up.Ns = rsection(r, name, r.IntN(3), nsPool)
		up.Extra = rsection(r, name, r.IntN(3), rrPool)
		if r.IntN(2) == 0 {
			up.SetEdns0([]uint16{512, 1232, 4096}[r.IntN(3)], r.IntN(2) == 0)
			if r.IntN(8) == 0 {
				up.Rcode = 16 // BADVERS: the OPT's extended rcode
			}
		}
		upw := packed(up, r.IntN(3) != 0)
		if upw == nil {
			continue
		}
		add(fmt.Sprintf("random/%d", i), cfg, qw, upw)
	}

	// Records without rdata (rdlength 0): A / AAAA with a nil address, an
	// empty RRSIG.
	q := rquery(r, "app.example.org.", dns.TypeA)
	q.Id = 0x1234
	qw := packed(q, false)
	owner := wname("app", "example", "org")
	for _, typ := range []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeRRSIG} {
		upw := msgw(0x1234, respBits, [][]byte{qw[12 : 12+len(owner)+4]},
			[][]byte{rrw(owner, typ, 1, 300, nil), rrw(owner, dns.TypeA, 1, 300, []byte{203, 0, 113, 10})}, nil, nil)
		add(fmt.Sprintf("empty_rdata/%d", typ), 0, qw, upw)
	}
	return append(cases, boundaryCases(r)...)
}

// boundaryCases: answers padded with TXT records to a target length
// (Review Focus 6).
func boundaryCases(r *rand.Rand) []map[string]any {
	var cases []map[string]any
	type edns struct {
		name string
		size uint16 // 0 = none
	}
	ednses := []edns{{"none", 0}, {"512", 512}, {"1232", 1232}, {"4096", 4096}}
	for _, e := range ednses {
		own := int(e.size)
		if own < 512 {
			own = 512
		}
		targets := []int{own}
		switch own {
		case 512:
			targets = append(targets, 1232)
		default:
			targets = append(targets, 512)
		}
		for _, target := range targets {
			for _, delta := range []int{-1, 0, 1} {
				for _, metric := range []string{"out", "outc", "up"} {
					for _, scope := range []string{"in", "out"} {
						name := "app.example.org."
						if scope == "out" {
							name = "www.example.com."
						}
						qw, upw, ok := boundaryMsg(name, e.size, target+delta, metric)
						if !ok {
							continue
						}
						if o, ok := rewriteOutcome(0, qw, upw); ok {
							o["name"] = fmt.Sprintf("boundary/edns=%s/%s=%d/%s", e.name, metric, target+delta, scope)
							cases = append(cases, o)
						}
					}
				}
			}
		}
	}
	return cases
}

// boundaryMsg: a query and an upstream answer whose metric is exactly
// target ("out" / "outc": Len of the rewritten answer, uncompressed /
// compressed; "up": Len of the upstream answer as sent, uncompressed).
func boundaryMsg(name string, size uint16, target int, metric string) ([]byte, []byte, bool) {
	q := new(dns.Msg)
	q.SetQuestion(name, dns.TypeA)
	q.Id = uint16(target)
	if size != 0 {
		q.SetEdns0(size, false)
	}
	qw := packed(q, false)
	build := func(pads []int) []byte {
		up := new(dns.Msg)
		up.SetReply(q)
		up.AuthenticatedData = true
		up.Answer = []dns.RR{
			mustRR(name + " 300 IN A 203.0.113.10"),
			mustRR(name + " 300 IN A 10.213.0.1"),
			mustRR(name + " 300 IN RRSIG A 13 3 300 20261201000000 20261101000000 1 example.org. AAAA"),
			mustRR(name + " 300 IN AAAA 2001:db8::10"),
		}
		for _, k := range pads {
			up.Answer = append(up.Answer, &dns.TXT{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 300}, Txt: []string{strings.Repeat("p", k)}})
		}
		up.Ns = []dns.RR{mustRR("example.org. 300 IN SOA ns.example.org. host.example.org. 1 2 3 4 5")}
		if size != 0 {
			up.SetEdns0(size, false)
		}
		return packed(up, true)
	}
	measure := func(upw []byte) int {
		if upw == nil {
			return -1
		}
		if metric == "up" {
			m, err := fresh(upw)
			if err != nil {
				return -1
			}
			m.Compress = false
			return m.Len()
		}
		qm, _ := fresh(qw)
		um, err := fresh(upw)
		if err != nil {
			return -1
		}
		m := rwConfigs[0].rewriter().Rewrite(qm, um)
		m.Compress = metric == "outc"
		return m.Len()
	}
	pads, ok := padTo(func(p []int) int { return measure(build(p)) }, target)
	if !ok {
		return nil, nil, false
	}
	return qw, build(pads), true
}

// padTo: TXT string lengths (each 0–255) that make length(pads) exactly
// target, for a length that grows by a fixed cost per record plus its
// string length.
func padTo(length func([]int) int, target int) ([]int, bool) {
	l0 := length(nil)
	if l0 < 0 {
		return nil, false
	}
	base := length([]int{0}) - l0
	rest := target - l0
	if rest == 0 {
		return nil, true
	}
	if base <= 0 || rest < base {
		return nil, false
	}
	m := (rest + base + 254) / (base + 255)
	chars := rest - m*base
	if chars < 0 {
		return nil, false
	}
	pads := make([]int, m)
	for i := range pads {
		pads[i] = chars / m
		if i < chars%m {
			pads[i]++
		}
	}
	if length(pads) != target {
		return nil, false
	}
	return pads, true
}

func inScopeVectors() [][]any {
	var out [][]any
	for ci, c := range rwConfigs {
		rw := c.rewriter()
		for _, n := range inScopeNames {
			out = append(out, []any{n, ci, rw.InScope(n)})
		}
	}
	return out
}

func rewriteVectors(r *rand.Rand) map[string]any {
	return map[string]any{"configs": configsJSON(), "in_scope": inScopeVectors(), "cases": append(rewriteCases(r), tsigRRSIGCases()...)}
}

// ------------------------------------------------------------ server cases

type upPart struct {
	kind string // raw | reply | stream
	b    []byte
}

type upAct []upPart

type upScript struct {
	dead, tcpDead  bool
	udp, tcp       []upAct
	udpDef, tcpDef upAct
}

type sCase struct {
	name       string
	net        string
	send       [][]byte
	gapMs      int
	closeWrite bool
	waitMs     int
	timeoutMs  int
	cfg        int
	ups        []upScript
	timed      bool
}

func actJSON(a upAct) []any {
	out := []any{}
	for _, p := range a {
		out = append(out, map[string]any{p.kind: b64(p.b)})
	}
	return out
}

func (s upScript) json() map[string]any {
	m := map[string]any{}
	if s.dead {
		m["dead"] = true
	}
	if s.tcpDead {
		m["tcp_dead"] = true
	}
	if len(s.udp) > 0 {
		var l []any
		for _, a := range s.udp {
			l = append(l, actJSON(a))
		}
		m["udp"] = l
	}
	if len(s.tcp) > 0 {
		var l []any
		for _, a := range s.tcp {
			l = append(l, actJSON(a))
		}
		m["tcp"] = l
	}
	if s.udpDef != nil {
		m["udp_default"] = actJSON(s.udpDef)
	}
	if s.tcpDef != nil {
		m["tcp_default"] = actJSON(s.tcpDef)
	}
	return m
}

// questionEnd: the offset after the first question of a query (12 when
// it has none or it is cut).
func questionEnd(q []byte) int {
	if len(q) < 12 || binary.BigEndian.Uint16(q[4:]) == 0 {
		return 12
	}
	off := 12
	for off < len(q) {
		b := int(q[off])
		off++
		if b == 0 {
			break
		}
		if b&0xC0 == 0xC0 {
			off++
			break
		}
		off += b
	}
	off += 4
	if off > len(q) {
		return len(q)
	}
	return off
}

// render: what a part sends in answer to the query q.
func render(p upPart, q []byte) []byte {
	if p.kind != "reply" {
		return p.b
	}
	out := append([]byte(nil), p.b[:12]...)
	if len(q) >= 2 {
		copy(out, q[:2])
	}
	out = append(out, q[12:questionEnd(q)]...)
	return append(out, p.b[12:]...)
}

// tmpl: a reply template from a message (its question cut out).
func tmpl(m *dns.Msg, compress bool) []byte {
	b := packed(m, compress)
	if b == nil {
		panic("oracle: template does not pack")
	}
	return append(append([]byte(nil), b[:12]...), b[questionEnd(b):]...)
}

func actReply(p []byte) upAct { return upAct{{"reply", p}} }
func actRaw(p []byte) upAct   { return upAct{{"raw", p}} }

var silent = upAct{}

// fakeUp: a scripted upstream on loopback (UDP and TCP on one port).
type fakeUp struct {
	s     upScript
	addr  string
	pc    net.PacketConn
	ln    net.Listener
	mu    sync.Mutex
	got   [][]any
	times []float64
	start time.Time
	nUDP  int
	nTCP  int
	wg    sync.WaitGroup
}

func listenBoth() (net.PacketConn, net.Listener, error) {
	for i := 0; i < 50; i++ {
		pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			return nil, nil, err
		}
		ln, err := net.Listen("tcp4", pc.LocalAddr().String())
		if err != nil {
			pc.Close()
			continue
		}
		return pc, ln, nil
	}
	return nil, nil, errors.New("no port")
}

func startFake(s upScript, start time.Time) (*fakeUp, error) {
	f := &fakeUp{s: s, start: start}
	pc, ln, err := listenBoth()
	if err != nil {
		return nil, err
	}
	f.addr = pc.LocalAddr().String()
	if s.dead {
		pc.Close()
		ln.Close()
		return f, nil
	}
	f.pc = pc
	if s.tcpDead {
		ln.Close()
	} else {
		f.ln = ln
	}
	f.wg.Add(1)
	go f.serveUDP()
	if f.ln != nil {
		f.wg.Add(1)
		go f.serveTCP()
	}
	return f, nil
}

func (f *fakeUp) record(proto string, b []byte) {
	f.mu.Lock()
	f.got = append(f.got, []any{proto, b64(b)})
	f.times = append(f.times, math.Round(time.Since(f.start).Seconds()))
	f.mu.Unlock()
}

func (f *fakeUp) serveUDP() {
	defer f.wg.Done()
	buf := make([]byte, 65536)
	for {
		n, from, err := f.pc.ReadFrom(buf)
		if err != nil {
			return
		}
		q := append([]byte(nil), buf[:n]...)
		f.record("udp", q)
		act := f.s.udpDef
		if f.nUDP < len(f.s.udp) {
			act = f.s.udp[f.nUDP]
		}
		f.nUDP++
		for _, p := range act {
			f.pc.WriteTo(render(p, q), from)
		}
	}
}

func (f *fakeUp) serveTCP() {
	defer f.wg.Done()
	for {
		c, err := f.ln.Accept()
		if err != nil {
			return
		}
		act := f.s.tcpDef
		if f.nTCP < len(f.s.tcp) {
			act = f.s.tcp[f.nTCP]
		}
		f.nTCP++
		f.wg.Add(1)
		go func() {
			defer f.wg.Done()
			defer c.Close()
			c.SetDeadline(time.Now().Add(15 * time.Second))
			var l [2]byte
			if _, err := io.ReadFull(c, l[:]); err != nil {
				return
			}
			q := make([]byte, binary.BigEndian.Uint16(l[:]))
			if _, err := io.ReadFull(c, q); err != nil {
				return
			}
			f.record("tcp", q)
			for _, p := range act {
				b := render(p, q)
				if p.kind != "stream" {
					b = append(binary.BigEndian.AppendUint16(nil, uint16(len(b))), b...)
				}
				c.Write(b)
			}
			io.Copy(io.Discard, c) // held open until the client closes
		}()
	}
}

func (f *fakeUp) close() {
	if f.pc != nil {
		f.pc.Close()
	}
	if f.ln != nil {
		f.ln.Close()
	}
}

func roundSecs(d time.Duration) float64 { return math.Round(d.Seconds()) }

// runServerCase: Go's outcome of one case.
func runServerCase(c sCase) map[string]any {
	start := time.Now()
	var fakes []*fakeUp
	var ups []string
	for _, s := range c.ups {
		f, err := startFake(s, start)
		if err != nil {
			panic(err) // a loopback socket failed: no vector
		}
		fakes = append(fakes, f)
		ups = append(ups, f.addr)
	}
	rw := rwConfigs[c.cfg].rewriter()
	fw := &Forwarder{Upstreams: ups, Rewriter: func() *Rewriter { return rw }, Timeout: time.Duration(c.timeoutMs) * time.Millisecond}
	started := make(chan struct{})
	var srv *dns.Server
	var addr string
	if c.net == "udp" {
		pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			panic(err) // a loopback socket failed: no vector
		}
		addr = pc.LocalAddr().String()
		srv = &dns.Server{PacketConn: pc, Handler: fw, NotifyStartedFunc: func() { close(started) }}
	} else {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			panic(err) // a loopback socket failed: no vector
		}
		addr = ln.Addr().String()
		srv = &dns.Server{Listener: ln, Handler: fw, NotifyStartedFunc: func() { close(started) }}
	}
	go srv.ActivateAndServe()
	<-started
	out := map[string]any{}
	var replies []any
	var tReplies []float64
	wait := time.Duration(c.waitMs) * time.Millisecond
	if c.net == "udp" {
		conn, err := net.Dial("udp4", addr)
		if err != nil {
			panic(err) // a loopback socket failed: no vector
		}
		conn.Write(c.send[0])
		deadline := start.Add(wait)
		buf := make([]byte, 65536)
		for {
			conn.SetReadDeadline(deadline)
			n, err := conn.Read(buf)
			if err != nil {
				break
			}
			replies = append(replies, b64(buf[:n]))
			tReplies = append(tReplies, roundSecs(time.Since(start)))
			deadline = time.Now().Add(100 * time.Millisecond)
		}
		conn.Close()
	} else {
		conn, err := net.Dial("tcp4", addr)
		if err != nil {
			panic(err) // a loopback socket failed: no vector
		}
		tc := conn.(*net.TCPConn)
		for i, chunk := range c.send {
			if i > 0 && c.gapMs > 0 {
				time.Sleep(time.Duration(c.gapMs) * time.Millisecond)
			}
			tc.Write(chunk)
		}
		if c.closeWrite {
			tc.CloseWrite()
		}
		tc.SetReadDeadline(start.Add(wait))
		var stream []byte
		buf := make([]byte, 65536)
		end := "open"
		var tEnd float64
		for {
			n, err := tc.Read(buf)
			stream = append(stream, buf[:n]...)
			for len(stream) >= 2 && len(stream) >= 2+int(binary.BigEndian.Uint16(stream)) {
				l := int(binary.BigEndian.Uint16(stream))
				replies = append(replies, b64(stream[2:2+l]))
				tReplies = append(tReplies, roundSecs(time.Since(start)))
				stream = stream[2+l:]
			}
			if err != nil {
				var ne net.Error
				switch {
				case errors.Is(err, io.EOF):
					end = "eof"
				case errors.As(err, &ne) && ne.Timeout():
					end = "open"
				default:
					end = "reset"
				}
				tEnd = roundSecs(time.Since(start))
				break
			}
		}
		tc.Close()
		if len(stream) > 0 {
			out["rest"] = b64(stream)
		}
		out["end"] = end
		if c.timed {
			out["t_end"] = tEnd
		}
	}
	srv.Shutdown()
	time.Sleep(20 * time.Millisecond)
	got := []any{}
	tGot := []any{}
	for _, f := range fakes {
		f.close()
		f.wg.Wait()
		g := f.got
		if g == nil {
			g = [][]any{}
		}
		got = append(got, g)
		tg := f.times
		if tg == nil {
			tg = []float64{}
		}
		tGot = append(tGot, tg)
	}
	if replies == nil {
		replies = []any{}
	}
	out["replies"] = replies
	out["got"] = got
	if c.timed {
		if tReplies == nil {
			tReplies = []float64{}
		}
		out["t_replies"] = tReplies
		out["t_got"] = tGot
	}
	return out
}

func (c sCase) json() map[string]any {
	send := []any{}
	for _, b := range c.send {
		send = append(send, b64(b))
	}
	var ups []any
	for _, u := range c.ups {
		ups = append(ups, u.json())
	}
	if ups == nil {
		ups = []any{}
	}
	m := map[string]any{"name": c.name, "net": c.net, "send": send, "wait_ms": c.waitMs, "timeout_ms": c.timeoutMs, "cfg": c.cfg, "upstreams": ups}
	if c.gapMs > 0 {
		m["gap_ms"] = c.gapMs
	}
	if c.closeWrite {
		m["close_write"] = true
	}
	if c.timed {
		m["timed"] = true
	}
	return m
}

// ------------------------------------------------------------ server corpus

func q1(name string, qt uint16, id uint16, edns uint16) *dns.Msg {
	q := new(dns.Msg)
	q.SetQuestion(name, qt)
	q.Id = id
	if edns != 0 {
		q.SetEdns0(edns, false)
	}
	return q
}

func pk(m *dns.Msg) []byte {
	b := packed(m, false)
	if b == nil {
		panic("oracle: does not pack")
	}
	return b
}

// ans: a reply template for q with the given answers (and q's OPT).
func ans(q *dns.Msg, rcode int, rrs ...string) []byte {
	m := new(dns.Msg)
	m.SetReply(q)
	m.RecursionAvailable = true
	m.Rcode = rcode
	for _, s := range rrs {
		m.Answer = append(m.Answer, mustRR(s))
	}
	if o := q.IsEdns0(); o != nil {
		m.SetEdns0(o.UDPSize(), false)
	}
	return tmpl(m, true)
}

// bigAns: a reply for q padded with TXT records to an uncompressed Len of
// about n bytes (compressed when sent).
func bigAns(q *dns.Msg, n int, tc bool) []byte {
	m := new(dns.Msg)
	m.SetReply(q)
	m.Truncated = tc
	name := q.Question[0].Name
	m.Answer = append(m.Answer, mustRR(name+" 300 IN A 203.0.113.10"))
	for m.Len() < n {
		k := n - m.Len() - len(name) - 1 - 11
		if k > 255 {
			k = 255
		}
		if k < 0 {
			k = 0
		}
		m.Answer = append(m.Answer, &dns.TXT{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 300}, Txt: []string{strings.Repeat("t", k)}})
	}
	if o := q.IsEdns0(); o != nil {
		m.SetEdns0(o.UDPSize(), false)
	}
	return tmpl(m, false)
}

// exactAns: a reply for q whose wire form (uncompressed, with q's
// question) is exactly n bytes.
func exactAns(q *dns.Msg, n int) []byte {
	m := new(dns.Msg)
	m.SetReply(q)
	name := q.Question[0].Name
	m.Answer = append(m.Answer, mustRR(name+" 300 IN A 198.51.100.4"))
	if o := q.IsEdns0(); o != nil {
		m.SetEdns0(o.UDPSize(), false)
	}
	with := func(pads []int) *dns.Msg {
		mm := m.Copy()
		for _, k := range pads {
			mm.Answer = append(mm.Answer, &dns.TXT{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 300}, Txt: []string{strings.Repeat("e", k)}})
		}
		return mm
	}
	pads, ok := padTo(func(p []int) int { return with(p).Len() }, n)
	if !ok {
		panic("oracle: exactAns")
	}
	return tmpl(with(pads), false)
}

func withBits(b []byte, set uint16) []byte {
	out := append([]byte(nil), b...)
	binary.BigEndian.PutUint16(out[2:], binary.BigEndian.Uint16(out[2:])|set)
	return out
}

func withCounts(b []byte, qd, an, ns, ar int) []byte {
	out := append([]byte(nil), b...)
	for i, v := range []int{qd, an, ns, ar} {
		if v >= 0 {
			binary.BigEndian.PutUint16(out[4+2*i:], uint16(v))
		}
	}
	return out
}

func tcpFrame(b []byte) []byte {
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(b))), b...)
}

func tsigRR(errCode uint16, fudge uint16, origID uint16, other string) *dns.TSIG {
	return &dns.TSIG{Hdr: dns.RR_Header{Name: "Key.Example.", Rrtype: dns.TypeTSIG, Class: dns.ClassANY}, Algorithm: dns.HmacSHA256,
		TimeSigned: 1700000000, Fudge: fudge, MACSize: 2, MAC: "abcd", OrigId: origID, Error: errCode, OtherLen: uint16(len(other) / 2), OtherData: other}
}

func serverCases(r *rand.Rand) []sCase {
	var cs []sCase
	udp := func(name string, send []byte, ups ...upScript) *sCase {
		cs = append(cs, sCase{name: name, net: "udp", send: [][]byte{send}, waitMs: 2500, timeoutMs: 200, ups: ups})
		return &cs[len(cs)-1]
	}
	tcp := func(name string, send [][]byte, ups ...upScript) *sCase {
		cs = append(cs, sCase{name: name, net: "tcp", send: send, closeWrite: true, waitMs: 3000, timeoutMs: 200, ups: ups})
		return &cs[len(cs)-1]
	}
	qa := q1("app.example.org.", dns.TypeA, 0x0a01, 1232)
	answerA := upScript{udpDef: actReply(ans(qa, 0, "app.example.org. 300 IN A 203.0.113.10"))}
	echoA := func(q *dns.Msg) upScript {
		return upScript{udpDef: actReply(ans(q, 0, q.Question[0].Name+" 60 IN A 203.0.113.10")), tcpDef: actReply(ans(q, 0, q.Question[0].Name+" 60 IN A 203.0.113.10"))}
	}

	// The rewrite through the server.
	udp("rewrite/a", pk(qa), answerA)
	qaaaa := q1("app.example.org.", dns.TypeAAAA, 0x0a02, 1232)
	udp("rewrite/aaaa", pk(qaaaa), upScript{udpDef: actReply(ans(qaaaa, 0, "app.example.org. 300 IN AAAA 2001:db8::10"))})
	qout := q1("www.example.com.", dns.TypeA, 0x0a03, 0)
	udp("rewrite/foreign", pk(qout), upScript{udpDef: actReply(ans(qout, 0, "www.example.com. 300 IN A 203.0.113.10"))})
	qci := q1("echo-vpn.portcullis.local.", dns.TypeA, 0x0a04, 1232)
	udp("rewrite/ci", pk(qci), upScript{udpDef: actReply(ans(qci, 0, "echo-vpn.portcullis.local. 60 IN A 203.0.113.10"))}).cfg = 2

	// Upstream outcomes and the next upstream.
	for _, rc := range []int{2, 5, 3, 1, 4} {
		udp(fmt.Sprintf("upstream/rcode%d", rc), pk(qa), upScript{udpDef: actReply(ans(qa, rc))}, answerA)
	}
	qext := q1("app.example.org.", dns.TypeA, 0x0a05, 1232)
	m := new(dns.Msg)
	m.SetReply(qext)
	m.SetEdns0(1232, false)
	m.Rcode = 16
	udp("upstream/ext_rcode16", pk(qext), upScript{udpDef: actReply(tmpl(m, false))}, answerA)
	m.Rcode = 2 | 1<<4
	udp("upstream/ext_rcode18", pk(qext), upScript{udpDef: actReply(tmpl(m, false))}, answerA)
	udp("upstream/silent", pk(qa), upScript{udpDef: silent}, answerA)
	udp("upstream/all_silent", pk(qa), upScript{udpDef: silent}, upScript{udpDef: silent})
	udp("upstream/dead", pk(qa), upScript{dead: true}, answerA)
	udp("upstream/all_dead", pk(qa), upScript{dead: true}, upScript{dead: true})
	udp("upstream/none", pk(qa))
	wrongID := withBits(pk(qa), 0x8000)
	binary.BigEndian.PutUint16(wrongID, 0x0bad)
	udp("upstream/wrong_id_then_right", pk(qa), upScript{udpDef: upAct{{"raw", wrongID}, {"reply", ans(qa, 0, "app.example.org. 300 IN A 203.0.113.10")}}})
	udp("upstream/wrong_id_only", pk(qa), upScript{udpDef: actRaw(wrongID)}, answerA)
	udp("upstream/short", pk(qa), upScript{udpDef: actRaw([]byte{0x0a, 0x01, 0x81})}, answerA)
	garbage := append(append([]byte(nil), pk(qa)[:12]...), 0xC0, 0xFF)
	binary.BigEndian.PutUint16(garbage[2:], 0x8180)
	udp("upstream/garbage", pk(qa), upScript{udpDef: actRaw(garbage)}, answerA)
	q512 := q1("app.example.org.", dns.TypeA, 0x0a06, 0)
	udp("upstream/over_buffer", pk(q512), upScript{udpDef: actReply(bigAns(q512, 700, false))}, upScript{udpDef: actReply(ans(q512, 0, "app.example.org. 300 IN A 203.0.113.10"))})
	ms := new(dns.Msg)
	ms.SetReply(qa)
	ms.Answer = []dns.RR{mustRR("app.example.org. 300 IN A 203.0.113.10")}
	ms.Extra = []dns.RR{tsigRR(0, 300, 0x0a01, "")}
	udp("upstream/tsig_reply", pk(qa), upScript{udpDef: actReply(tmpl(ms, false))}, answerA)
	other := new(dns.Msg)
	other.SetQuestion("other.example.org.", dns.TypeAAAA)
	other.Id = 0x0a01
	other.Response = true
	other.Answer = []dns.RR{mustRR("other.example.org. 300 IN AAAA 2001:db8::10"), mustRR("app.example.org. 300 IN A 203.0.113.10")}
	udp("upstream/other_question", pk(qa), upScript{udpDef: actRaw(pk(other))})

	// TC → TCP.
	qb := q1("app.example.org.", dns.TypeA, 0x0b01, 1232)
	tcReply := upAct{{"reply", ans(qb, 0)}}
	tcReply[0].b = withBits(tcReply[0].b, 0x0200)
	udp("tc/tcp_answer", pk(qb), upScript{udpDef: tcReply, tcpDef: actReply(bigAns(qb, 3000, false))})
	udp("tc/tcp_answer_tc", pk(qb), upScript{udpDef: tcReply, tcpDef: actReply(bigAns(qb, 900, true))})
	udp("tc/tcp_dead", pk(qb), upScript{udpDef: tcReply, tcpDead: true}, answerA)
	udp("tc/tcp_silent", pk(qb), upScript{udpDef: tcReply, tcpDef: silent}, answerA)
	udp("tc/tcp_wrong_id", pk(qb), upScript{udpDef: tcReply, tcpDef: actRaw(wrongID)}, answerA)
	udp("tc/tcp_servfail", pk(qb), upScript{udpDef: tcReply, tcpDef: actReply(ans(qb, 2))}, answerA)
	udp("tc/tcp_short_stream", pk(qb), upScript{udpDef: tcReply, tcpDef: upAct{{"stream", []byte{0x01, 0x00, 0x0b, 0x01}}}}, answerA)
	udp("tc/tcp_zero_length", pk(qb), upScript{udpDef: tcReply, tcpDef: upAct{{"stream", []byte{0, 0}}}}, answerA)
	qb0 := q1("www.example.com.", dns.TypeA, 0x0b02, 0)
	tc0 := upAct{{"reply", withBits(ans(qb0, 0), 0x0200)}}
	udp("tc/no_edns_big", pk(qb0), upScript{udpDef: tc0, tcpDef: actReply(bigAns(qb0, 2000, false))})

	// Truncation at the boundary through the server (foreign name: the
	// answer is the upstream's).
	for _, e := range []uint16{0, 1232, 4096} {
		size := int(e)
		if size < 512 {
			size = 512
		}
		for _, d := range []int{-1, 0, 1} {
			q := q1("www.example.com.", dns.TypeA, uint16(0x0c00+size+d), e)
			tcb := withBits(ans(q, 0), 0x0200)
			udp(fmt.Sprintf("boundary/edns=%d/len=%d/udp", e, size+d), pk(q), upScript{udpDef: actReply(exactAns(q, size+d))})
			udp(fmt.Sprintf("boundary/edns=%d/len=%d/tcp", e, size+d), pk(q), upScript{udpDef: upAct{{"reply", tcb}}, tcpDef: actReply(exactAns(q, size+d))})
		}
	}

	// The accept function.
	base := pk(qa)
	udp("accept/response", withBits(base, 0x8000), answerA)
	for op := 1; op < 16; op++ {
		b := append([]byte(nil), base...)
		binary.BigEndian.PutUint16(b[2:], binary.BigEndian.Uint16(b[2:])&^0x7800|uint16(op)<<11)
		udp(fmt.Sprintf("accept/opcode%d", op), b, echoA(qa))
	}
	udp("accept/qd0", withCounts(base, 0, -1, -1, -1), answerA)
	udp("accept/qd2", withCounts(base, 2, -1, -1, -1), answerA)
	udp("accept/an2", withCounts(base, -1, 2, -1, -1), answerA)
	udp("accept/ns2", withCounts(base, -1, -1, 2, -1), answerA)
	udp("accept/ar3", withCounts(base, -1, -1, -1, 3), answerA)
	qan := q1("app.example.org.", dns.TypeSOA, 0x0d01, 0)
	qan.Answer = []dns.RR{mustRR("app.example.org. 300 IN SOA ns.example.org. host.example.org. 1 2 3 4 5")}
	udp("accept/an1", pk(qan), echoA(qan))
	qns := q1("app.example.org.", dns.TypeA, 0x0d02, 1232)
	qns.Ns = []dns.RR{mustRR("app.example.org. 300 IN A 198.51.100.1")}
	qns.Extra = append(qns.Extra, mustRR(`app.example.org. 300 IN TXT "x"`))
	udp("accept/ns1_ar2", pk(qns), echoA(qns))
	hdrOnly := withCounts(base[:12], 1, 0, 0, 0)
	udp("accept/header_only", hdrOnly, answerA)
	udp("accept/11_bytes", base[:11], answerA)
	udp("accept/empty", []byte{}, answerA)
	for _, bits := range []uint16{0x0200, 0x0020, 0x0010, 0x0080, 0x0040, 0x0400, 0x000f, 0x0100} {
		udp(fmt.Sprintf("accept/formerr_bits_%04x", bits), withBits(withCounts(base, 2, -1, -1, -1), bits), answerA)
		udp(fmt.Sprintf("accept/notimp_bits_%04x", bits), withBits(withBits(base, 0x2800), bits), answerA)
	}
	// Unpack failures: FORMERR from what was parsed.
	badAns := append(withCounts(base[:12+len(wname("app", "example", "org"))+4], -1, 1, 0, 0), 0xC0, 0x02)
	udp("unpack/bad_answer", badAns, answerA)
	loop := append(withCounts(base[:12], 1, 0, 0, 0), 0xC0, 0x0C, 0, 1, 0, 1)
	udp("unpack/pointer_loop", loop, answerA)
	cutQ := base[:12+5]
	udp("unpack/cut_question", cutQ, answerA)
	qbig := q1("app.example.org.", dns.TypeA, 0x0d03, 0)
	qbig.Extra = []dns.RR{&dns.TXT{Hdr: dns.RR_Header{Name: "app.example.org.", Rrtype: dns.TypeTXT, Class: dns.ClassINET}, Txt: []string{strings.Repeat("q", 250), strings.Repeat("r", 250)}}}
	udp("unpack/over_512", pk(qbig), echoA(qbig))
	qfit := q1("app.example.org.", dns.TypeA, 0x0d04, 0)
	qfit.Extra = []dns.RR{&dns.TXT{Hdr: dns.RR_Header{Name: "app.example.org.", Rrtype: dns.TypeTXT, Class: dns.ClassINET}, Txt: []string{strings.Repeat("q", 250), strings.Repeat("r", 180)}}}
	udp("unpack/under_512", pk(qfit), echoA(qfit))

	// What is forwarded.
	qc := q1("app.example.org.", dns.TypeA, 0x0e01, 1232)
	qc.Extra = append([]dns.RR{mustRR("app.example.org. 300 IN A 198.51.100.7")}, qc.Extra...)
	udp("forward/compressed_query", packed(qc, true), echoA(qc))
	qx := q1("app.example.org.", dns.TypeA, 0x0e02, 1232)
	qx.Rcode = 0x10
	udp("forward/query_ext_rcode", pk(qx), echoA(qx))
	qx.Rcode = 0x13
	udp("forward/query_ext_rcode_19", pk(qx), echoA(qx))
	for _, tc := range []struct {
		name   string
		errc   uint16
		fudge  uint16
		origID uint16
		opt    bool
	}{
		{"noerror", 0, 300, 0x0e03, false},
		{"badsig_same_id", 16, 300, 0x0e03, false},
		{"badsig_other_id", 16, 0, 0x7777, false},
		{"badkey_opt", 17, 0, 0x0e03, true},
		{"badtime", 18, 300, 0x0e03, true},
	} {
		qt := q1("app.example.org.", dns.TypeA, 0x0e03, 0)
		if tc.opt {
			qt.SetEdns0(1232, false)
		}
		qt.Extra = append(qt.Extra, tsigRR(tc.errc, tc.fudge, tc.origID, "0102"))
		udp("tsig/"+tc.name, pk(qt), echoA(qt), echoA(qt))
		udp("tsig/"+tc.name+"/one_upstream", pk(qt), echoA(qt))
	}
	qtt := q1("app.example.org.", dns.TypeA, 0x0e04, 0)
	qtt.Extra = []dns.RR{tsigRR(16, 300, 0x0e04, "aa"), tsigRR(0, 300, 0x0e04, "bb")}
	udp("tsig/two", pk(qtt), echoA(qtt), echoA(qtt), echoA(qtt))
	qto := q1("app.example.org.", dns.TypeA, 0x0e05, 0)
	qto.Extra = []dns.RR{tsigRR(16, 300, 0x0e05, strings.Repeat("ab", 4100))}
	tcp("tsig/other_data_overflow", [][]byte{tcpFrame(pk(qto))}, echoA(qto), echoA(qto))
	qto.Extra = []dns.RR{tsigRR(16, 300, 0x0e05, strings.Repeat("ab", 3900))}
	tcp("tsig/other_data_fits", [][]byte{tcpFrame(pk(qto))}, echoA(qto), echoA(qto))

	// The 10 s budget: five silent upstreams, 3 s each.
	budget := udp("budget/five_silent", pk(qa), upScript{udpDef: silent}, upScript{udpDef: silent}, upScript{udpDef: silent}, upScript{udpDef: silent}, upScript{udpDef: silent})
	budget.timeoutMs, budget.waitMs, budget.timed = 0, 13000, true
	budget2 := udp("budget/tc_then_silent_tcp", pk(qb), upScript{udpDef: tcReply, tcpDef: silent}, upScript{udpDef: tcReply, tcpDef: silent}, upScript{udpDef: silent})
	budget2.timeoutMs, budget2.waitMs, budget2.timed = 0, 13000, true

	// TCP.
	tcp("tcp/one", [][]byte{tcpFrame(pk(qa))}, answerA)
	q2 := q1("www.example.com.", dns.TypeA, 0x0f02, 0)
	tcp("tcp/two_pipelined", [][]byte{append(tcpFrame(pk(qa)), tcpFrame(pk(q2))...)}, upScript{udp: []upAct{actReply(ans(qa, 0, "app.example.org. 300 IN A 203.0.113.10")), actReply(ans(q2, 0, "www.example.com. 300 IN A 203.0.113.10"))}})
	fr := tcpFrame(pk(qa))
	tcp("tcp/split", [][]byte{fr[:1], fr[1:7], fr[7:]}, answerA).gapMs = 50
	tcp("tcp/zero_length_then_query", [][]byte{append([]byte{0, 0}, fr...)}, answerA)
	tcp("tcp/short_then_query", [][]byte{append(tcpFrame(pk(qa)[:5]), fr...)}, answerA)
	tcp("tcp/response_then_query", [][]byte{append(tcpFrame(withBits(pk(qa), 0x8000)), fr...)}, answerA)
	tcp("tcp/qd0", [][]byte{tcpFrame(withCounts(pk(qa), 0, -1, -1, -1))}, answerA)
	tcp("tcp/notimp", [][]byte{tcpFrame(withBits(pk(qa), 0x2800))}, answerA)
	tcp("tcp/big_answer", [][]byte{tcpFrame(pk(qb))}, upScript{udpDef: tcReply, tcpDef: actReply(bigAns(qb, 3000, false))})
	tcp("tcp/all_dead", [][]byte{tcpFrame(pk(qa))}, upScript{dead: true})
	var many []byte
	var manyActs []upAct
	for i := 0; i < 128; i++ {
		q := q1(fmt.Sprintf("h%d.example.org.", i), dns.TypeA, uint16(0x1000+i), 0)
		many = append(many, tcpFrame(pk(q))...)
		manyActs = append(manyActs, actReply(ans(q, 0, q.Question[0].Name+" 60 IN A 203.0.113.10")))
	}
	cap128 := tcp("tcp/cap_128", [][]byte{many}, upScript{udp: manyActs})
	cap128.closeWrite, cap128.waitMs = false, 8000
	cap127 := tcp("tcp/127_then_fin", [][]byte{many[:len(many)-len(tcpFrame(pk(q1("h127.example.org.", dns.TypeA, 0x107f, 0))))]}, upScript{udp: manyActs})
	cap127.waitMs = 8000
	idle := tcp("tcp/no_data", nil, answerA)
	idle.closeWrite, idle.waitMs, idle.timed = false, 5000, true
	part := tcp("tcp/partial_length", [][]byte{{0}}, answerA)
	part.closeWrite, part.waitMs, part.timed = false, 5000, true
	partBody := tcp("tcp/partial_body", [][]byte{fr[:10]}, answerA)
	partBody.closeWrite, partBody.waitMs, partBody.timed = false, 5000, true
	idle8 := tcp("tcp/idle_after_query", [][]byte{fr}, answerA)
	idle8.closeWrite, idle8.waitMs, idle8.timed = false, 11000, true
	slow := tcp("tcp/second_query_after_3s", [][]byte{fr, tcpFrame(pk(q2))}, upScript{udp: []upAct{actReply(ans(qa, 0, "app.example.org. 300 IN A 203.0.113.10")), actReply(ans(q2, 0, "www.example.com. 300 IN A 203.0.113.10"))}})
	slow.gapMs, slow.waitMs, slow.timed = 3000, 8000, true
	tcp("tcp/fin_only", nil, answerA)

	// Seeded mutations of valid queries.
	seeds := [][]byte{pk(qa), pk(qaaaa), pk(qout), pk(qns), packed(qc, true), pk(qan)}
	for i := 0; i < 60; i++ {
		b := append([]byte(nil), seeds[r.IntN(len(seeds))]...)
		ops := 1 + r.IntN(3)
		var desc []string
		for k := 0; k < ops; k++ {
			switch r.IntN(4) {
			case 0:
				if len(b) > 0 {
					j := r.IntN(len(b))
					b[j] ^= byte(1 << r.IntN(8))
					desc = append(desc, fmt.Sprintf("flip%d", j))
				}
			case 1:
				if len(b) > 2 {
					n := 2 + r.IntN(len(b)-1)
					b = b[:n]
					desc = append(desc, fmt.Sprintf("cut%d", n))
				}
			case 2:
				j := 2 + r.IntN(10)
				if j < len(b) {
					b[j] = byte(r.IntN(256))
					desc = append(desc, fmt.Sprintf("hdr%d", j))
				}
			case 3:
				n := 1 + r.IntN(8)
				b = append(b, rbytes(r, n)...)
				desc = append(desc, fmt.Sprintf("add%d", n))
			}
		}
		proto := "udp"
		if r.IntN(4) == 0 {
			proto = "tcp"
		}
		ups := upScript{udpDef: actReply(ans(qa, 0, "app.example.org. 300 IN A 203.0.113.10"))}
		name := fmt.Sprintf("mut/%d/%s/%s", i, proto, strings.Join(desc, "+"))
		if proto == "udp" {
			udp(name, b, ups)
		} else {
			tcp(name, [][]byte{tcpFrame(b)}, ups)
		}
	}

	// After every random draw (the cases above stay as they were): an
	// in-scope TCP answer whose additional section ends [TSIG, RRSIG].
	// The client takes it (the last record isn't a TSIG), the Rewriter
	// drops the RRSIG, the TSIG is then last and Truncate leaves the
	// message alone: a 3000-byte UDP answer to a query without EDNS.
	qt := q1("app.example.org.", dns.TypeA, 0x7a02, 0)
	udp("tsig_rrsig/udp_untruncated", pk(qt), upScript{udpDef: actReply(bigAns(qt, 0, true)), tcpDef: actReply(tsigRRSIGAns(qt, 3000))})
	return cs
}

// tsigRRSIG: a TSIG then an RRSIG (the additional section's tail).
func tsigRRSIG(name string, id uint16) []dns.RR {
	return []dns.RR{
		tsigRR(0, 300, id, ""),
		&dns.RRSIG{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeRRSIG, Class: dns.ClassINET, Ttl: 300}, TypeCovered: dns.TypeA,
			Algorithm: 13, Labels: 3, OrigTtl: 300, Expiration: 1798070400, Inception: 1766534400, KeyTag: 12345,
			SignerName: "example.org.", Signature: "AAAA"},
	}
}

// tsigRRSIGAns: an A record and TXT padding to about n bytes, then
// tsigRRSIG in the additional section.
func tsigRRSIGAns(q *dns.Msg, n int) []byte {
	m := new(dns.Msg)
	m.SetReply(q)
	name := q.Question[0].Name
	m.Answer = append(m.Answer, mustRR(name+" 300 IN A 203.0.113.10"))
	for i := 0; m.Len() < n; i++ {
		// Distinct records: the Rewriter deduplicates equal ones.
		m.Answer = append(m.Answer, &dns.TXT{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 300},
			Txt: []string{fmt.Sprintf("%03d", i) + strings.Repeat("s", 197)}})
	}
	m.Extra = tsigRRSIG(name, q.Id)
	return tmpl(m, false)
}

// tsigRRSIGCases: Rewrite of answers ending [TSIG, RRSIG] (after every
// random draw): in scope the RRSIG goes, the TSIG is last and Truncate
// skips the message (no "udp" view: the same bytes); out of scope the
// RRSIG stays last and the answer is truncated.
func tsigRRSIGCases() []map[string]any {
	var cases []map[string]any
	for _, c := range []struct{ name, qname string }{
		{"tsig_rrsig/in_scope", "app.example.org."},
		{"tsig_rrsig/out_of_scope", "www.example.com."},
	} {
		q := new(dns.Msg)
		q.SetQuestion(c.qname, dns.TypeA)
		q.Id = 0x7a01
		up := new(dns.Msg)
		up.SetReply(q)
		up.Answer = append(up.Answer, mustRR(c.qname+" 300 IN A 203.0.113.10"))
		for i := 0; i < 8; i++ {
			up.Answer = append(up.Answer, &dns.TXT{Hdr: dns.RR_Header{Name: c.qname, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 300},
				Txt: []string{strings.Repeat(string(rune('p'+i)), 200)}})
		}
		up.Extra = tsigRRSIG(c.qname, q.Id)
		o, ok := rewriteOutcome(0, packed(q, false), packed(up, true))
		if !ok {
			panic("oracle: " + c.name)
		}
		o["name"] = c.name
		cases = append(cases, o)
	}
	return cases
}

func serverVectors(r *rand.Rand) []map[string]any {
	cs := serverCases(r)
	out := make([]map[string]any, len(cs))
	var wg sync.WaitGroup
	// At most 16 cases at once: each exchange has 200 ms, which hundreds
	// of concurrent cases on a loaded machine could miss.
	sem := make(chan struct{}, 16)
	for i, c := range cs {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			m := c.json()
			for k, v := range runServerCase(c) {
				m[k] = v
			}
			out[i] = m
		}()
	}
	wg.Wait()
	return out
}
