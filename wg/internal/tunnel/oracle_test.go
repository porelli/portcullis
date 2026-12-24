package tunnel

// oracle_test.go: the in-package oracle of the tunnel's reachability
// surface for the Rust port (wg/src/netstack, W6). It writes
// wg/tests/vectors/reachability_surface.json (oracle.InPackage; the frame
// in wg/oracle_test.go lists it in oracleInPackage), replayed by
// wg/tests/netstack.rs against the Rust stack.
//
// An independent client (a wireguard-go device on a channel TUN, so the
// generator writes and reads raw IP packets) probes a Go Stack per role:
// people (10.213.0.1, MTU 1280, the role's listeners TCP 443, 80, 53 and
// UDP 53, as people.Role opens them) and link (10.214.0.1, MTU 1380, no
// listener). The client is the stack's one peer (.5/32); its own allowed
// IPs are 0.0.0.0/0 and ::/0, so every answer reaches it.
//
// Per role it records each probe's answer class: "silent", or the sorted
// set of the packets that came back ("tcp SA mss=<n>", "tcp RA", "icmp
// <type>/<code>", "udp", ...; only first fragments are classified):
//   - tcp_ports / udp_ports: a SYN (MSS option 1460) / a 5-byte datagram
//     from port 40000 to every port 1–65535 of the stack's address, as
//     runs of equal answers. A SYN-ACK is answered with an RST;
//   - ip_protocols: every IP protocol but ICMP, TCP and UDP (8 zero
//     bytes); icmp_types: every ICMP type, code 0 (id = type, seq 1, 8
//     zero bytes);
//   - probes: named packets, sent one at a time with their exact bytes
//     (hex, fragments in order): TCP / UDP / echo to other addresses of
//     the subnet, broadcast, multicast, loopback, the other role; IPv6;
//     fragments; bad checksums; TCP flag combinations; IP options.
//
// gVisor rate-limits ICMP errors (stack/icmp_rate_limit.go: 1000/s, burst
// 50; ipv4.go allowICMPReply: destination unreachable, source quench,
// time exceeded, parameter problem): the sweeps that draw ICMP errors go
// in batches of 40 at least 45 ms apart, and every unanswered probe is
// sent again (batches of 20 after the burst refilled, a 1 s wait) before
// it is recorded as silent, so no answer depends on timing. A named probe
// is sent alone, and again with a 1 s wait when nothing answered. Nothing
// recorded depends on the host (addresses, ports and sizes are fixed).

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/portcullis/wg/internal/oracle"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
)

func TestOracle(t *testing.T) {
	ctx := oracle.InPackage(t, filepath.Join("..", ".."))
	t.Run("reachability_surface", func(t *testing.T) { generateSurface(t, ctx) })
	if len(ctx.Written) != 1 {
		t.Fatalf("oracle: wrote %d vector files, want 1", len(ctx.Written))
	}
}

// --- the roles ---

type surfaceRole struct {
	name           string
	server, client netip.Addr
	other          netip.Addr // the other role's stack address
	mtu            int
	tcp, udp       []uint16
}

var surfaceRoles = []surfaceRole{
	{
		name:   "people",
		server: netip.MustParseAddr("10.213.0.1"), client: netip.MustParseAddr("10.213.0.5"),
		other: netip.MustParseAddr("10.214.0.1"), mtu: 1280,
		tcp: []uint16{53, 80, 443}, udp: []uint16{53},
	},
	{
		name:   "link",
		server: netip.MustParseAddr("10.214.0.1"), client: netip.MustParseAddr("10.214.0.5"),
		other: netip.MustParseAddr("10.213.0.1"), mtu: 1380,
	},
}

type portRun struct {
	From   int    `json:"from"`
	To     int    `json:"to"`
	Answer string `json:"answer"`
}

type namedProbe struct {
	Name    string   `json:"name"`
	Packets []string `json:"packets"` // hex, sent in order
	// A pause of PauseMs before packet PauseAfter (0: none), each attempt.
	PauseAfter int    `json:"pause_after,omitempty"`
	PauseMs    int    `json:"pause_ms,omitempty"`
	Answer     string `json:"answer"`
}

type roleSurface struct {
	Server      string       `json:"server"`
	Client      string       `json:"client"`
	MTU         int          `json:"mtu"`
	TCPListen   []uint16     `json:"tcp_listen"`
	UDPListen   []uint16     `json:"udp_listen"`
	TCPPorts    []portRun    `json:"tcp_ports"`
	UDPPorts    []portRun    `json:"udp_ports"`
	IPProtocols []portRun    `json:"ip_protocols"`
	ICMPTypes   []portRun    `json:"icmp_types"`
	Probes      []namedProbe `json:"probes"`
}

func generateSurface(t *testing.T, ctx *oracle.Context) {
	out := map[string]roleSurface{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, r := range surfaceRoles {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s := surveyRole(t, r)
			mu.Lock()
			out[r.name] = s
			mu.Unlock()
		}()
	}
	wg.Wait()
	if t.Failed() {
		return
	}
	ctx.WriteVectors(t, "reachability_surface", map[string]any{
		"probe_source_port": surfaceSourcePort,
		"roles":             out,
	})
}

// surveyRole runs every probe against a fresh Go stack of the role.
func surveyRole(t *testing.T, r surfaceRole) roleSurface {
	priv, err := GenerateKey()
	if err != nil {
		t.Error(err)
		return roleSurface{}
	}
	port := freePort(t)
	s, err := New(Config{PrivateKey: priv, ListenPort: port, Address: r.server, MTU: r.mtu})
	if err != nil {
		t.Errorf("New: %v", err)
		return roleSurface{}
	}
	defer s.Close()
	for _, p := range r.tcp {
		ln, err := s.ListenTCP(p)
		if err != nil {
			t.Errorf("ListenTCP: %v", err)
			return roleSurface{}
		}
		defer ln.Close()
	}
	for _, p := range r.udp {
		pc, err := s.ListenUDP(p)
		if err != nil {
			t.Errorf("ListenUDP: %v", err)
			return roleSurface{}
		}
		defer pc.Close()
	}
	pr, cleanup, err := newProber(s, PublicKeyOf(priv), port, r.client)
	if err != nil {
		t.Errorf("client: %v", err)
		return roleSurface{}
	}
	defer cleanup()
	if err := pr.warmUp(r.server); err != nil {
		t.Errorf("%s: %v", r.name, err)
		return roleSurface{}
	}
	src, dst := r.client, r.server
	res := roleSurface{
		Server: r.server.String(), Client: r.client.String(), MTU: r.mtu,
		TCPListen: append([]uint16{}, r.tcp...), UDPListen: append([]uint16{}, r.udp...),
	}
	began := time.Now()
	phase := func(what string) { t.Logf("%s: %s done after %s", r.name, what, time.Since(began).Round(time.Second)) }
	res.TCPPorts = pr.sweep(1, 65535, 512, 0, func(p int) sweepProbe {
		return sweepProbe{key: tcpKey(dst, uint16(p), surfaceSourcePort), pkt: tcpProbe(src, dst, surfaceSourcePort, uint16(p), tcpSYN, surfaceSeq, 0, true)}
	})
	phase("tcp_ports")
	res.UDPPorts = pr.sweep(1, 65535, 40, 45*time.Millisecond, func(p int) sweepProbe {
		return sweepProbe{key: udpKey(dst, uint16(p), surfaceSourcePort), pkt: udpProbe(src, dst, surfaceSourcePort, uint16(p), []byte("probe"))}
	})
	phase("udp_ports")
	var protos []int
	for p := 0; p < 256; p++ {
		if p != 1 && p != 6 && p != 17 {
			protos = append(protos, p)
		}
	}
	res.IPProtocols = pr.sweepList(protos, 40, 45*time.Millisecond, func(p int) sweepProbe {
		return sweepProbe{key: ipKey(dst, uint8(p)), pkt: ipv4Packet(src, dst, uint8(p), 1, 0, 64, nil, make([]byte, 8))}
	})
	var types []int
	for i := 0; i < 256; i++ {
		types = append(types, i)
	}
	res.ICMPTypes = pr.sweepList(types, 40, 45*time.Millisecond, func(ty int) sweepProbe {
		return sweepProbe{key: icmpTypeKey(dst, uint8(ty), uint16(ty), 1), pkt: icmpProbe(src, dst, uint8(ty), 0, uint16(ty), 1, make([]byte, 8))}
	})
	phase("ip_protocols and icmp_types")
	for _, np := range namedProbes(r) {
		res.Probes = append(res.Probes, namedProbe{
			Name: np.name, Packets: hexAll(np.pkts), PauseAfter: np.pauseAfter, PauseMs: np.pauseMs,
			Answer: pr.single(np.pkts, np.pauseAfter, time.Duration(np.pauseMs)*time.Millisecond),
		})
	}
	phase("probes")
	return res
}

// --- the client: a wireguard-go device on a channel TUN ---

type chanTUN struct {
	out    chan []byte // to the device (what the client "sends")
	in     chan []byte // from the device (what the tunnel delivered)
	events chan tun.Event
	done   chan struct{}
	once   sync.Once
}

func (c *chanTUN) File() *os.File { return nil }
func (c *chanTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	select {
	case p := <-c.out:
		sizes[0] = copy(bufs[0][offset:], p)
		return 1, nil
	case <-c.done:
		return 0, os.ErrClosed
	}
}
func (c *chanTUN) Write(bufs [][]byte, offset int) (int, error) {
	for _, b := range bufs {
		p := append([]byte(nil), b[offset:]...)
		select {
		case c.in <- p:
		case <-c.done:
			return 0, os.ErrClosed
		}
	}
	return len(bufs), nil
}
func (c *chanTUN) MTU() (int, error)        { return 1420, nil }
func (c *chanTUN) Name() (string, error)    { return "probe", nil }
func (c *chanTUN) Events() <-chan tun.Event { return c.events }
func (c *chanTUN) BatchSize() int           { return 1 }
func (c *chanTUN) Close() error {
	c.once.Do(func() { close(c.done); close(c.events) })
	return nil
}

type prober struct {
	tun *chanTUN
	src netip.Addr
}

const (
	surfaceSourcePort = 40000
	surfaceSeq        = 1000
	quietWindow       = 150 * time.Millisecond
	sweepWait         = 400 * time.Millisecond
	retryWait         = time.Second
	retryBatch        = 20
)

func newProber(s *Stack, serverPub [32]byte, serverPort int, client netip.Addr) (*prober, func(), error) {
	cpriv, err := GenerateKey()
	if err != nil {
		return nil, nil, err
	}
	if err := s.SyncPeers([]PeerConfig{{PublicKey: PublicKeyOf(cpriv), IP: client}}); err != nil {
		return nil, nil, err
	}
	ct := &chanTUN{out: make(chan []byte, 1024), in: make(chan []byte, 4096), events: make(chan tun.Event, 1), done: make(chan struct{})}
	ct.events <- tun.EventUp
	dev := device.NewDevice(ct, conn.NewDefaultBind(), device.NewLogger(device.LogLevelError, "probe: "))
	cfg := fmt.Sprintf("private_key=%s\npublic_key=%s\nendpoint=127.0.0.1:%d\nallowed_ip=0.0.0.0/0\nallowed_ip=::/0\n",
		hex.EncodeToString(cpriv[:]), hex.EncodeToString(serverPub[:]), serverPort)
	if err := dev.IpcSet(cfg); err != nil {
		dev.Close()
		return nil, nil, err
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, nil, err
	}
	return &prober{tun: ct, src: client}, dev.Close, nil
}

// warmUp completes the handshake: echo requests until one is answered.
func (p *prober) warmUp(dst netip.Addr) error {
	deadline := time.Now().Add(15 * time.Second)
	for seq := uint16(1); time.Now().Before(deadline); seq++ {
		p.tun.out <- icmpProbe(p.src, dst, 8, 0, 0xfffe, seq, nil)
		end := time.Now().Add(500 * time.Millisecond)
		for time.Now().Before(end) {
			select {
			case b := <-p.tun.in:
				if _, class := classify(b); class == "icmp 0/0" {
					p.drain()
					return nil
				}
			case <-time.After(50 * time.Millisecond):
			}
		}
	}
	return fmt.Errorf("no echo reply through the tunnel")
}

// drain discards what is still arriving.
func (p *prober) drain() {
	for {
		select {
		case <-p.tun.in:
		case <-time.After(quietWindow):
			return
		}
	}
}

// answer handles one received packet: an RST for a SYN-ACK (so the stack
// forgets the half-open connection), and its key and class.
func (p *prober) answer(b []byte) (string, string) {
	key, class := classify(b)
	if strings.HasPrefix(class, "tcp SA") && len(b) >= 40 {
		ihl := int(b[0]&0x0f) * 4
		if len(b) >= ihl+20 {
			th := b[ihl:]
			var from, to netip.Addr
			from, _ = netip.AddrFromSlice(b[12:16])
			to, _ = netip.AddrFromSlice(b[16:20])
			ack := binary.BigEndian.Uint32(th[8:12])
			p.tun.out <- tcpProbe(to, from, binary.BigEndian.Uint16(th[2:4]), binary.BigEndian.Uint16(th[0:2]), tcpRST, ack, 0, false)
		}
	}
	return key, class
}

type sweepProbe struct {
	key string
	pkt []byte
}

func (p *prober) sweep(from, to, batch int, gap time.Duration, mk func(int) sweepProbe) []portRun {
	var items []int
	for i := from; i <= to; i++ {
		items = append(items, i)
	}
	return p.sweepList(items, batch, gap, mk)
}

// sweepList sends the probes in batches, retries the unanswered ones in
// smaller batches with a longer wait, and returns the answers as runs.
// Answers are matched by key over the whole sweep, so a late answer still
// lands on its own probe.
func (p *prober) sweepList(items []int, batch int, gap time.Duration, mk func(int) sweepProbe) []portRun {
	answers := map[int]map[string]bool{}
	all := map[string]int{}
	for _, it := range items {
		answers[it] = map[string]bool{}
		all[mk(it).key] = it
	}
	send := func(its []int, wait time.Duration) {
		pending := map[int]bool{}
		for _, it := range its {
			pending[it] = true
			p.tun.out <- mk(it).pkt
		}
		p.collect(all, its, pending, answers, wait)
	}
	for start := 0; start < len(items); start += batch {
		send(items[start:min(start+batch, len(items))], sweepWait)
		if gap > 0 {
			time.Sleep(gap)
		}
	}
	var silent []int
	for _, it := range items {
		if len(answers[it]) == 0 {
			silent = append(silent, it)
		}
	}
	for start := 0; start < len(silent); start += retryBatch {
		time.Sleep(60 * time.Millisecond) // a full ICMP burst again
		send(silent[start:min(start+retryBatch, len(silent))], retryWait)
	}
	p.collect(all, nil, nil, answers, quietWindow) // stragglers
	var runs []portRun
	for _, it := range items {
		a := joinAnswer(answers[it])
		if n := len(runs); n > 0 && runs[n-1].Answer == a && runs[n-1].To == it-1 {
			runs[n-1].To = it
			continue
		}
		runs = append(runs, portRun{From: it, To: it, Answer: a})
	}
	return runs
}

// collect reads answers until every pending item has one or wait has
// passed (with no batch: until wait passes). An answer to no probe of the
// sweep is recorded under every item of the batch as "unmatched <class>",
// an answer like any other for the Rust side.
func (p *prober) collect(all map[string]int, batch []int, pending map[int]bool, answers map[int]map[string]bool, wait time.Duration) {
	deadline := time.Now().Add(wait)
	for {
		left := time.Until(deadline)
		if left <= 0 || (batch != nil && len(pending) == 0) {
			return
		}
		select {
		case b := <-p.tun.in:
			key, class := p.answer(b)
			if class == "" {
				continue // a later fragment
			}
			it, ok := all[key]
			if !ok {
				for _, i := range batch {
					answers[i]["unmatched "+class] = true
					delete(pending, i)
				}
				continue
			}
			answers[it][class] = true
			delete(pending, it)
		case <-time.After(left):
			return
		}
	}
}

// single sends one probe's packets (with a pause before packet pauseAfter
// when it is > 0) and records everything that comes back until
// quietWindow passes with nothing (a silent probe is retried once, alone,
// with a longer wait).
func (p *prober) single(pkts [][]byte, pauseAfter int, pause time.Duration) string {
	got := map[string]bool{}
	for attempt := 0; attempt < 2 && len(got) == 0; attempt++ {
		time.Sleep(60 * time.Millisecond)
		for i, b := range pkts {
			if pauseAfter > 0 && i == pauseAfter {
				time.Sleep(pause)
			}
			p.tun.out <- b
		}
		wait := sweepWait
		if attempt > 0 {
			wait = retryWait
		}
		deadline := time.Now().Add(wait)
		for {
			left := time.Until(deadline)
			if len(got) > 0 {
				left = min(left, quietWindow)
			}
			if left <= 0 {
				break
			}
			select {
			case b := <-p.tun.in:
				if _, class := p.answer(b); class != "" {
					got[class] = true
				}
				continue
			case <-time.After(left):
			}
			break
		}
	}
	return joinAnswer(got)
}

func joinAnswer(m map[string]bool) string {
	if len(m) == 0 {
		return "silent"
	}
	var s []string
	for k := range m {
		s = append(s, k)
	}
	sort.Strings(s)
	return strings.Join(s, " + ")
}

// --- classification (mirrored in wg/tests/netstack.rs) ---

func tcpKey(server netip.Addr, serverPort, clientPort uint16) string {
	return fmt.Sprintf("tcp %s:%d %d", server, serverPort, clientPort)
}
func udpKey(server netip.Addr, serverPort, clientPort uint16) string {
	return fmt.Sprintf("udp %s:%d %d", server, serverPort, clientPort)
}
func ipKey(server netip.Addr, proto uint8) string { return fmt.Sprintf("ip %s %d", server, proto) }

// icmpTypeKey: an echo request is answered by id/seq, any other type by
// its type (an ICMP error quoting it).
func icmpTypeKey(server netip.Addr, ty uint8, id, seq uint16) string {
	if ty == 8 {
		return fmt.Sprintf("icmp %s %d %d", server, id, seq)
	}
	return fmt.Sprintf("icmpt %s %d", server, ty)
}

const tcpFlagLetters = "FSRPAUEC"

func tcpFlags(f uint8) string {
	var b strings.Builder
	for i := 0; i < 8; i++ {
		if f&(1<<i) != 0 {
			b.WriteByte(tcpFlagLetters[i])
		}
	}
	return b.String()
}

// classify returns a received packet's key (the probe it answers) and its
// class; "" for a non-first fragment.
func classify(b []byte) (string, string) {
	if len(b) < 1 {
		return "", "short"
	}
	if b[0]>>4 == 6 {
		return "ipv6", "ipv6"
	}
	if b[0]>>4 != 4 || len(b) < 20 {
		return "bad", "bad"
	}
	ihl := int(b[0]&0x0f) * 4
	if ihl < 20 || len(b) < ihl {
		return "bad", "bad"
	}
	if binary.BigEndian.Uint16(b[6:8])&0x1fff != 0 {
		return "", ""
	}
	src, _ := netip.AddrFromSlice(b[12:16])
	proto := b[9]
	pl := b[ihl:]
	switch proto {
	case 6:
		if len(pl) < 20 {
			return "bad", "tcp short"
		}
		sp, dp := binary.BigEndian.Uint16(pl[0:2]), binary.BigEndian.Uint16(pl[2:4])
		class := "tcp " + tcpFlags(pl[13])
		if pl[13]&0x02 != 0 {
			class += fmt.Sprintf(" mss=%d", tcpMSS(pl))
		}
		return tcpKey(src, sp, dp), class
	case 17:
		if len(pl) < 8 {
			return "bad", "udp short"
		}
		return udpKey(src, binary.BigEndian.Uint16(pl[0:2]), binary.BigEndian.Uint16(pl[2:4])), "udp"
	case 1:
		if len(pl) < 8 {
			return "bad", "icmp short"
		}
		ty, code := pl[0], pl[1]
		class := fmt.Sprintf("icmp %d/%d", ty, code)
		if ty == 0 {
			return fmt.Sprintf("icmp %s %d %d", src, binary.BigEndian.Uint16(pl[4:6]), binary.BigEndian.Uint16(pl[6:8])), class
		}
		if ty == 3 || ty == 11 || ty == 12 {
			return quotedKey(pl[8:]), class
		}
		return fmt.Sprintf("icmpt %s %d", src, ty), class
	}
	return ipKey(src, proto), fmt.Sprintf("ip %d", proto)
}

// quotedKey is the key of the probe an ICMP error quotes.
func quotedKey(q []byte) string {
	if len(q) < 20 || q[0]>>4 != 4 {
		return "quoted ?"
	}
	ihl := int(q[0]&0x0f) * 4
	if len(q) < ihl+8 {
		return "quoted ?"
	}
	dst, _ := netip.AddrFromSlice(q[16:20])
	pl := q[ihl:]
	switch q[9] {
	case 6:
		return tcpKey(dst, binary.BigEndian.Uint16(pl[2:4]), binary.BigEndian.Uint16(pl[0:2]))
	case 17:
		return udpKey(dst, binary.BigEndian.Uint16(pl[2:4]), binary.BigEndian.Uint16(pl[0:2]))
	case 1:
		return icmpTypeKey(dst, pl[0], binary.BigEndian.Uint16(pl[4:6]), binary.BigEndian.Uint16(pl[6:8]))
	}
	return ipKey(dst, q[9])
}

func tcpMSS(th []byte) int {
	off := int(th[12]>>4) * 4
	if off > len(th) {
		return -1
	}
	opts := th[20:off]
	for i := 0; i < len(opts); {
		switch opts[i] {
		case 0:
			return 0
		case 1:
			i++
			continue
		}
		if i+1 >= len(opts) || opts[i+1] < 2 {
			return -1
		}
		if opts[i] == 2 && opts[i+1] == 4 && i+4 <= len(opts) {
			return int(binary.BigEndian.Uint16(opts[i+2 : i+4]))
		}
		i += int(opts[i+1])
	}
	return 0
}

// --- packet builders (mirrored in wg/tests/netstack.rs) ---

func csum(b []byte, sum uint32) uint16 {
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum > 0xffff {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func pseudo(src, dst netip.Addr, proto uint8, n int) uint32 {
	s, d := src.As4(), dst.As4()
	var sum uint32
	sum += uint32(binary.BigEndian.Uint16(s[0:2])) + uint32(binary.BigEndian.Uint16(s[2:4]))
	sum += uint32(binary.BigEndian.Uint16(d[0:2])) + uint32(binary.BigEndian.Uint16(d[2:4]))
	sum += uint32(proto) + uint32(n)
	return sum
}

// ipv4Packet: version 4, the given id, flags+fragment offset word, TTL,
// options (a multiple of 4 bytes) and payload, header checksum set.
func ipv4Packet(src, dst netip.Addr, proto uint8, id, fragWord uint16, ttl uint8, opts, payload []byte) []byte {
	hl := 20 + len(opts)
	b := make([]byte, hl+len(payload))
	b[0] = 0x40 | uint8(hl/4)
	binary.BigEndian.PutUint16(b[2:4], uint16(len(b)))
	binary.BigEndian.PutUint16(b[4:6], id)
	binary.BigEndian.PutUint16(b[6:8], fragWord)
	b[8] = ttl
	b[9] = proto
	s, d := src.As4(), dst.As4()
	copy(b[12:16], s[:])
	copy(b[16:20], d[:])
	copy(b[20:], opts)
	binary.BigEndian.PutUint16(b[10:12], csum(b[:hl], 0))
	copy(b[hl:], payload)
	return b
}

const (
	tcpFIN = 0x01
	tcpSYN = 0x02
	tcpRST = 0x04
	tcpPSH = 0x08
	tcpACK = 0x10
	tcpURG = 0x20
)

// tcpSegment: a TCP segment (window 65535, MSS 1460 option when mss).
func tcpSegment(src, dst netip.Addr, sp, dp uint16, flags uint8, seq, ack uint32, mss bool) []byte {
	hl := 20
	if mss {
		hl = 24
	}
	th := make([]byte, hl)
	binary.BigEndian.PutUint16(th[0:2], sp)
	binary.BigEndian.PutUint16(th[2:4], dp)
	binary.BigEndian.PutUint32(th[4:8], seq)
	binary.BigEndian.PutUint32(th[8:12], ack)
	th[12] = uint8(hl/4) << 4
	th[13] = flags
	binary.BigEndian.PutUint16(th[14:16], 65535)
	if mss {
		copy(th[20:], []byte{2, 4, 0x05, 0xb4})
	}
	binary.BigEndian.PutUint16(th[16:18], csum(th, pseudo(src, dst, 6, len(th))))
	return th
}

func tcpProbe(src, dst netip.Addr, sp, dp uint16, flags uint8, seq, ack uint32, mss bool) []byte {
	return ipv4Packet(src, dst, 6, 1, 0, 64, nil, tcpSegment(src, dst, sp, dp, flags, seq, ack, mss))
}

func udpDatagram(src, dst netip.Addr, sp, dp uint16, payload []byte) []byte {
	u := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint16(u[0:2], sp)
	binary.BigEndian.PutUint16(u[2:4], dp)
	binary.BigEndian.PutUint16(u[4:6], uint16(len(u)))
	copy(u[8:], payload)
	c := csum(u, pseudo(src, dst, 17, len(u)))
	if c == 0 {
		c = 0xffff
	}
	binary.BigEndian.PutUint16(u[6:8], c)
	return u
}

func udpProbe(src, dst netip.Addr, sp, dp uint16, payload []byte) []byte {
	return ipv4Packet(src, dst, 17, 1, 0, 64, nil, udpDatagram(src, dst, sp, dp, payload))
}

func icmpMessage(ty, code uint8, id, seq uint16, data []byte) []byte {
	m := make([]byte, 8+len(data))
	m[0], m[1] = ty, code
	binary.BigEndian.PutUint16(m[4:6], id)
	binary.BigEndian.PutUint16(m[6:8], seq)
	copy(m[8:], data)
	binary.BigEndian.PutUint16(m[2:4], csum(m, 0))
	return m
}

func icmpProbe(src, dst netip.Addr, ty, code uint8, id, seq uint16, data []byte) []byte {
	return ipv4Packet(src, dst, 1, 1, 0, 64, nil, icmpMessage(ty, code, id, seq, data))
}

// fragments splits an IP payload at the given offsets (multiples of 8).
func fragments(src, dst netip.Addr, proto uint8, id uint16, payload []byte, cuts ...int) [][]byte {
	var out [][]byte
	bounds := append(append([]int{0}, cuts...), len(payload))
	for i := 0; i+1 < len(bounds); i++ {
		word := uint16(bounds[i] / 8)
		if i+2 < len(bounds) {
			word |= 0x2000 // MF
		}
		out = append(out, ipv4Packet(src, dst, proto, id, word, 64, nil, payload[bounds[i]:bounds[i+1]]))
	}
	return out
}

func pattern(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i)
	}
	return b
}

func hexAll(pkts [][]byte) []string {
	var s []string
	for _, p := range pkts {
		s = append(s, hex.EncodeToString(p))
	}
	return s
}

// ipv6UDP / ipv6Echo: IPv6 packets (the client routes ::/0 to the stack).
func ipv6Packet(next uint8, payload []byte) []byte {
	b := make([]byte, 40+len(payload))
	b[0] = 0x60
	binary.BigEndian.PutUint16(b[4:6], uint16(len(payload)))
	b[6] = next
	b[7] = 64
	src := netip.MustParseAddr("fd00::5").As16()
	dst := netip.MustParseAddr("fd00::1").As16()
	copy(b[8:24], src[:])
	copy(b[24:40], dst[:])
	copy(b[40:], payload)
	return b
}

type surfaceCase struct {
	name                string
	pkts                [][]byte
	pauseAfter, pauseMs int
}

// namedProbes: the role's one-at-a-time probes.
func namedProbes(r surfaceRole) []surfaceCase {
	src, own := r.client, r.server
	o := own.As4()
	at := func(last byte) netip.Addr { return netip.AddrFrom4([4]byte{o[0], o[1], o[2], last}) }
	var cs []surfaceCase
	add := func(name string, pkts ...[]byte) { cs = append(cs, surfaceCase{name: name, pkts: pkts}) }

	addrs := []struct {
		name string
		a    netip.Addr
	}{
		{"own", own},
		{"net", at(0)},
		{"dot2", at(2)},
		{"client", src},
		{"dot255", at(255)},
		{"net16_broadcast", netip.AddrFrom4([4]byte{o[0], o[1], 255, 255})},
		{"broadcast", netip.MustParseAddr("255.255.255.255")},
		{"all_systems", netip.MustParseAddr("224.0.0.1")},
		{"multicast", netip.MustParseAddr("239.1.2.3")},
		{"loopback", netip.MustParseAddr("127.0.0.1")},
		{"unspecified", netip.MustParseAddr("0.0.0.0")},
		{"other_role", r.other},
		{"outside", netip.MustParseAddr("192.0.2.1")},
	}
	for _, a := range addrs {
		add("syn_443_"+a.name, tcpProbe(src, a.a, 40001, 443, tcpSYN, surfaceSeq, 0, true))
		add("syn_9_"+a.name, tcpProbe(src, a.a, 40001, 9, tcpSYN, surfaceSeq, 0, true))
		add("udp_53_"+a.name, udpProbe(src, a.a, 40001, 53, []byte("probe")))
		add("udp_9_"+a.name, udpProbe(src, a.a, 40001, 9, []byte("probe")))
		add("echo_"+a.name, icmpProbe(src, a.a, 8, 0, 7, 1, pattern(56)))
	}

	// Ports 0.
	add("syn_port0", tcpProbe(src, own, 40001, 0, tcpSYN, surfaceSeq, 0, true))
	add("udp_port0", udpProbe(src, own, 40001, 0, []byte("probe")))
	add("syn_from_port0_443", tcpProbe(src, own, 0, 443, tcpSYN, surfaceSeq, 0, true))
	add("udp_from_port0_9", udpProbe(src, own, 0, 9, []byte("probe")))

	// TCP flag combinations, to an open (people) / closed port.
	flags := []struct {
		name string
		f    uint8
		ack  uint32
	}{
		{"ack", tcpACK, 1},
		{"fin", tcpFIN, 0},
		{"finack", tcpFIN | tcpACK, 1},
		{"null", 0, 0},
		{"rst", tcpRST, 0},
		{"rstack", tcpRST | tcpACK, 1},
		{"synfin", tcpSYN | tcpFIN, 0},
		{"synrst", tcpSYN | tcpRST, 0},
		{"synack", tcpSYN | tcpACK, 1},
		{"xmas", tcpFIN | tcpPSH | tcpURG, 0},
		{"psh", tcpPSH | tcpACK, 1},
	}
	for _, f := range flags {
		add("tcp_"+f.name+"_443", tcpProbe(src, own, 40002, 443, f.f, surfaceSeq, f.ack, false))
		add("tcp_"+f.name+"_9", tcpProbe(src, own, 40002, 9, f.f, surfaceSeq, f.ack, false))
	}
	// A SYN without options, and one carrying data.
	add("syn_no_options_443", tcpProbe(src, own, 40003, 443, tcpSYN, surfaceSeq, 0, false))
	{
		seg := make([]byte, 20+4)
		copy(seg, tcpSegment(src, own, 40004, 443, tcpSYN, surfaceSeq, 0, false))
		copy(seg[20:], "data")
		seg[16], seg[17] = 0, 0
		binary.BigEndian.PutUint16(seg[16:18], csum(seg, pseudo(src, own, 6, len(seg))))
		add("syn_with_data_443", ipv4Packet(src, own, 6, 1, 0, 64, nil, seg))
	}

	// Checksums.
	badTCP := tcpProbe(src, own, 40005, 443, tcpSYN, surfaceSeq, 0, true)
	badTCP[20+16] ^= 0xff
	add("syn_bad_tcp_checksum_443", badTCP)
	badTCP9 := tcpProbe(src, own, 40005, 9, tcpSYN, surfaceSeq, 0, true)
	badTCP9[20+16] ^= 0xff
	add("syn_bad_tcp_checksum_9", badTCP9)
	badUDP := udpProbe(src, own, 40005, 9, []byte("probe"))
	badUDP[20+6] ^= 0xff
	add("udp_bad_checksum_9", badUDP)
	zeroUDP := udpProbe(src, own, 40005, 9, []byte("probe"))
	zeroUDP[20+6], zeroUDP[20+7] = 0, 0
	add("udp_zero_checksum_9", zeroUDP)
	zeroUDP53 := udpProbe(src, own, 40005, 53, []byte("probe"))
	zeroUDP53[20+6], zeroUDP53[20+7] = 0, 0
	add("udp_zero_checksum_53", zeroUDP53)
	badEcho := icmpProbe(src, own, 8, 0, 7, 2, pattern(56))
	badEcho[20+2] ^= 0xff
	add("echo_bad_icmp_checksum", badEcho)
	badIP := icmpProbe(src, own, 8, 0, 7, 3, pattern(56))
	badIP[10] ^= 0xff
	add("echo_bad_ip_checksum", badIP)
	{
		u := udpDatagram(src, own, 40005, 9, []byte("probe"))
		binary.BigEndian.PutUint16(u[4:6], uint16(len(u)+8)) // longer than the packet
		add("udp_length_too_long_9", ipv4Packet(src, own, 17, 1, 0, 64, nil, u))
	}

	// IP header variants.
	add("echo_ttl0", ipv4Packet(src, own, 1, 1, 0, 0, nil, icmpMessage(8, 0, 7, 4, pattern(56))))
	add("echo_ttl1", ipv4Packet(src, own, 1, 1, 0, 1, nil, icmpMessage(8, 0, 7, 5, pattern(56))))
	add("echo_ip_options", ipv4Packet(src, own, 1, 1, 0, 64, []byte{1, 1, 1, 0}, icmpMessage(8, 0, 7, 6, pattern(56))))
	add("syn_ip_options_443", ipv4Packet(src, own, 6, 1, 0, 64, []byte{1, 1, 1, 0}, tcpSegment(src, own, 40006, 443, tcpSYN, surfaceSeq, 0, true)))
	add("echo_df", ipv4Packet(src, own, 1, 1, 0x4000, 64, nil, icmpMessage(8, 0, 7, 7, pattern(56))))
	{
		p := icmpProbe(src, own, 8, 0, 7, 8, pattern(56))
		p = append(p, 0xde, 0xad, 0xbe, 0xef) // bytes past the total length
		add("echo_trailing_bytes", p)
	}
	{
		p := icmpProbe(src, own, 8, 0, 7, 9, pattern(56))
		p[0] = 0x55 // version 5
		p[10], p[11] = 0, 0
		binary.BigEndian.PutUint16(p[10:12], csum(p[:20], 0))
		add("echo_ip_version5", p)
	}

	// Sizes and fragments.
	add("echo_empty", icmpProbe(src, own, 8, 0, 7, 10, nil))
	add("echo_1200", icmpProbe(src, own, 8, 0, 7, 11, pattern(1200)))
	add("echo_over_mtu_unfragmented", icmpProbe(src, own, 8, 0, 7, 12, pattern(r.mtu)))
	// IP options (Task 9 fix round 4, G2: Rust drops every packet with
	// options): a bad length, a record route with a bad pointer, an
	// unknown option on an echo; valid options on UDP to a closed port.
	for _, o := range []struct {
		name string
		opts []byte
	}{
		{"bad_length", []byte{0x44, 1, 0, 0}},
		{"bad_pointer", []byte{7, 7, 2, 0, 0, 0, 0, 0}},
		{"unknown", []byte{0x9e, 4, 0, 0}},
	} {
		add("echo_ip_options_"+o.name, ipv4Packet(src, own, 1, 1, 0, 64, o.opts, icmpMessage(8, 0, 7, 31, pattern(56))))
	}
	add("udp_ip_options_9", ipv4Packet(src, own, 17, 1, 0, 64, []byte{1, 1, 1, 0}, udpDatagram(src, own, 40013, 9, []byte("probe"))))

	// Task 9 fix round 4 (G1): fragments gVisor keeps where Rust can't,
	// each followed by a sequence gVisor releases (so Go is silent) but a
	// reassembly that had dropped the fragment alone would complete. They
	// come before the other fragment probes, and none leaves gVisor holding
	// a first fragment (whose reassembly timeout, 30 s later, sends an ICMP
	// 11/1 into whichever probe is running), so the probes after keep
	// their timing. Each on an ICMP echo and on UDP to the closed port 9:
	//   - past_bound: a last fragment ending at 65520 (within gVisor's
	//     65536, past Rust's 65515) makes the hole [1200, 64999] non-final,
	//     so the last fragment [1200, 1399] conflicts;
	//   - fourth_range: the fourth separate range [48, 55] (Rust keeps
	//     three), then [40, 55] overlaps it;
	//   - options_overlap: a first fragment [0, 7] with valid options (NOPs;
	//     Rust drops every packet with options, G2), then [0, 15] overlaps.
	fr := func(proto uint8, id uint16, b []byte, off int, more bool) []byte {
		word := uint16(off / 8)
		if more {
			word |= 0x2000
		}
		return ipv4Packet(src, own, proto, id, word, 64, nil, b)
	}
	for _, v := range []struct {
		kind  string
		proto uint8
		base  uint16
		body  func(seq uint16) []byte
	}{
		{"echo", 1, 0x117, func(seq uint16) []byte { return icmpMessage(8, 0, 7, seq, pattern(1392)) }},
		{"udp", 17, 0x127, func(_ uint16) []byte { return udpDatagram(src, own, 40010, 9, pattern(1392)) }},
	} {
		name := func(what string) string {
			if v.kind == "udp" {
				return "udp_fragment_" + what + "_9"
			}
			return "echo_fragment_" + what
		}
		m := v.body(27)
		add(name("past_bound"), fr(v.proto, v.base, m[:1200], 0, true), fr(v.proto, v.base, make([]byte, 520), 65000, false), fr(v.proto, v.base, m[1200:], 1200, false))
		m = v.body(28)
		var four [][]byte
		for _, rg := range [][2]int{{0, 8}, {16, 24}, {32, 40}, {48, 56}, {40, 56}, {8, 16}, {24, 32}, {56, 1400}} {
			four = append(four, fr(v.proto, v.base+1, m[rg[0]:rg[1]], rg[0], rg[1] < len(m)))
		}
		add(name("fourth_range"), four...)
		m = v.body(29)
		add(name("options_overlap"),
			ipv4Packet(src, own, v.proto, v.base+2, 0x2000, 64, []byte{1, 1, 1, 0}, m[:8]),
			fr(v.proto, v.base+2, m[:16], 0, true), fr(v.proto, v.base+2, m[16:], 16, false))
	}
	// Two keys of one source, and a timeout:
	//   - fragment_source_limit: k2's first fragment arrives while k1 (an
	//     echo) is open (Rust holds one incomplete datagram per source,
	//     gVisor keeps both); k1 completes; k2's [8, 1007] overlaps the
	//     [0, 999] gVisor holds (released), then [0, 7] and the last
	//     fragment: only k1 is answered; a last [0, 15] overlaps [0, 7]
	//     (released: nothing held);
	//   - udp_fragment_timed_out_9: a first fragment, 4.5 s (past Rust's 4 s
	//     slot, within gVisor's 30 s), then [8, 1007] (overlaps: released),
	//     [0, 7], the last fragment, and [0, 15] (overlaps [0, 7]: released,
	//     so the retry starts from nothing).
	k1 := icmpMessage(8, 0, 7, 30, pattern(1392))
	k2 := udpDatagram(src, own, 40011, 9, pattern(1392))
	add("fragment_source_limit",
		fr(1, 0x130, k1[:1000], 0, true), fr(17, 0x131, k2[:1000], 0, true),
		fr(1, 0x130, k1[1000:], 1000, false), fr(17, 0x131, k2[8:1008], 8, true),
		fr(17, 0x131, k2[:8], 0, true), fr(17, 0x131, k2[1008:], 1008, false),
		fr(17, 0x131, k2[:16], 0, true))
	k := udpDatagram(src, own, 40012, 9, pattern(1392))
	cs = append(cs, surfaceCase{name: "udp_fragment_timed_out_9", pauseAfter: 1, pauseMs: 4500, pkts: [][]byte{
		fr(17, 0x132, k[:1000], 0, true), fr(17, 0x132, k[8:1008], 8, true),
		fr(17, 0x132, k[:8], 0, true), fr(17, 0x132, k[1008:], 1008, false),
		fr(17, 0x132, k[:16], 0, true),
	}})
	// A fragmented echo whose first fragment carries valid options.
	e := icmpMessage(8, 0, 7, 32, pattern(1392))
	add("echo_fragments_ip_options",
		ipv4Packet(src, own, 1, 0x133, 0x2000, 64, []byte{1, 1, 1, 0}, e[:1000]),
		fr(1, 0x133, e[1000:], 1000, false))

	echo1400 := icmpMessage(8, 0, 7, 13, pattern(1400))
	add("echo_fragments_2", fragments(src, own, 1, 0x101, echo1400, 1000)...)
	f2 := fragments(src, own, 1, 0x102, icmpMessage(8, 0, 7, 14, pattern(1400)), 1000)
	add("echo_fragments_reversed", f2[1], f2[0])
	add("echo_fragments_3000", fragments(src, own, 1, 0x103, icmpMessage(8, 0, 7, 15, pattern(3000)), 1000, 2000)...)
	add("echo_fragments_small", fragments(src, own, 1, 0x104, icmpMessage(8, 0, 7, 16, pattern(56)), 8, 16, 32)...)
	add("syn_fragments_443", fragments(src, own, 6, 0x105, tcpSegment(src, own, 40007, 443, tcpSYN, surfaceSeq, 0, true), 16)...)
	add("syn_fragments_9", fragments(src, own, 6, 0x106, tcpSegment(src, own, 40007, 9, tcpSYN, surfaceSeq, 0, true), 16)...)
	add("udp_fragments_9", fragments(src, own, 17, 0x107, udpDatagram(src, own, 40007, 9, pattern(1200)), 600)...)
	add("udp_fragments_53", fragments(src, own, 17, 0x108, udpDatagram(src, own, 40007, 53, pattern(1200)), 600)...)
	add("echo_first_fragment_only", fragments(src, own, 1, 0x109, icmpMessage(8, 0, 7, 17, pattern(1400)), 1000)[0])
	add("echo_last_fragment_only", fragments(src, own, 1, 0x10a, icmpMessage(8, 0, 7, 18, pattern(1400)), 1000)[1])
	{
		f := fragments(src, own, 1, 0x10b, icmpMessage(8, 0, 7, 19, pattern(1400)), 1000)
		add("echo_fragment_duplicated", f[0], f[0], f[1])
	}
	// Fragment validity (Task 9 fix round 3, F1), each on an ICMP echo and
	// on a UDP datagram to the closed port 9, so a reassembled datagram is
	// answered either way:
	//   - overlap: the second fragment starts 8 bytes inside the first
	//     (gVisor reassembler.go ErrFragmentOverlap: the reassembly goes);
	//   - odd_size: a non-final fragment of 1004 bytes, not a multiple of 8
	//     (fragmentation.go: refused), then the rest from offset 1000;
	//   - over_max: a 65544-byte payload, its last fragment past 65536
	//     (ipv4.go:1255 against header.IPv4MaximumPayloadSize, 65536 in
	//     this gVisor: dropped). Not between 65516 and 65536 on ICMP: gVisor
	//     reassembles that and then panics building the echo reply
	//     (icmp.go:451); UDP there is probed alone (near_max);
	//   - duplicate_differs: the first fragment twice, the first copy with
	//     one byte changed (gVisor keeps the first copy);
	//   - contained_differs: a changed copy of bytes 8..504 inside the
	//     first fragment (ignored as a duplicate by gVisor);
	//   - final_conflict: two last fragments with different ends, then the
	//     first (ErrFragmentConflict: the reassembly goes).
	for _, v := range []struct {
		kind  string
		proto uint8
		body  func(n int, seq uint16) []byte
	}{
		{"echo", 1, func(n int, seq uint16) []byte { return icmpMessage(8, 0, 7, seq, pattern(n-8)) }},
		{"udp", 17, func(n int, _ uint16) []byte { return udpDatagram(src, own, 40010, 9, pattern(n-8)) }},
	} {
		name := func(what string) string {
			if v.kind == "udp" {
				return "udp_fragment_" + what + "_9"
			}
			return "echo_fragment_" + what
		}
		frag := func(id uint16, b []byte, off int, more bool) []byte {
			word := uint16(off / 8)
			if more {
				word |= 0x2000
			}
			return ipv4Packet(src, own, v.proto, id, word, 64, nil, b)
		}
		base := uint16(0x110)
		if v.kind == "udp" {
			base = 0x120
		}
		changed := func(b []byte) []byte {
			c := append([]byte(nil), b...)
			c[100] ^= 0xff
			return c
		}
		m := v.body(1408, 20)
		add(name("overlap"), frag(base, m[:1000], 0, true), frag(base, m[992:], 992, false))
		m = v.body(1408, 21)
		add(name("odd_size"), frag(base+1, m[:1004], 0, true), frag(base+1, m[1000:], 1000, false))
		split := func(id uint16, m []byte) [][]byte {
			var out [][]byte
			for off := 0; off < len(m); off += 1200 {
				end := min(off+1200, len(m))
				out = append(out, frag(id, m[off:end], off, end < len(m)))
			}
			return out
		}
		add(name("over_max"), split(base+2, v.body(65544, 22))...)
		if v.kind == "udp" {
			add(name("near_max"), split(base+6, v.body(65520, 26))...)
		}
		m = v.body(1408, 23)
		add(name("duplicate_differs"), frag(base+3, changed(m[:1000]), 0, true), frag(base+3, m[:1000], 0, true), frag(base+3, m[1000:], 1000, false))
		m = v.body(1408, 24)
		inner := changed(m[8:504])
		add(name("contained_differs"), frag(base+4, m[:1000], 0, true), frag(base+4, inner, 8, true), frag(base+4, m[1000:], 1000, false))
		m = v.body(1408, 25)
		add(name("final_conflict"), frag(base+5, m[1000:], 1000, false), frag(base+5, m[1000:1200], 1000, false), frag(base+5, m[:1000], 0, true))
	}
	// A TCP header split across fragments (RFC 1858): a first fragment of
	// 8 bytes (no flags in it), and a fragment at offset 1 (byte 8) that
	// rewrites the flags of an ACK first fragment into a SYN / a FIN.
	add("syn_tiny_first_fragment_443", fragments(src, own, 6, 0x10c, tcpSegment(src, own, 40008, 443, tcpSYN, surfaceSeq, 0, true), 8)...)
	add("fin_tiny_first_fragment_9", fragments(src, own, 6, 0x10d, tcpSegment(src, own, 40008, 9, tcpFIN, surfaceSeq, 0, false), 8)...)
	for _, o := range []struct {
		name  string
		port  uint16
		flags uint8
		id    uint16
	}{
		{"syn_overlap_flags_443", 443, tcpSYN, 0x10e},
		{"fin_overlap_flags_9", 9, tcpFIN, 0x10f},
	} {
		ack := tcpSegment(src, own, 40009, o.port, tcpACK, surfaceSeq, 1, true)
		seg := tcpSegment(src, own, 40009, o.port, o.flags, surfaceSeq, 0, true)
		add(o.name,
			ipv4Packet(src, own, 6, o.id, 0x2000, 64, nil, ack[:16]),
			ipv4Packet(src, own, 6, o.id, 1, 64, nil, seg[8:]))
	}

	// Other protocols with a valid message: an IGMPv2 query, to the stack
	// and to all-systems.
	igmp := []byte{0x11, 100, 0, 0, 0, 0, 0, 0}
	binary.BigEndian.PutUint16(igmp[2:4], csum(igmp, 0))
	add("igmp_query_own", ipv4Packet(src, own, 2, 1, 0, 1, []byte{0x94, 4, 0, 0}, igmp))
	add("igmp_query_all_systems", ipv4Packet(src, netip.MustParseAddr("224.0.0.1"), 2, 1, 0, 1, []byte{0x94, 4, 0, 0}, igmp))

	// IPv6 (the stack's peer has only an IPv4 /32).
	add("ipv6_udp_53", ipv6Packet(17, []byte{0x9c, 0x41, 0, 53, 0, 13, 0, 0, 'p', 'r', 'o', 'b', 'e'}))
	add("ipv6_echo", ipv6Packet(58, []byte{128, 0, 0, 0, 0, 7, 0, 1}))
	return cs
}
