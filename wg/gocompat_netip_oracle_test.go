package main

// gocompat::netip's additions for wg (G-W6): Go 1.27.4's net/netip
// Addr.Next, Unmap, IsLoopback, IsUnspecified, Is4, As4, AddrFrom4 and
// Prefix.Bits, Addr, Contains, Overlaps, over hand-picked and seeded
// inputs (IPv4, IPv6, IPv4-mapped IPv6, zones, the edges where Next
// overflows; prefixes near each other so Contains / Overlaps go both
// ways). Written to rust-shared/gocompat/tests/vectors/netip_wg.json
// (owner wg) and replayed by rust-shared/gocompat/tests/netip.rs
// (netip_wg_vectors).

import (
	"encoding/hex"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"testing"

	"github.com/portcullis/wg/internal/oracle"
)

type netipWGAddr struct {
	In     string `json:"in"`
	Next   string `json:"next"`
	Unmap  string `json:"unmap"`
	Loop   bool   `json:"loopback"`
	Unspec bool   `json:"unspecified"`
	Is4    bool   `json:"is4"`
	As4    string `json:"as4"` // hex, or "panic"
}

type netipWGPrefix struct {
	In   string `json:"in"`
	Bits int    `json:"bits"`
	Addr string `json:"addr"`
}

type netipWGPair struct {
	A  string `json:"a"`
	B  string `json:"b"`
	OK bool   `json:"ok"`
}

type netipWGFrom4 struct {
	In  string `json:"in"`
	Out string `json:"out"`
}

func netipAs4(a netip.Addr) (s string) {
	defer func() {
		if recover() != nil {
			s = "panic"
		}
	}()
	b := a.As4()
	return hex.EncodeToString(b[:])
}

func netipRandAddr(r *rand.Rand) netip.Addr {
	switch r.IntN(5) {
	case 0, 1:
		var b [4]byte
		for i := range b {
			b[i] = byte(r.IntN(256))
		}
		if r.IntN(4) == 0 {
			b[3] = []byte{0, 1, 254, 255}[r.IntN(4)]
		}
		return netip.AddrFrom4(b)
	case 2:
		var b [16]byte
		for i := range b {
			b[i] = byte(r.IntN(256))
		}
		if r.IntN(3) == 0 {
			for i := 12; i < 16; i++ {
				b[i] = 0xff
			}
		}
		return netip.AddrFrom16(b)
	case 3:
		var b [4]byte
		for i := range b {
			b[i] = byte(r.IntN(256))
		}
		return netip.AddrFrom16(netip.AddrFrom4(b).As16()) // IPv4-mapped
	default:
		var b [16]byte
		b[0], b[1] = 0xfe, 0x80
		b[15] = byte(r.IntN(256))
		a := netip.AddrFrom16(b)
		if r.IntN(2) == 0 {
			a = a.WithZone([]string{"eth0", "1", "wg0"}[r.IntN(3)])
		}
		return a
	}
}

// netipNear: an address that shares the first n bits of a's (the rest random).
func netipNear(r *rand.Rand, a netip.Addr, n int) netip.Addr {
	b := a.As16()
	off := 0
	if a.Is4() {
		off = 96
	}
	for i := off + n; i < 128; i++ {
		if r.IntN(2) == 0 {
			b[i/8] ^= 1 << (7 - i%8)
		}
	}
	out := netip.AddrFrom16(b)
	if a.Is4() {
		out = out.Unmap()
	}
	return out
}

func generateNetipWG(t *testing.T, ctx *oracle.Context) {
	r := ctx.Rand("gocompat_netip_wg")
	hand := []string{
		"0.0.0.0", "0.0.0.1", "127.0.0.1", "127.255.255.255", "128.0.0.0", "10.213.0.255",
		"255.255.255.254", "255.255.255.255", "::", "::1", "::2", "::%eth0", "::1%lo",
		"::ffff:0.0.0.0", "::ffff:127.0.0.1", "::ffff:255.255.255.255", "::ffff:ffff:ffff",
		"ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
		"ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff%z", "fe80::1%eth0", "2001:db8::ffff",
		"0:0:0:0:0:ffff:ffff:ffff", "1::ffff:ffff:ffff", "::fffe:ffff:ffff", "::127.0.0.1",
	}
	var addrs []netip.Addr
	for _, s := range hand {
		addrs = append(addrs, netip.MustParseAddr(s))
	}
	for range 400 {
		addrs = append(addrs, netipRandAddr(r))
	}
	var addrOut []netipWGAddr
	for _, a := range addrs {
		addrOut = append(addrOut, netipWGAddr{
			In: a.String(), Next: a.Next().String(), Unmap: a.Unmap().String(),
			Loop: a.IsLoopback(), Unspec: a.IsUnspecified(), Is4: a.Is4(), As4: netipAs4(a),
		})
	}

	var from4 []netipWGFrom4
	for range 50 {
		var b [4]byte
		for i := range b {
			b[i] = byte(r.IntN(256))
		}
		from4 = append(from4, netipWGFrom4{In: hex.EncodeToString(b[:]), Out: netip.AddrFrom4(b).String()})
	}

	handPrefixes := []string{
		"0.0.0.0/0", "::/0", "10.213.0.0/22", "10.213.3.7/22", "10.0.0.0/8", "172.16.0.0/12",
		"192.168.0.0/16", "10.214.0.0/24", "127.0.0.1/32", "::1/128", "::ffff:10.0.0.0/104",
		"::ffff:0.0.0.0/96", "2001:db8::/32", "2001:db8::1/64", "fe80::/10", "1.2.3.4/0",
	}
	var prefixes []netip.Prefix
	for _, s := range handPrefixes {
		prefixes = append(prefixes, netip.MustParsePrefix(s))
	}
	for range 200 {
		a := netipRandAddr(r).WithZone("")
		prefixes = append(prefixes, netip.PrefixFrom(a, r.IntN(a.BitLen()+1)))
	}
	var prefixOut []netipWGPrefix
	for _, p := range prefixes {
		prefixOut = append(prefixOut, netipWGPrefix{In: p.String(), Bits: p.Bits(), Addr: p.Addr().String()})
	}

	var contains, overlaps []netipWGPair
	for _, p := range prefixes {
		cands := []netip.Addr{netipNear(r, p.Addr(), p.Bits()), netipNear(r, p.Addr(), max(p.Bits()-1, 0)), addrs[r.IntN(len(addrs))]}
		if p.Addr().Is4() {
			cands = append(cands, netip.AddrFrom16(p.Addr().As16())) // the 4in6 form: never contained
		}
		if p.Addr().Is6() {
			cands = append(cands, p.Addr().WithZone("eth0")) // a zone: never contained
		}
		for _, a := range cands {
			contains = append(contains, netipWGPair{A: p.String(), B: a.String(), OK: p.Contains(a)})
		}
		for range 3 {
			bits := r.IntN(p.Addr().BitLen() + 1)
			o := netip.PrefixFrom(netipNear(r, p.Addr(), min(bits, p.Bits())), bits)
			overlaps = append(overlaps, netipWGPair{A: p.String(), B: o.String(), OK: p.Overlaps(o)})
		}
		q := prefixes[r.IntN(len(prefixes))]
		overlaps = append(overlaps, netipWGPair{A: p.String(), B: q.String(), OK: p.Overlaps(q)})
		overlaps = append(overlaps, netipWGPair{A: p.String(), B: p.String(), OK: p.Overlaps(p)})
	}
	if len(contains) == 0 || len(overlaps) == 0 {
		t.Fatal(fmt.Errorf("netip_wg: empty corpus"))
	}
	ctx.WriteVectors(t, "gocompat/netip_wg", map[string]any{
		"go":       goMinor(),
		"addrs":    addrOut,
		"from4":    from4,
		"prefixes": prefixOut,
		"contains": contains,
		"overlaps": overlaps,
	})
}
