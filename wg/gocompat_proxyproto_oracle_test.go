package main

// gocompat::proxyproto_read (G-W5): go-proxyproto v0.16.0's Read over a
// bufio.NewReader (4096 bytes, as edge.serveGateway) over a scripted
// connection: the input arrives in segments (cuts) and at most chunk
// bytes per Read (0 = a whole segment), then the connection reports EOF
// or a read timeout (os.ErrDeadlineExceeded, what a net.Conn past its
// deadline returns). Each case records Read's answer as the edge
// classifies it (errors.As net.Error Timeout() = "timeout", else
// "other"), Go's error text, the header fields, how many bytes Read
// consumed from the bufio.Reader and how many it pulled from the
// connection. Inputs: v1 and v2 x every command and family byte (the
// supported ones and neighbours), every length at the family's layout
// +- 1, TLVs with the length field +- 1, MaxV2HeaderSize's edge,
// garbage and partial signatures, garbage prefixes, every truncation and
// every two-segment split of a set of headers, byte-at-a-time delivery,
// and 2000 seeded mutations. Written to
// rust-shared/gocompat/tests/vectors/proxyproto_read.json (owner wg) and
// replayed by rust-shared/gocompat/tests/proxyproto_read.rs
// (proxyproto_read_vectors).

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/pires/go-proxyproto"
	"github.com/portcullis/wg/internal/oracle"
)

// ppStream is the scripted connection.
type ppStream struct {
	data  []byte
	cuts  []int // segment ends, increasing, inside (0, len(data))
	chunk int   // at most this many bytes per Read (0 = no limit)
	end   string
	off   int // bytes pulled so far
}

func (s *ppStream) Read(p []byte) (int, error) {
	if s.off >= len(s.data) {
		if s.end == "eof" {
			return 0, io.EOF
		}
		return 0, os.ErrDeadlineExceeded
	}
	segEnd := len(s.data)
	for _, c := range s.cuts {
		if c > s.off {
			segEnd = c
			break
		}
	}
	n := segEnd - s.off
	if s.chunk > 0 && n > s.chunk {
		n = s.chunk
	}
	n = copy(p, s.data[s.off:s.off+n])
	s.off += n
	return n, nil
}

type ppReadCase struct {
	Name      string `json:"name"`
	In        string `json:"in"` // hex
	Cuts      []int  `json:"cuts"`
	Chunk     int    `json:"chunk"`
	End       string `json:"end"` // "eof" | "timeout"
	OK        bool   `json:"ok"`
	Err       string `json:"err"`      // "" | "timeout" | "other"
	ErrText   string `json:"err_text"` // Go's err.Error()
	Version   int    `json:"version"`
	Command   int    `json:"command"`
	Transport int    `json:"transport"`
	Src       string `json:"src"` // netip.AddrPort of a TCP/UDP address, "" otherwise
	Dst       string `json:"dst"`
	AddrNet   string `json:"addr_net"` // "tcp", "udp", "unix", "unixgram" or ""
	Consumed  int    `json:"consumed"`
	Pulled    int    `json:"pulled"`
}

func ppAddr(a net.Addr) (string, string) {
	switch a := a.(type) {
	case *net.TCPAddr:
		ip, _ := netip.AddrFromSlice(a.IP)
		return netip.AddrPortFrom(ip, uint16(a.Port)).String(), "tcp"
	case *net.UDPAddr:
		ip, _ := netip.AddrFromSlice(a.IP)
		return netip.AddrPortFrom(ip, uint16(a.Port)).String(), "udp"
	case *net.UnixAddr:
		return "", a.Net
	case nil:
		return "", ""
	default:
		panic(fmt.Sprintf("proxyproto_read: unexpected address type %T", a))
	}
}

func ppRun(name string, in []byte, cuts []int, chunk int, end string) ppReadCase {
	if cuts == nil {
		cuts = []int{}
	}
	s := &ppStream{data: in, cuts: cuts, chunk: chunk, end: end}
	br := bufio.NewReader(s)
	h, err := proxyproto.Read(br)
	c := ppReadCase{
		Name: name, In: hex.EncodeToString(in), Cuts: cuts, Chunk: chunk, End: end,
		Pulled: s.off, Consumed: s.off - br.Buffered(),
	}
	if err != nil {
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			c.Err = "timeout"
		} else {
			c.Err = "other"
		}
		c.ErrText = err.Error()
		return c
	}
	c.OK = true
	c.Version = int(h.Version)
	c.Command = int(h.Command)
	c.Transport = int(h.TransportProtocol)
	var srcNet, dstNet string
	c.Src, srcNet = ppAddr(h.SourceAddr)
	c.Dst, dstNet = ppAddr(h.DestinationAddr)
	if srcNet != dstNet {
		panic("proxyproto_read: source and destination of different kinds")
	}
	c.AddrNet = srcNet
	return c
}

func ppV2(cmd, fam byte, length int, payload []byte) []byte {
	b := append([]byte{}, proxyproto.SIGV2...)
	b = append(b, cmd, fam)
	b = binary.BigEndian.AppendUint16(b, uint16(length))
	return append(b, payload...)
}

// ppAddrBlock: the family's address block (random addresses and ports
// from r, a fixed one when r is nil).
func ppAddrBlock(r *rand.Rand, fam byte) []byte {
	n := 0
	switch fam >> 4 {
	case 1:
		n = 12
	case 2:
		n = 36
	case 3:
		n = 216
	}
	b := make([]byte, n)
	for i := range b {
		if r != nil {
			b[i] = byte(r.IntN(256))
		} else {
			b[i] = byte(i*37 + 11)
		}
	}
	if fam>>4 == 3 {
		// Unix names: NUL-terminated paths.
		copy(b, "/run/src.sock\x00")
		copy(b[108:], "/run/dst.sock\x00")
	}
	if fam>>4 == 2 && r != nil && r.IntN(3) == 0 {
		// An IPv4-mapped source.
		copy(b[:16], netip.AddrFrom16(netip.AddrFrom4([4]byte{10, 1, 2, 3}).As16()).AsSlice())
	}
	return b
}

var ppTLVs = []byte{
	0x01, 0x00, 0x02, 'h', '2', // ALPN
	0x02, 0x00, 0x0b, 'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'c', 'o', 'm', // authority
	0x04, 0x00, 0x03, 0, 0, 0, // NOOP
}

func ppV1(line string) []byte { return []byte(line) }

// ppV1Len: "PROXY UNKNOWN " padded with 'x' to n bytes including "\r\n".
func ppV1Len(n int) []byte {
	s := "PROXY UNKNOWN "
	return []byte(s + strings.Repeat("x", n-len(s)-2) + "\r\n")
}

func generateProxyprotoRead(t *testing.T, ctx *oracle.Context) {
	r := ctx.Rand("gocompat_proxyproto_read")
	trailer := []byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n")

	type base struct {
		name string
		in   []byte
		rich bool // every truncation and two-segment split
	}
	var bases []base
	add := func(name string, in []byte, rich bool) {
		bases = append(bases, base{name, in, rich})
	}

	cmds := []byte{0x20, 0x21}
	fams := []byte{0x00, 0x11, 0x12, 0x21, 0x22, 0x31, 0x32}
	for _, cmd := range cmds {
		for _, fam := range fams {
			blk := ppAddrBlock(nil, fam)
			L := len(blk)
			id := fmt.Sprintf("v2_%02x_%02x", cmd, fam)
			add(id+"_exact", ppV2(cmd, fam, L, blk), false)
			add(id+"_exact_trailer", append(ppV2(cmd, fam, L, blk), trailer...), false)
			if L > 0 {
				add(id+"_short", ppV2(cmd, fam, L-1, blk[:L-1]), false)
				add(id+"_short_trailer", append(ppV2(cmd, fam, L-1, blk), trailer...), false)
				add(id+"_zero", ppV2(cmd, fam, 0, nil), false)
				add(id+"_zero_trailer", append(ppV2(cmd, fam, 0, nil), trailer...), false)
			}
			add(id+"_long", ppV2(cmd, fam, L+1, append(append([]byte{}, blk...), 0x00)), false)
			add(id+"_long_missing", ppV2(cmd, fam, L+1, blk), false)
			add(id+"_tlv", append(ppV2(cmd, fam, L+len(ppTLVs), append(append([]byte{}, blk...), ppTLVs...)), trailer...), false)
			add(id+"_tlv_minus1", append(ppV2(cmd, fam, L+len(ppTLVs)-1, append(append([]byte{}, blk...), ppTLVs...)), trailer...), false)
			add(id+"_tlv_plus1", ppV2(cmd, fam, L+len(ppTLVs)+1, append(append([]byte{}, blk...), ppTLVs...)), false)
			add(id+"_tlv_plus1_trailer", append(ppV2(cmd, fam, L+len(ppTLVs)+1, append(append([]byte{}, blk...), ppTLVs...)), trailer...), false)
		}
	}
	for _, cmd := range []byte{0x00, 0x01, 0x10, 0x11, 0x1f, 0x22, 0x2f, 0x30, 0x31, 0x12, 0xff} {
		add(fmt.Sprintf("v2_badcmd_%02x", cmd), ppV2(cmd, 0x11, 12, ppAddrBlock(nil, 0x11)), false)
	}
	for _, fam := range []byte{0x01, 0x02, 0x03, 0x10, 0x13, 0x14, 0x1f, 0x20, 0x23, 0x30, 0x33, 0x41, 0x42, 0xf1, 0xff} {
		for _, cmd := range cmds {
			add(fmt.Sprintf("v2_%02x_badfam_%02x", cmd, fam), ppV2(cmd, fam, 12, ppAddrBlock(nil, 0x11)), false)
		}
	}
	// MaxV2HeaderSize (4096) edges.
	for _, cmd := range cmds {
		for _, fam := range []byte{0x00, 0x11, 0x21} {
			blk := ppAddrBlock(nil, fam)
			for _, length := range []int{4095, 4096, 4097, 65535} {
				pay := append(append([]byte{}, blk...), make([]byte, min(length, 4097)-len(blk))...)
				add(fmt.Sprintf("v2_%02x_%02x_len%d", cmd, fam, length), append(ppV2(cmd, fam, length, pay), trailer...), false)
			}
		}
	}
	// LOCAL with a length that doesn't fit its family: the block is skipped.
	for _, fam := range []byte{0x11, 0x12, 0x21, 0x22, 0x31, 0x32} {
		for _, length := range []int{0, 1, 5, 11, 20, 35, 100, 215} {
			add(fmt.Sprintf("v2_20_%02x_skip%d", fam, length), append(ppV2(0x20, fam, length, bytes.Repeat([]byte{0xab}, length)), trailer...), false)
		}
	}

	// The rich set: the headers the edge sees, and v1's.
	richV2 := []struct {
		name string
		in   []byte
	}{
		{"rich_v2_tcp4", append(ppV2(0x21, 0x11, 12, []byte{203, 0, 113, 7, 10, 213, 0, 1, 0xdc, 0x04, 0x01, 0xbb}), trailer...)},
		{"rich_v2_tcp6", ppV2(0x21, 0x21, 36, ppAddrBlock(nil, 0x21))},
		{"rich_v2_local", append(ppV2(0x20, 0x00, 0, nil), 'x')},
		{"rich_v2_local_skip", ppV2(0x20, 0x11, 3, []byte{1, 2, 3})},
		{"rich_v2_tcp4_tlv", ppV2(0x21, 0x11, 12+len(ppTLVs), append(ppAddrBlock(nil, 0x11), ppTLVs...))},
		{"rich_v2_udp4", ppV2(0x21, 0x12, 12, ppAddrBlock(nil, 0x12))},
	}
	for _, c := range richV2 {
		add(c.name, c.in, true)
	}
	add("rich_v1_tcp4", append(ppV1("PROXY TCP4 192.168.0.1 192.168.0.11 56324 443\r\n"), trailer...), true)
	add("rich_v1_tcp6", ppV1("PROXY TCP6 2001:db8::1 2001:db8::2 56324 443\r\n"), true)
	add("rich_v1_unknown", ppV1("PROXY UNKNOWN\r\n"), true)
	add("rich_garbage_proxz", ppV1("PROXZ 1234567890"), true)
	add("rich_sigv2_only", append([]byte{}, proxyproto.SIGV2...), true)

	v1Lines := []string{
		"PROXY TCP4 192.168.0.1 192.168.0.11 56324 443\r\n",
		"PROXY TCP4 0.0.0.0 255.255.255.255 0 65535\r\n",
		"PROXY TCP6 ::ffff:1.2.3.4 ::ffff:5.6.7.8 1 2\r\n",
		"PROXY TCP6 ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff 65535 65535\r\n",
		"PROXY TCP6 :: ::1 1 2\r\n",
		"PROXY TCP6 ::102:304 ::1 1 2\r\n",
		"PROXY TCP6 1.2.3.4 5.6.7.8 1 2\r\n",
		"PROXY TCP4 ::1 ::1 1 2\r\n",
		"PROXY TCP4 ::ffff:1.2.3.4 1.2.3.4 1 2\r\n",
		"PROXY TCP6 fe80::1%eth0 ::1 1 2\r\n",
		"PROXY TCP6 ::1 fe80::1% 1 2\r\n",
		"PROXY TCP4 01.2.3.4 5.6.7.8 1 2\r\n",
		"PROXY TCP4 1.2.3.256 5.6.7.8 1 2\r\n",
		"PROXY TCP4 1.2.3 5.6.7.8 1 2\r\n",
		"PROXY TCP4 1.2.3.4 5.6.7.8 080 443\r\n",
		"PROXY TCP4 1.2.3.4 5.6.7.8 0 0\r\n",
		"PROXY TCP4 1.2.3.4 5.6.7.8 00 1\r\n",
		"PROXY TCP4 1.2.3.4 5.6.7.8 65536 1\r\n",
		"PROXY TCP4 1.2.3.4 5.6.7.8 1 99999999999999999999\r\n",
		"PROXY TCP4 1.2.3.4 5.6.7.8 -1 1\r\n",
		"PROXY TCP4 1.2.3.4 5.6.7.8 +1 1\r\n",
		"PROXY TCP4 1.2.3.4 5.6.7.8 1a 1\r\n",
		"PROXY TCP4 1.2.3.4 5.6.7.8 1 \r\n",
		"PROXY TCP4 1.2.3.4 5.6.7.8 1 2 3\r\n",
		"PROXY TCP4 1.2.3.4 5.6.7.8 1\r\n",
		"PROXY TCP4 1.2.3.4  5.6.7.8 1 2\r\n",
		"PROXY TCP4 1.2.3.4 5.6.7.8 1 2 \r\n",
		"PROXY TCP4 1.2.3.4 5.6.7.8 1 2\n",
		"PROXY TCP4 1.2.3.4 5.6.7.8 1 2\r\r\n",
		"PROXY TCP4 1.2.3.4 5.6.7.8 1 2\r",
		"PROXY TCP4 1.2.3.4\r5.6.7.8 1 2\r\n",
		"PROXY TCP4 1.2.3.4\t5.6.7.8 1 2\r\n",
		"PROXYjunk TCP4 1.2.3.4 5.6.7.8 1 2\r\n",
		"PROXY\r\n",
		"PROXY \r\n",
		"PROXY\n",
		"PROXY  TCP4 1.2.3.4 5.6.7.8 1 2\r\n",
		"PROXY tcp4 1.2.3.4 5.6.7.8 1 2\r\n",
		"PROXY TCP5 1.2.3.4 5.6.7.8 1 2\r\n",
		"PROXY UDP4 1.2.3.4 5.6.7.8 1 2\r\n",
		"PROXY UNKNOWN\r\n",
		"PROXY UNKNOWN \r\n",
		"PROXY UNKNOWN ffff:f...f:ffff ffff:f...f:ffff 65535 65535\r\n",
		"PROXY UNKNOWN 1.2.3.4 5.6.7.8 1 2\r\n",
		"PROXY UNKNOWNX\r\n",
		"PROXY TCP4 \xff\xfe 1.2.3.4 1 2\r\n",
		"PROXY TCP6 \xff:: ::1 1 2\r\n",
		"PROXY TCP4 1.2.3.4 5.6.7.8 \xff 2\r\n",
		"PROXY TCP4 1.2.3.4 5.6.7.8 1 2\r\nGET / HTTP/1.1\r\n\r\n",
		"PROXY TCP4 1.2.3.4 5.6.7.8 1 2\r\n\r\n\r\n\x00\r\nQUIT\n",
	}
	for i, l := range v1Lines {
		add(fmt.Sprintf("v1_%d", i), ppV1(l), false)
	}
	for _, n := range []int{105, 106, 107, 108, 200} {
		add(fmt.Sprintf("v1_len%d", n), ppV1Len(n), false)
		add(fmt.Sprintf("v1_len%d_trailer", n), append(ppV1Len(n), trailer...), false)
	}
	add("v1_nolf_107", []byte("PROXY "+strings.Repeat("y", 101)), false)
	add("v1_nolf_200", []byte("PROXY "+strings.Repeat("y", 194)), false)

	garbage := [][]byte{
		{}, []byte("P"), []byte("PR"), []byte("PROX"), []byte("PROXY"), []byte("PROXZ"),
		[]byte("PROXZ1234567"), []byte("PROXZ12345678"), []byte("\r"), []byte("\r\n\r\n"),
		[]byte("\r\n\r\n\x00\r\nQUIT"), []byte("\r\n\r\n\x00\r\nQUIX\n\x21\x11\x00\x0c"),
		[]byte("GET / HTTP/1.1\r\n\r\n"), []byte("\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03"),
		{0x00}, {0xff}, []byte("\nPROXY TCP4 1.2.3.4 5.6.7.8 1 2\r\n"), []byte(" PROXY TCP4 1.2.3.4 5.6.7.8 1 2\r\n"),
		[]byte("PPROXY TCP4 1.2.3.4 5.6.7.8 1 2\r\n"), []byte("\r\nPROXY"), []byte("\rPROXY TCP4 1.2.3.4 5.6.7.8 1 2\r\n"),
	}
	for i, g := range garbage {
		add(fmt.Sprintf("garbage_%d", i), g, false)
	}
	// SIGV2 with one byte changed.
	good := ppV2(0x21, 0x11, 12, ppAddrBlock(nil, 0x11))
	for i := range 12 {
		for _, v := range []byte{0x00, 0x0a, 0x0d, 'P', 0xff} {
			if good[i] == v {
				continue
			}
			b := append([]byte{}, good...)
			b[i] = v
			add(fmt.Sprintf("sigv2_%d_%02x", i, v), b, false)
		}
	}
	// Garbage prefixes before a valid header.
	valids := [][]byte{good, ppV1("PROXY TCP4 1.2.3.4 5.6.7.8 1 2\r\n")}
	for i, v := range valids {
		for j, pre := range [][]byte{{'P'}, {'\r'}, {0}, []byte("\r\n"), []byte("PROXY "), {byte(r.IntN(256))}, {byte(r.IntN(256)), byte(r.IntN(256)), byte(r.IntN(256))}} {
			add(fmt.Sprintf("prefix_%d_%d", i, j), append(append([]byte{}, pre...), v...), false)
		}
	}

	var cases []ppReadCase
	for _, b := range bases {
		for _, end := range []string{"eof", "timeout"} {
			cases = append(cases, ppRun(b.name+"_"+end, b.in, nil, 0, end))
			cases = append(cases, ppRun(b.name+"_bytes_"+end, b.in, nil, 1, end))
		}
		if !b.rich {
			continue
		}
		for k := range len(b.in) {
			for _, end := range []string{"eof", "timeout"} {
				cases = append(cases, ppRun(fmt.Sprintf("%s_trunc%d_%s", b.name, k, end), b.in[:k], nil, 0, end))
			}
		}
		for k := 1; k < len(b.in); k++ {
			cases = append(cases, ppRun(fmt.Sprintf("%s_cut%d_timeout", b.name, k), b.in, []int{k}, 0, "timeout"))
		}
	}

	// Seeded mutations of the valid headers.
	var seeds [][]byte
	for _, b := range bases {
		if b.rich || strings.HasSuffix(b.name, "_exact") || strings.HasSuffix(b.name, "_tlv") {
			seeds = append(seeds, b.in)
		}
	}
	for _, c := range v1Lines[:6] {
		seeds = append(seeds, []byte(c))
	}
	special := []byte{0x00, 0x0a, 0x0d, 0x20, 0xff, '0', '9', ':', '.', 'P', 0x11, 0x21, 0x20}
	for i := range 2000 {
		b := append([]byte{}, seeds[r.IntN(len(seeds))]...)
		for range 1 + r.IntN(3) {
			switch op := r.IntN(7); {
			case op == 0 && len(b) > 0:
				b[r.IntN(len(b))] = byte(r.IntN(256))
			case op == 1 && len(b) > 0:
				b[r.IntN(len(b))] = special[r.IntN(len(special))]
			case op == 2:
				k := r.IntN(len(b) + 1)
				b = append(b[:k], append([]byte{byte(r.IntN(256))}, b[k:]...)...)
			case op == 3 && len(b) > 0:
				k := r.IntN(len(b))
				b = append(b[:k], b[k+1:]...)
			case op == 4 && len(b) > 0:
				b = b[:r.IntN(len(b))]
			case op == 5:
				for range 1 + r.IntN(8) {
					b = append(b, byte(r.IntN(256)))
				}
			case op == 6 && len(b) >= 16 && bytes.Equal(b[:12], proxyproto.SIGV2):
				l := int(binary.BigEndian.Uint16(b[14:16])) + r.IntN(7) - 3
				binary.BigEndian.PutUint16(b[14:16], uint16(max(l, 0)))
			}
		}
		end := []string{"eof", "timeout"}[r.IntN(2)]
		var cuts []int
		chunk := 0
		switch r.IntN(4) {
		case 1:
			chunk = 1
		case 2, 3:
			if len(b) > 1 {
				for range 1 + r.IntN(3) {
					cuts = append(cuts, 1+r.IntN(len(b)-1))
				}
				cuts = ppSortedUnique(cuts)
			}
		}
		cases = append(cases, ppRun(fmt.Sprintf("mut_%d", i), b, cuts, chunk, end))
	}

	// Every class must be present, or the corpus proves less than it claims.
	seen := map[string]int{}
	for _, c := range cases {
		switch {
		case c.OK && c.Version == 1:
			seen["ok_v1"]++
		case c.OK:
			seen["ok_v2"]++
		default:
			seen[c.Err]++
		}
		if len(c.In) > 2*4000 && len(c.Cuts) > 0 {
			t.Fatalf("proxyproto_read: %s: cuts on an input over 4000 bytes", c.Name)
		}
	}
	for _, k := range []string{"ok_v1", "ok_v2", "timeout", "other"} {
		if seen[k] == 0 {
			t.Fatalf("proxyproto_read: no %s case (%v)", k, seen)
		}
	}
	t.Logf("proxyproto_read: %d cases %v", len(cases), seen)
	ctx.WriteVectors(t, "gocompat/proxyproto_read", map[string]any{
		"go":         goMinor(),
		"proxyproto": "github.com/pires/go-proxyproto@v0.16.0",
		"cases":      cases,
	})
}

func ppSortedUnique(a []int) []int {
	slices.Sort(a)
	return slices.Compact(a)
}
