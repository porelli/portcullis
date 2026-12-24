package resolver

// oracle_test.go: the in-package oracle of the miekg/dns codec subset the
// Rust port hand-ports (wg/src/goport/dns, ruling D19 / W8). It writes
// wg/tests/vectors/dns_codec.json and dns_string.json (oracle.InPackage;
// the frame in wg/oracle_test.go lists both in oracleInPackage), replayed
// by wg/tests/dns_codec.rs. TestOracle also writes the resolver's own
// vectors, resolver_rewrite.json and resolver_server.json
// (resolver_oracle_test.go, Task 13), replayed by wg/tests/resolver.rs.
//
// The corpus is wire messages built here byte by byte (deterministic, the
// generator's own PCG stream):
//
//   - base/<TYPE>/<k>: every type of dns.TypeToRR with rdata generated from
//     the type's struct tags (the same tags msg_generate.go reads), an empty
//     rdata (rdlength 0) and rdata cut at a random length;
//   - unknown/<code>: RFC 3597 types (TypeToString-only codes and others);
//   - ptr/…: compression pointers (backward, forward, into a label, to a
//     pointer, loops, chains of 126 / 127 pointers, past the end, past the
//     rdata, the reserved 0x40 / 0x80 label types);
//   - name/…: labels of 63 / 64 bytes, names of 254 / 255 / 256 wire bytes,
//     every escaped byte class;
//   - hdr/…: short headers, lying counts, a question without qtype / qclass;
//   - edns/…, svcb/…, tsig/…: option and key shapes, valid and invalid;
//   - big/<k>: messages past 512 / 1232 / 4096 bytes for Truncate;
//   - dup/<k>: near-duplicate RRs (TTL, case, class, escaped TXT);
//   - mut/<i>/<ops>: 3000 seeded mutations of the above;
//   - cut/<i>/<n>: input truncations.
//
// Each dns_codec case: "in" (base64) and Go's answer to (*Msg).Unpack: "err"
// (absent = nil) and the (partial) message: "hdr" ([id, qr, opcode, aa, tc,
// rd, ra, z, ad, cd, rcode]), "q" ([name, qtype, qclass]…), "n" (the three
// section lengths), "edns" ([index of IsEdns0 in Extra, its UDPSize] or
// absent), "len" ([Len() uncompressed, Len() with Compress]); Pack: "pack"
// (base64; absent = the input bytes) or "pack_err"; Pack with Compress:
// "packc" (absent = "pack") or "packc_err"; Copy().Pack() only when it
// differs ("copy" / "copy_err"); the re-unpack of "pack" only when its
// Pack differs ("repack" / "repack_err"); and for "trunc" sizes Truncate on
// a fresh unpack, then Pack: [size, tc, an, ns, ex, compress, base64 | err].
// "set_question" and "set_rcode" pin SetQuestion (dns.Id fixed) and
// SetRcode's packed answers.
//
// dns_string: for every case Go unpacked without error, RR.String() of
// every Answer, Ns and Extra record in order (a JSON string, or
// {"b64": …} when the text isn't UTF-8).

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/miekg/dns"
	"github.com/portcullis/wg/internal/oracle"
)

func TestOracle(t *testing.T) {
	ctx := oracle.InPackage(t, filepath.Join("..", ".."))
	cs := buildCorpus(ctx.Rand("dns_codec"))
	t.Run("dns_codec", func(t *testing.T) { ctx.WriteVectors(t, "dns_codec", codecVectors(cs)) })
	t.Run("dns_string", func(t *testing.T) { ctx.WriteVectors(t, "dns_string", stringVectors(cs)) })
	// The resolver itself (resolver_oracle_test.go).
	t.Run("resolver_rewrite", func(t *testing.T) {
		ctx.WriteVectors(t, "resolver_rewrite", rewriteVectors(ctx.Rand("resolver_rewrite")))
	})
	t.Run("resolver_server", func(t *testing.T) {
		ctx.WriteVectors(t, "resolver_server", serverVectors(ctx.Rand("resolver_server")))
	})
	if len(ctx.Written) != 4 {
		t.Fatalf("oracle: wrote %d vector files, want 4", len(ctx.Written))
	}
}

type dcase struct {
	name  string
	in    []byte
	trunc []int
}

// ------------------------------------------------------------ wire bytes

type wb struct{ b []byte }

func (w *wb) u8(v byte)    { w.b = append(w.b, v) }
func (w *wb) u16(v uint16) { w.b = binary.BigEndian.AppendUint16(w.b, v) }
func (w *wb) u32(v uint32) { w.b = binary.BigEndian.AppendUint32(w.b, v) }
func (w *wb) raw(b []byte) { w.b = append(w.b, b...) }

// wname: labels then the root byte.
func wname(labels ...string) []byte {
	var b []byte
	for _, l := range labels {
		b = append(b, byte(len(l)))
		b = append(b, l...)
	}
	return append(b, 0)
}

func ptr(off int) []byte { return []byte{byte(0xC0 | off>>8), byte(off)} }

func rrw(owner []byte, typ, class uint16, ttl uint32, rdata []byte) []byte {
	var w wb
	w.raw(owner)
	w.u16(typ)
	w.u16(class)
	w.u32(ttl)
	w.u16(uint16(len(rdata)))
	w.raw(rdata)
	return w.b
}

func qw(name []byte, qt, qc uint16) []byte {
	var w wb
	w.raw(name)
	w.u16(qt)
	w.u16(qc)
	return w.b
}

// msgw: a header with the given counts, then the sections' bytes.
func msgw(id, bits uint16, qs, an, ns, ex [][]byte) []byte {
	var w wb
	w.u16(id)
	w.u16(bits)
	w.u16(uint16(len(qs)))
	w.u16(uint16(len(an)))
	w.u16(uint16(len(ns)))
	w.u16(uint16(len(ex)))
	for _, s := range [][][]byte{qs, an, ns, ex} {
		for _, x := range s {
			w.raw(x)
		}
	}
	return w.b
}

const respBits = 0x8180 // qr rd ra

// ------------------------------------------------------------ random parts

const labelChars = "abcdefghijklmnopqrstuvwxyz0123456789-"

func rlabel(r *rand.Rand) string {
	n := 1 + r.IntN(8)
	b := make([]byte, n)
	for i := range b {
		switch x := r.IntN(40); {
		case x == 0:
			b[i] = byte(r.IntN(256))
		case x == 1:
			b[i] = ".\\ \"();@'"[r.IntN(9)]
		case x < 5:
			b[i] = byte('A' + r.IntN(26))
		default:
			b[i] = labelChars[r.IntN(len(labelChars))]
		}
	}
	return string(b)
}

func rname(r *rand.Rand) []byte {
	if r.IntN(10) == 0 {
		return []byte{0}
	}
	n := 1 + r.IntN(3)
	ls := make([]string, 0, n+2)
	for i := 0; i < n; i++ {
		ls = append(ls, rlabel(r))
	}
	if r.IntN(2) == 0 {
		ls = append(ls, "example", "org")
	}
	return wname(ls...)
}

func rbytes(r *rand.Rand, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(r.IntN(256))
	}
	return b
}

func rcharstr(r *rand.Rand) []byte {
	n := r.IntN(12)
	if r.IntN(20) == 0 {
		n = 255
	}
	b := []byte{byte(n)}
	for i := 0; i < n; i++ {
		switch x := r.IntN(10); {
		case x == 0:
			b = append(b, byte(r.IntN(256)))
		case x == 1:
			b = append(b, "\"\\ ;"[r.IntN(4)])
		default:
			b = append(b, labelChars[r.IntN(len(labelChars))])
		}
	}
	return b
}

func rbitmap(r *rand.Rand) []byte {
	var w wb
	win := -1
	for k := 0; k < 1+r.IntN(3); k++ {
		win += 1 + r.IntN(2)
		if win > 255 {
			break
		}
		l := 1 + r.IntN(6)
		bm := rbytes(r, l)
		if bm[l-1] == 0 {
			bm[l-1] = 1
		}
		w.u8(byte(win))
		w.u8(byte(l))
		w.raw(bm)
	}
	return w.b
}

func ropt(r *rand.Rand) []byte {
	var w wb
	codes := []uint16{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 15, 18, 19, 0xFDE9, uint16(20 + r.IntN(100))}
	for k := 0; k < r.IntN(4); k++ {
		c := codes[r.IntN(len(codes))]
		var p []byte
		switch c {
		case 1:
			p = rbytes(r, 18)
		case 2:
			p = rbytes(r, []int{4, 8}[r.IntN(2)])
		case 8:
			fam := uint16(1 + r.IntN(2))
			mask := byte(r.IntN(33))
			if fam == 2 {
				mask = byte(r.IntN(129))
			}
			p = binary.BigEndian.AppendUint16(nil, fam)
			p = append(p, mask, 0)
			p = append(p, rbytes(r, (int(mask)+7)/8)...)
		case 9:
			p = rbytes(r, []int{0, 4}[r.IntN(2)])
		case 11:
			p = rbytes(r, []int{0, 2}[r.IntN(2)])
		case 15:
			p = append(rbytes(r, 2), []byte("bad sig")...)
		case 18:
			p = rname(r)
		case 19:
			p = append(rbytes(r, 2), rbytes(r, r.IntN(5))...)
		default:
			p = rbytes(r, r.IntN(10))
		}
		if r.IntN(8) == 0 {
			p = rbytes(r, r.IntN(20)) // any length
		}
		w.u16(c)
		w.u16(uint16(len(p)))
		w.raw(p)
	}
	return w.b
}

func rsvcb(r *rand.Rand) []byte {
	var w wb
	key := -1
	for k := 0; k < r.IntN(5); k++ {
		key += 1 + r.IntN(3)
		if r.IntN(10) == 0 {
			key += 300
		}
		var p []byte
		switch key {
		case 0:
			for i := 0; i < 1+r.IntN(3); i++ {
				p = binary.BigEndian.AppendUint16(p, uint16(r.IntN(10)))
			}
		case 1:
			for i := 0; i < 1+r.IntN(3); i++ {
				s := []string{"h2", "h3", "http/1.1", "a,b", "x\\y", "q\"", ""}[r.IntN(7)]
				p = append(p, byte(len(s)))
				p = append(p, s...)
			}
		case 2, 8:
		case 3:
			p = rbytes(r, 2)
		case 4:
			p = rbytes(r, 4*(1+r.IntN(2)))
		case 5:
			p = rbytes(r, r.IntN(12))
		case 6:
			p = rbytes(r, 16)
			p[0] = 0x20
		case 7:
			p = []byte("/dns-query{?dns}")
		default:
			p = rbytes(r, r.IntN(6))
		}
		if key > 65535 {
			break
		}
		w.u16(uint16(key))
		w.u16(uint16(len(p)))
		w.raw(p)
	}
	return w.b
}

func rapl(r *rand.Rand) []byte {
	var w wb
	for k := 0; k < r.IntN(3); k++ {
		fam := uint16(1 + r.IntN(2))
		bits := 32
		if fam == 2 {
			bits = 128
		}
		pre := r.IntN(bits + 1)
		n := r.IntN(bits/8 + 1)
		addr := rbytes(r, n)
		if n > 0 && addr[n-1] == 0 {
			addr[n-1] = 7
		}
		w.u16(fam)
		w.u8(byte(pre))
		neg := byte(0)
		if r.IntN(3) == 0 {
			neg = 0x80
		}
		w.u8(neg | byte(n))
		w.raw(addr)
	}
	return w.b
}

func flatStruct(code uint16) reflect.Type {
	t := reflect.TypeOf(dns.TypeToRR[code]()).Elem()
	for t.NumField() == 1 && t.Field(0).Anonymous {
		t = t.Field(0).Type
	}
	return t
}

// genRdata: wire rdata for a TypeToRR type, field by field from its tags.
func genRdata(r *rand.Rand, code uint16) []byte {
	t := flatStruct(code)
	refs := map[string]bool{}
	for i := 1; i < t.NumField(); i++ {
		tag := t.Field(i).Tag.Get("dns")
		if strings.HasPrefix(tag, "size-") {
			refs[tag[strings.LastIndex(tag, ":")+1:]] = true
		}
	}
	sizes := map[string]int{}
	var w wb
	var gw byte
	for i := 1; i < t.NumField(); i++ {
		f := t.Field(i)
		tag := f.Tag.Get("dns")
		switch {
		case strings.HasPrefix(tag, "size-"):
			w.raw(rbytes(r, sizes[tag[strings.LastIndex(tag, ":")+1:]]))
		case tag == "-":
		case tag == "a":
			w.raw(rbytes(r, 4))
		case tag == "aaaa":
			b := rbytes(r, 16)
			if r.IntN(5) == 0 {
				copy(b, []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff})
			}
			w.raw(b)
		case tag == "uint48":
			w.raw(rbytes(r, 6))
		case tag == "cdomain-name" || tag == "domain-name":
			if f.Type.Kind() == reflect.Slice {
				for k := 0; k < r.IntN(3); k++ {
					w.raw(rname(r))
				}
			} else if r.IntN(4) == 0 {
				w.raw(ptr(12))
			} else {
				w.raw(rname(r))
			}
		case tag == "txt":
			for k := 0; k < 1+r.IntN(3); k++ {
				w.raw(rcharstr(r))
			}
		case tag == "base64" || tag == "hex" || tag == "any" || tag == "octet":
			if f.Name == "Value" || f.Name == "Target" {
				w.raw([]byte([]string{"letsencrypt.org", "a\\065b", "https://x.test/\\", "v;a=\"b\"", ""}[r.IntN(5)]))
			}
			w.raw(rbytes(r, r.IntN(24)))
		case tag == "nsec":
			w.raw(rbitmap(r))
		case tag == "opt":
			w.raw(ropt(r))
		case tag == "pairs":
			w.raw(rsvcb(r))
		case tag == "apl":
			w.raw(rapl(r))
		case tag == "ipsechost" || tag == "amtrelayhost":
			switch gw & 0x7f {
			case 1:
				w.raw(rbytes(r, 4))
			case 2:
				w.raw(rbytes(r, 16))
			case 3:
				w.raw(rname(r))
			}
		case tag == "":
			switch f.Type.Kind() {
			case reflect.Uint8:
				v := byte(r.IntN(256))
				if refs[f.Name] {
					v = byte(r.IntN(13))
					if f.Name == "HashLength" {
						v = byte(r.IntN(21))
					}
					sizes[f.Name] = int(v)
				}
				if f.Name == "GatewayType" {
					v = []byte{0, 1, 2, 3, 4, 0x81, 0x83}[r.IntN(7)]
					if code == dns.TypeIPSECKEY {
						v &= 0x7f
					}
					gw = v
				}
				w.u8(v)
			case reflect.Uint16:
				v := uint16(r.IntN(65536))
				if refs[f.Name] {
					v = uint16(r.IntN(13))
					sizes[f.Name] = int(v)
				}
				w.u16(v)
			case reflect.Uint32:
				w.u32(r.Uint32())
			case reflect.Uint64:
				w.raw(rbytes(r, 8))
			case reflect.String:
				w.raw(rcharstr(r))
			default:
				panic(f.Name)
			}
		default:
			panic(tag)
		}
	}
	return w.b
}

// ------------------------------------------------------------ the corpus

func typeCodes() []uint16 {
	var cs []int
	for k := range dns.TypeToRR {
		cs = append(cs, int(k))
	}
	sort.Ints(cs)
	out := make([]uint16, len(cs))
	for i, c := range cs {
		out[i] = uint16(c)
	}
	return out
}

func buildCorpus(r *rand.Rand) []dcase {
	var cs []dcase
	add := func(name string, in []byte, trunc ...int) {
		cs = append(cs, dcase{name: name, in: in, trunc: trunc})
	}
	q := func(name []byte, qt uint16) [][]byte { return [][]byte{qw(name, qt, 1)} }

	// base/<TYPE>/<k>
	for _, code := range typeCodes() {
		tn := dns.TypeToString[code]
		if tn == "" {
			tn = fmt.Sprint(code)
		}
		qn := rname(r)
		for k := 0; k < 7; k++ {
			owner := ptr(12)
			if k%2 == 1 {
				owner = rname(r)
			}
			class := uint16(1)
			if r.IntN(6) == 0 {
				class = uint16(r.IntN(300))
			}
			var an [][]byte
			for j := 0; j < 1+r.IntN(3); j++ {
				an = append(an, rrw(owner, code, class, r.Uint32(), genRdata(r, code)))
			}
			var ex [][]byte
			if r.IntN(3) == 0 {
				ex = append(ex, rrw([]byte{0}, dns.TypeOPT, 1232, 0, nil))
			}
			add(fmt.Sprintf("base/%s/%d", tn, k), msgw(uint16(r.IntN(65536)), respBits, q(qn, code), an, nil, ex), 512)
		}
		add(fmt.Sprintf("base/%s/empty", tn), msgw(1, respBits, q(qn, code), [][]byte{rrw(ptr(12), code, 1, 300, nil)}, nil, nil))
		for k := 0; k < 3; k++ {
			rd := genRdata(r, code)
			if len(rd) > 0 {
				rd = rd[:r.IntN(len(rd))]
			}
			add(fmt.Sprintf("base/%s/cut%d", tn, k), msgw(2, respBits, q(qn, code), [][]byte{rrw(ptr(12), code, 1, 300, rd)}, nil, nil))
		}
		// in the authority and additional sections
		add(fmt.Sprintf("base/%s/sections", tn), msgw(3, respBits, q(qn, code), nil,
			[][]byte{rrw(rname(r), code, 1, 60, genRdata(r, code))}, [][]byte{rrw(ptr(12), code, 1, 60, genRdata(r, code))}))
	}

	// unknown/<code>
	for _, code := range []uint16{0, 11, 22, 34, 38, 54, 103, 251, 252, 253, 254, 259, 1000, 32770, 65280, 65534, 65535} {
		for k := 0; k < 3; k++ {
			rd := rbytes(r, []int{0, 1, 7, 40}[k%4+r.IntN(2)])
			add(fmt.Sprintf("unknown/%d/%d", code, k), msgw(uint16(code), respBits, q(wname("x", "test"), code),
				[][]byte{rrw(ptr(12), code, uint16(r.IntN(260)), r.Uint32(), rd)}, nil, nil))
		}
	}

	// ptr/…: compression pointers
	qn := wname("www", "example", "org")
	a4 := []byte{192, 0, 2, 1}
	add("ptr/backward", msgw(10, respBits, q(qn, 1), [][]byte{rrw(ptr(12), 1, 1, 60, a4)}, nil, nil))
	add("ptr/suffix", msgw(10, respBits, q(qn, 1), [][]byte{rrw(append([]byte{4, 'm', 'a', 'i', 'l'}, ptr(16)...), 1, 1, 60, a4)}, nil, nil))
	add("ptr/forward", msgw(10, respBits, q(append([]byte{1, 'x'}, ptr(40)...), 1), [][]byte{rrw(wname("a", "b"), 1, 1, 60, a4)}, nil, nil))
	add("ptr/self", msgw(10, respBits, q(ptr(12), 1), nil, nil, nil))
	add("ptr/loop2", msgw(10, respBits, q(append([]byte{1, 'a'}, ptr(12)...), 1), nil, nil, nil))
	add("ptr/into-label", msgw(10, respBits, q(qn, 1), [][]byte{rrw(ptr(13), 1, 1, 60, a4)}, nil, nil))
	add("ptr/past-end", msgw(10, respBits, q(qn, 1), [][]byte{rrw(ptr(4000), 1, 1, 60, a4)}, nil, nil))
	add("ptr/cut", msgw(10, respBits, q(qn, 1), nil, nil, nil)[:len(msgw(10, respBits, q(qn, 1), nil, nil, nil))-6])
	for _, n := range []int{125, 126, 127} {
		// A chain of n pointers, each to the one before it, the first to
		// the question name. The chain sits in a dummy RFC 3597 RR's rdata;
		// the A answer after it has the last pointer as its owner.
		var w2 wb
		w2.raw(msgw(11, respBits, q(qn, 1), nil, nil, nil)[:12])
		w2.raw(qn)
		w2.u16(1)
		w2.u16(1)
		chainStart := len(w2.b) + 10 + 1 // dummy RR: root owner (1) + 10
		var chain wb
		prev := 12
		for i := 0; i < n; i++ {
			cur := chainStart + len(chain.b)
			chain.raw(ptr(prev))
			prev = cur
		}
		w2.u8(0)
		w2.u16(65280)
		w2.u16(1)
		w2.u32(0)
		w2.u16(uint16(len(chain.b)))
		w2.raw(chain.b)
		w2.raw(ptr(prev))
		w2.u16(1)
		w2.u16(1)
		w2.u32(60)
		w2.u16(4)
		w2.raw(a4)
		out := w2.b
		binary.BigEndian.PutUint16(out[6:], 2)
		add(fmt.Sprintf("ptr/chain%d", n), out)
	}
	add("ptr/reserved40", msgw(10, respBits, q([]byte{0x40, 1, 0}, 1), nil, nil, nil))
	add("ptr/reserved80", msgw(10, respBits, q([]byte{0x80, 1, 0}, 1), nil, nil, nil))
	// a pointer in rdata that points past the rdata (into the next RR)
	{
		first := rrw(ptr(12), dns.TypeMX, 1, 60, append([]byte{0, 10}, ptr(12+len(qn)+4+12+4)...))
		second := rrw(wname("mx", "example", "org"), 1, 1, 60, a4)
		add("ptr/rdata-forward", msgw(10, respBits, q(qn, 15), [][]byte{first, second}, nil, nil))
		add("ptr/rdata-backward", msgw(10, respBits, q(qn, 15), [][]byte{rrw(ptr(12), dns.TypeMX, 1, 60, append([]byte{0, 10}, ptr(16)...)), second}, nil, nil))
		add("ptr/cname-chain", msgw(10, respBits, q(qn, 1), [][]byte{
			rrw(ptr(12), dns.TypeCNAME, 1, 60, append([]byte{3, 'w', 'e', 'b'}, ptr(16)...)),
			rrw(append([]byte{3, 'w', 'e', 'b'}, ptr(16)...), 1, 1, 60, a4)}, nil, nil))
	}

	// name/…
	l63 := strings.Repeat("a", 63)
	add("name/label63", msgw(20, respBits, q(wname(l63, "org"), 1), nil, nil, nil))
	add("name/label64", msgw(20, respBits, q(wname(l63+"a", "org"), 1), nil, nil, nil))
	for _, total := range []int{253, 254, 255, 256} {
		// labels of 63 (+1 length byte) until the last fills total-1 (the root byte excluded)
		var ls []string
		rem := total - 1
		for rem > 0 {
			n := rem - 1
			if n > 63 {
				n = 63
			}
			if n < 1 {
				n = 1
			}
			ls = append(ls, strings.Repeat("b", n))
			rem -= n + 1
		}
		add(fmt.Sprintf("name/wire%d", total), msgw(21, respBits, q(wname(ls...), 1), [][]byte{rrw(ptr(12), 1, 1, 60, a4)}, nil, nil), 512)
	}
	for b := 0; b < 256; b += 7 {
		add(fmt.Sprintf("name/byte%d", b), msgw(22, respBits, q(wname(string([]byte{'a', byte(b), 'z'}), "test"), 1),
			[][]byte{rrw(ptr(12), dns.TypeCNAME, 1, 60, wname(string([]byte{byte(b)}), "x"))}, nil, nil))
	}
	for i, s := range []string{".", "\\", " ", "\"", "(", ")", ";", "@", "'", "\x00", "\xff", "\x7f", "A.B", "\\065"} {
		add(fmt.Sprintf("name/special%d", i), msgw(23, respBits, q(wname(s, "Example", "ORG"), dns.TypeTXT),
			[][]byte{rrw(ptr(12), dns.TypeTXT, 1, 60, append([]byte{byte(len(s))}, s...))}, nil, nil))
	}
	add("name/root-q", msgw(24, respBits, q([]byte{0}, dns.TypeNS), [][]byte{rrw([]byte{0}, dns.TypeNS, 1, 60, wname("a", "root-servers", "net"))}, nil, nil))

	// hdr/…
	full := msgw(30, respBits, q(qn, 1), [][]byte{rrw(ptr(12), 1, 1, 60, a4)}, nil, nil)
	for n := 0; n <= 12; n++ {
		add(fmt.Sprintf("hdr/short%d", n), full[:n])
	}
	for _, bits := range []uint16{0x0000, 0x0100, 0xFFFF, 0x8F8F, 0x7800, 0x8040, 0x8020, 0x8010, 0x8405, 0x820F} {
		add(fmt.Sprintf("hdr/bits%04x", bits), msgw(31, bits, q(qn, 1), [][]byte{rrw(ptr(12), 1, 1, 60, a4)}, nil, nil))
	}
	{
		b := append([]byte(nil), full...)
		binary.BigEndian.PutUint16(b[4:], 5)
		add("hdr/qd-lie", b)
		b = append([]byte(nil), full...)
		binary.BigEndian.PutUint16(b[6:], 9)
		add("hdr/an-lie", b)
		b = append([]byte(nil), full...)
		binary.BigEndian.PutUint16(b[10:], 3)
		add("hdr/ar-lie", b)
		b = append([]byte(nil), full...)
		binary.BigEndian.PutUint16(b[6:], 0)
		add("hdr/an-zero-trailing", b)
		add("hdr/q-noclass", append(msgw(32, 0x0100, nil, nil, nil, nil)[:4:4], append([]byte{0, 1, 0, 0, 0, 0, 0, 0}, append(append([]byte(nil), qn...), 0, 1)...)...))
		add("hdr/q-notype", append(msgw(32, 0x0100, nil, nil, nil, nil)[:4:4], append([]byte{0, 1, 0, 0, 0, 0, 0, 0}, qn...)...))
		add("hdr/q-halftype", append(msgw(32, 0x0100, nil, nil, nil, nil)[:4:4], append([]byte{0, 1, 0, 0, 0, 0, 0, 0}, append(append([]byte(nil), qn...), 0)...)...))
		add("hdr/two-questions", msgw(33, 0x0100, [][]byte{qw(qn, 1, 1), qw(ptr(12), 28, 1)}, nil, nil, nil))
		add("hdr/query", msgw(34, 0x0100, q(qn, 1), nil, nil, [][]byte{rrw([]byte{0}, dns.TypeOPT, 4096, 0x8000, nil)}))
		add("hdr/no-question", msgw(35, respBits, nil, [][]byte{rrw(wname("a"), 1, 1, 1, a4)}, nil, nil))
		add("hdr/trailing", append(append([]byte(nil), full...), 1, 2, 3))
	}

	// edns/…
	for k := 0; k < 60; k++ {
		ttl := uint32(r.IntN(256))<<24 | uint32(r.IntN(3))<<16 | uint32(r.IntN(4))<<14 | uint32(r.IntN(3))
		if r.IntN(3) == 0 {
			ttl = r.Uint32()
		}
		bits := uint16(respBits | r.IntN(16))
		var ex [][]byte
		if r.IntN(4) == 0 {
			ex = append(ex, rrw(wname("glue"), 1, 1, 60, a4))
		}
		owner := []byte{0}
		if r.IntN(8) == 0 {
			owner = rname(r)
		}
		ex = append(ex, rrw(owner, dns.TypeOPT, uint16([]int{0, 511, 512, 1232, 4096, 65535}[r.IntN(6)]), ttl, ropt(r)))
		if r.IntN(5) == 0 {
			ex = append(ex, rrw([]byte{0}, dns.TypeOPT, 1400, 0, nil))
		}
		if r.IntN(5) == 0 {
			ex = append(ex, rrw(wname("after"), 1, 1, 60, a4))
		}
		add(fmt.Sprintf("edns/%d", k), msgw(uint16(k), bits, q(qn, 1), [][]byte{rrw(ptr(12), 1, 1, 60, a4)}, nil, ex), 512)
	}
	add("edns/in-answer", msgw(40, respBits, q(qn, 1), [][]byte{rrw([]byte{0}, dns.TypeOPT, 1232, 0, nil)}, nil, nil))

	// svcb/…
	for k := 0; k < 50; k++ {
		code := []uint16{dns.TypeSVCB, dns.TypeHTTPS}[k%2]
		var rd wb
		rd.u16(uint16(r.IntN(3)))
		rd.raw(rname(r))
		rd.raw(rsvcb(r))
		add(fmt.Sprintf("svcb/%d", k), msgw(uint16(k), respBits, q(qn, code), [][]byte{rrw(ptr(12), code, 1, 300, rd.b)}, nil, nil))
	}
	for i, kv := range [][]byte{
		{0, 1, 0, 0},                    // empty alpn list
		{0, 1, 0, 1, 0},                 // an empty alpn id
		{0, 1, 0, 2, 5, 'a'},            // alpn overflowing
		{0, 2, 0, 1, 1},                 // no-default-alpn with a value
		{0, 3, 0, 1, 1},                 // port of 1 byte
		{0, 4, 0, 3, 1, 2, 3},           // ipv4hint not a multiple of 4
		{0, 0, 0, 3, 0, 1, 2},           // mandatory odd
		{0xFF, 0xFF, 0, 0},              // key65535
		{0, 3, 0, 2, 0, 80, 0, 1, 0, 0}, // keys out of order
		{0, 3, 0, 2, 0, 80, 0, 3, 0, 2, 0, 81},
		{0, 8, 0, 1, 1}, // ohttp with a value
		{0, 6, 0, 16, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 1, 2, 3, 4}, // mapped v6 hint
		{0, 3},
	} {
		rd := append(append([]byte{0, 1}, wname("svc", "test")...), kv...)
		add(fmt.Sprintf("svcb/shape%d", i), msgw(50, respBits, q(qn, dns.TypeHTTPS), [][]byte{rrw(ptr(12), dns.TypeHTTPS, 1, 300, rd)}, nil, nil))
	}

	// tsig/…
	{
		var rd wb
		rd.raw(wname("hmac-sha256"))
		rd.raw([]byte{0, 0, 0x60, 0, 0, 1})
		rd.u16(300)
		rd.u16(4)
		rd.raw([]byte{1, 2, 3, 4})
		rd.u16(30)
		rd.u16(0)
		rd.u16(0)
		ts := rrw(wname("key"), dns.TypeTSIG, 255, 0, rd.b)
		var an [][]byte
		for i := 0; i < 40; i++ {
			an = append(an, rrw(ptr(12), dns.TypeTXT, 1, 60, append([]byte{30}, strings.Repeat("t", 30)...)))
		}
		add("tsig/last", msgw(60, respBits, q(qn, dns.TypeTXT), an, nil, [][]byte{ts}), 512)
		add("tsig/not-last", msgw(61, respBits, q(qn, dns.TypeTXT), an, nil, [][]byte{ts, rrw([]byte{0}, dns.TypeOPT, 512, 0, nil)}), 512)
	}

	// big/<k>: Truncate
	for k := 0; k < 60; k++ {
		qname := []byte(nil)
		if r.IntN(2) == 0 {
			qname = wname("www", rlabel(r), "example", "org")
		} else {
			qname = rname(r)
		}
		qt := []uint16{1, 28, 16, 15, 255}[r.IntN(5)]
		var an, ns, ex [][]byte
		n := 10 + r.IntN(120)
		for i := 0; i < n; i++ {
			owner := ptr(12)
			if r.IntN(4) == 0 {
				owner = wname(rlabel(r), "example", "org")
			}
			switch r.IntN(7) {
			case 0, 1:
				an = append(an, rrw(owner, 1, 1, 300, rbytes(r, 4)))
			case 2:
				an = append(an, rrw(owner, 28, 1, 300, rbytes(r, 16)))
			case 3:
				an = append(an, rrw(owner, dns.TypeTXT, 1, 300, rcharstr(r)))
			case 4:
				an = append(an, rrw(owner, dns.TypeMX, 1, 300, append([]byte{0, byte(i)}, rname(r)...)))
			case 5:
				an = append(an, rrw(owner, dns.TypeRRSIG, 1, 300, genRdata(r, dns.TypeRRSIG)))
			default:
				an = append(an, rrw(owner, dns.TypeCNAME, 1, 300, wname(rlabel(r), "example", "org")))
			}
		}
		for i := 0; i < r.IntN(6); i++ {
			ns = append(ns, rrw(wname("example", "org"), dns.TypeNS, 1, 3600, wname("ns"+fmt.Sprint(i), "example", "org")))
		}
		for i := 0; i < r.IntN(6); i++ {
			ex = append(ex, rrw(wname("ns"+fmt.Sprint(i), "example", "org"), 1, 1, 3600, rbytes(r, 4)))
		}
		if r.IntN(3) > 0 {
			at := len(ex)
			if at > 0 && r.IntN(3) == 0 {
				at = r.IntN(at)
			}
			opt := rrw([]byte{0}, dns.TypeOPT, uint16([]int{512, 1232, 4096}[r.IntN(3)]), uint32(r.IntN(2))<<15, ropt(r))
			ex = append(ex[:at], append([][]byte{opt}, ex[at:]...)...)
		}
		bits := uint16(respBits)
		if r.IntN(5) == 0 {
			bits |= 0x0200 // tc already set
		}
		in := msgw(uint16(r.IntN(65536)), bits, q(qname, qt), an, ns, ex)
		sizes := []int{0, 511, 512, 513, 1232, 4096, r.IntN(len(in) + 100)}
		add(fmt.Sprintf("big/%d", k), in, sizes...)
	}

	// dup/<k>: near-duplicates for the String() key
	for k := 0; k < 40; k++ {
		code := []uint16{1, 28, 16, 5, 15, 2, 33, 6, 99, 257, 65, 12}[k%12]
		rd := genRdata(r, code)
		owner := wname("Host", "example", "org")
		lower := wname("host", "example", "org")
		an := [][]byte{
			rrw(owner, code, 1, 300, rd),
			rrw(owner, code, 1, 300, rd),
			rrw(owner, code, 1, 301, rd),
			rrw(lower, code, 1, 300, rd),
			rrw(owner, code, 3, 300, rd),
			rrw(ptr(12), code, 1, 300, rd),
		}
		if code == dns.TypeTXT {
			an = append(an, rrw(owner, code, 1, 300, []byte{3, 'a', '"', 'b'}), rrw(owner, code, 1, 300, []byte{5, 'a', '\\', '"', 'b', 'c'}))
		}
		add(fmt.Sprintf("dup/%d", k), msgw(uint16(k), respBits, q(owner, code), an, nil, nil))
	}

	pool := append([]dcase(nil), cs...)

	// mut/<i>/<ops>
	for i := 0; i < 3000; i++ {
		b := append([]byte(nil), pool[r.IntN(len(pool))].in...)
		var ops []string
		for k := 0; k < 1+r.IntN(3); k++ {
			op := []string{"flip", "set", "ins", "del", "cut", "count", "ptr", "dup"}[r.IntN(8)]
			ops = append(ops, op)
			if len(b) == 0 {
				b = append(b, byte(r.IntN(256)))
				continue
			}
			p := r.IntN(len(b))
			switch op {
			case "flip":
				b[p] ^= byte(1 + r.IntN(255))
			case "set":
				b[p] = []byte{0, 0xff, 0xc0, 0x3f, 0x40, 0x80, 1, byte(r.IntN(256))}[r.IntN(8)]
			case "ins":
				b = append(b[:p], append([]byte{byte(r.IntN(256))}, b[p:]...)...)
			case "del":
				b = append(b[:p], b[p+1:]...)
			case "cut":
				b = b[:p]
			case "count":
				if len(b) >= 12 {
					binary.BigEndian.PutUint16(b[4+2*r.IntN(4):], uint16(r.IntN(6)))
				}
			case "ptr":
				if p+1 < len(b) {
					o := r.IntN(len(b))
					b[p], b[p+1] = byte(0xC0|o>>8), byte(o)
				}
			case "dup":
				e := p + r.IntN(len(b)-p+1)
				b = append(b[:e], append(append([]byte(nil), b[p:e]...), b[e:]...)...)
			}
		}
		var trunc []int
		if r.IntN(10) == 0 {
			trunc = []int{512}
		}
		add(fmt.Sprintf("mut/%d/%s", i, strings.Join(ops, "+")), b, trunc...)
	}

	// cut/<i>/<n>
	for i := 0; i < 80; i++ {
		src := pool[r.IntN(len(pool))].in
		if len(src) < 2 {
			continue
		}
		for k := 0; k < 6; k++ {
			n := r.IntN(len(src))
			add(fmt.Sprintf("cut/%d/%d", i, n), append([]byte(nil), src[:n]...))
		}
	}
	return cs
}

// ------------------------------------------------------------ Go's answers

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func bit(b bool) int {
	if b {
		return 1
	}
	return 0
}

func fresh(in []byte) (*dns.Msg, error) {
	m := new(dns.Msg)
	err := m.Unpack(in)
	return m, err
}

func codecCase(c dcase) map[string]any {
	out := map[string]any{"name": c.name, "in": b64(c.in)}
	m, err := fresh(c.in)
	if err != nil {
		out["err"] = err.Error()
	}
	out["hdr"] = []int{int(m.Id), bit(m.Response), m.Opcode, bit(m.Authoritative), bit(m.Truncated), bit(m.RecursionDesired),
		bit(m.RecursionAvailable), bit(m.Zero), bit(m.AuthenticatedData), bit(m.CheckingDisabled), m.Rcode}
	qs := [][]any{}
	for _, x := range m.Question {
		qs = append(qs, []any{x.Name, x.Qtype, x.Qclass})
	}
	out["q"] = qs
	out["n"] = []int{len(m.Answer), len(m.Ns), len(m.Extra)}
	if o := m.IsEdns0(); o != nil {
		idx := -1
		for i, x := range m.Extra {
			if x == dns.RR(o) {
				idx = i
			}
		}
		out["edns"] = []int{idx, int(o.UDPSize())}
	}
	{
		mc, _ := fresh(c.in)
		mc.Compress = true
		out["len"] = []int{m.Len(), mc.Len()}
	}
	cp := m.Copy()
	p, perr := m.Pack()
	if perr != nil {
		out["pack_err"] = perr.Error()
	} else if !bytes.Equal(p, c.in) {
		out["pack"] = b64(p)
	}
	if cpb, cerr := cp.Pack(); cerr != nil || perr != nil {
		if (cerr == nil) != (perr == nil) || (cerr != nil && cerr.Error() != perr.Error()) {
			if cerr != nil {
				out["copy_err"] = cerr.Error()
			} else {
				out["copy"] = b64(cpb)
			}
		}
	} else if !bytes.Equal(cpb, p) {
		out["copy"] = b64(cpb)
	}
	{
		mc, _ := fresh(c.in)
		mc.Compress = true
		pc, pcerr := mc.Pack()
		if pcerr != nil {
			out["packc_err"] = pcerr.Error()
		} else if perr != nil || !bytes.Equal(pc, p) {
			out["packc"] = b64(pc)
		}
	}
	if perr == nil {
		m2, e2 := fresh(p)
		if e2 != nil {
			out["repack_err"] = e2.Error()
		} else if p2, e3 := m2.Pack(); e3 != nil {
			out["repack_err"] = "pack: " + e3.Error()
		} else if !bytes.Equal(p2, p) {
			out["repack"] = b64(p2)
		}
	}
	if err == nil && len(c.trunc) > 0 {
		var tr [][]any
		for _, size := range c.trunc {
			mt, _ := fresh(c.in)
			mt.Truncate(size)
			row := []any{size, bit(mt.Truncated), len(mt.Answer), len(mt.Ns), len(mt.Extra), bit(mt.Compress)}
			pt, e := mt.Pack()
			if e != nil {
				row = append(row, "err:"+e.Error())
			} else {
				row = append(row, b64(pt))
			}
			tr = append(tr, row)
		}
		out["trunc"] = tr
	}
	return out
}

func codecVectors(cs []dcase) map[string]any {
	var cases []map[string]any
	for _, c := range cs {
		cases = append(cases, codecCase(c))
	}

	// SetQuestion with a fixed id.
	saved := dns.Id
	dns.Id = func() uint16 { return 0xBEEF }
	defer func() { dns.Id = saved }()
	var setq []map[string]any
	for _, n := range []string{"example.org", "example.org.", "", ".", "a..b.", ".a.", "a\\.b.example.", "a\\065.", "\\", "a\\", "a\\\\.",
		"x" + strings.Repeat(".abcdefghij", 30) + ".", strings.Repeat("a", 63) + ".", strings.Repeat("a", 64) + ".", "ünï.test.", "a b.test", "\\000.\\255."} {
		for _, qt := range []uint16{1, 28} {
			m := new(dns.Msg)
			m.SetQuestion(dns.Fqdn(n), qt)
			row := map[string]any{"name": n, "qtype": qt, "fqdn": dns.Fqdn(n)}
			if p, err := m.Pack(); err != nil {
				row["err"] = err.Error()
			} else {
				row["pack"] = b64(p)
			}
			setq = append(setq, row)
		}
	}

	// SetRcode over unpacked queries.
	var setr []map[string]any
	rcodes := []int{0, 1, 2, 3, 4, 5, 15, 16, 23, 4095}
	for i, c := range cs {
		if i%7 != 0 {
			continue
		}
		q, err := fresh(c.in)
		if err != nil {
			continue
		}
		rc := rcodes[i%len(rcodes)]
		m := new(dns.Msg)
		m.SetRcode(q, rc)
		row := map[string]any{"name": c.name, "rcode": rc}
		if p, err := m.Pack(); err != nil {
			row["err"] = err.Error()
		} else {
			row["pack"] = b64(p)
		}
		setr = append(setr, row)
	}
	return map[string]any{"cases": cases, "set_question": setq, "set_rcode": setr}
}

func strValue(s string) any {
	if utf8.ValidString(s) {
		return s
	}
	return map[string]string{"b64": b64([]byte(s))}
}

func stringVectors(cs []dcase) []map[string]any {
	var out []map[string]any
	for _, c := range cs {
		m, err := fresh(c.in)
		if err != nil {
			continue
		}
		ss := []any{}
		for _, sec := range [][]dns.RR{m.Answer, m.Ns, m.Extra} {
			for _, x := range sec {
				ss = append(ss, strValue(x.String()))
			}
		}
		out = append(out, map[string]any{"name": c.name, "s": ss})
	}
	return out
}
