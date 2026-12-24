package edge

// oracle_test.go: the in-package oracle of the edge's admission for the
// Rust port (wg/src/edge). It writes wg/tests/vectors/edge_admission.json
// (oracle.InPackage; the frame in wg/oracle_test.go lists it in
// oracleInPackage), replayed by wg/tests/edge.rs (edge_admission_vectors).
//
// A Go Edge on loopback forwards to a recording fake Traefik (it reads
// everything until EOF, answers "pong\n" and closes). Each case is one
// scripted connection:
//   - gateway: through ServeProvider on a listener whose connections
//     report the case's local (edge) port and keep *net.TCPConn's
//     methods (SetLinger, CloseWrite), as in production; the TCP peer is
//     127.0.0.1;
//   - builtin: through Handle with a loopback connection that reports
//     the case's client address and port and has no SetLinger (as
//     gonet.TCPConn), called wait_ms after the accept so the client's
//     bytes have arrived.
//
// The client sends its chunks (each after its pause), half-closes when
// close_write is set, and reads until EOF or a reset. The documents are
// named fixtures (parsed at now0); doc() call i returns the case's
// docs[min(i, len-1)] ("" = no document), so a document replaced between
// the first read and the post-header re-read is deterministic. The clock
// is the case's fixed now.
//
// Recorded per case: the outcome (admit: one accepted; reject: one
// rejected with the reason; closed: neither, the Traefik dial failed),
// what the client saw ("fin": EOF, "rst": a reset on a write or the
// read), the PROXY header Traefik got (hex; the destination port, the
// fake Traefik's, written as 8443), the payload after it, the client's
// reply and the number of doc() calls. Nothing recorded depends on the
// host: the addresses are loopback and the fixtures', the ports fixed
// or normalised, the timings far from the header timeout.

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/pires/go-proxyproto"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/portcullis/wg/internal/oracle"
	"github.com/portcullis/wg/internal/vpndoc"
)

func TestOracle(t *testing.T) {
	ctx := oracle.InPackage(t, filepath.Join("..", ".."))
	t.Run("edge_admission", func(t *testing.T) { generateAdmission(t, ctx) })
	if len(ctx.Written) != 1 {
		t.Fatalf("oracle: wrote %d vector files, want 1", len(ctx.Written))
	}
}

// traefikPortPlaceholder replaces the fake Traefik's port in the
// recorded headers.
const traefikPortPlaceholder = 8443

type admChunk struct {
	Hex     string `json:"hex"`
	PauseMs int    `json:"pause_ms"`
}

type admWant struct {
	Outcome  string `json:"outcome"`
	Reason   string `json:"reason"`
	Close    string `json:"close"`
	Header   string `json:"header"`
	Payload  string `json:"payload"`
	Reply    string `json:"reply"`
	DocReads int    `json:"doc_reads"`
}

type admCase struct {
	Name            string     `json:"name"`
	Path            string     `json:"path"`
	Provider        string     `json:"provider"`
	LocalPort       int        `json:"local_port"`
	Client          string     `json:"client"`
	ClientPort      int        `json:"client_port"`
	Now             string     `json:"now"`
	Docs            []string   `json:"docs"`
	HeaderTimeoutMs int        `json:"header_timeout_ms"`
	Chunks          []admChunk `json:"chunks"`
	CloseWrite      bool       `json:"close_write"`
	WaitMs          int        `json:"wait_ms"`
	TraefikDown     bool       `json:"traefik_down"`
	Want            admWant    `json:"want"`
}

type admFile struct {
	Comment       string            `json:"comment"`
	TraefikPort   int               `json:"traefik_port_placeholder"`
	Docs          map[string]string `json:"docs"`
	ParseNow      string            `json:"parse_now"`
	Cases         []*admCase        `json:"cases"`
	ReasonsInFile []string          `json:"reasons"`
}

// admDocs are the fixture documents (all parsed at now0).
func admDocs() map[string]string {
	ok := docJSON("127.0.0.1", false)
	return map[string]string{
		"ok":      ok,
		"stale":   docJSON("127.0.0.1", true),
		"gw9":     docJSON("127.0.0.9", false),
		"expired": strings.Replace(ok, `"valid_until":"2026-11-13T11:00:00Z"`, `"valid_until":"2026-11-13T10:00:00Z"`, 1),
		"revoked": strings.Replace(ok, `{"ip":"100.64.0.7","provider":"hs","user":"alice","device_id":"hs:1","name":"a","expires":null},`, "", 1),
		"mallory": strings.Replace(ok, `"user":"alice","device_id":"hs:1"`, `"user":"mallory","device_id":"hs:9"`, 1),
		"reslot":  strings.Replace(ok, `"edge_port":9001`, `"edge_port":9002`, 1),
		"devexp":  strings.Replace(ok, `"device_id":"hs:1","name":"a","expires":null`, `"device_id":"hs:1","name":"a","expires":"2026-11-13T10:00:00Z"`, 1),
		"static":  strings.Replace(strings.Replace(ok, `"source":"hook"`, `"source":"static"`, 1), `"refreshed_at":"2026-11-13T10:00:00Z","stale_after":"2026-11-13T10:03:00Z",`, "", 1),
		"noprov": `{"version":2,"valid_until":"2026-11-13T11:00:00Z",
 "builtin":{"subnet":"10.213.0.0/22","server_public_key":"HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=","domains":[],
  "peers":[{"ip":"10.213.0.5","public_key":"xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=","device_id":"d1","expires":null}]},
 "providers":[{"id":"builtin","source":"builtin","ranges":["10.213.0.0/22"],"edge_port":0,"gateway_ip":"","stale":false}],
 "devices":[{"ip":"10.213.0.5","provider":"builtin","user":"bob","device_id":"d1","name":"p","expires":null}]}`,
		"nopeer": strings.Replace(ok, `"peers":[{"ip":"10.213.0.5","public_key":"xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=","device_id":"d1","expires":null}]`, `"peers":[]`, 1),
	}
}

// v2 builds a PROXY v2 header by hand: version/command byte, family
// byte, the address block and optional TLV bytes.
func v2Raw(verCmd, fam byte, addrs []byte, tlv []byte) []byte {
	b := []byte("\r\n\r\n\x00\r\nQUIT\n")
	b = append(b, verCmd, fam)
	n := len(addrs) + len(tlv)
	b = binary.BigEndian.AppendUint16(b, uint16(n))
	b = append(b, addrs...)
	return append(b, tlv...)
}

func ipv4Block(src, dst string, sp, dp uint16) []byte {
	s := netip.MustParseAddr(src).As4()
	d := netip.MustParseAddr(dst).As4()
	b := append(s[:], d[:]...)
	b = binary.BigEndian.AppendUint16(b, sp)
	return binary.BigEndian.AppendUint16(b, dp)
}

func ipv6Block(src, dst string, sp, dp uint16) []byte {
	s := netip.MustParseAddr(src).As16()
	d := netip.MustParseAddr(dst).As16()
	b := append(s[:], d[:]...)
	b = binary.BigEndian.AppendUint16(b, sp)
	return binary.BigEndian.AppendUint16(b, dp)
}

func chunk(b []byte, pause int) admChunk {
	return admChunk{Hex: hex.EncodeToString(b), PauseMs: pause}
}

const now0Text = "2026-11-13T10:01:00Z"

// admCases is the scripted corpus.
func admCases() []*admCase {
	ping := []byte("ping\n")
	hdr := v2Header("100.64.0.7:40000")
	withPing := append(append([]byte{}, hdr...), ping...)
	gw := func(name string, docs []string, chunks []admChunk, cw bool) *admCase {
		return &admCase{Name: name, Path: "gateway", Provider: "hs", LocalPort: 9001, Now: now0Text,
			Docs: docs, HeaderTimeoutMs: 1000, Chunks: chunks, CloseWrite: cw}
	}
	one := func(b []byte) []admChunk { return []admChunk{chunk(b, 0)} }
	ok := []string{"ok"}
	var cs []*admCase
	add := func(c ...*admCase) { cs = append(cs, c...) }

	// The order of the gateway checks.
	add(gw("accepted", ok, one(withPing), true))
	add(gw("accepted_payload_later", ok, []admChunk{chunk(hdr, 0), chunk(ping, 50)}, true))
	add(gw("accepted_no_payload", ok, one(hdr), true))
	c := gw("wrong_port", ok, one(withPing), true)
	c.LocalPort = 9002
	add(c)
	c = gw("unknown_provider", ok, one(withPing), true)
	c.Provider = "zz"
	add(c)
	c = gw("builtin_on_gateway", ok, one(withPing), true)
	c.Provider = "builtin"
	add(c)
	c = gw("builtin_on_gateway_port0", ok, one(withPing), true)
	c.Provider, c.LocalPort = "builtin", 0
	add(c)
	add(gw("wrong_gateway", []string{"gw9"}, one(withPing), true))
	add(gw("no_doc", []string{""}, one(withPing), true))
	add(gw("no_doc_then_doc", []string{"", "ok"}, one(withPing), true))
	add(gw("no_provider_in_doc", []string{"noprov"}, one(withPing), true))

	// The header.
	add(gw("http_request", ok, one([]byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n")), true))
	add(gw("tls_client_hello", ok, one([]byte{0x16, 0x03, 0x01, 0x00, 0x05, 0x01, 0x00, 0x00, 0x01, 0x00}), true))
	add(gw("v1_tcp4", ok, one([]byte("PROXY TCP4 100.64.0.7 172.31.254.3 40000 9001\r\nping\n")), true))
	add(gw("v1_tcp6", ok, one([]byte("PROXY TCP6 fd00::7 fd00::3 40000 9001\r\nping\n")), true))
	add(gw("v1_tcp6_split", ok, []admChunk{chunk([]byte("PROXY TCP6 fd"), 0), chunk([]byte("00::7 fd00::3 40000 9001\r\nping\n"), 50)}, true))
	add(gw("v1_unknown", ok, one([]byte("PROXY UNKNOWN\r\nping\n")), true))
	add(gw("v1_bad", ok, one([]byte("PROXY TCP4 x\r\n")), true))
	add(gw("empty_eof", ok, nil, true))
	add(gw("eof_in_signature", ok, one(hdr[:6]), true))
	add(gw("eof_after_signature", ok, one(hdr[:14]), true))
	add(gw("eof_in_addresses", ok, one(hdr[:20]), true))
	add(gw("slow_in_signature", ok, one(hdr[:6]), false))
	add(gw("slow_after_signature", ok, one(hdr[:16]), false))
	add(gw("slow_in_addresses", ok, one(hdr[:27]), false))
	add(gw("signature_then_junk", ok, one([]byte("\r\n\r\n\x00\r\nQUIX\n\x21\x11\x00\x0c")), true))
	add(gw("v2_version_1", ok, one(v2Raw(0x11, 0x11, ipv4Block("100.64.0.7", "172.31.254.3", 40000, 9001), nil)), true))
	add(gw("v2_version_3", ok, one(v2Raw(0x31, 0x11, ipv4Block("100.64.0.7", "172.31.254.3", 40000, 9001), nil)), true))
	add(gw("v2_command_2", ok, one(v2Raw(0x22, 0x11, ipv4Block("100.64.0.7", "172.31.254.3", 40000, 9001), nil)), true))
	add(gw("v2_local", ok, one(v2Raw(0x20, 0x11, ipv4Block("100.64.0.7", "172.31.254.3", 40000, 9001), nil)), true))
	add(gw("v2_local_unspec", ok, one(v2Raw(0x20, 0x00, nil, nil)), true))
	add(gw("v2_local_tcp6", ok, one(v2Raw(0x20, 0x21, ipv6Block("fd00::7", "fd00::3", 40000, 9001), nil)), true))
	add(gw("v2_proxy_unspec", ok, one(v2Raw(0x21, 0x00, nil, nil)), true))
	add(gw("v2_udp4", ok, one(v2Raw(0x21, 0x12, ipv4Block("100.64.0.7", "172.31.254.3", 40000, 9001), nil)), true))
	add(gw("v2_udp6", ok, one(v2Raw(0x21, 0x22, ipv6Block("fd00::7", "fd00::3", 40000, 9001), nil)), true))
	add(gw("v2_unix", ok, one(v2Raw(0x21, 0x31, make([]byte, 216), nil)), true))
	add(gw("v2_family_bad", ok, one(v2Raw(0x21, 0x13, ipv4Block("100.64.0.7", "172.31.254.3", 40000, 9001), nil)), true))
	add(gw("v2_tcp6", ok, one(v2Header("[fd00::7]:40000")), true))
	add(gw("v2_tcp6_mapped", ok, one(v2Raw(0x21, 0x21, ipv6Block("::ffff:100.64.0.7", "::ffff:172.31.254.3", 40000, 9001), nil)), true))
	add(gw("v2_length_short", ok, one(v2Raw(0x21, 0x11, ipv4Block("100.64.0.7", "172.31.254.3", 40000, 9001)[:8], nil)), true))
	add(gw("v2_length_huge", ok, one(append(v2Raw(0x21, 0x11, nil, nil)[:14], 0x10, 0x01)), true))
	add(gw("v2_with_tlvs", ok, one(append(v2Raw(0x21, 0x11, ipv4Block("100.64.0.7", "172.31.254.3", 40000, 9001), []byte{0x04, 0x00, 0x03, 'a', 'b', 'c'}), ping...)), true))
	add(gw("v2_with_bad_tlv", ok, one(append(v2Raw(0x21, 0x11, ipv4Block("100.64.0.7", "172.31.254.3", 40000, 9001), []byte{0x04, 0x00, 0x09, 'a'}), ping...)), true))
	add(gw("v2_source_port_0", ok, one(append(v2Raw(0x21, 0x11, ipv4Block("100.64.0.7", "172.31.254.3", 0, 9001), nil), ping...)), true))
	add(gw("v2_dest_ignored", ok, one(append(v2Raw(0x21, 0x11, ipv4Block("100.64.0.7", "8.8.8.8", 40000, 1), nil), ping...)), true))
	add(gw("v2_two_headers", ok, one(append(append(append([]byte{}, hdr...), hdr...), ping...)), true))

	// The document checks after the header.
	add(gw("outside_ranges", ok, one(append(v2Header("10.9.9.9:40000"), ping...)), true))
	add(gw("claims_builtin_address", ok, one(append(v2Header("10.213.0.5:40000"), ping...)), true))
	add(gw("not_in_map", ok, one(append(v2Header("100.64.0.8:40000"), ping...)), true))
	add(gw("stale", []string{"stale"}, one(withPing), true))
	add(gw("expired", []string{"expired"}, one(withPing), true))
	add(gw("device_expired", []string{"devexp"}, one(withPing), true))
	add(gw("static_map", []string{"static"}, one(withPing), true))
	c = gw("stale_by_clock", ok, one(withPing), true)
	c.Now = "2026-11-13T10:03:00Z"
	add(c)
	c = gw("expired_by_clock", ok, one(withPing), true)
	c.Now = "2026-11-13T11:00:00Z"
	add(c)

	// Review Focus 2: the document replaced between the first read and
	// the post-header re-read.
	add(gw("replaced_by_nil", []string{"ok", ""}, one(withPing), true))
	add(gw("replaced_revoked", []string{"ok", "revoked"}, one(withPing), true))
	add(gw("replaced_reassigned", []string{"ok", "mallory"}, one(withPing), true))
	add(gw("replaced_reslotted", []string{"ok", "reslot"}, one(withPing), true))
	add(gw("replaced_gateway_moved", []string{"ok", "gw9"}, one(withPing), true))
	add(gw("replaced_stale", []string{"ok", "stale"}, one(withPing), true))
	add(gw("replaced_expired", []string{"ok", "expired"}, one(withPing), true))
	add(gw("replaced_provider_gone", []string{"ok", "noprov"}, one(withPing), true))
	add(gw("replaced_then_restored", []string{"reslot", "ok"}, one(withPing), true))
	add(gw("replaced_wrong_gateway_first", []string{"gw9", "ok"}, one(withPing), true))
	add(gw("replaced_slow", []string{"ok", "revoked"}, []admChunk{chunk(hdr[:10], 0), chunk(withPing[10:], 100)}, true))

	// Review Focus 1: the header split at every byte offset, a pause
	// before the second part; and one byte at a time.
	for k := 1; k < len(hdr); k++ {
		add(gw(fmt.Sprintf("split_at_%02d", k), ok, []admChunk{chunk(hdr[:k], 0), chunk(withPing[k:], 30)}, true))
	}
	var bytewise []admChunk
	for i := range withPing {
		bytewise = append(bytewise, chunk(withPing[i:i+1], 5))
	}
	add(gw("one_byte_at_a_time", ok, bytewise, true))

	// The Traefik dial fails: closed, uncounted.
	c = gw("traefik_down", ok, one(withPing), true)
	c.TraefikDown = true
	add(c)

	// The built-in path (Handle).
	bi := func(name, client string, docs []string, chunks []admChunk) *admCase {
		return &admCase{Name: name, Path: "builtin", Provider: vpndoc.BuiltinID, Client: client, ClientPort: 40000,
			Now: now0Text, Docs: docs, HeaderTimeoutMs: 1000, Chunks: chunks, CloseWrite: true, WaitMs: 100}
	}
	hello := one([]byte("hello\n"))
	add(bi("builtin_accepted", "10.213.0.5", ok, hello))
	add(bi("builtin_accepted_nothing_sent", "10.213.0.5", ok, nil))
	add(bi("builtin_not_in_map", "10.213.0.6", ok, hello))
	add(bi("builtin_not_in_map_nothing_sent", "10.213.0.6", ok, nil))
	add(bi("builtin_outside_ranges", "100.64.0.7", ok, hello))
	add(bi("builtin_no_doc", "10.213.0.5", []string{""}, hello))
	add(bi("builtin_no_doc_nothing_sent", "10.213.0.5", []string{""}, nil))
	add(bi("builtin_expired", "10.213.0.5", []string{"expired"}, hello))
	add(bi("builtin_peer_missing", "10.213.0.5", []string{"nopeer"}, hello))
	add(bi("builtin_no_provider", "10.213.0.5", []string{"noprov"}, hello))
	c = bi("builtin_server_address", "10.213.0.1", ok, hello)
	add(c)
	c = bi("builtin_under_hook_id", "10.213.0.5", ok, hello)
	c.Provider = "hs"
	add(c)
	c = bi("builtin_hook_device_via_hook_id", "100.64.0.7", ok, hello)
	c.Provider = "hs"
	add(c)
	c = bi("builtin_unknown_id", "10.213.0.5", ok, hello)
	c.Provider = "zz"
	add(c)
	c = bi("builtin_traefik_down", "10.213.0.5", ok, hello)
	c.TraefikDown = true
	add(c)
	c = bi("builtin_traefik_down_nothing_sent", "10.213.0.5", ok, nil)
	c.TraefikDown = true
	add(c)
	return cs
}

func generateAdmission(t *testing.T, ctx *oracle.Context) {
	now0 := mustTime(t, now0Text)
	texts := admDocs()
	docs := map[string]*vpndoc.Doc{"": nil}
	for name, s := range texts {
		d, err := vpndoc.ParseAt([]byte(s), now0)
		if err != nil {
			t.Fatalf("fixture %s: %v", name, err)
		}
		docs[name] = d
	}
	cases := admCases()
	seen := map[string]bool{}
	for _, c := range cases {
		if seen[c.Name] {
			t.Fatalf("duplicate case %s", c.Name)
		}
		seen[c.Name] = true
		c.Want = runAdmission(t, docs, c)
	}
	// Every reason but busy (caps: tests/edge.rs) is reached.
	reached := map[string]bool{}
	for _, c := range cases {
		reached[c.Want.Reason] = true
	}
	for _, r := range Reasons {
		if r != Busy && !reached[r] {
			t.Fatalf("no case rejects with %s", r)
		}
	}
	ctx.WriteVectors(t, "edge_admission", admFile{
		Comment:       "wg/internal/edge/oracle_test.go: scripted connections through a Go Edge → outcome, reason, close, header, payload, reply, doc reads",
		TraefikPort:   traefikPortPlaceholder,
		Docs:          texts,
		ParseNow:      now0Text,
		Cases:         cases,
		ReasonsInFile: Reasons,
	})
}

func mustTime(t *testing.T, s string) time.Time {
	t.Helper()
	v, err := time.Parse(time.RFC3339, s)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// recTraefik records one connection's bytes (read to EOF), answers
// "pong\n" and closes.
type recTraefik struct {
	ln    net.Listener
	addr  netip.AddrPort
	got   chan []byte
	conns int
	mu    sync.Mutex
}

func newRecTraefik(t *testing.T, down bool) *recTraefik {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := &recTraefik{ln: ln, addr: netip.MustParseAddrPort(ln.Addr().String()), got: make(chan []byte, 4)}
	if down {
		ln.Close() // nothing listens on the port any more
		return r
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			r.mu.Lock()
			r.conns++
			r.mu.Unlock()
			go func() {
				defer c.Close()
				c.SetReadDeadline(time.Now().Add(15 * time.Second))
				b, _ := io.ReadAll(c)
				c.Write([]byte("pong\n"))
				r.got <- b
			}()
		}
	}()
	return r
}

// gwListener reports a fixed local port and keeps *net.TCPConn's methods
// (SetLinger, CloseWrite) as production's listener does.
type gwListener struct {
	net.Listener
	port int
}

type gwConn struct {
	*net.TCPConn
	port int
}

func (l gwListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &gwConn{c.(*net.TCPConn), l.port}, nil
}

func (c *gwConn) LocalAddr() net.Addr {
	a := c.TCPConn.LocalAddr().(*net.TCPAddr)
	return &net.TCPAddr{IP: a.IP, Port: c.port}
}

// tunConn stands in for a gonet.TCPConn: the client address of the
// built-in stack, CloseWrite, and no SetLinger.
type tunConn struct {
	net.Conn
	remote netip.AddrPort
}

func (c tunConn) RemoteAddr() net.Addr { return net.TCPAddrFromAddrPort(c.remote) }
func (c tunConn) CloseWrite() error    { return c.Conn.(*net.TCPConn).CloseWrite() }

func isReset(err error) bool {
	return errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE)
}

// clientRun sends the chunks, half-closes if asked, and reads to the end:
// (reply, "fin" | "rst").
func clientRun(t *testing.T, c *net.TCPConn, chunks []admChunk, closeWrite bool) ([]byte, string) {
	t.Helper()
	reset := false
	for _, ch := range chunks {
		time.Sleep(time.Duration(ch.PauseMs) * time.Millisecond)
		b, _ := hex.DecodeString(ch.Hex)
		if _, err := c.Write(b); err != nil && isReset(err) {
			reset = true
		}
	}
	if closeWrite {
		if err := c.CloseWrite(); err != nil && isReset(err) {
			reset = true
		}
	}
	c.SetReadDeadline(time.Now().Add(15 * time.Second))
	var reply []byte
	buf := make([]byte, 4096)
	for {
		n, err := c.Read(buf)
		reply = append(reply, buf[:n]...)
		if err != nil {
			if isReset(err) {
				reset = true
			} else if !errors.Is(err, io.EOF) {
				t.Fatalf("client read: %v", err)
			}
			break
		}
	}
	if reset {
		return reply, "rst"
	}
	return reply, "fin"
}

func runAdmission(t *testing.T, docs map[string]*vpndoc.Doc, c *admCase) admWant {
	tr := newRecTraefik(t, c.TraefikDown)
	var mu sync.Mutex
	reads := 0
	docFn := func() *vpndoc.Doc {
		mu.Lock()
		defer mu.Unlock()
		i := min(reads, len(c.Docs)-1)
		reads++
		return docs[c.Docs[i]]
	}
	now := mustTime(t, c.Now)
	e := New(tr.addr, netip.MustParseAddr("127.0.0.1"), docFn, func() time.Time { return now })
	e.HeaderTimeout = time.Duration(c.HeaderTimeoutMs) * time.Millisecond
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	switch c.Path {
	case "gateway":
		go func() {
			e.ServeProvider(ctx, gwListener{ln, c.LocalPort}, c.Provider)
		}()
		close(done)
	case "builtin":
		go func() {
			defer close(done)
			s, err := ln.Accept()
			if err != nil {
				return
			}
			time.Sleep(time.Duration(c.WaitMs) * time.Millisecond)
			e.Handle(tunConn{s, netip.AddrPortFrom(netip.MustParseAddr(c.Client), uint16(c.ClientPort))}, c.Provider, netip.MustParseAddr(c.Client))
		}()
	default:
		t.Fatalf("%s: path %q", c.Name, c.Path)
	}
	// A reset can come before connect returns (a reject at accept with
	// SO_LINGER 0): the client saw a reset.
	var reply []byte
	closeKind := "rst"
	cl, err := net.Dial("tcp4", ln.Addr().String())
	switch {
	case err == nil:
		defer cl.Close()
		reply, closeKind = clientRun(t, cl.(*net.TCPConn), c.Chunks, c.CloseWrite)
	case !isReset(err):
		t.Fatalf("%s: %v", c.Name, err)
	}
	// The edge's goroutine has finished once its provider count is back
	// to zero (dropProvider is deferred past the splice).
	deadline := time.Now().Add(10 * time.Second)
	for {
		e.capMu.Lock()
		n := len(e.perProv) + len(e.perClient) + len(e.perUser)
		e.capMu.Unlock()
		if n == 0 && e.Sessions() == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: the edge kept the connection", c.Name)
		}
		time.Sleep(5 * time.Millisecond)
	}
	<-done
	w := admWant{Close: closeKind, Reply: hex.EncodeToString(reply)}
	var rejected []string
	for _, r := range Reasons {
		switch v := testutil.ToFloat64(e.rejected.WithLabelValues(c.Provider, r)); v {
		case 0:
		case 1:
			rejected = append(rejected, r)
		default:
			t.Fatalf("%s: rejected{%s} = %v", c.Name, r, v)
		}
	}
	accepted := testutil.ToFloat64(e.accepted.WithLabelValues(c.Provider))
	switch {
	case len(rejected) == 1 && accepted == 0:
		w.Outcome, w.Reason = "reject", rejected[0]
	case len(rejected) == 0 && accepted == 1:
		w.Outcome = "admit"
	case len(rejected) == 0 && accepted == 0:
		w.Outcome = "closed"
	default:
		t.Fatalf("%s: rejected %v, accepted %v", c.Name, rejected, accepted)
	}
	if w.Outcome == "admit" {
		var b []byte
		select {
		case b = <-tr.got:
		case <-time.After(10 * time.Second):
			t.Fatalf("%s: admitted but Traefik got nothing", c.Name)
		}
		h, err := proxyproto.Read(bufio.NewReader(strings.NewReader(string(b))))
		if err != nil || h.Version != 2 || h.TransportProtocol != proxyproto.TCPv4 || len(b) < 28 {
			t.Fatalf("%s: Traefik got %x (%v)", c.Name, b, err)
		}
		if got := binary.BigEndian.Uint16(b[26:28]); got != tr.addr.Port() {
			t.Fatalf("%s: header destination port %d, Traefik is %s", c.Name, got, tr.addr)
		}
		hdr := append([]byte{}, b[:28]...)
		binary.BigEndian.PutUint16(hdr[26:28], traefikPortPlaceholder)
		w.Header, w.Payload = hex.EncodeToString(hdr), hex.EncodeToString(b[28:])
	}
	tr.mu.Lock()
	conns := tr.conns
	tr.mu.Unlock()
	if w.Outcome != "admit" && conns != 0 {
		t.Fatalf("%s: %s but Traefik was reached", c.Name, w.Outcome)
	}
	mu.Lock()
	w.DocReads = reads
	mu.Unlock()
	return w
}
