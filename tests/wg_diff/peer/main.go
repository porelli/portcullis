// Command wg-diff-peer is the wg differential harness's WireGuard peer
// (tests/wg_diff/, CI job wg-diff; test-only, never shipped): a userspace
// WireGuard device (wireguard-go + gVisor netstack, the same pins as
// tests/e2e/vpn-client, no TUN, no capability) that run.py drives with one
// JSON object per line on stdin, one answer per line on stdout.
//
//	wg-diff-peer certs <dir> <worker id>...   the agent CA, one server
//	    certificate per worker (<id>.node.portcullis.internal) and the link
//	    client certificate (P-256, PKCS#8), written into dir
//	wg-diff-peer run < commands               the device
//
// The first line of `run` is the device: {"private_key", "address",
// "peer_public_key", "endpoint", "allowed_ips", "keepalive", "serve": [{"port",
// "tls": {"cert", "key"}}]}. Then commands: {"op": "handshake", "wait_ms"},
// {"op": "udp", "dst", "hex", "wait_ms"}, {"op": "tcp", "dst", "chunks":
// [{"hex", "pause_ms"}], "close_write", "wait_ms"}, {"op": "answer", "port",
// "tls", "hex"} (what a listener answers from now on: raw bytes, a TLS listener's
// after the handshake and the request head), {"op": "records"} (and clear
// them), {"op": "quit"}. Private keys arrive on stdin only and are never
// printed.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

type serveSpec struct {
	Port int `json:"port"`
	TLS  *struct {
		Cert string `json:"cert"`
		Key  string `json:"key"`
	} `json:"tls"`
}

type devSpec struct {
	PrivateKey    string      `json:"private_key"`
	Address       string      `json:"address"`
	PeerPublicKey string      `json:"peer_public_key"`
	Endpoint      string      `json:"endpoint"`
	AllowedIPs    []string    `json:"allowed_ips"`
	Keepalive     int         `json:"keepalive"`
	Serve         []serveSpec `json:"serve"`
}

type chunk struct {
	Hex     string `json:"hex"`
	PauseMs int    `json:"pause_ms"`
}

type command struct {
	Op         string  `json:"op"`
	Dst        string  `json:"dst"`
	Hex        string  `json:"hex"`
	Chunks     []chunk `json:"chunks"`
	CloseWrite bool    `json:"close_write"`
	WaitMs     int     `json:"wait_ms"`
	IdleMs     int     `json:"idle_ms"`
	Port       int     `json:"port"`
	TLS        bool    `json:"tls"`
}

// record is one connection a listener accepted.
type record struct {
	Port int    `json:"port"`
	TLS  bool   `json:"tls"`
	Peer string `json:"peer"`
	// ClientCN: the client certificate's common name (TLS), "" = none.
	ClientCN string `json:"client_cn"`
	// SNI: the server name the client asked for (TLS).
	SNI  string `json:"sni"`
	Recv string `json:"recv"`
}

type state struct {
	mu      sync.Mutex
	records []record
	answers map[string][]byte
}

func (s *state) add(r record) {
	s.mu.Lock()
	s.records = append(s.records, r)
	s.mu.Unlock()
}

func (s *state) answer(port int, tls bool) []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.answers[fmt.Sprintf("%d/%v", port, tls)]
}

func main() {
	if len(os.Args) >= 3 && os.Args[1] == "certs" {
		if err := certs(os.Args[2], os.Args[3:]); err != nil {
			fmt.Fprintln(os.Stderr, "wg-diff-peer:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) != 2 || os.Args[1] != "run" {
		fmt.Fprintln(os.Stderr, "usage: wg-diff-peer certs <dir> <id>... | run")
		os.Exit(2)
	}
	if err := run(os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "wg-diff-peer:", err)
		os.Exit(1)
	}
}

func key(s string) ([]byte, error) {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil || len(b) != 32 {
		return nil, errors.New("not a WireGuard key")
	}
	return b, nil
}

func run(in io.Reader, out io.Writer) error {
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 1<<20), 64<<20)
	if !sc.Scan() {
		return errors.New("no device line")
	}
	var spec devSpec
	if err := json.Unmarshal(sc.Bytes(), &spec); err != nil {
		return errors.New("device line: not JSON")
	}
	priv, err := key(spec.PrivateKey)
	if err != nil {
		return errors.New("private_key: not a WireGuard key")
	}
	pub, err := key(spec.PeerPublicKey)
	if err != nil {
		return errors.New("peer_public_key: not a WireGuard key")
	}
	addr, err := netip.ParseAddr(spec.Address)
	if err != nil {
		return errors.New("address: not an IP address")
	}
	tun, tnet, err := netstack.CreateNetTUN([]netip.Addr{addr}, nil, 1280)
	if err != nil {
		return fmt.Errorf("netstack: %v", err)
	}
	dev := device.NewDevice(tun, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	defer dev.Close()
	var b strings.Builder
	fmt.Fprintf(&b, "private_key=%s\npublic_key=%s\nendpoint=%s\n", hex.EncodeToString(priv), hex.EncodeToString(pub), spec.Endpoint)
	if spec.Keepalive > 0 {
		fmt.Fprintf(&b, "persistent_keepalive_interval=%d\n", spec.Keepalive)
	}
	for _, p := range spec.AllowedIPs {
		fmt.Fprintf(&b, "allowed_ip=%s\n", p)
	}
	if err := dev.IpcSet(b.String()); err != nil {
		return errors.New("device configuration refused")
	}
	if err := dev.Up(); err != nil {
		return err
	}
	st := &state{answers: map[string][]byte{}}
	for _, sv := range spec.Serve {
		if err := listen(tnet, addr, sv, st); err != nil {
			return err
		}
	}
	enc := json.NewEncoder(out)
	for sc.Scan() {
		var c command
		if err := json.Unmarshal(sc.Bytes(), &c); err != nil {
			enc.Encode(map[string]string{"error": "not JSON"})
			continue
		}
		switch c.Op {
		case "quit":
			enc.Encode(map[string]bool{"ok": true})
			return nil
		case "handshake":
			enc.Encode(map[string]bool{"handshake": waitHandshake(dev, tnet, spec, time.Duration(c.WaitMs)*time.Millisecond)})
		case "udp":
			enc.Encode(doUDP(tnet, c))
		case "tcp":
			enc.Encode(doTCP(tnet, c))
		case "answer":
			bs, err := hex.DecodeString(c.Hex)
			if err != nil {
				enc.Encode(map[string]string{"error": "hex"})
				continue
			}
			st.mu.Lock()
			st.answers[fmt.Sprintf("%d/%v", c.Port, c.TLS)] = bs
			st.mu.Unlock()
			enc.Encode(map[string]bool{"ok": true})
		case "records":
			// Let in-flight connections finish recording.
			time.Sleep(time.Duration(c.WaitMs) * time.Millisecond)
			st.mu.Lock()
			rs := st.records
			st.records = nil
			st.mu.Unlock()
			if rs == nil {
				rs = []record{}
			}
			enc.Encode(map[string]any{"records": rs})
		default:
			enc.Encode(map[string]string{"error": "unknown op"})
		}
	}
	return nil
}

// waitHandshake pokes the tunnel and waits for last_handshake_time_sec.
func waitHandshake(dev *device.Device, tnet *netstack.Net, spec devSpec, wait time.Duration) bool {
	var poke netip.Addr
	if len(spec.AllowedIPs) > 0 {
		if p, err := netip.ParsePrefix(spec.AllowedIPs[0]); err == nil {
			poke = p.Addr().Next()
		}
	}
	deadline := time.Now().Add(wait)
	last := time.Time{}
	for time.Now().Before(deadline) {
		if poke.IsValid() && time.Since(last) > time.Second {
			last = time.Now()
			if u, err := tnet.DialUDPAddrPort(netip.AddrPort{}, netip.AddrPortFrom(poke, 9)); err == nil {
				u.Write([]byte{0})
				u.Close()
			}
		}
		if s, err := dev.IpcGet(); err == nil {
			for _, l := range strings.Split(s, "\n") {
				if v, ok := strings.CutPrefix(l, "last_handshake_time_sec="); ok && v != "0" {
					return true
				}
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	return false
}

func doUDP(tnet *netstack.Net, c command) map[string]any {
	dst, err := netip.ParseAddrPort(c.Dst)
	if err != nil {
		return map[string]any{"error": "dst"}
	}
	payload, err := hex.DecodeString(c.Hex)
	if err != nil {
		return map[string]any{"error": "hex"}
	}
	u, err := tnet.DialUDPAddrPort(netip.AddrPort{}, dst)
	if err != nil {
		return map[string]any{"error": "dial"}
	}
	defer u.Close()
	u.Write(payload)
	replies := []string{}
	deadline := time.Now().Add(time.Duration(c.WaitMs) * time.Millisecond)
	buf := make([]byte, 65536)
	for {
		u.SetReadDeadline(deadline)
		n, err := u.Read(buf)
		if err != nil {
			break
		}
		replies = append(replies, hex.EncodeToString(buf[:n]))
		// One answer per query: any further datagram within 150 ms.
		if d := time.Now().Add(150 * time.Millisecond); d.Before(deadline) {
			deadline = d
		}
	}
	return map[string]any{"replies": replies}
}

// doTCP connects, sends the chunks, half-closes when asked and reads until
// the peer ends or wait_ms passes: recv and how it ended (fin, rst,
// timeout, refused).
func doTCP(tnet *netstack.Net, c command) map[string]any {
	dst, err := netip.ParseAddrPort(c.Dst)
	if err != nil {
		return map[string]any{"error": "dst"}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cn, err := tnet.DialContextTCPAddrPort(ctx, dst)
	if err != nil {
		end := "refused"
		if errors.Is(err, context.DeadlineExceeded) || strings.Contains(err.Error(), "timed out") {
			end = "no_answer"
		}
		return map[string]any{"connected": false, "end": end, "recv": ""}
	}
	defer cn.Close()
	// The whole read ends wait_ms after the last chunk; with idle_ms, also
	// idle_ms after the last byte once something came (an answer that
	// keeps its connection open).
	pause := 0
	for _, ch := range c.Chunks {
		pause += ch.PauseMs
	}
	overall := time.Now().Add(time.Duration(pause+c.WaitMs) * time.Millisecond)
	cn.SetReadDeadline(overall)
	var got bytes.Buffer
	done := make(chan string, 1)
	go func() {
		buf := make([]byte, 65536)
		for {
			n, err := cn.Read(buf)
			got.Write(buf[:n])
			if n > 0 && c.IdleMs > 0 {
				d := time.Now().Add(time.Duration(c.IdleMs) * time.Millisecond)
				if d.After(overall) {
					d = overall
				}
				cn.SetReadDeadline(d)
			}
			if err != nil {
				if errors.Is(err, io.EOF) {
					done <- "fin"
				} else if errors.Is(err, os.ErrDeadlineExceeded) {
					done <- "open"
				} else {
					// ECONNRESET and gVisor's own reset errors.
					done <- "rst"
				}
				return
			}
		}
	}()
	for _, ch := range c.Chunks {
		if ch.PauseMs > 0 {
			time.Sleep(time.Duration(ch.PauseMs) * time.Millisecond)
		}
		bs, _ := hex.DecodeString(ch.Hex)
		cn.Write(bs)
	}
	if c.CloseWrite {
		cn.CloseWrite()
	}
	end := <-done
	return map[string]any{"connected": true, "end": end, "recv": hex.EncodeToString(got.Bytes())}
}

func listen(tnet *netstack.Net, addr netip.Addr, sv serveSpec, st *state) error {
	ln, err := tnet.ListenTCPAddrPort(netip.AddrPortFrom(addr, uint16(sv.Port)))
	if err != nil {
		return fmt.Errorf("listen %d: %v", sv.Port, err)
	}
	var tcfg *tls.Config
	if sv.TLS != nil {
		cert, err := tls.LoadX509KeyPair(sv.TLS.Cert, sv.TLS.Key)
		if err != nil {
			return fmt.Errorf("tls %d: %v", sv.Port, err)
		}
		tcfg = &tls.Config{Certificates: []tls.Certificate{cert}, ClientAuth: tls.RequestClientCert, MinVersion: tls.VersionTLS13}
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serveConn(c, sv.Port, tcfg, st)
		}
	}()
	return nil
}

// serveConn records one connection. The first byte decides: 0x16 (a TLS
// handshake) on a TLS listener is the agent (handshake, the request head,
// the answer set by "answer", close); anything else is recorded raw, the
// answer written once the first bytes came, until the client ends or 2 s
// of silence.
func serveConn(c net.Conn, port int, tcfg *tls.Config, st *state) {
	defer c.Close()
	r := record{Port: port, Peer: c.RemoteAddr().String()}
	br := bufio.NewReader(c)
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	first, err := br.Peek(1)
	if err != nil {
		st.add(r)
		return
	}
	if tcfg != nil && first[0] == 0x16 {
		r.TLS = true
		tc := tls.Server(&peeked{Conn: c, r: br}, tcfg)
		if err := tc.Handshake(); err != nil {
			r.Recv = hex.EncodeToString([]byte("tls: " + err.Error()))
			st.add(r)
			return
		}
		cs := tc.ConnectionState()
		r.SNI = cs.ServerName
		if len(cs.PeerCertificates) > 0 {
			r.ClientCN = cs.PeerCertificates[0].Subject.CommonName
		}
		head := readHead(tc)
		r.Recv = hex.EncodeToString(head)
		tc.Write(st.answer(port, true))
		tc.Close()
		st.add(r)
		return
	}
	var got bytes.Buffer
	buf := make([]byte, 65536)
	answered := false
	for {
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, err := br.Read(buf)
		got.Write(buf[:n])
		if n > 0 && !answered {
			answered = true
			c.Write(st.answer(port, false))
		}
		if err != nil {
			break
		}
	}
	r.Recv = hex.EncodeToString(got.Bytes())
	st.add(r)
}

func readHead(r io.Reader) []byte {
	var got bytes.Buffer
	buf := make([]byte, 4096)
	for got.Len() < 64<<10 {
		n, err := r.Read(buf)
		got.Write(buf[:n])
		if bytes.Contains(got.Bytes(), []byte("\r\n\r\n")) || err != nil {
			break
		}
	}
	return got.Bytes()
}

type peeked struct {
	net.Conn
	r *bufio.Reader
}

func (p *peeked) Read(b []byte) (int, error) { return p.r.Read(b) }

// certs writes the agent CA (ca.crt), <id>.crt / <id>.key for each worker
// (serverAuth, <id>.node.portcullis.internal) and link-tls.crt /
// link-tls.key (clientAuth, CN link.control): P-256, ECDSA-SHA256, keys as
// PKCS#8, valid from 2020 to 2099 (the harness's clock moves).
func certs(dir string, ids []string) error {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	nb := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	na := time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC)
	caT := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "wg-diff node CA"},
		NotBefore: nb, NotAfter: na, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caT, caT, &caKey.PublicKey, caKey)
	if err != nil {
		return err
	}
	ca, _ := x509.ParseCertificate(caDER)
	if err := writePEM(filepath.Join(dir, "ca.crt"), "CERTIFICATE", caDER); err != nil {
		return err
	}
	leaf := func(name string, serial int64, cn string, dns []string, eku x509.ExtKeyUsage) error {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return err
		}
		t := &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: cn}, DNSNames: dns,
			NotBefore: nb, NotAfter: na, KeyUsage: x509.KeyUsageDigitalSignature,
			ExtKeyUsage: []x509.ExtKeyUsage{eku}, BasicConstraintsValid: true,
		}
		der, err := x509.CreateCertificate(rand.Reader, t, ca, &k.PublicKey, caKey)
		if err != nil {
			return err
		}
		kd, err := x509.MarshalPKCS8PrivateKey(k)
		if err != nil {
			return err
		}
		if err := writePEM(filepath.Join(dir, name+".crt"), "CERTIFICATE", der); err != nil {
			return err
		}
		return writePEM(filepath.Join(dir, name+".key"), "PRIVATE KEY", kd)
	}
	for i, id := range ids {
		n := id + ".node.portcullis.internal"
		if err := leaf(id, int64(10+i), n, []string{n}, x509.ExtKeyUsageServerAuth); err != nil {
			return err
		}
	}
	return leaf("link-tls", 2, "link.control", nil, x509.ExtKeyUsageClientAuth)
}

func writePEM(path, typ string, der []byte) error {
	return os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), 0o600)
}
