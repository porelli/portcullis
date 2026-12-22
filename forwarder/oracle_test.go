// oracle_test.go generates test vectors for the gocompat crate and forwarder.
// These vectors pin Go stdlib behavior that the Rust port must match exactly.
//
// Usage:
//
//	FORWARDER_ORACLE_OUT=$PWD go test -run TestOracle ./...   (from forwarder/)
//	FORWARDER_ORACLE_CHECK=1 go test -run TestOracle ./...
//
// The test is skipped when neither env var is set.
package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	proxyproto "github.com/pires/go-proxyproto"
)

func TestOracle(t *testing.T) {
	outDir := os.Getenv("FORWARDER_ORACLE_OUT")
	checkMode := os.Getenv("FORWARDER_ORACLE_CHECK") != ""

	if outDir == "" && !checkMode {
		t.Skip("oracle: set FORWARDER_ORACLE_OUT or FORWARDER_ORACLE_CHECK")
	}

	// Committed vectors are seed 1, so CHECK mode always uses 1; OUT mode
	// honours FORWARDER_DIFF_SEED (default 1).
	seed := uint64(1)
	if !checkMode {
		seed = seedFromEnv()
		t.Logf("oracle: FORWARDER_DIFF_SEED=%d", seed)
		fmt.Printf("oracle: FORWARDER_DIFF_SEED=%d\n", seed)
	}

	t.Run("netip_addrport", func(t *testing.T) {
		generateNetipAddrPort(t, outDir, checkMode, seed)
	})

	t.Run("split_host_port", func(t *testing.T) {
		generateSplitHostPort(t, outDir, checkMode, seed)
	})

	t.Run("parse_ip", func(t *testing.T) {
		generateParseIP(t, outDir, checkMode, seed)
	})

	t.Run("parse_port", func(t *testing.T) {
		generateParsePort(t, outDir, checkMode, seed)
	})

	t.Run("syscall_errno", func(t *testing.T) {
		generateSyscallErrno(t, outDir, checkMode)
	})

	t.Run("log_format", func(t *testing.T) {
		generateLogFormat(t, outDir, checkMode)
	})

	t.Run("proxyproto_v2_from_addrs", func(t *testing.T) {
		generateProxyProtoV2FromAddrs(t, outDir, checkMode, seed)
	})
}

type Vector struct {
	In  interface{} `json:"in"`
	Ok  bool        `json:"ok"`
	Out string      `json:"out,omitempty"`
	Err string      `json:"err,omitempty"`
}

// vectorPath resolves a vector name. "gocompat/<file>" names belong to the
// shared crate and always resolve, from this package's directory (go test's
// working directory), to <repo>/rust-shared/gocompat/tests/vectors/<file>,
// in both modes and whatever FORWARDER_ORACLE_OUT says. Other names are the
// forwarder's own and resolve to <root>/tests/vectors/<name>, where root is
// FORWARDER_ORACLE_OUT in OUT mode and "." in CHECK mode.
func vectorPath(root, name string) string {
	if rest, ok := strings.CutPrefix(name, "gocompat/"); ok {
		return filepath.Join("..", "rust-shared", "gocompat", "tests", "vectors", rest)
	}
	return filepath.Join(root, "tests", "vectors", name)
}

func writeVectors(t *testing.T, outDir string, name string, vectors []Vector, checkMode bool) {
	t.Helper()

	data, err := json.MarshalIndent(vectors, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	data = append(data, '\n')

	if checkMode {
		path := vectorPath(".", name)
		existing, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("check mode: cannot read %s: %v", path, err)
		}
		if !bytes.Equal(existing, data) {
			t.Errorf("check mode: %s differs from generated vectors", path)
		}
		return
	}
	fullPath := vectorPath(outDir, name)
	if err := os.MkdirAll(filepath.Dir(fullPath), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fullPath, data, 0644); err != nil {
		t.Fatal(err)
	}
	t.Logf("wrote %s", fullPath)
}

// fixedCorpus is the brief's fixed list, shared by every net / netip
// generator: the forwarder's own cases (TestRefusesWithoutEdge's values),
// the listed edge cases, whitespace variants and 300-byte inputs.
func fixedCorpus() []string {
	return []string{
		// Fixed test cases
		"",
		" ",
		":",
		"::1",
		"[::1]",
		"[::1]:",
		"a:b:c",
		"1.2.3.4:9001",
		"01.2.3.4:9001",
		"1.2.3.4:09001",
		"1.2.3.4:+1",
		"1.2.3.4:65536",
		"[::ffff:1.2.3.4]:9001",
		"1.2.3.4%eth0:9001",
		"[fe80::1%eth0]:1",
		"[::]:0",
		"[1.2.3.4]:80",
		// Whitespace variants
		" :80",
		"1.2.3.4: 80",
		"1.2.3.4:80 ",
		"\t1.2.3.4:80",
		"1.2.3.4:80\n",
		" 1.2.3.4 : 80 ",
		// Every PORTCULLIS_VPN_EDGE value of TestRefusesWithoutEdge
		"edge",
		"edge:9001",
		"172.31.254.3",
		"172.31.254.3:0",
		"[fd00::3]:9001",
		"172.31.254.3:70000",
		// 300-byte inputs
		strings.Repeat("1", 298) + ":1",
		"1.2.3.4:" + strings.Repeat("9", 292),
		"[" + strings.Repeat("a", 295) + "]:1",
		"[fe80::1%" + strings.Repeat("z", 287) + "]:1",
		// strconv.Quote in the error texts: escapes, control and
		// non-printable runes, non-ASCII printable runes
		"\"\\:1",
		"\t\n\r\a\b\f\v:1",
		"1.2.3.4\x00:1",
		"\x7f:1",
		"\u00e9:1",
		"\u00ad:1",
		"\u200b1.2.3.4:1",
		"\u0378:1",
		"\U0001F600:1",
		"\U000E0001:1",
		"\U00020000:1",
		"\U0001000c:1",
		"1.2.3.4:\u00e9",
		"[fe80::1%\u00e9]:1",
		"[fe80::1%\x01]:1",
		// IPv6 printing: zero compression, embedded IPv4, zones
		"[1:0:0:2:0:0:0:3]:1",
		"[1:0:2:0:3:0:4:0]:1",
		"[0:0:1:0:0:1:0:0]:1",
		"[::1.2.3.4]:1",
		"[::ffff:1.2.3.4%eth0]:1",
		"[1:2:3:4:5:6:1.2.3.4]:1",
		"[1:2:3:4:5:6:7::]:1",
		"[ABCD:EF01::]:1",
		"[00001::]:1",
		"[::%]:1",
		"[%eth0]:1",
	}
}

// splitParts returns the host and port parts of s as ParseAddrPort and
// SplitHostPort see them: split at the last ':', one pair of [] removed.
func splitParts(s string) (host, port string, ok bool) {
	i := strings.LastIndexByte(s, ':')
	if i < 0 {
		return "", "", false
	}
	host, port = s[:i], s[i+1:]
	if len(host) >= 2 && host[0] == '[' && host[len(host)-1] == ']' {
		host = host[1 : len(host)-1]
	}
	return host, port, true
}

// uniq keeps the first occurrence of each string, in order.
func uniq(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// Seeded streams: one per generator, so no two get the same strings.
const (
	streamNetip uint64 = iota + 1
	streamSplitHostPort
	streamParseIP
	streamParsePort
	streamProxyProto
)

// seeded returns 3000 strings of length 0-24 over alphabet, from PCG(seed,
// stream).
func seeded(seed, stream uint64, alphabet string) []string {
	rng := rand.New(rand.NewPCG(seed, stream))
	out := make([]string, 0, 3000)
	for i := 0; i < 3000; i++ {
		length := rng.IntN(25)
		var sb bytes.Buffer
		for j := 0; j < length; j++ {
			sb.WriteByte(alphabet[rng.IntN(len(alphabet))])
		}
		out = append(out, sb.String())
	}
	return out
}

func generateNetipAddrPort(t *testing.T, outDir string, checkMode bool, seed uint64) {
	corpus := fixedCorpus()

	corpus = append(corpus, seeded(seed, streamNetip, "0123456789af:.[]%+- ")...)

	var vectors []Vector
	for _, in := range corpus {
		ap, err := netip.ParseAddrPort(in)
		if err != nil {
			vectors = append(vectors, Vector{In: in, Ok: false, Err: err.Error()})
		} else {
			// Encode AddrPort as a struct with addr (IP string), zone, port, is4
			out := map[string]interface{}{
				"addr": ap.Addr().String(),
				"port": ap.Port(),
				"is4":  ap.Addr().Is4(),
				// AddrPort.String(), what the forwarder's start log prints
				"string": ap.String(),
			}
			if ap.Addr().Zone() != "" {
				out["zone"] = ap.Addr().Zone()
			}
			outBytes, _ := json.Marshal(out)
			vectors = append(vectors, Vector{In: in, Ok: true, Out: string(outBytes)})
		}
	}

	writeVectors(t, outDir, "gocompat/netip_addrport.json", vectors, checkMode)
}

func generateSplitHostPort(t *testing.T, outDir string, checkMode bool, seed uint64) {
	corpus := []string{
		"",
		":",
		"::1",
		"[::1]",
		"[::1]:",
		"[::1]:80",
		"1.2.3.4:80",
		"1.2.3.4:",
		":80",
		"[1.2.3.4]:80",
		"a:b:c",
	}
	corpus = uniq(append(corpus, fixedCorpus()...))

	corpus = append(corpus, seeded(seed, streamSplitHostPort, "0123456789af:.[]%+- ")...)

	var vectors []Vector
	for _, in := range corpus {
		host, port, err := net.SplitHostPort(in)
		if err != nil {
			// Extract the error message text
			errMsg := err.Error()
			vectors = append(vectors, Vector{In: in, Ok: false, Err: errMsg})
		} else {
			out := map[string]string{"host": host, "port": port}
			outBytes, _ := json.Marshal(out)
			vectors = append(vectors, Vector{In: in, Ok: true, Out: string(outBytes)})
		}
	}

	writeVectors(t, outDir, "gocompat/net_splithostport.json", vectors, checkMode)
}

func generateParseIP(t *testing.T, outDir string, checkMode bool, seed uint64) {
	corpus := []string{
		"",
		"1.2.3.4",
		"01.2.3.4",
		"::1",
		"::ffff:1.2.3.4",
		"fe80::1",
		"fe80::1%eth0",
		"not an ip",
		"[::1]",
		" 1.2.3.4",
		"1.2.3.4 ",
	}
	// The fixed list raw and its host parts (what F3 hands to ParseIP).
	for _, in := range fixedCorpus() {
		corpus = append(corpus, in)
		if host, _, ok := splitParts(in); ok {
			corpus = append(corpus, host)
		}
	}
	corpus = uniq(corpus)

	corpus = append(corpus, seeded(seed, streamParseIP, "0123456789af:.[]% ")...)

	var vectors []Vector
	for _, in := range corpus {
		ip := net.ParseIP(in)
		if ip == nil {
			vectors = append(vectors, Vector{In: in, Ok: false})
		} else {
			// IP.String() plus the address bytes: Go's 16-byte form and
			// To4() (empty when nil).
			out := map[string]string{
				"ip":  ip.String(),
				"b16": hex.EncodeToString(ip.To16()),
				"v4":  hex.EncodeToString(ip.To4()),
			}
			outBytes, _ := json.Marshal(out)
			vectors = append(vectors, Vector{In: in, Ok: true, Out: string(outBytes)})
		}
	}

	writeVectors(t, outDir, "gocompat/net_parseip.json", vectors, checkMode)
}

// parsePort is copied from $(GOTOOLCHAIN=go1.27.4 go env GOROOT)/src/net/port.go:15
// to generate the oracle vectors. It returns (port, needsLookup).
func parsePort(service string) (port int, needsLookup bool) {
	if service == "" {
		return 0, false
	}
	const (
		max    = uint32(1<<32 - 1)
		cutoff = uint32(1 << 30)
	)
	neg := false
	if service[0] == '+' {
		service = service[1:]
	} else if service[0] == '-' {
		neg = true
		service = service[1:]
	}
	var n uint32
	for _, d := range service {
		if '0' <= d && d <= '9' {
			d -= '0'
		} else {
			return 0, true
		}
		if n >= cutoff {
			n = max
			break
		}
		n *= 10
		nn := n + uint32(d)
		if nn < n || nn > max {
			n = max
			break
		}
		n = nn
	}
	if !neg && n >= cutoff {
		port = int(cutoff - 1)
	} else if neg && n > cutoff {
		port = int(cutoff)
	} else {
		port = int(n)
	}
	if neg {
		port = -port
	}
	return port, false
}

func generateParsePort(t *testing.T, outDir string, checkMode bool, seed uint64) {
	corpus := []string{
		"",
		"0",
		"80",
		"443",
		"65535",
		"65536",
		"99999",
		"+80",
		"-80",
		"08080",
		"https",
		"a",
		" ",
		"80 ",
		" 80",
		"8a",
		// parsePort's uint32 multiply wraps (only the add is checked):
		// these digit strings come out as small ports in Go.
		"4294967296",
		"4294967303",
		"429496730043",
	}
	// The fixed list raw and its port parts (what F2 hands to parsePort).
	for _, in := range fixedCorpus() {
		corpus = append(corpus, in)
		if _, port, ok := splitParts(in); ok {
			corpus = append(corpus, port)
		}
	}
	corpus = uniq(corpus)

	corpus = append(corpus, seeded(seed, streamParsePort, "0123456789af+- ")...)

	var vectors []Vector
	for _, in := range corpus {
		port, needsLookup := parsePort(in)

		var kind string
		if needsLookup {
			kind = "Service"
		} else if port < 0 || port > 65535 {
			kind = "Invalid"
		} else {
			kind = fmt.Sprintf("Number(%d)", port)
		}

		// Cross-check the copy against the real Go: LookupPort calls the
		// unexported parsePort (lookup.go:415) and, without a lookup,
		// answers the number or AddrError "invalid port" (offline).
		if !needsLookup {
			got, err := net.LookupPort("tcp", in)
			var ae *net.AddrError
			switch {
			case err == nil:
				if kind != fmt.Sprintf("Number(%d)", got) {
					t.Errorf("parsePort(%q) = %s, net.LookupPort = %d", in, kind, got)
				}
			case errors.As(err, &ae) && ae.Err == "invalid port":
				if kind != "Invalid" {
					t.Errorf("parsePort(%q) = %s, net.LookupPort: %v", in, kind, err)
				}
			default:
				t.Errorf("parsePort(%q) = %s, net.LookupPort: unexpected %v", in, kind, err)
			}
		}

		vectors = append(vectors, Vector{In: in, Ok: true, Out: kind})
	}

	writeVectors(t, outDir, "gocompat/net_parseport.json", vectors, checkMode)
}

func generateSyscallErrno(t *testing.T, outDir string, checkMode bool) {
	// Only generate on Linux - errno strings are platform-specific
	if runtime.GOOS != "linux" {
		t.Skipf("syscall_errno: skipped on %s (needs linux)", runtime.GOOS)
	}

	var vectors []Vector
	for errno := 1; errno <= 133; errno++ {
		err := syscall.Errno(errno)
		vectors = append(vectors, Vector{In: errno, Ok: true, Out: err.Error()})
	}

	writeVectors(t, outDir, "gocompat/syscall_errno.json", vectors, checkMode)
}

func generateLogFormat(t *testing.T, outDir string, checkMode bool) {
	// Test log formatting with UTC timestamps
	testTimes := []time.Time{
		time.Date(2006, 1, 2, 15, 4, 5, 0, time.UTC),
		time.Date(2024, 12, 25, 10, 30, 45, 0, time.UTC),
		time.Date(2026, 11, 15, 23, 59, 59, 0, time.UTC),
	}

	testMessages := []string{
		"simple message",
		"message with trailing newline\n",
		"",
		"multi\nline\nmessage",
	}

	var vectors []Vector
	for _, tm := range testTimes {
		for _, msg := range testMessages {
			// Format log line manually to match Go's log.LstdFlags format
			// Go's format: "2006/01/02 15:04:05 "
			prefix := tm.UTC().Format("2006/01/02 15:04:05 ")
			result := prefix + msg
			if !strings.HasSuffix(msg, "\n") {
				result += "\n"
			}

			in := map[string]interface{}{
				"time": tm.Format(time.RFC3339),
				"msg":  msg,
			}
			inBytes, _ := json.Marshal(in)
			vectors = append(vectors, Vector{In: json.RawMessage(inBytes), Ok: true, Out: result})
		}
	}

	logCrossCheck(t)

	writeVectors(t, outDir, "gocompat/log_format.json", vectors, checkMode)
}

// logCrossCheck writes one line through the real log.New(…, log.LstdFlags)
// with time.Local = time.UTC (the image has no zoneinfo) and checks it equals
// the hand formula used for the vectors. time.Now() is taken before and
// after; it retries until both fall in the same second.
func logCrossCheck(t *testing.T) {
	t.Helper()
	saved := time.Local
	time.Local = time.UTC
	defer func() { time.Local = saved }()
	for attempt := 0; attempt < 100; attempt++ {
		var buf bytes.Buffer
		logger := log.New(&buf, "", log.LstdFlags)
		before := time.Now()
		logger.Printf("forwarder: cross-check")
		after := time.Now()
		if before.Unix() != after.Unix() {
			continue
		}
		want := before.UTC().Format("2006/01/02 15:04:05 ") + "forwarder: cross-check\n"
		if buf.String() != want {
			t.Fatalf("log.LstdFlags line %q, hand formula %q", buf.String(), want)
		}
		return
	}
	t.Fatal("log cross-check: no attempt stayed within one second")
}

func generateProxyProtoV2FromAddrs(t *testing.T, outDir string, checkMode bool, seed uint64) {
	// Address pairs from the brief's fixed list
	ips := []string{
		"10.213.0.5",
		"127.0.0.1",
		"0.0.0.0",
		"255.255.255.255",
		"::1",
		"::",
		"::ffff:10.213.0.5",
		"::10.213.0.5", // IPv4-compatible, NOT mapped
		"fe80::1",      // Will add %lo zone below
		"2001:db8::1",
	}
	ports := []int{0, 1, 443, 65535}

	var vectors []Vector
	for _, srcIP := range ips {
		for _, dstIP := range ips {
			for _, srcPort := range ports {
				for _, dstPort := range ports {
					// Build TCPAddr for each side
					srcAddr := &net.TCPAddr{
						IP:   net.ParseIP(srcIP),
						Port: srcPort,
					}
					dstAddr := &net.TCPAddr{
						IP:   net.ParseIP(dstIP),
						Port: dstPort,
					}

					// For fe80::1, also test with %lo zone
					if srcIP == "fe80::1" {
						srcAddr.Zone = "lo"
					}
					if dstIP == "fe80::1" {
						dstAddr.Zone = "lo"
					}

					// Call go-proxyproto
					header := proxyproto.HeaderProxyFromAddrs(2, srcAddr, dstAddr)
					formatted, err := header.Format()

					// Record input addresses and output
					in := map[string]interface{}{
						"src_ip":   srcIP,
						"src_port": srcPort,
						"dst_ip":   dstIP,
						"dst_port": dstPort,
					}
					if srcAddr.Zone != "" {
						in["src_zone"] = srcAddr.Zone
					}
					if dstAddr.Zone != "" {
						in["dst_zone"] = dstAddr.Zone
					}

					inBytes, _ := json.Marshal(in)

					if err != nil {
						// Brief says Format() cannot fail for TCP addresses, so this is unexpected
						t.Fatalf("HeaderProxyFromAddrs(2, %v, %v).Format() error: %v", srcAddr, dstAddr, err)
					}

					out := map[string]string{
						"hex": hex.EncodeToString(formatted),
					}
					outBytes, _ := json.Marshal(out)
					vectors = append(vectors, Vector{In: json.RawMessage(inBytes), Ok: true, Out: string(outBytes)})
				}
			}
		}
	}

	writeVectors(t, outDir, "gocompat/proxyproto_v2_from_addrs.json", vectors, checkMode)
}

func seedFromEnv() uint64 {
	seedStr := os.Getenv("FORWARDER_DIFF_SEED")
	if seedStr == "" {
		seedStr = "1"
	}
	seed, err := strconv.ParseUint(seedStr, 10, 64)
	if err != nil {
		panic(fmt.Sprintf("FORWARDER_DIFF_SEED must be a uint64: %v", err))
	}
	return seed
}
