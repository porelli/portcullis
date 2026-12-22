// oracle_test.go generates test vectors for the gocompat crate and forwarder.
// These vectors pin Go stdlib behavior that the Rust port must match exactly.
//
// Usage:
//   FORWARDER_ORACLE_OUT=/path/to/output go test -run TestOracle ./...
//   FORWARDER_ORACLE_CHECK=1 go test -run TestOracle ./...
//
// The test is skipped when neither env var is set.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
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
)

func TestOracle(t *testing.T) {
	outDir := os.Getenv("FORWARDER_ORACLE_OUT")
	checkMode := os.Getenv("FORWARDER_ORACLE_CHECK") != ""

	if outDir == "" && !checkMode {
		t.Skip("oracle: set FORWARDER_ORACLE_OUT or FORWARDER_ORACLE_CHECK")
	}

	if checkMode {
		outDir = t.TempDir()
	}

	t.Run("netip_addrport", func(t *testing.T) {
		generateNetipAddrPort(t, outDir, checkMode)
	})

	t.Run("split_host_port", func(t *testing.T) {
		generateSplitHostPort(t, outDir, checkMode)
	})

	t.Run("parse_ip", func(t *testing.T) {
		generateParseIP(t, outDir, checkMode)
	})

	t.Run("parse_port", func(t *testing.T) {
		generateParsePort(t, outDir, checkMode)
	})

	t.Run("syscall_errno", func(t *testing.T) {
		generateSyscallErrno(t, outDir, checkMode)
	})

	t.Run("log_format", func(t *testing.T) {
		generateLogFormat(t, outDir, checkMode)
	})
}

type Vector struct {
	In  interface{} `json:"in"`
	Ok  bool        `json:"ok"`
	Out string      `json:"out,omitempty"`
	Err string      `json:"err,omitempty"`
}

func writeVectors(t *testing.T, outDir string, relPath string, vectors []Vector, checkMode bool) {
	t.Helper()

	data, err := json.MarshalIndent(vectors, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	data = append(data, '\n')

	if checkMode {
		// In check mode, read from the canonical location relative to the test
		existing, err := os.ReadFile(filepath.Join("..", relPath))
		if err != nil {
			t.Fatalf("check mode: cannot read %s: %v", relPath, err)
		}
		if !bytes.Equal(existing, data) {
			t.Errorf("check mode: %s differs from generated vectors", relPath)
		}
	} else {
		// In out mode, write to outDir + relPath
		fullPath := filepath.Join(outDir, relPath)
		dir := filepath.Dir(fullPath)
		if err := os.MkdirAll(dir, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(fullPath, data, 0644); err != nil {
			t.Fatal(err)
		}
		t.Logf("wrote %s", fullPath)
	}
}

func generateNetipAddrPort(t *testing.T, outDir string, checkMode bool) {
	corpus := []string{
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
	}

	// Add seeded random strings
	seed := seedFromEnv()
	rng := rand.New(rand.NewPCG(seed, seed))
	alphabet := "0123456789af:.[]%+- "
	for i := 0; i < 3000; i++ {
		length := rng.IntN(25)
		var sb bytes.Buffer
		for j := 0; j < length; j++ {
			sb.WriteByte(alphabet[rng.IntN(len(alphabet))])
		}
		corpus = append(corpus, sb.String())
	}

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
			}
			if ap.Addr().Zone() != "" {
				out["zone"] = ap.Addr().Zone()
			}
			outBytes, _ := json.Marshal(out)
			vectors = append(vectors, Vector{In: in, Ok: true, Out: string(outBytes)})
		}
	}

	writeVectors(t, outDir, "rust-shared/gocompat/tests/vectors/netip_addrport.json", vectors, checkMode)
}

func generateSplitHostPort(t *testing.T, outDir string, checkMode bool) {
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

	seed := seedFromEnv()
	rng := rand.New(rand.NewPCG(seed, seed))
	alphabet := "0123456789af:.[]%+- "
	for i := 0; i < 3000; i++ {
		length := rng.IntN(25)
		var sb bytes.Buffer
		for j := 0; j < length; j++ {
			sb.WriteByte(alphabet[rng.IntN(len(alphabet))])
		}
		corpus = append(corpus, sb.String())
	}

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

	writeVectors(t, outDir, "rust-shared/gocompat/tests/vectors/net_splithostport.json", vectors, checkMode)
}

func generateParseIP(t *testing.T, outDir string, checkMode bool) {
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

	seed := seedFromEnv()
	rng := rand.New(rand.NewPCG(seed, seed))
	alphabet := "0123456789af:.[]% "
	for i := 0; i < 3000; i++ {
		length := rng.IntN(25)
		var sb bytes.Buffer
		for j := 0; j < length; j++ {
			sb.WriteByte(alphabet[rng.IntN(len(alphabet))])
		}
		corpus = append(corpus, sb.String())
	}

	var vectors []Vector
	for _, in := range corpus {
		ip := net.ParseIP(in)
		if ip == nil {
			vectors = append(vectors, Vector{In: in, Ok: false})
		} else {
			// Use the string representation Go produces
			vectors = append(vectors, Vector{In: in, Ok: true, Out: ip.String()})
		}
	}

	writeVectors(t, outDir, "rust-shared/gocompat/tests/vectors/net_parseip.json", vectors, checkMode)
}

// parsePort is copied from $(go env GOROOT)/src/net/port.go (Go 1.26.5)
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

func generateParsePort(t *testing.T, outDir string, checkMode bool) {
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
	}

	seed := seedFromEnv()
	rng := rand.New(rand.NewPCG(seed, seed))
	alphabet := "0123456789af+- "
	for i := 0; i < 3000; i++ {
		length := rng.IntN(25)
		var sb bytes.Buffer
		for j := 0; j < length; j++ {
			sb.WriteByte(alphabet[rng.IntN(len(alphabet))])
		}
		corpus = append(corpus, sb.String())
	}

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

		vectors = append(vectors, Vector{In: in, Ok: true, Out: kind})
	}

	writeVectors(t, outDir, "rust-shared/gocompat/tests/vectors/net_parseport.json", vectors, checkMode)
}

func generateSyscallErrno(t *testing.T, outDir string, checkMode bool) {
	// Only generate on Linux - errno strings are platform-specific
	if runtime.GOOS != "linux" {
		t.Logf("syscall_errno: skipped on %s (needs linux)", runtime.GOOS)
		return
	}

	var vectors []Vector
	for errno := 1; errno <= 133; errno++ {
		err := syscall.Errno(errno)
		vectors = append(vectors, Vector{In: errno, Ok: true, Out: err.Error()})
	}

	writeVectors(t, outDir, "rust-shared/gocompat/tests/vectors/syscall_errno.json", vectors, checkMode)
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

	writeVectors(t, outDir, "rust-shared/gocompat/tests/vectors/log_format.json", vectors, checkMode)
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
