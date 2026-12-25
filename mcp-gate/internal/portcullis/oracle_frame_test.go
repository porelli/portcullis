package portcullis

// oracle_frame_test.go: the mcp-gate oracle frame (ruling MG2). Go is
// frozen apart from test files, so there is no shared oracle package:
// every package with generators holds a byte copy of this file, apart
// from the package line (.github/ci/mcp-gate-oracle-frame.sh compares
// them). A generator is a func TestOracle<Area>(t *testing.T) in that
// package's oracle_<area>_test.go: seed := oracleSeed(t) first (it skips
// the test unless a gate is set), then writeVectors(t, name, v) per
// vector file. From mcp-gate/:
//
//	MCP_GATE_ORACLE_OUT=$PWD go test -run TestOracle ./...    (regenerate the committed vectors, seed 1)
//	MCP_GATE_ORACLE_CHECK=1 go test -run TestOracle ./...     (CI: regenerate into a temp dir, compare byte for byte)
//	MCP_GATE_DIFF_SEED=7 MCP_GATE_ORACLE_OUT=/tmp/x go test -run TestOracle ./...   (an experiment)
//
// Vector <name> is <out>/tests/vectors/oracle/<name>.json. Vector
// "gocompat/<x>" is rust-shared/gocompat/tests/vectors/<x>.json when <out>
// is mcp-gate/ itself, else <out>/gocompat/<x>.json, and only when that
// directory's OWNERS gives <x>.json to mcp-gate. The committed vectors
// are seed 1: CHECK runs seed 1 only, and OUT = mcp-gate/ refuses any
// other MCP_GATE_DIFF_SEED; OUT must be absolute. A vector is stable JSON:
// sorted keys, 2-space indent, numbers as their literal text, a trailing
// "\n". A name ending in ".json.gz" is that file name instead, written
// with compress/gzip (no name or mtime in the header) and compared
// decompressed by CHECK (ruling D21: every vector over 1 MiB and every
// mcp-gate gocompat vector is .json.gz). CHECK logs "oracle: checked <name>" per vector: CI runs it with
// -v and .github/ci/mcp-gate-oracle-stale.sh fails on a committed vector
// no generator checked, or a generator that skipped.

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
)

type oracleRun struct {
	check bool
	out   string // OUT's absolute directory ("" in CHECK)
	root  string // mcp-gate/, absolute
	seed  uint64
}

var (
	oracleMu      sync.Mutex
	oracleWritten = map[string]bool{} // names written by this test binary
	oracleNameRe  = regexp.MustCompile(`^(gocompat/)?[a-z0-9][a-z0-9_]*(\.json\.gz)?$`)
)

// oracleSetup reads the gates: neither set skips the test, both set fails.
func oracleSetup(t *testing.T) oracleRun {
	t.Helper()
	out := os.Getenv("MCP_GATE_ORACLE_OUT")
	check := os.Getenv("MCP_GATE_ORACLE_CHECK") != ""
	if out == "" && !check {
		t.Skip("oracle: set MCP_GATE_ORACLE_OUT=<dir> or MCP_GATE_ORACLE_CHECK=1")
	}
	if out != "" && check {
		t.Fatal("oracle: set MCP_GATE_ORACLE_OUT or MCP_GATE_ORACLE_CHECK, not both")
	}
	if out != "" && !filepath.IsAbs(out) {
		// go test runs each package in its own directory: a relative
		// OUT would scatter the vectors.
		t.Fatalf("oracle: MCP_GATE_ORACLE_OUT must be an absolute path: %q", out)
	}
	r := oracleRun{check: check, seed: 1}
	if s := os.Getenv("MCP_GATE_DIFF_SEED"); s != "" {
		seed, err := strconv.ParseUint(s, 10, 64)
		if err != nil {
			t.Fatalf("oracle: MCP_GATE_DIFF_SEED must be a uint64: %q", s)
		}
		r.seed = seed
	}
	// go test runs in the package's directory: mcp-gate/ is the nearest
	// directory up with a go.mod.
	dir, err := os.Getwd()
	if err == nil {
		dir, err = filepath.EvalSymlinks(dir)
	}
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			break
		}
		if filepath.Dir(dir) == dir {
			t.Fatal("oracle: no go.mod above the working directory")
		}
		dir = filepath.Dir(dir)
	}
	r.root = dir
	if check {
		if r.seed != 1 {
			t.Fatalf("oracle: CHECK compares with the committed seed-1 vectors; MCP_GATE_DIFF_SEED=%d is refused", r.seed)
		}
		return r
	}
	if err := os.MkdirAll(out, 0o755); err != nil {
		t.Fatal(err)
	}
	if r.out, err = filepath.Abs(out); err == nil {
		r.out, err = filepath.EvalSymlinks(r.out)
	}
	if err != nil {
		t.Fatal(err)
	}
	if r.out == r.root && r.seed != 1 {
		t.Fatalf("oracle: MCP_GATE_DIFF_SEED=%d with MCP_GATE_ORACLE_OUT = the committed directory %s is refused; use another directory", r.seed, out)
	}
	return r
}

// oracleSeed is a generator's first call: the run's seed (printed).
func oracleSeed(t *testing.T) uint64 {
	t.Helper()
	r := oracleSetup(t)
	t.Logf("oracle: MCP_GATE_DIFF_SEED=%d (GITHUB_RUN_ID=%q)", r.seed, os.Getenv("GITHUB_RUN_ID"))
	return r.seed
}

// writeVectors writes v as the vector file of name (OUT), or regenerates
// it into a temp dir and compares it byte for byte with the committed one
// (CHECK).
func writeVectors(t *testing.T, name string, v any) {
	t.Helper()
	r := oracleSetup(t)
	if !oracleNameRe.MatchString(name) {
		t.Fatalf("oracle: bad vector name %q", name)
	}
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var generic any
	if err := dec.Decode(&generic); err != nil {
		t.Fatal(err)
	}
	data, err := json.MarshalIndent(generic, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	data = append(data, '\n')
	oracleMu.Lock()
	twice := oracleWritten[name]
	oracleWritten[name] = true
	oracleMu.Unlock()
	if twice {
		t.Fatalf("oracle: vector %q written twice", name)
	}
	// A name ending in .json.gz is its own file name, written gzipped;
	// any other name is <name>.json.
	gz := strings.HasSuffix(name, ".json.gz")
	file := name + ".json"
	if gz {
		file = name
	}
	shared := filepath.Join(filepath.Dir(r.root), "rust-shared", "gocompat", "tests", "vectors")
	committed := filepath.Join(r.root, "tests", "vectors", "oracle", file)
	path := filepath.Join(r.out, "tests", "vectors", "oracle", file)
	if x, ok := strings.CutPrefix(file, "gocompat/"); ok {
		owners, err := os.ReadFile(filepath.Join(shared, "OWNERS"))
		if err != nil {
			t.Fatal(err)
		}
		owned := false
		for _, line := range strings.Split(string(owners), "\n") {
			f := strings.Fields(strings.SplitN(line, "#", 2)[0])
			owned = owned || (len(f) >= 2 && f[0] == x && f[1] == "mcp-gate")
		}
		if !owned {
			t.Fatalf("oracle: %s/OWNERS doesn't give %s to mcp-gate", shared, x)
		}
		committed = filepath.Join(shared, x)
		path = filepath.Join(r.out, "gocompat", x)
		if r.out == r.root {
			path = committed
		}
	}
	if r.check {
		path = filepath.Join(t.TempDir(), file)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	stored := data
	if gz {
		// No name, no mtime in the header (gzip.Header's zero values).
		var b bytes.Buffer
		zw, err := gzip.NewWriterLevel(&b, gzip.BestCompression)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := zw.Write(data); err != nil {
			t.Fatal(err)
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		stored = b.Bytes()
	}
	if err := os.WriteFile(path, stored, 0o644); err != nil {
		t.Fatal(err)
	}
	if !r.check {
		t.Logf("oracle: wrote %s", path)
		return
	}
	want, err := os.ReadFile(committed)
	if err != nil {
		t.Fatalf("oracle: check mode: %v", err)
	}
	if gz {
		// Compared decompressed: another Go's deflate can't fail CHECK.
		zr, err := gzip.NewReader(bytes.NewReader(want))
		if err != nil {
			t.Fatalf("oracle: check mode: %s: %v", committed, err)
		}
		if want, err = io.ReadAll(zr); err != nil {
			t.Fatalf("oracle: check mode: %s: %v", committed, err)
		}
	}
	if !bytes.Equal(data, want) {
		got, line := strings.Split(string(data), "\n"), 0
		for wl := strings.Split(string(want), "\n"); line < len(got) && line < len(wl) && got[line] == wl[line]; line++ {
		}
		t.Errorf("oracle: check mode: %s differs from the regenerated vector from line %d (regenerate with MCP_GATE_ORACLE_OUT=$PWD from mcp-gate/)", committed, line+1)
		return
	}
	// Read by .github/ci/mcp-gate-oracle-stale.sh from the -v log.
	t.Logf("oracle: checked %s", name)
}
