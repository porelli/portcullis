// oracle_test.go generates the test vectors that pin Go's behaviour for
// the Rust port of enroll (enroll's own, and the shared gocompat crate's).
//
// Usage (from enroll/):
//
//	ENROLL_ORACLE_OUT=$PWD go test -run TestOracle ./...   (regenerate, seed 1)
//	ENROLL_ORACLE_CHECK=1 go test -run TestOracle ./...    (CI: regenerate into a temp dir, compare byte for byte)
//	ENROLL_DIFF_SEED=7 ENROLL_ORACLE_OUT=/tmp/x go test -run TestOracle ./...   (an experiment)
//
// ENROLL_ORACLE_REQUIRE=1 (CI) turns a generator's host-precondition skip
// into a failure, so a CHECK can't pass with a generator left out.
//
// The committed vectors are seed 1: CHECK always uses seed 1, OUT honours
// ENROLL_DIFF_SEED (default 1) and refuses any other seed into the
// committed directories. "gocompat/<x>" vectors go to the shared crate's
// committed directory only when OUT is enroll/ itself (seed 1); any other
// OUT gets them under <OUT>/gocompat/tests/vectors. Each generator draws
// from its own PCG stream (oracleRand), so adding a generator never
// shifts another's corpus.
//
// CHECK also fails on a file under enroll/tests/vectors that this run
// didn't write (stale), except oracleNonVectors, and when nothing was
// written. The shared gocompat directory is not globbed here: the
// forwarder's oracle writes there too (Task 3 adds an ownership guard).
//
// The test is skipped when neither ENROLL_ORACLE_OUT nor ENROLL_ORACLE_CHECK
// is set.
package main

import (
	"bytes"
	"encoding/json"
	"hash/fnv"
	"math/rand/v2"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

// oracle is the run's state: where writeVectors writes and whether it
// compares what it wrote with the committed file.
var oracle struct {
	check bool
	root  string // enroll's vectors go to <root>/tests/vectors
	// gocompat is where "gocompat/<x>" names go: the committed shared
	// directory (OUT = enroll/, seed 1), else <root>/gocompat/tests/vectors
	// (CHECK: root is a temp dir).
	gocompat string
	seed     uint64
	// written: every name writeVectors wrote this run.
	written map[string]bool
}

// oracleNonVectors: files under enroll/tests/vectors that are not oracle
// output, so CHECK's stale-file rule leaves them alone. A name ending in
// "/" is a whole directory.
var oracleNonVectors = []string{
	"accepted/",       // deny-side cases pinned by hand / the harness (Task 19)
	"diff_fixed.json", // the harness's last green run (Task 22)
}

// committedGocompat is the shared crate's vector directory, from enroll/
// (go test's working directory).
var committedGocompat = filepath.Join("..", "rust-shared", "gocompat", "tests", "vectors")

func TestOracle(t *testing.T) {
	outDir := os.Getenv("ENROLL_ORACLE_OUT")
	check := os.Getenv("ENROLL_ORACLE_CHECK") != ""
	if outDir == "" && !check {
		t.Skip("oracle: set ENROLL_ORACLE_OUT or ENROLL_ORACLE_CHECK")
	}
	if outDir != "" && check {
		t.Fatal("oracle: set ENROLL_ORACLE_OUT or ENROLL_ORACLE_CHECK, not both")
	}

	oracle.check = check
	oracle.seed = 1
	oracle.written = map[string]bool{}
	if check {
		oracle.root = t.TempDir()
		oracle.gocompat = filepath.Join(oracle.root, "gocompat", "tests", "vectors")
	} else {
		oracle.seed = seedFromEnv(t)
		oracle.root = outDir
		wd, err := os.Getwd()
		if err != nil {
			t.Fatal(err)
		}
		committed := sameDir(t, outDir, wd)
		if committed && oracle.seed != 1 {
			// The committed vectors are seed 1.
			t.Fatalf("oracle: ENROLL_DIFF_SEED=%d with ENROLL_ORACLE_OUT = the committed directory %s is refused; use another directory", oracle.seed, wd)
		}
		if committed {
			oracle.gocompat = committedGocompat
		} else {
			oracle.gocompat = filepath.Join(outDir, "gocompat", "tests", "vectors")
			if sameDir(t, oracle.gocompat, committedGocompat) {
				t.Fatalf("oracle: ENROLL_ORACLE_OUT=%s would put gocompat vectors into the committed %s; use ENROLL_ORACLE_OUT=$PWD from enroll/ or another directory", outDir, committedGocompat)
			}
		}
		t.Logf("oracle: ENROLL_DIFF_SEED=%d", oracle.seed)
	}

	t.Run("version", generateVersion)

	if len(oracle.written) == 0 {
		t.Fatal("oracle: no generator wrote a vector")
	}
	if check {
		checkNoStaleVectors(t)
	}
}

// checkNoStaleVectors: every file under enroll/tests/vectors was written by
// this run or is in oracleNonVectors.
func checkNoStaleVectors(t *testing.T) {
	t.Helper()
	dir := filepath.Join("tests", "vectors")
	err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		for _, n := range oracleNonVectors {
			if rel == n || (strings.HasSuffix(n, "/") && (rel+"/" == n || strings.HasPrefix(rel, n))) {
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
		}
		if d.IsDir() {
			return nil
		}
		name, ok := strings.CutSuffix(rel, ".json")
		if !ok || !oracle.written[name] {
			t.Errorf("check mode: %s is not written by any generator (stale; delete it or add it to oracleNonVectors)", path)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("check mode: %s: %v", dir, err)
	}
}

// sameDir reports whether a and b name the same directory (symlinks and
// relative forms resolved; a directory that doesn't exist yet compares by
// its absolute path).
func sameDir(t *testing.T, a, b string) bool {
	t.Helper()
	resolve := func(p string) string {
		abs, err := filepath.Abs(p)
		if err != nil {
			t.Fatal(err)
		}
		if r, err := filepath.EvalSymlinks(abs); err == nil {
			return r
		}
		return filepath.Clean(abs)
	}
	return resolve(a) == resolve(b)
}

// vectorPath: "gocompat/<x>" → the gocompat directory's <x>.json, any
// other name → <root>/tests/vectors/<name>.json.
func vectorPath(name string) string {
	if rest, ok := strings.CutPrefix(name, "gocompat/"); ok {
		return filepath.Join(oracle.gocompat, rest+".json")
	}
	return filepath.Join(oracle.root, "tests", "vectors", name+".json")
}

// committedPath is where CHECK compares vectorPath(name) with.
func committedPath(name string) string {
	if rest, ok := strings.CutPrefix(name, "gocompat/"); ok {
		return filepath.Join(committedGocompat, rest+".json")
	}
	return filepath.Join("tests", "vectors", name+".json")
}

// stableJSON: sorted keys at every level (struct fields included),
// 2-space indent, numbers as their literal text, a trailing "\n".
func stableJSON(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var generic any
	if err := dec.Decode(&generic); err != nil {
		return nil, err
	}
	out, err := json.MarshalIndent(generic, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

// writeVectors writes v as stable JSON to vectorPath(name); in CHECK mode
// (a temp dir) it then compares the file byte for byte with the committed
// one. json.Marshal replaces invalid UTF-8 with U+FFFD and escapes <, >
// and &, so byte strings travel as hex or base64, never as JSON strings.
func writeVectors(t *testing.T, name string, v any) {
	t.Helper()
	if name == "" || strings.Contains(name, "..") || strings.HasSuffix(name, ".json") || filepath.IsAbs(name) {
		t.Fatalf("oracle: bad vector name %q", name)
	}
	data, err := stableJSON(v)
	if err != nil {
		t.Fatal(err)
	}
	if oracle.written[name] {
		t.Fatalf("oracle: vector %q written twice", name)
	}
	oracle.written[name] = true
	path := vectorPath(name)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	if !oracle.check {
		t.Logf("wrote %s", path)
		return
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile(committedPath(name))
	if err != nil {
		t.Fatalf("check mode: cannot read %s: %v", committedPath(name), err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("check mode: %s differs from the regenerated %s (regenerate with ENROLL_ORACLE_OUT=$PWD)", committedPath(name), path)
	}
}

// oracleRand is generator's own PCG stream for the run's seed (the stream
// id is FNV-1a of the generator's name).
func oracleRand(generator string) *rand.Rand {
	h := fnv.New64a()
	h.Write([]byte(generator))
	return rand.New(rand.NewPCG(oracle.seed, h.Sum64()))
}

func seedFromEnv(t *testing.T) uint64 {
	t.Helper()
	s := os.Getenv("ENROLL_DIFF_SEED")
	if s == "" {
		return 1
	}
	seed, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		t.Fatalf("ENROLL_DIFF_SEED must be a uint64: %v", err)
	}
	return seed
}

// preconditionSkip skips a generator whose host can't produce its file;
// with ENROLL_ORACLE_REQUIRE=1 (CI) the same condition fails instead.
func preconditionSkip(t *testing.T, format string, args ...any) {
	t.Helper()
	if os.Getenv("ENROLL_ORACLE_REQUIRE") == "1" {
		t.Fatalf("ENROLL_ORACLE_REQUIRE=1: "+format, args...)
	}
	t.Skipf(format, args...)
}

// goMinor is "go1.27" for go1.27.4: the stdlib the vectors pin, without
// the patch (a patch release must not change them).
func goMinor() string {
	v := runtime.Version()
	if i := strings.Index(v, "."); i >= 0 {
		if j := strings.Index(v[i+1:], "."); j >= 0 {
			return v[:i+1+j]
		}
	}
	return v
}

// generateVersion: the frame's own vector, the Go release whose stdlib
// the vectors pin.
func generateVersion(t *testing.T) {
	if !strings.HasPrefix(runtime.Version(), "go1.") {
		preconditionSkip(t, "version: not a release toolchain (%s)", runtime.Version())
	}
	writeVectors(t, "version", map[string]any{"component": "enroll", "go": goMinor()})
}

// TestStableJSON: struct fields come out sorted like map keys, nested
// too, numbers keep their literal text, 2-space indent, one trailing "\n".
func TestStableJSON(t *testing.T) {
	type inner struct {
		Z int    `json:"z"`
		A string `json:"a"`
	}
	got, err := stableJSON(struct {
		Ok  bool        `json:"ok"`
		In  inner       `json:"in"`
		Big json.Number `json:"big"`
	}{true, inner{1, "<x>"}, "12345678901234567890"})
	if err != nil {
		t.Fatal(err)
	}
	want := "{\n  \"big\": 12345678901234567890,\n  \"in\": {\n    \"a\": \"\\u003cx\\u003e\",\n    \"z\": 1\n  },\n  \"ok\": true\n}\n"
	if string(got) != want {
		t.Fatalf("stableJSON = %q, want %q", got, want)
	}
}
