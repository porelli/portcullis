// Package oracle provides helpers for the wg oracle (wg/oracle_test.go).
// It is imported only by *oracle_test.go files, so it never links into the
// wg binary (checked by oracle_test.go).
package oracle

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"io"
	"math/rand/v2"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// Context is the oracle run's state: where writeVectors writes and whether
// it compares what it wrote with the committed file.
type Context struct {
	Check    bool
	Root     string // wg's vectors go to <root>/tests/vectors
	Gocompat string // gocompat/<x> names go here
	Seed     uint64
	Written  map[string]bool // every name writeVectors wrote this run
	// WG is wg/ relative to the working directory ("" = wg/ itself, the
	// frame in package main; "../.." for an in-package oracle under
	// internal/<pkg>, InPackage): the committed tests/vectors live there.
	WG string
}

// InPackage is the Context of an in-package oracle: a TestOracle in one
// of wg's internal packages (go test's working directory is the package's
// own, wg/ is wgDir from it). It follows wg/oracle_test.go's frame:
// neither WG_ORACLE_OUT nor WG_ORACLE_CHECK set skips the test, both set
// fails; CHECK writes into a temp dir with seed 1 and compares with
// <wgDir>/tests/vectors; OUT = wg/ itself writes the committed files
// (seed 1 only), any other OUT gets <OUT>/tests/vectors with WG_DIFF_SEED.
// An in-package oracle writes wg's own vectors only (no "gocompat/<x>").
// Its names are listed in wg/oracle_test.go's oracleInPackage so the
// frame's stale-file check leaves them to this run.
func InPackage(t *testing.T, wgDir string) *Context {
	t.Helper()
	outDir := os.Getenv("WG_ORACLE_OUT")
	check := os.Getenv("WG_ORACLE_CHECK") != ""
	if outDir == "" && !check {
		t.Skip("oracle: set WG_ORACLE_OUT or WG_ORACLE_CHECK")
	}
	if outDir != "" && check {
		t.Fatal("oracle: set WG_ORACLE_OUT or WG_ORACLE_CHECK, not both")
	}
	c := &Context{Check: check, Seed: 1, Written: map[string]bool{}, WG: wgDir}
	if check {
		c.Root = t.TempDir()
		return c
	}
	if s := os.Getenv("WG_DIFF_SEED"); s != "" {
		var seed uint64
		if _, err := fmt.Sscan(s, &seed); err != nil || fmt.Sprint(seed) != s {
			t.Fatalf("WG_DIFF_SEED must be a uint64: %q", s)
		}
		c.Seed = seed
	}
	a, errA := filepath.EvalSymlinks(outDir)
	b, errB := filepath.EvalSymlinks(wgDir)
	if errA == nil && errB == nil && filepath.Clean(a) == filepath.Clean(b) {
		if c.Seed != 1 {
			t.Fatalf("oracle: WG_DIFF_SEED=%d with WG_ORACLE_OUT = the committed directory %s is refused; use another directory", c.Seed, outDir)
		}
		c.Root = wgDir
	} else {
		c.Root = outDir
	}
	t.Logf("oracle: WG_DIFF_SEED=%d", c.Seed)
	return c
}

// WriteVectors writes v as stable JSON to the vector file for name (a wg
// vector over GzipOver bytes as <name>.json.gz, GzipVector's bytes, the
// other form removed); in CHECK mode it compares the JSON byte for byte
// with the committed one's content (decompressed; the compressed bytes are
// never compared), whose form must match the size.
func (c *Context) WriteVectors(t *testing.T, name string, v any) {
	t.Helper()
	if name == "" || strings.Contains(name, "..") || strings.HasSuffix(name, ".json") || filepath.IsAbs(name) {
		t.Fatalf("oracle: bad vector name %q", name)
	}
	data, err := stableJSON(v)
	if err != nil {
		t.Fatal(err)
	}
	if c.Written[name] {
		t.Fatalf("oracle: vector %q written twice", name)
	}
	c.Written[name] = true
	path := c.vectorPath(name)
	// wg's own vectors over GzipOver bytes are stored as <name>.json.gz
	// (spec D21); the gocompat crate's stay plain.
	gz := !strings.HasPrefix(name, "gocompat/") && len(data) > GzipOver
	file, other := path, path+".gz"
	stored := data
	if gz {
		file, other = path+".gz", path
		if stored, err = GzipVector(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, stored, 0o644); err != nil {
		t.Fatal(err)
	}
	// Never a second copy in the other form.
	if err := os.Remove(other); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if !c.Check {
		t.Logf("wrote %s", file)
		return
	}
	got, _, err := ReadVector(strings.TrimSuffix(path, ".json"))
	if err != nil {
		t.Fatal(err)
	}
	committed := c.committedPath(name)
	want, wantGz, err := ReadVector(strings.TrimSuffix(committed, ".json"))
	if err != nil {
		t.Fatalf("check mode: %v", err)
	}
	if wantGz != gz {
		t.Errorf("check mode: %s: stored gzipped=%v, but a %d-byte vector is gzipped=%v (over %d bytes)",
			committed, wantGz, len(data), gz, GzipOver)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("check mode: %s differs from the regenerated %s (first differences: %s; regenerate with WG_ORACLE_OUT=$PWD)",
			committed, file, vectorDiffNames(got, want))
	}
}

// GzipOver: a wg vector longer than this is stored gzipped (1 MiB).
const GzipOver = 1 << 20

// GzipVector is the one gzip of a vector file: one member, level 9
// (BestCompression), header mtime 0, no name / comment / extra, OS 255
// (unknown), so the same bytes on every run.
func GzipVector(raw []byte) ([]byte, error) {
	var buf bytes.Buffer
	w, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(raw); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// ReadVector reads the vector file base+".json", or base+".json.gz"
// decompressed (gz true): one gzip member, nothing after it. Both present
// is an error. Only the content counts, never the compressed bytes: a Go
// toolchain whose compress/flate encodes differently must not fail CHECK
// (MANIFEST.json and the Rust vectors_manifest test prove the content).
func ReadVector(base string) (raw []byte, gz bool, err error) {
	plain, gzPath := base+".json", base+".json.gz"
	_, errP := os.Stat(plain)
	_, errG := os.Stat(gzPath)
	switch {
	case errP == nil && errG == nil:
		return nil, false, fmt.Errorf("both %s and %s exist", plain, gzPath)
	case errG != nil:
		raw, err = os.ReadFile(plain)
		if err != nil {
			return nil, false, fmt.Errorf("cannot read %s: %v", plain, err)
		}
		return raw, false, nil
	}
	stored, err := os.ReadFile(gzPath)
	if err != nil {
		return nil, true, fmt.Errorf("cannot read %s: %v", gzPath, err)
	}
	br := bytes.NewReader(stored)
	r, err := gzip.NewReader(br)
	if err != nil {
		return nil, true, fmt.Errorf("%s: %v", gzPath, err)
	}
	r.Multistream(false)
	raw, err = io.ReadAll(r)
	if err != nil {
		return nil, true, fmt.Errorf("%s: %v", gzPath, err)
	}
	if br.Len() != 0 {
		return nil, true, fmt.Errorf("%s: %d bytes after the gzip member", gzPath, br.Len())
	}
	return raw, true, nil
}

// Rand returns a generator's own PCG stream for the run's seed (the stream
// id is FNV-1a of the generator's name).
func (c *Context) Rand(generator string) *rand.Rand {
	h := fnv.New64a()
	h.Write([]byte(generator))
	return rand.New(rand.NewPCG(c.Seed, h.Sum64()))
}

func (c *Context) vectorPath(name string) string {
	if rest, ok := strings.CutPrefix(name, "gocompat/"); ok {
		return filepath.Join(c.Gocompat, rest+".json")
	}
	return filepath.Join(c.Root, "tests", "vectors", name+".json")
}

func (c *Context) committedPath(name string) string {
	if rest, ok := strings.CutPrefix(name, "gocompat/"); ok {
		committedGocompat := filepath.Join("..", "rust-shared", "gocompat", "tests", "vectors")
		return filepath.Join(committedGocompat, rest+".json")
	}
	return filepath.Join(c.WG, "tests", "vectors", name+".json")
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

// vectorDiffNames names where two vector files differ, for CHECK's failure
// line: at most vectorDiffMax entries, each a key path (or the top-level
// array) and, inside an array, the record's "name" when it is an
// identifier, else its index.
func vectorDiffNames(got, want []byte) string {
	g, errG := decodeVector(got)
	w, errW := decodeVector(want)
	if errG != nil || errW != nil {
		return "not comparable as JSON"
	}
	var out []string
	more := 0
	add := func(s string) {
		if len(out) < vectorDiffMax {
			out = append(out, s)
		} else {
			more++
		}
	}
	var walk func(path string, depth int, a, b any)
	walk = func(path string, depth int, a, b any) {
		if reflect.DeepEqual(a, b) {
			return
		}
		ma, okA := a.(map[string]any)
		mb, okB := b.(map[string]any)
		if okA && okB && depth < vectorDiffDepth {
			keys := make([]string, 0, len(ma)+len(mb))
			for k := range ma {
				keys = append(keys, k)
			}
			for k := range mb {
				if _, ok := ma[k]; !ok {
					keys = append(keys, k)
				}
			}
			sort.Strings(keys)
			for _, k := range keys {
				p := k
				if path != "" {
					p = path + "." + k
				}
				walk(p, depth+1, ma[k], mb[k])
			}
			return
		}
		la, okA := a.([]any)
		lb, okB := b.([]any)
		if !okA || !okB {
			add(path)
			return
		}
		if len(la) != len(lb) {
			add(fmt.Sprintf("%s: %d records, committed %d", path, len(la), len(lb)))
		}
		for i := 0; i < len(la) || i < len(lb); i++ {
			var x, y any
			if i < len(la) {
				x = la[i]
			}
			if i < len(lb) {
				y = lb[i]
			}
			if reflect.DeepEqual(x, y) {
				continue
			}
			id := fmt.Sprintf("#%d", i)
			for _, r := range []any{y, x} {
				if m, ok := r.(map[string]any); ok {
					if n, ok := m["name"].(string); ok && vectorIdentRe.MatchString(n) {
						id = "[" + n + "]"
						break
					}
				}
			}
			add(path + id)
		}
	}
	walk("", 0, g, w)
	if len(out) == 0 {
		return "same JSON, different bytes"
	}
	s := strings.Join(out, ", ")
	if more > 0 {
		s += fmt.Sprintf(" and %d more", more)
	}
	return s
}

const vectorDiffMax = 5
const vectorDiffDepth = 2

var vectorIdentRe = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,80}$`)

func decodeVector(b []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var v any
	err := dec.Decode(&v)
	return v, err
}
