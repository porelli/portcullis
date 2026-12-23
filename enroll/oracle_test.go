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
// written. The shared gocompat directory is written by two oracles (the
// forwarder's and this one): its OWNERS file names each file's oracle.
// Both modes fail on a gocompat file written here that OWNERS doesn't give
// enroll; CHECK also fails on a file OWNERS gives enroll that no generator
// wrote. .github/ci/gocompat-vector-owners.sh fails on a file without an
// owner.
//
// The test is skipped when neither ENROLL_ORACLE_OUT nor ENROLL_ORACLE_CHECK
// is set.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"math/rand/v2"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"sort"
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
	runOracle(t, outDir, check, oracleGenerators)
}

// oracleGen is one generator: TestOracle runs each as a subtest.
type oracleGen struct {
	name string
	fn   func(t *testing.T)
}

// oracleGenerators: every generator, in run order (each draws from its own
// PCG stream, so the order never changes a corpus).
var oracleGenerators = []oracleGen{
	{"version", generateVersion},
	{"unicode_tables", generateUnicodeTables},
	{"strings", generateStrings},
	{"strconv", generateStrconv},
	{"time", generateTime},
	{"base64", generateBase64},
	{"subtle", generateSubtle},
	{"json", generateJSON},
	{"url", generateURL},
	{"html_escape", generateHTMLEscape},
	{"pem", generatePEM},
	{"regexp", generateRegexp},
	{"http_mux", generateMux},
	{"http_cop", generateCOP},
	{"http_cookie", generateCookie},
	{"http_form", generateForm},
	{"http_answer", generateAnswer},
	{"http_header_limit", generateHeaderLimit},
	{"http_server", generateServer},
	{"startup", generateStartup},
	{"cli_invite", generateCLIInvite},
	{"vault_transcript", generateVaultTranscript},
	{"ldap_transcript", generateLDAPTranscript},
	{"keycloak_transcript", generateKeycloakTranscript},
	{"jose", generateJose},
	{"valid_landing", generateValidLanding},
	{"client_ip", generateClientIP},
	{"rate_limit", generateRateLimit},
	{"invite_flow", generateInviteFlow},
	{"invite_body", generateInviteBody},
	{"pages", generatePages},
	{"x509", generateX509},
	{"action_user", generateActionUser},
	{"clip_text", generateClipText},
	{"cert_api", generateCertAPI},
	{"cert_list", generateCertList},
	{"yubikey", generateYubiKey},
	{"browsercert", generateBrowserCert},
	{"nodes", generateNodes},
	{"ssh_authorized_key", generateSSHAuthorizedKey},
	{"netip_prefix", generateNetipPrefix},
	{"ssh", generateSSH},
}

// oracleRoute decides where a run writes: root (enroll's own vectors go to
// <root>/tests/vectors) and the directory for "gocompat/<x>" names. CHECK
// writes into tmp; OUT = enroll/ itself (wd) with seed 1 writes the
// committed directories; any other OUT gets the gocompat vectors under
// <OUT>/gocompat/tests/vectors and is refused if that is the committed
// shared directory (OUT = ../rust-shared) or if OUT is the committed
// directory with another seed.
func oracleRoute(outDir, wd, tmp string, check bool, seed uint64) (root, gocompat string, err error) {
	if check {
		return tmp, filepath.Join(tmp, "gocompat", "tests", "vectors"), nil
	}
	committed, err := sameDir(outDir, wd)
	if err != nil {
		return "", "", err
	}
	if committed {
		if seed != 1 {
			// The committed vectors are seed 1.
			return "", "", fmt.Errorf("oracle: ENROLL_DIFF_SEED=%d with ENROLL_ORACLE_OUT = the committed directory %s is refused; use another directory", seed, wd)
		}
		return outDir, committedGocompat, nil
	}
	gocompat = filepath.Join(outDir, "gocompat", "tests", "vectors")
	shared, err := sameDir(gocompat, committedGocompat)
	if err != nil {
		return "", "", err
	}
	if shared {
		return "", "", fmt.Errorf("oracle: ENROLL_ORACLE_OUT=%s would put gocompat vectors into the committed %s; use ENROLL_ORACLE_OUT=$PWD from enroll/ or another directory", outDir, committedGocompat)
	}
	return outDir, gocompat, nil
}

// runOracle runs gens (OUT into outDir, or CHECK) and then the frame's
// checks: something was written, every gocompat name written is enroll's
// in OWNERS, and (CHECK) no stale file under tests/vectors and every
// gocompat file OWNERS gives enroll was written.
func runOracle(t *testing.T, outDir string, check bool, gens []oracleGen) {
	t.Helper()
	oracle.check = check
	oracle.seed = 1
	oracle.written = map[string]bool{}
	if !check {
		oracle.seed = seedFromEnv(t)
	}
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	tmp := ""
	if check {
		tmp = t.TempDir()
	}
	oracle.root, oracle.gocompat, err = oracleRoute(outDir, wd, tmp, check, oracle.seed)
	if err != nil {
		t.Fatal(err)
	}
	if !check {
		t.Logf("oracle: ENROLL_DIFF_SEED=%d", oracle.seed)
	}

	for _, g := range gens {
		t.Run(g.name, g.fn)
	}

	if len(oracle.written) == 0 {
		t.Fatal("oracle: no generator wrote a vector")
	}
	checkGocompatOwnership(t, check)
	if check {
		checkNoStaleVectors(t)
	}
}

// vectorOwners reads the shared directory's OWNERS: "<file> <owner>
// [host=<goos>/<goarch>]" per line, # comments. host= marks a file only
// that host writes.
type vectorOwner struct {
	owner, host string
}

func readVectorOwners(t *testing.T) map[string]vectorOwner {
	t.Helper()
	path := filepath.Join(committedGocompat, "OWNERS")
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("oracle: %v", err)
	}
	owners := map[string]vectorOwner{}
	for i, line := range strings.Split(string(b), "\n") {
		if line = strings.TrimSpace(line); line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 2 || len(f) > 3 || (len(f) == 3 && !strings.HasPrefix(f[2], "host=")) {
			t.Fatalf("oracle: %s:%d: want \"<file> <owner> [host=<goos>/<goarch>]\", got %q", path, i+1, line)
		}
		if _, dup := owners[f[0]]; dup {
			t.Fatalf("oracle: %s:%d: %s listed twice", path, i+1, f[0])
		}
		o := vectorOwner{owner: f[1]}
		if len(f) == 3 {
			o.host = strings.TrimPrefix(f[2], "host=")
		}
		owners[f[0]] = o
	}
	return owners
}

// checkGocompatOwnership: every "gocompat/<x>" this run wrote is listed as
// enroll's; in CHECK every file listed as enroll's (for this host) was
// written.
func checkGocompatOwnership(t *testing.T, check bool) {
	t.Helper()
	owners := readVectorOwners(t)
	for name := range oracle.written {
		rest, ok := strings.CutPrefix(name, "gocompat/")
		if !ok {
			continue
		}
		file := rest + ".json"
		if o, ok := owners[file]; !ok || o.owner != "enroll" {
			t.Errorf("oracle: wrote gocompat/%s, which OWNERS does not list as enroll's (owner %q)", file, o.owner)
		}
	}
	if !check {
		return
	}
	host := runtime.GOOS + "/" + runtime.GOARCH
	for file, o := range owners {
		if o.owner != "enroll" || (o.host != "" && o.host != host) {
			continue
		}
		if !oracle.written["gocompat/"+strings.TrimSuffix(file, ".json")] {
			t.Errorf("check mode: %s/%s is enroll's in OWNERS but no generator wrote it (stale; delete it or its OWNERS line)", committedGocompat, file)
		}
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
func sameDir(a, b string) (bool, error) {
	resolve := func(p string) (string, error) {
		abs, err := filepath.Abs(p)
		if err != nil {
			return "", err
		}
		if r, err := filepath.EvalSymlinks(abs); err == nil {
			return r, nil
		}
		return filepath.Clean(abs), nil
	}
	ra, err := resolve(a)
	if err != nil {
		return false, err
	}
	rb, err := resolve(b)
	if err != nil {
		return false, err
	}
	return ra == rb, nil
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
	if rest, ok := strings.CutPrefix(name, "gocompat/"); ok {
		// Checked before writing: an OUT run never overwrites another
		// oracle's file.
		if o := readVectorOwners(t)[rest+".json"]; o.owner != "enroll" {
			t.Fatalf("oracle: gocompat/%s.json is not enroll's in OWNERS (owner %q): not written", rest, o.owner)
		}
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
		t.Errorf("check mode: %s differs from the regenerated %s (first differences: %s; regenerate with ENROLL_ORACLE_OUT=$PWD)",
			committedPath(name), path, vectorDiffNames(got, want))
	}
}

// vectorDiffNames names where two vector files differ, for CHECK's failure
// line: at most vectorDiffMax entries, each a key path (or the top-level
// array) and, inside an array, the record's "name" when it is an
// identifier, else its index — e.g. cases[dir_empty_password],
// serialRe.records#17 (objects are followed vectorDiffDepth levels deep).
// Never a value: names and indices only.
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

// vectorDiffDepth: object levels named before a path stops (the files'
// shapes are at most two objects deep before their record arrays).
const vectorDiffDepth = 2

var vectorIdentRe = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,80}$`)

func decodeVector(b []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var v any
	err := dec.Decode(&v)
	return v, err
}

// TestVectorDiffNames: CHECK's failure line names the differing records
// (by name, else by index) and keys, at most vectorDiffMax, never a value.
func TestVectorDiffNames(t *testing.T) {
	for _, c := range []struct{ got, want, out string }{
		{`{"cases":[{"name":"a","v":1},{"name":"b","v":"SECRET"}],"n":1}`, `{"cases":[{"name":"a","v":1},{"name":"b","v":2}],"n":1}`, "cases[b]"},
		{`{"k":[1,2,3],"x":"SECRET"}`, `{"k":[1,9,3],"x":"y"}`, "k#1, x"},
		{`[{"name":"has space","v":"SECRET"}]`, `[{"name":"has space","v":1}]`, "#0"},
		{`{"cases":[{"name":"a"},{"name":"b"}]}`, `{"cases":[{"name":"a"}]}`, "cases: 2 records, committed 1, cases[b]"},
		{`{"k":[1,2,3,4,5,6,7]}`, `{"k":[0,0,0,0,0,0,0]}`, "k#0, k#1, k#2, k#3, k#4 and 2 more"},
		{`{"r":{"go":1,"records":[{"x":"SECRET"}]}}`, `{"r":{"go":1,"records":[{"x":2}]}}`, "r.records#0"},
		{`{"a": 1}`, `{"a":1}`, "same JSON, different bytes"},
		{`{"a": SECRET`, `{"a":1}`, "not comparable as JSON"},
	} {
		got := vectorDiffNames([]byte(c.got), []byte(c.want))
		if got != c.out || strings.Contains(got, "SECRET") {
			t.Errorf("vectorDiffNames(%s, %s) = %q, want %q", c.got, c.want, got, c.out)
		}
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

// TestOracleOutTempDirLeavesSharedAlone: an OUT run into a temp dir puts
// the gocompat vectors under <OUT>/gocompat/tests/vectors and writes
// nothing under ../rust-shared (two cheap generators, one of each kind).
func TestOracleOutTempDirLeavesSharedAlone(t *testing.T) {
	saved := oracle
	defer func() { oracle = saved }()
	t.Setenv("ENROLL_DIFF_SEED", "")
	before := treeSnapshot(t, filepath.Join("..", "rust-shared"))
	out := t.TempDir()
	runOracle(t, out, false, []oracleGen{{"version", generateVersion}, {"subtle", generateSubtle}})
	for _, f := range []string{filepath.Join(out, "tests", "vectors", "version.json"), filepath.Join(out, "gocompat", "tests", "vectors", "subtle.json")} {
		if _, err := os.Stat(f); err != nil {
			t.Errorf("OUT run into a temp dir: %v", err)
		}
	}
	if after := treeSnapshot(t, filepath.Join("..", "rust-shared")); after != before {
		t.Fatal("OUT run into a temp dir changed ../rust-shared")
	}
}

// treeSnapshot: every path under dir with its size and modification time.
func treeSnapshot(t *testing.T, dir string) string {
	t.Helper()
	var b strings.Builder
	err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && d.Name() == "target" {
			return filepath.SkipDir
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		fmt.Fprintf(&b, "%s %d %d\n", path, info.Size(), info.ModTime().UnixNano())
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// TestOracleOutRefusesSharedDir: OUT = ../rust-shared (whose gocompat
// subdirectory is the committed one), in any spelling, is refused, and so
// is OUT = enroll/ with a seed other than 1.
func TestOracleOutRefusesSharedDir(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for _, out := range []string{"../rust-shared", "../rust-shared/", filepath.Join(wd, "..", "rust-shared"), "./../rust-shared/."} {
		if _, _, err := oracleRoute(out, wd, "", false, 1); err == nil || !strings.Contains(err.Error(), "committed") {
			t.Errorf("ENROLL_ORACLE_OUT=%s: err = %v, want a refusal", out, err)
		}
	}
	if _, _, err := oracleRoute(wd, wd, "", false, 7); err == nil {
		t.Error("ENROLL_ORACLE_OUT=enroll/ with seed 7 was not refused")
	}
	root, gc, err := oracleRoute(wd, wd, "", false, 1)
	if err != nil || root != wd || gc != committedGocompat {
		t.Errorf("ENROLL_ORACLE_OUT=enroll/: %q %q %v", root, gc, err)
	}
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
