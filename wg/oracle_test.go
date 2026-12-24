// oracle_test.go generates the test vectors that pin Go's behaviour for
// the Rust port of wg (wg's own, and the shared gocompat crate's).
//
// Usage (from wg/):
//
//	WG_ORACLE_OUT=$PWD go test -run TestOracle ./...   (regenerate, seed 1)
//	WG_ORACLE_CHECK=1 go test -run TestOracle ./...    (CI: regenerate into a temp dir, compare byte for byte)
//	WG_DIFF_SEED=7 WG_ORACLE_OUT=/tmp/x go test -run TestOracle ./...   (an experiment)
//
// WG_ORACLE_REQUIRE=1 (CI) turns a generator's host-precondition skip
// into a failure, so a CHECK can't pass with a generator left out.
//
// The committed vectors are seed 1: CHECK always uses seed 1, OUT honours
// WG_DIFF_SEED (default 1) and refuses any other seed into the
// committed directories. "gocompat/<x>" vectors go to the shared crate's
// committed directory only when OUT is wg/ itself (seed 1); any other
// OUT gets them under <OUT>/gocompat/tests/vectors. Each generator draws
// from its own PCG stream (oracle.Rand), so adding a generator never
// shifts another's corpus.
//
// CHECK also fails on a file under wg/tests/vectors that this run
// didn't write (stale), except oracleNonVectors, and when nothing was
// written. The shared gocompat directory is written by multiple oracles
// (forwarder's, enroll's and this one): its OWNERS file names each file's
// oracle. Both modes fail on a gocompat file written here that OWNERS
// doesn't give wg; CHECK also fails on a file OWNERS gives wg that no
// generator wrote. .github/ci/gocompat-vector-owners.sh fails on a file
// without an owner.
//
// The test is skipped when neither WG_ORACLE_OUT nor WG_ORACLE_CHECK
// is set.
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/portcullis/wg/internal/oracle"
)

// oracleNonVectors: files under wg/tests/vectors that are not oracle
// output, so CHECK's stale-file rule leaves them alone. A name ending in
// "/" is a whole directory.
var oracleNonVectors = []string{
	"accepted/", // deny-side cases pinned by hand / the harness (Task 20)
}

// oracleInPackage: the vectors an in-package oracle writes (a TestOracle
// in that internal package, oracle.InPackage; `go test -run TestOracle
// ./...` runs it beside this one and its CHECK compares them), so this
// frame's stale-file check leaves them to that run. Name → package.
var oracleInPackage = map[string]string{
	"vpndoc_parse":         "internal/vpndoc",
	"vpndoc_lookup":        "internal/vpndoc",
	"linkdoc_parse":        "internal/linkdoc",
	"linkdoc_patterns":     "internal/linkdoc",
	"reachability_surface": "internal/tunnel",
	"dns_codec":            "internal/resolver",
	"dns_string":           "internal/resolver",
	"resolver_rewrite":     "internal/resolver",
	"resolver_server":      "internal/resolver",
	"expfmt_parse":         "internal/link",
	"agent_tls":            "internal/link",
	"agent_gather":         "internal/link",
	"link_connect":         "internal/link",
	"edge_admission":       "internal/edge",
	"people_redirect":      "internal/people",
	"people_apply":         "internal/people",
	"people_serve":         "internal/people",
}

// committedGocompat is the shared crate's vector directory, from wg/
// (go test's working directory).
var committedGocompat = filepath.Join("..", "rust-shared", "gocompat", "tests", "vectors")

func TestOracle(t *testing.T) {
	outDir := os.Getenv("WG_ORACLE_OUT")
	check := os.Getenv("WG_ORACLE_CHECK") != ""
	if outDir == "" && !check {
		t.Skip("oracle: set WG_ORACLE_OUT or WG_ORACLE_CHECK")
	}
	if outDir != "" && check {
		t.Fatal("oracle: set WG_ORACLE_OUT or WG_ORACLE_CHECK, not both")
	}
	runOracle(t, outDir, check, oracleGenerators)
}

// oracleGen is one generator: TestOracle runs each as a subtest.
type oracleGen struct {
	name string
	fn   func(t *testing.T, ctx *oracle.Context)
}

// oracleGenerators: every generator, in run order (each draws from its own
// PCG stream, so the order never changes a corpus).
var oracleGenerators = []oracleGen{
	{"version", generateVersion},
	{"gocompat_http_server_wg", generateHTTPServerWG},
	{"gocompat_json_token", generateJSONToken},
	{"gocompat_netip_wg", generateNetipWG},
	{"gocompat_duration_string", generateDurationString},
	{"gocompat_proxyproto_read", generateProxyprotoRead},
	{"config", generateConfig},
	{"metrics_addr", generateMetricsAddr},
	{"cli", generateCLI},
	{"status_json", generateStatusJSON},
	{"prom_expose", generatePromExpose},
	{"statusport", generateStatusport},
}

// oracleRoute decides where a run writes: root (wg's own vectors go to
// <root>/tests/vectors) and the directory for "gocompat/<x>" names. CHECK
// writes into tmp; OUT = wg/ itself (wd) with seed 1 writes the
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
			return "", "", fmt.Errorf("oracle: WG_DIFF_SEED=%d with WG_ORACLE_OUT = the committed directory %s is refused; use another directory", seed, wd)
		}
		return outDir, committedGocompat, nil
	}
	gocompat = filepath.Join(outDir, "gocompat", "tests", "vectors")
	shared, err := sameDir(gocompat, committedGocompat)
	if err != nil {
		return "", "", err
	}
	if shared {
		return "", "", fmt.Errorf("oracle: WG_ORACLE_OUT=%s would put gocompat vectors into the committed %s; use WG_ORACLE_OUT=$PWD from wg/ or another directory", outDir, committedGocompat)
	}
	return outDir, gocompat, nil
}

// runOracle runs gens (OUT into outDir, or CHECK) and then the frame's
// checks: something was written, every gocompat name written is wg's
// in OWNERS, and (CHECK) no stale file under tests/vectors and every
// gocompat file OWNERS gives wg was written.
func runOracle(t *testing.T, outDir string, check bool, gens []oracleGen) {
	t.Helper()
	ctx := &oracle.Context{
		Check:   check,
		Seed:    1,
		Written: map[string]bool{},
	}
	if !check {
		ctx.Seed = seedFromEnv(t)
	}
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	tmp := ""
	if check {
		tmp = t.TempDir()
	}
	ctx.Root, ctx.Gocompat, err = oracleRoute(outDir, wd, tmp, check, ctx.Seed)
	if err != nil {
		t.Fatal(err)
	}
	if !check {
		t.Logf("oracle: WG_DIFF_SEED=%d", ctx.Seed)
	}

	for _, g := range gens {
		t.Run(g.name, func(t *testing.T) {
			g.fn(t, ctx)
		})
	}

	if len(ctx.Written) == 0 {
		t.Fatal("oracle: no generator wrote a vector")
	}
	checkGocompatOwnership(t, ctx, check)
	if check {
		checkNoStaleVectors(t, ctx)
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
// wg's; in CHECK every file listed as wg's (for this host) was written.
func checkGocompatOwnership(t *testing.T, ctx *oracle.Context, check bool) {
	t.Helper()
	owners := readVectorOwners(t)
	for name := range ctx.Written {
		rest, ok := strings.CutPrefix(name, "gocompat/")
		if !ok {
			continue
		}
		file := rest + ".json"
		if o, ok := owners[file]; !ok || o.owner != "wg" {
			t.Errorf("oracle: wrote gocompat/%s, which OWNERS does not list as wg's (owner %q)", file, o.owner)
		}
	}
	if !check {
		return
	}
	host := runtime.GOOS + "/" + runtime.GOARCH
	for file, o := range owners {
		if o.owner != "wg" || (o.host != "" && o.host != host) {
			continue
		}
		if !ctx.Written["gocompat/"+strings.TrimSuffix(file, ".json")] {
			t.Errorf("check mode: %s/%s is wg's in OWNERS but no generator wrote it (stale; delete it or its OWNERS line)", committedGocompat, file)
		}
	}
}

// checkNoStaleVectors: every file under wg/tests/vectors was written by
// this run or is in oracleNonVectors.
func checkNoStaleVectors(t *testing.T, ctx *oracle.Context) {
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
		name := strings.TrimSuffix(rel, ".json")
		if _, ok := oracleInPackage[name]; ok {
			return nil // its package's TestOracle checks it
		}
		if !ctx.Written[name] {
			t.Errorf("check mode: tests/vectors/%s exists but no generator wrote %s (stale)", rel, name)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func seedFromEnv(t *testing.T) uint64 {
	t.Helper()
	s := os.Getenv("WG_DIFF_SEED")
	if s == "" {
		return 1
	}
	seed, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		t.Fatalf("WG_DIFF_SEED must be a uint64: %v", err)
	}
	return seed
}

// preconditionSkip skips a generator whose host can't produce its file;
// with WG_ORACLE_REQUIRE=1 (CI) the same condition fails instead.
func preconditionSkip(t *testing.T, format string, args ...any) {
	t.Helper()
	if os.Getenv("WG_ORACLE_REQUIRE") == "1" {
		t.Fatalf("WG_ORACLE_REQUIRE=1: "+format, args...)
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
// the vectors pin, and the seed (proving the write/check path).
func generateVersion(t *testing.T, ctx *oracle.Context) {
	if !strings.HasPrefix(runtime.Version(), "go1.") {
		preconditionSkip(t, "version: not a release toolchain (%s)", runtime.Version())
	}
	ctx.WriteVectors(t, "version", map[string]any{
		"component": "wg",
		"go":        goMinor(),
		"seed":      ctx.Seed,
	})
}

// sameDir reports whether a and b name the same directory (by their
// EvalSymlinks + Clean).
func sameDir(a, b string) (bool, error) {
	aAbs, err := filepath.EvalSymlinks(a)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	bAbs, err := filepath.EvalSymlinks(b)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	return filepath.Clean(aAbs) == filepath.Clean(bAbs), nil
}

// TestOracleInPackage: the internal/oracle package is not a dependency of
// the wg binary (it is imported only by *oracle_test.go files).
func TestOracleInPackage(t *testing.T) {
	deps := goDeps(t, ".")
	for _, d := range deps {
		if strings.HasSuffix(d, "/internal/oracle") {
			t.Fatalf("wg binary depends on internal/oracle (oracle helpers must only be imported by *oracle_test.go files): %s", d)
		}
	}
	t.Logf("wg binary has %d dependencies (internal/oracle not among them)", len(deps))
}

// goDeps returns the dependencies of pkg (from `go list -deps`), one per line.
func goDeps(t *testing.T, pkg string) []string {
	t.Helper()
	cmd := testCommand(t, "go", "list", "-deps", pkg)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go list -deps %s: %v\n%s", pkg, err, out)
	}
	var deps []string
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if line != "" {
			deps = append(deps, line)
		}
	}
	sort.Strings(deps)
	return deps
}
