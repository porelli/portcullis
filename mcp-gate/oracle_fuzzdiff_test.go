package main

// oracle_fuzzdiff_test.go: the Go side of the fuzz differential
// (.github/ci/mcp-gate-fuzz-diff.sh, design "Fuzz targets", plan Task 20)
// for package main's ⇄ targets:
//
//   - jsonrpc_decode (call): parseCall on the body after the header lines;
//   - gob_cursor: go-sdk's decodeCursor (go:linkname, gobDecode) on the
//     padded URL base64 of the gob bytes, each input in its own child run
//     of the test binary (TestFuzzDiffGobChild, fdGobChild): one still
//     decoding after fdGobWait is killed and recorded as "spins" (R6's
//     empty map pairs), a Go fatal error (deep nesting's stack overflow)
//     as "fatal";
//   - logport_query: logQuery (lqOutcome), every distinct outcome of
//     fdRuns runs (Go's map order picks the error, D3).
//
// The other ⇄ targets are in their packages' oracle_fuzzdiff_test.go
// (internal/{authz,config,signin,canon,mcpsdk,bridge,hubapi}); the Rust
// side is mcp-gate/tests/fuzz_diff.rs; the script compares both and
// classifies a difference only against the pins under
// tests/vectors/accepted/. Input formats: mcp-gate/fuzz/src/harness.rs.
// Only run by the script (MCP_GATE_FUZZDIFF_IN / _OUT); skipped otherwise.

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	fdRuns    = 256
	fdGobWait = 3 * time.Second
)

type fdInput struct {
	name string
	data []byte
}

type fdLine struct {
	Input    string `json:"input"`
	Outcomes []any  `json:"outcomes"`
}

func fdSkip(t *testing.T) {
	if os.Getenv("MCP_GATE_FUZZDIFF_IN") == "" || os.Getenv("MCP_GATE_FUZZDIFF_OUT") == "" {
		t.Skip("the fuzz differential runs from .github/ci/mcp-gate-fuzz-diff.sh")
	}
}

// fdInputs: every file of <root>/<target>/ over the roots, the first of a
// name kept (libFuzzer and make_seeds.py name a file by its sha1).
func fdInputs(t *testing.T, target string) []fdInput {
	t.Helper()
	seen := map[string]bool{}
	var out []fdInput
	for _, root := range filepath.SplitList(os.Getenv("MCP_GATE_FUZZDIFF_IN")) {
		dir := filepath.Join(root, target)
		ents, err := os.ReadDir(dir)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range ents {
			if !e.Type().IsRegular() || seen[e.Name()] {
				continue
			}
			b, err := os.ReadFile(filepath.Join(dir, e.Name()))
			if err != nil {
				t.Fatal(err)
			}
			seen[e.Name()] = true
			out = append(out, fdInput{e.Name(), b})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].name < out[j].name })
	if len(out) == 0 {
		t.Fatalf("fuzzdiff: no input for %s", target)
	}
	return out
}

func fdWrite(t *testing.T, file string, lines []fdLine) {
	t.Helper()
	var b bytes.Buffer
	for _, l := range lines {
		j, err := json.Marshal(l)
		if err != nil {
			t.Fatal(err)
		}
		b.Write(j)
		b.WriteByte('\n')
	}
	if err := os.WriteFile(filepath.Join(os.Getenv("MCP_GATE_FUZZDIFF_OUT"), file), b.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}

// fdBody: jsonrpc_decode's body, after the header lines and blank line.
func fdBody(b []byte) []byte {
	if i := bytes.Index(b, []byte("\n\n")); i >= 0 {
		return b[i+2:]
	}
	return b
}

// fdGobChildEnv names the one gob_cursor input TestFuzzDiffGobChild
// decodes; fdGobMark starts its outcome line on stdout.
const (
	fdGobChildEnv = "MCP_GATE_FUZZDIFF_GOB_CHILD"
	fdGobMark     = "fuzzdiff-gob-outcome: "
)

// fdGobChild decodes one gob_cursor input (the file p) in a child run of
// this test binary, bounded by fdGobWait: still decoding then is "spins"
// (the child is killed: R6's empty map pairs), a Go fatal error (the
// runtime's stack overflow on deep nesting, which no recover catches) is
// "fatal" with its first line. Anything else the child does — a t.Fatalf,
// another exit — is "child_failed" (the parent fails on it, on its own
// goroutine). So no spinning goroutine outlives its input, and nothing
// but the test goroutine calls t.Fatalf.
func fdGobChild(p string) map[string]any {
	ctx, cancel := context.WithTimeout(context.Background(), fdGobWait)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestFuzzDiffGobChild$", "-test.count=1")
	cmd.Env = append(os.Environ(), fdGobChildEnv+"="+p)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	if ctx.Err() != nil {
		return map[string]any{"spins": true}
	}
	for _, line := range strings.Split(stdout.String(), "\n") {
		if j, ok := strings.CutPrefix(line, fdGobMark); ok && err == nil {
			var o map[string]any
			if uerr := json.Unmarshal([]byte(j), &o); uerr != nil {
				return map[string]any{"child_failed": "outcome line: " + uerr.Error()}
			}
			return o
		}
	}
	for _, line := range strings.Split(stderr.String(), "\n") {
		if f, ok := strings.CutPrefix(line, "fatal error: "); ok {
			return map[string]any{"fatal": f}
		}
	}
	return map[string]any{"child_failed": fmt.Sprintf("%v (stdout %d bytes, stderr %d bytes)", err, stdout.Len(), stderr.Len())}
}

// TestFuzzDiffGobChild is fdGobChild's child: gobDecode on the input
// fdGobChildEnv names, its outcome on one stdout line. Skipped unless the
// parent set the variable.
func TestFuzzDiffGobChild(t *testing.T) {
	p := os.Getenv(fdGobChildEnv)
	if p == "" {
		t.Skip("a child of TestFuzzDiffMain's gob_cursor loop")
	}
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	j, err := json.Marshal(gobDecode(t, b))
	if err != nil {
		t.Fatal(err)
	}
	fmt.Printf("%s%s\n", fdGobMark, j)
}

func TestFuzzDiffMain(t *testing.T) {
	fdSkip(t)
	// decodeCursor's results depend on no gob type being registered yet
	// (TestOracleGobPageToken's check): nothing in this test encodes one.
	for k := int64(64); k < 80; k++ {
		r := gobDecode(t, gbCat(gbDefStruct(64, "T", gbFld{"X", k + 1}), gbVal(64, []byte{0})))
		if r["error"] != "gob: bad data: undefined type <nil>" {
			t.Fatalf("fuzzdiff: gob type %d is registered in this process (%v)", k+1, r)
		}
	}

	var lines []fdLine
	for _, in := range fdInputs(t, "jsonrpc_decode") {
		method, tool, args, ok := parseCall(fdBody(in.data))
		o := map[string]any{"ok": ok}
		if ok {
			o["method_hex"] = hex.EncodeToString([]byte(method))
			o["tool_hex"] = hex.EncodeToString([]byte(tool))
			o["args_hex"] = hex.EncodeToString(args)
		}
		lines = append(lines, fdLine{in.name, []any{o}})
	}
	fdWrite(t, "jsonrpc_decode.call.go.jsonl", lines)

	lines = nil
	gobIns := fdInputs(t, "gob_cursor")
	gobOuts := make([]map[string]any, len(gobIns))
	dir := t.TempDir()
	sem := make(chan struct{}, max(1, runtime.NumCPU()/2))
	var wg sync.WaitGroup
	for i, in := range gobIns {
		p := filepath.Join(dir, strconv.Itoa(i))
		if err := os.WriteFile(p, in.data, 0o600); err != nil {
			t.Fatal(err)
		}
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			gobOuts[i] = fdGobChild(p)
		}()
	}
	wg.Wait()
	for i, in := range gobIns {
		if bad, ok := gobOuts[i]["child_failed"]; ok {
			t.Fatalf("fuzzdiff: gob_cursor/%s: the child run failed: %v", in.name, bad)
		}
		lines = append(lines, fdLine{in.name, []any{gobOuts[i]}})
	}
	fdWrite(t, "gob_cursor.go.jsonl", lines)

	lines = nil
	for _, in := range fdInputs(t, "logport_query") {
		seen := map[string]any{}
		for range fdRuns {
			o := lqOutcome(string(in.data))
			j, err := json.Marshal(o)
			if err != nil {
				t.Fatal(err)
			}
			seen[string(j)] = o
		}
		keys := make([]string, 0, len(seen))
		for k := range seen {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var outs []any
		for _, k := range keys {
			outs = append(outs, seen[k])
		}
		lines = append(lines, fdLine{in.name, outs})
	}
	fdWrite(t, "logport_query.go.jsonl", lines)
}
