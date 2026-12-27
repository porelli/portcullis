package main

// oracle_fuzzdiff_test.go: the Go side of the fuzz differential
// (.github/ci/mcp-gate-fuzz-diff.sh, design "Fuzz targets", plan Task 20)
// for package main's ⇄ targets:
//
//   - jsonrpc_decode (call): parseCall on the body after the header lines;
//   - gob_cursor: go-sdk's decodeCursor (go:linkname, gobDecode) on the
//     padded URL base64 of the gob bytes; an input Go is still decoding
//     after fdGobWait is recorded as "spins" (R6's empty map pairs);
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
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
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
	for _, in := range fdInputs(t, "gob_cursor") {
		done := make(chan map[string]any, 1)
		go func(b []byte) { done <- gobDecode(t, b) }(in.data)
		var o map[string]any
		select {
		case o = <-done:
		case <-time.After(fdGobWait):
			// Left spinning: the process ends with the test binary.
			o = map[string]any{"spins": true}
		}
		lines = append(lines, fdLine{in.name, []any{o}})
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
