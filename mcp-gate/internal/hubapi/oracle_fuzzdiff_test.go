package hubapi

// oracle_fuzzdiff_test.go: the Go side of the fuzz differential
// (.github/ci/mcp-gate-fuzz-diff.sh, plan Task 20) for hubapi_answers:
// each corpus input (an op byte, mod 3: mint, create, consume; then the
// Hub's raw HTTP answer) through the oracle's scripted Hub (run: a fresh
// client, the answer written whole, then the connection closed) → haOut,
// with the request's fixture secret replaced by SECRET. The Rust side is
// mcp-gate/tests/fuzz_diff.rs. Only run by the script
// (MCP_GATE_FUZZDIFF_IN / _OUT); skipped otherwise.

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

func TestFuzzDiffHubAPI(t *testing.T) {
	fdSkip(t)
	s := newHaServer(t)
	var lines []fdLine
	for _, in := range fdInputs(t, "hubapi_answers") {
		op, answer := "mint", []byte(nil)
		if len(in.data) > 0 {
			op = [3]string{"mint", "create", "consume"}[in.data[0]%3]
			answer = in.data[1:]
		}
		out := s.run(t, &haCase{Name: in.name, Op: op, Req: haReq(op), Resp: []string{hex.EncodeToString(answer)}, Then: "close"})
		if out.Request != "" {
			raw, err := hex.DecodeString(out.Request)
			if err != nil {
				t.Fatal(err)
			}
			out.Request = hex.EncodeToString(bytes.ReplaceAll(raw, []byte(haSecret), []byte("SECRET")))
		}
		lines = append(lines, fdLine{in.name, []any{out}})
	}
	fdWrite(t, "hubapi_answers.go.jsonl", lines)
}
