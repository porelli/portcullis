package config

// oracle_fuzzdiff_test.go: the Go side of the fuzz differential
// (.github/ci/mcp-gate-fuzz-diff.sh, plan Task 20) for internal/config's
// ⇄ targets: gate_file, creds_file, user_attributes, age_armor_decrypt,
// age_identity_file and normalize_host_target (NormalizeHost). Each
// outcome is the oracle's own (gateOutcome, credOutcome, attrOutcome,
// ageOutcome, ageLoad); where Go walks a map (D3) every distinct outcome
// of fdRuns runs is written. The Rust side is mcp-gate/tests/fuzz_diff.rs.
// Only run by the script (MCP_GATE_FUZZDIFF_IN / _OUT); skipped otherwise.

import (
	"bytes"
	"compress/gzip"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"testing"

	"filippo.io/age"
	"filippo.io/age/armor"
)

// fdRuns: runs per input of a decoder that walks a map.
const fdRuns = 64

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

// fdDistinct: the distinct outcomes of n runs of f, sorted by their JSON.
func fdDistinct(t *testing.T, n int, f func() map[string]any) []any {
	t.Helper()
	seen := map[string]any{}
	for range n {
		o := f()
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
	out := make([]any, 0, len(keys))
	for _, k := range keys {
		out = append(out, seen[k])
	}
	return out
}

// fdGateIdentity: the age oracle's gate identity (a fixture, RDSECRET2).
func fdGateIdentity(t *testing.T) age.Identity {
	t.Helper()
	f, err := os.Open(filepath.Join("..", "..", "tests", "vectors", "oracle", "age_decrypt.json.gz"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		GateIdentity string `json:"gate_identity"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	id, err := age.ParseX25519Identity(v.GateIdentity)
	if err != nil {
		t.Fatal("fuzzdiff: the gate identity doesn't parse")
	}
	return id
}

func TestFuzzDiffConfig(t *testing.T) {
	fdSkip(t)

	each := func(target, file string, f func(b []byte) []any) {
		var lines []fdLine
		for _, in := range fdInputs(t, target) {
			lines = append(lines, fdLine{in.name, f(in.data)})
		}
		fdWrite(t, file, lines)
	}

	each("gate_file", "gate_file.go.jsonl", func(b []byte) []any {
		return fdDistinct(t, fdRuns, func() map[string]any { return gateOutcome(b) })
	})
	each("creds_file", "creds_file.go.jsonl", func(b []byte) []any {
		return fdDistinct(t, fdRuns, func() map[string]any { return credOutcome(b) })
	})
	each("user_attributes", "user_attributes.go.jsonl", func(b []byte) []any {
		qs := attrCaseQueries(b)
		outs := fdDistinct(t, fdRuns, func() map[string]any { return attrOutcome(b, qs) })
		// The queries go with the outcomes: the Rust side asks the same.
		return append([]any{map[string]any{"queries": qs}}, outs...)
	})

	id := fdGateIdentity(t)
	each("age_armor_decrypt", "age_armor_decrypt.go.jsonl", func(b []byte) []any {
		flags := byte(0)
		if len(b) > 0 {
			flags, b = b[0], b[1:]
		}
		max := int64(1 << 20)
		if flags&2 != 0 {
			max = 64
		}
		if flags&1 != 0 {
			o := ageOutcome(armor.NewReader(bytes.NewReader(b)), id, max)
			if o["class"] != "accept" {
				// An armored refusal's class isn't compared (tests/age.rs).
				o = map[string]any{"class": "refused"}
			}
			return []any{o}
		}
		return []any{ageOutcome(bytes.NewReader(b), id, max)}
	})
	each("age_identity_file", "age_identity_file.go.jsonl", func(b []byte) []any {
		class, recipient, _ := ageLoad(b)
		o := map[string]any{"class": class}
		if class == "ok" {
			o["recipient"] = recipient
		}
		return []any{o}
	})
	each("normalize_host_target", "normalize_host_target.host.go.jsonl", func(b []byte) []any {
		host, _ := fdSplitLine(b)
		return []any{map[string]any{"normalize_hex": hex.EncodeToString([]byte(NormalizeHost(string(host))))}}
	})
}

// fdSplitLine: the first line and the rest.
func fdSplitLine(b []byte) ([]byte, []byte) {
	if i := bytes.IndexByte(b, '\n'); i >= 0 {
		return b[:i], b[i+1:]
	}
	return b, nil
}
