package mcpsdk

// oracle_fuzzdiff_test.go: the Go side of the fuzz differential
// (.github/ci/mcp-gate-fuzz-diff.sh, plan Task 20) for jsonrpc_decode's
// body (after its header lines, mcp-gate/fuzz/src/harness.rs):
//
//   - decode: go-sdk's jsonrpc.DecodeMessage → its error text, or the
//     message's kind and EncodeMessage's bytes (hex);
//   - sdk: Decode → refused or not (decoder texts aren't compared,
//     PORTING.md "JSON call sites"), a request's method and params, then
//     Name, InitializeVersion and CallParams on its params.
//
// The Rust side is mcp-gate/tests/fuzz_diff.rs. Only run by the script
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

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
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

func fdDecode(body []byte) map[string]any {
	msg, err := jsonrpc.DecodeMessage(body)
	if err != nil {
		return map[string]any{"err_hex": hex.EncodeToString([]byte(err.Error()))}
	}
	kind := "response"
	if _, ok := msg.(*jsonrpc.Request); ok {
		kind = "request"
	}
	enc, err := jsonrpc.EncodeMessage(msg)
	if err != nil {
		return map[string]any{"kind": kind, "encode_err": err.Error()}
	}
	return map[string]any{"kind": kind, "encoded_hex": hex.EncodeToString(enc)}
}

func fdSDK(body []byte) map[string]any {
	msg, err := Decode(body)
	if err != nil {
		return map[string]any{"err": true}
	}
	o := map[string]any{"request": msg.IsRequest}
	if !msg.IsRequest {
		return o
	}
	o["method_hex"] = hex.EncodeToString([]byte(msg.Method))
	o["params_hex"] = hex.EncodeToString(msg.Params)
	if n, named, err := Name(msg.Method, msg.Params); err != nil {
		o["name"] = map[string]any{"err": true}
	} else {
		o["name"] = map[string]any{"named": named, "name_hex": hex.EncodeToString([]byte(n))}
	}
	if v, err := InitializeVersion(msg.Params); err != nil {
		o["initialize_version"] = map[string]any{"err": true}
	} else {
		o["initialize_version"] = map[string]any{"version_hex": hex.EncodeToString([]byte(v))}
	}
	if n, args, err := CallParams(msg.Params); err != nil {
		o["call_params"] = map[string]any{"err": true}
	} else {
		o["call_params"] = map[string]any{"name_hex": hex.EncodeToString([]byte(n)), "args_hex": hex.EncodeToString(args)}
	}
	return o
}

func TestFuzzDiffMCPSDK(t *testing.T) {
	fdSkip(t)
	var dec, sdk []fdLine
	for _, in := range fdInputs(t, "jsonrpc_decode") {
		body := fdBody(in.data)
		dec = append(dec, fdLine{in.name, []any{fdDecode(body)}})
		sdk = append(sdk, fdLine{in.name, []any{fdSDK(body)}})
	}
	fdWrite(t, "jsonrpc_decode.decode.go.jsonl", dec)
	fdWrite(t, "jsonrpc_decode.sdk.go.jsonl", sdk)
}
