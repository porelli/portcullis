package authz

// oracle_fuzzdiff_test.go: the Go side of the fuzz differential
// (.github/ci/mcp-gate-fuzz-diff.sh, design "Fuzz targets", plan Task 20)
// for internal/authz's ⇄ targets: jws_compact, jwt_claims, jwks_set,
// normalize_host_target (Target) and jsonrpc_decode (CheckProtocol). It
// reads the corpus (seeds and CI's fuzz corpus) and writes Go's outcome
// per input; the Rust side is mcp-gate/tests/fuzz_diff.rs and the script
// compares them. Input formats: mcp-gate/fuzz/src/harness.rs. Only run by
// the script (MCP_GATE_FUZZDIFF_IN / _OUT); skipped otherwise.

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"

	"github.com/portcullis/mcp-gate/internal/mcpsdk"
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

// fdSplitLine: the first line and the rest.
func fdSplitLine(b []byte) ([]byte, []byte) {
	if i := bytes.IndexByte(b, '\n'); i >= 0 {
		return b[:i], b[i+1:]
	}
	return b, nil
}

// fdSplitHead: jsonrpc_decode's header lines, a blank line, the body.
func fdSplitHead(b []byte) ([][2]string, []byte) {
	i := bytes.Index(b, []byte("\n\n"))
	if i < 0 {
		return nil, b
	}
	var hs [][2]string
	for _, line := range bytes.Split(b[:i], []byte("\n")) {
		if len(line) == 0 {
			continue
		}
		if j := bytes.Index(line, []byte(": ")); j >= 0 {
			hs = append(hs, [2]string{string(line[:j]), string(line[j+2:])})
		} else {
			hs = append(hs, [2]string{string(line), ""})
		}
	}
	return hs, b[i+2:]
}

// fdJWSKeySet: the JWS oracle's loaded set (jws.json's jwks), as
// joseJWSVectors loads it.
func fdJWSKeySet(t *testing.T) *keySet {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "tests", "vectors", "oracle", "jws.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		JWKS []joseSeg `json:"jwks"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	answers := make([]joseAnswer, 1000)
	for i := range answers {
		answers[i] = joseAnswer{Status: 200, Body: v.JWKS}
	}
	rt := &joseRT{t: t, answers: answers}
	ks := joseKeySet(t, rt, &joseClock{now: joseEpoch})
	loaded, err := ks.fetch(context.Background())
	if err != nil {
		t.Fatalf("fuzzdiff: the jws key set: %v", err)
	}
	ks.keys, ks.fetched, ks.ok, ks.last = loaded, true, joseEpoch, joseEpoch
	return ks
}

// fdClaims: joseClaimsVectors' add on one payload with the fixed issuer.
func fdClaims(payload []byte) map[string]any {
	tok := joseU([]byte(`{"alg":"RS256","kid":"r1"}`)) + "." + joseU(payload) + ".c2ln"
	verifier := oidc.NewVerifier(joseIssuer, joseFixedKS{payload}, &oidc.Config{
		SupportedSigningAlgs: []string{oidc.RS256, oidc.ES256},
		SkipClientIDCheck:    true,
		SkipExpiryCheck:      true,
		Now:                  func() time.Time { return joseEpoch },
	})
	idt, err := verifier.Verify(context.Background(), tok)
	if err != nil {
		return map[string]any{"oidc": err.Error()}
	}
	o := map[string]any{"oidc": "ok", "iss": idt.Issuer}
	var cl claims
	if err := idt.Claims(&cl); err != nil {
		o["claims_err"] = err.Error()
		return o
	}
	out := &joseClaimsOut{Typ: cl.Typ, Azp: cl.Azp, Scope: cl.Scope, PreferredUsername: cl.PreferredUsername}
	if cl.Aud != nil {
		a := []string(cl.Aud)
		out.Aud = &a
	}
	if cl.Amr != nil {
		a := []string(cl.Amr)
		out.Amr = &a
	}
	tm := func(d interface{ Time() time.Time }, isNil bool) *int64 {
		if isNil {
			return nil
		}
		u := d.Time().Unix()
		return &u
	}
	out.Exp = tm(cl.Exp, cl.Exp == nil)
	out.Nbf = tm(cl.Nbf, cl.Nbf == nil)
	out.Iat = tm(cl.Iat, cl.Iat == nil)
	if cl.Act != nil {
		s := string(cl.Act)
		out.Act = &s
	}
	if cl.PcImp != nil {
		s := string(cl.PcImp)
		out.PcImp = &s
	}
	o["claims"] = out
	return o
}

func TestFuzzDiffAuthz(t *testing.T) {
	fdSkip(t)

	ks := fdJWSKeySet(t)
	var lines []fdLine
	for _, in := range fdInputs(t, "jws_compact") {
		tok := string(in.data)
		var o map[string]any
		if len(tok) > maxTokenBytes || !compactJWS.MatchString(tok) {
			o = map[string]any{"shape": false}
		} else {
			p, err := ks.VerifySignature(context.Background(), tok)
			o = map[string]any{"verify": joseResult(p, err), "oidc_ok": joseCheckToken(ks, joseIssuer, tok) == nil}
		}
		lines = append(lines, fdLine{in.name, []any{o}})
	}
	fdWrite(t, "jws_compact.go.jsonl", lines)

	lines = nil
	for _, in := range fdInputs(t, "jwt_claims") {
		lines = append(lines, fdLine{in.name, []any{fdClaims(in.data)}})
	}
	fdWrite(t, "jwt_claims.go.jsonl", lines)

	lines = nil
	for _, in := range fdInputs(t, "jwks_set") {
		rt := &joseRT{t: t, answers: []joseAnswer{{Status: 200, Body: joseSegs(in.data)}}}
		k := joseKeySet(t, rt, &joseClock{now: joseEpoch})
		keys, err := k.fetch(context.Background())
		var o map[string]any
		if err != nil {
			o = map[string]any{"err": err.Error()}
		} else {
			k.keys = keys
			o = map[string]any{"keys": joseDescribe(t, keys), "find": joseFinds(k)}
		}
		lines = append(lines, fdLine{in.name, []any{o}})
	}
	fdWrite(t, "jwks_set.go.jsonl", lines)

	lines = nil
	for _, in := range fdInputs(t, "normalize_host_target") {
		_, target := fdSplitLine(in.data)
		// url.ParseRequestURI first (the harness's request_for): a target
		// it refuses is "uri": false on both sides; read_err only where
		// it parses but http.ReadRequest refuses the request line.
		var o map[string]any
		if _, uerr := url.ParseRequestURI(string(target)); uerr != nil {
			o = map[string]any{"ok": false, "path_hex": "", "uri": false}
		} else if r, err := azReadTarget(string(target)); err != nil {
			o = map[string]any{"read_err": true}
		} else {
			p, ok := Target(r)
			o = map[string]any{"ok": ok, "path_hex": hex.EncodeToString([]byte(p))}
		}
		lines = append(lines, fdLine{in.name, []any{o}})
	}
	fdWrite(t, "normalize_host_target.target.go.jsonl", lines)

	lines = nil
	for _, in := range fdInputs(t, "jsonrpc_decode") {
		hs, body := fdSplitHead(in.data)
		h := http.Header{}
		for _, kv := range hs {
			h.Add(kv[0], kv[1])
		}
		var o map[string]any
		v, perr := CheckProtocol(h, body)
		if perr != nil {
			o = map[string]any{"status": perr.Status, "code": perr.Code, "msg": perr.Msg}
		} else {
			o = map[string]any{"version": v}
			if msg, derr := mcpsdk.Decode(body); derr == nil && msg.IsRequest && len(msg.Params) > 0 {
				o["decoy"] = azDecoy(msg.Method, msg.Params, v, h)
				o["r10"] = azR10(msg.Method, msg.Params, v)
			}
		}
		lines = append(lines, fdLine{in.name, []any{o}})
	}
	fdWrite(t, "jsonrpc_decode.protocol.go.jsonl", lines)
}
