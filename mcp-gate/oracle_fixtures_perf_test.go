package main

// oracle_fixtures_perf_test.go: the differential harness's second fixture
// set (Task 22, the perf row "200 people x 16 sessions x 2 companions"),
// made once by Go into its own new directory and committed, never
// regenerated. It reads the committed first set read-only — the RSA key
// r1 (tokens.json's signer) and age.pub (the gate's recipient) in
// tests/diff_harness_fixtures/ — and writes, for 200 people p000..p199:
// a gitea app_token credential each (encrypted to age.pub) and two tokens
// each (gitea, grafana) signed by r1, so the gate's one JWKS and age
// identity serve both sets. Every secret embeds RDSECRET12 (credentials)
// or RDSECRET13 (tokens' jti). Skipped unless MCP_GATE_DIFF_FIXTURES_PERF_OUT
// names an existing empty directory:
//
//	MCP_GATE_DIFF_FIXTURES_PERF_OUT=$PWD/tests/diff_harness_fixtures_perf go test -run TestFixturesDiffHarnessPerf .
//
// Not an oracle generator; a PORTING row says so. Deleted with the Go code.

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"filippo.io/age"
)

const (
	fxPerfEnv    = "MCP_GATE_DIFF_FIXTURES_PERF_OUT"
	fxPerfFirst  = "tests/diff_harness_fixtures" // the committed first set, read-only
	fxPerfPeople = 200
)

func fxPerfR1(t *testing.T) *fxKey {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(fxPerfFirst, "keys.json"))
	if err != nil {
		t.Fatal(err)
	}
	var keys map[string]struct {
		JWK        map[string]string `json:"jwk"`
		PrivatePEM string            `json:"private_pem"`
	}
	if err := json.Unmarshal(raw, &keys); err != nil {
		t.Fatal(err)
	}
	r1, ok := keys["r1"]
	if !ok {
		t.Fatal("keys.json: no r1")
	}
	blk, _ := pem.Decode([]byte(r1.PrivatePEM))
	if blk == nil {
		t.Fatal("keys.json: r1 has no PEM block")
	}
	k, err := x509.ParsePKCS1PrivateKey(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return &fxKey{
		kid: "r1", alg: "RS256", jwk: r1.JWK,
		sign: func(d []byte) []byte {
			s, err := rsa.SignPKCS1v15(rand.Reader, k, crypto.SHA256, d)
			if err != nil {
				t.Fatal(err)
			}
			return s
		},
	}
}

func TestFixturesDiffHarnessPerf(t *testing.T) {
	dir := os.Getenv(fxPerfEnv)
	if dir == "" {
		t.Skip("the diff harness's perf fixtures are made once (" + fxPerfEnv + ")")
	}
	if ents, err := os.ReadDir(dir); err != nil || len(ents) != 0 {
		t.Fatalf("%s must name an existing empty directory (the fixtures are never regenerated)", fxPerfEnv)
	}
	pubRaw, err := os.ReadFile(filepath.Join(fxPerfFirst, "age.pub"))
	if err != nil {
		t.Fatal(err)
	}
	rcpt, err := age.ParseX25519Recipient(strings.TrimSpace(string(pubRaw)))
	if err != nil {
		t.Fatal(err)
	}
	r1 := fxPerfR1(t)

	type cred struct {
		Instance  string `json:"instance"`
		Companion string `json:"companion"`
		User      string `json:"user"`
		ID        string `json:"id"`
		MintedAt  string `json:"minted_at"`
		State     string `json:"state"`
		Age       string `json:"age"`
	}
	var creds []cred
	tokens := map[string]any{}
	for i := 0; i < fxPerfPeople; i++ {
		user := fmt.Sprintf("p%03d", i)
		creds = append(creds, cred{"gitea", "gitea", user, fmt.Sprint(1000 + i), "2026-12-27T00:00:00Z", "active",
			fxEncrypt(t, rcpt, "RDSECRET12-gitea-"+user)})
		for _, res := range []string{"gitea", "grafana"} {
			c := fxClaims(user, res, 13)
			c["jti"] = "RDSECRET13-" + user + "-" + res
			tokens[user+"_"+res] = map[string]any{"kid": "r1", "token": fxSign(t, r1, c), "claims": c}
		}
	}
	names := make([]string, 0, len(tokens))
	for k := range tokens {
		names = append(names, k)
	}
	sort.Strings(names)
	fxJSON(t, dir, "credentials.json", map[string]any{"credentials": creds})
	fxJSON(t, dir, "tokens.json", map[string]any{"names": names, "tokens": tokens})
}

// The third set (perf rows verify_es256 c16 / c64, round 5): a gitea token
// each for p000..p063 signed by the first set's e1 (ES256), so every one
// of 64 concurrent workers is its own person (the per-person cap of 6 in
// flight answered 429 with one person). The people's gitea credentials
// are the second set's. jti RDSECRET14-<p>-gitea. Made once into its own
// new directory, never regenerated:
//
//	MCP_GATE_DIFF_FIXTURES_PERF_ES256_OUT=$PWD/tests/diff_harness_fixtures_perf_es256 go test -run TestFixturesDiffHarnessPerfES256 .
const (
	fxPerfES256Env    = "MCP_GATE_DIFF_FIXTURES_PERF_ES256_OUT"
	fxPerfES256People = 64
)

func fxPerfE1(t *testing.T) *fxKey {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(fxPerfFirst, "keys.json"))
	if err != nil {
		t.Fatal(err)
	}
	var keys map[string]struct {
		JWK        map[string]string `json:"jwk"`
		PrivatePEM string            `json:"private_pem"`
	}
	if err := json.Unmarshal(raw, &keys); err != nil {
		t.Fatal(err)
	}
	e1, ok := keys["e1"]
	if !ok {
		t.Fatal("keys.json: no e1")
	}
	blk, _ := pem.Decode([]byte(e1.PrivatePEM))
	if blk == nil {
		t.Fatal("keys.json: e1 has no PEM block")
	}
	k, err := x509.ParseECPrivateKey(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return &fxKey{
		kid: "e1", alg: "ES256", jwk: e1.JWK,
		sign: func(d []byte) []byte {
			r, s, err := ecdsa.Sign(rand.Reader, k, d)
			if err != nil {
				t.Fatal(err)
			}
			out := make([]byte, 64)
			r.FillBytes(out[:32])
			s.FillBytes(out[32:])
			return out
		},
	}
}

func TestFixturesDiffHarnessPerfES256(t *testing.T) {
	dir := os.Getenv(fxPerfES256Env)
	if dir == "" {
		t.Skip("the diff harness's ES256 perf fixtures are made once (" + fxPerfES256Env + ")")
	}
	if ents, err := os.ReadDir(dir); err != nil || len(ents) != 0 {
		t.Fatalf("%s must name an existing empty directory (the fixtures are never regenerated)", fxPerfES256Env)
	}
	e1 := fxPerfE1(t)
	tokens := map[string]any{}
	names := []string{}
	for i := 0; i < fxPerfES256People; i++ {
		user := fmt.Sprintf("p%03d", i)
		c := fxClaims(user, "gitea", 14)
		c["jti"] = "RDSECRET14-" + user + "-gitea"
		name := user + "_gitea_es256"
		tokens[name] = map[string]any{"kid": "e1", "token": fxSign(t, e1, c), "claims": c}
		names = append(names, name)
	}
	sort.Strings(names)
	fxJSON(t, dir, "tokens.json", map[string]any{"names": names, "tokens": tokens})
}
