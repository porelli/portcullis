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
