package main

// oracle_fixtures_test.go: the differential harness's fixtures (Task 22,
// made into tests/mcp_gate_diff/fixtures/, since moved to
// mcp-gate/tests/diff_harness_fixtures/), made once by Go and committed, never
// regenerated: the gate's age identity and the Hub secret, the
// credentials and caller secrets encrypted to it by filippo.io/age (and
// one entry encrypted to another identity), the JWT signing keys (RSA
// r1 / r2, P-256 e1) with their public JWKs, and the token corpus signed
// by crypto/rsa and crypto/ecdsa (stdlib Python can't sign). Every
// secret embeds RDSECRET<n>. Skipped unless MCP_GATE_DIFF_FIXTURES_OUT
// names an empty directory:
//
//	MCP_GATE_DIFF_FIXTURES_OUT=$PWD/tests/diff_harness_fixtures go test -run TestFixturesDiffHarness .
//
// Not an oracle generator (nothing here is re-checked: the keys are
// random); a PORTING row says so. Deleted with the Go code.

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"sort"
	"testing"

	"filippo.io/age"
	"filippo.io/age/armor"
)

const fxEnv = "MCP_GATE_DIFF_FIXTURES_OUT"

// The fixture domain: tests/vectors/contract/mcp-gate.json's.
const (
	fxIssuer = "https://auth.example.com/realms/portcullis"
	fxClient = "portcullis-ai-claude-code"
	fxIat    = 1767225600 // 2026-01-01T00:00:00Z
	fxExp    = 4102444800 // 2100-01-01T00:00:00Z: clock margins stay wide
)

var fxResources = map[string][2]string{ // name → url, scope
	"gitea":   {"https://gitea.example.com/mcp", "mcp:gitea.gitea"},
	"grafana": {"https://grafana.example.com/mcp", "mcp:grafana.grafana"},
	"hub":     {"https://hub.example.com/mcp", "mcp:portcullis.admin"},
	"mcp":     {"https://mcp.example.com/mcp", "mcp:all"},
	"people":  {"https://people.example.com/mcp", "mcp:portcullis.people"},
}

func fxB64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func fxWrite(t *testing.T, dir, name string, b []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), b, 0o644); err != nil {
		t.Fatal(err)
	}
}

func fxJSON(t *testing.T, dir, name string, v any) {
	t.Helper()
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	fxWrite(t, dir, name, append(b, '\n'))
}

func fxEncrypt(t *testing.T, r age.Recipient, plain string) string {
	t.Helper()
	var buf bytes.Buffer
	aw := armor.NewWriter(&buf)
	w, err := age.Encrypt(aw, r)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte(plain)); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := aw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

type fxKey struct {
	kid  string
	alg  string
	sign func(digest []byte) []byte
	jwk  map[string]string
	pem  []byte
}

func fxRSA(t *testing.T, kid string) *fxKey {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der := x509.MarshalPKCS1PrivateKey(k)
	return &fxKey{
		kid: kid, alg: "RS256",
		sign: func(d []byte) []byte {
			s, err := rsa.SignPKCS1v15(rand.Reader, k, crypto.SHA256, d)
			if err != nil {
				t.Fatal(err)
			}
			return s
		},
		jwk: map[string]string{"kty": "RSA", "kid": kid, "alg": "RS256", "use": "sig",
			"n": fxB64(k.N.Bytes()), "e": fxB64(big.NewInt(int64(k.E)).Bytes())},
		pem: pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: der}),
	}
}

func fxEC(t *testing.T, kid string) *fxKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := k.PublicKey.Bytes() // 0x04 || X || Y
	if err != nil {
		t.Fatal(err)
	}
	return &fxKey{
		kid: kid, alg: "ES256",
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
		jwk: map[string]string{"kty": "EC", "kid": kid, "alg": "ES256", "use": "sig", "crv": "P-256",
			"x": fxB64(pub[1:33]), "y": fxB64(pub[33:65])},
		pem: pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}),
	}
}

// fxSign: a compact JWS over claims (encoding/json's sorted keys).
func fxSign(t *testing.T, k *fxKey, claims map[string]any) string {
	t.Helper()
	h, err := json.Marshal(map[string]string{"alg": k.alg, "kid": k.kid, "typ": "JWT"})
	if err != nil {
		t.Fatal(err)
	}
	p, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	in := fxB64(h) + "." + fxB64(p)
	d := sha256.Sum256([]byte(in))
	return in + "." + fxB64(k.sign(d[:]))
}

func fxClaims(user, res string, marker int) map[string]any {
	r := fxResources[res]
	return map[string]any{
		"iss": fxIssuer, "typ": "Bearer", "azp": fxClient, "aud": []string{r[0]}, "scope": "openid " + r[1],
		"amr": []string{"hwk"}, "preferred_username": user, "exp": fxExp, "iat": fxIat,
		// The marker: a token's own bytes never show it, so the secret
		// scan also looks for every token literally.
		"jti": "RDSECRET" + big.NewInt(int64(marker)).String(),
	}
}

func TestFixturesDiffHarness(t *testing.T) {
	dir := os.Getenv(fxEnv)
	if dir == "" {
		t.Skip("the diff harness's fixtures are made once (" + fxEnv + ")")
	}
	if ents, err := os.ReadDir(dir); err != nil || len(ents) != 0 {
		t.Fatalf("%s must name an existing empty directory (the fixtures are never regenerated)", fxEnv)
	}
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	other, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	fxWrite(t, dir, "age.key", []byte("# created: 2026-12-27T00:00:00Z\n# public key: "+id.Recipient().String()+"\n"+id.String()+"\n"))
	fxWrite(t, dir, "age.pub", []byte(id.Recipient().String()+"\n"))
	fxWrite(t, dir, "hub-secret", []byte("RDSECRET3-hub-secret-0123456789abcdefghijklmnop\n"))

	type cred struct {
		Instance  string `json:"instance"`
		Companion string `json:"companion"`
		User      string `json:"user"`
		ID        string `json:"id"`
		MintedAt  string `json:"minted_at"`
		State     string `json:"state"`
		Age       string `json:"age"`
	}
	type secret struct {
		Ref string `json:"ref"`
		Age string `json:"age"`
	}
	creds := []cred{
		{"gitea", "gitea", "alice", "7", "2026-11-05T09:30:00Z", "active", fxEncrypt(t, id.Recipient(), "RDSECRET1-gitea-alice")},
		{"gitea", "gitea", "bob", "8", "2026-11-05T09:31:00Z", "active", fxEncrypt(t, id.Recipient(), "RDSECRET4-gitea-bob")},
		{"gitea", "gitea", "carol", "4", "2026-11-01T14:02:11Z", "revoking", ""},
	}
	secrets := []secret{{"grafana/grafana", fxEncrypt(t, id.Recipient(), "RDSECRET2-grafana-caller-secret-0123456789")}}
	// Encrypted to another identity: the store refuses the file.
	foreign := fxEncrypt(t, other.Recipient(), "RDSECRET5-gitea-alice-foreign")
	fxJSON(t, dir, "credentials.json", map[string]any{
		"credentials": creds, "caller_secrets": secrets, "foreign_age": foreign,
		// A mint's new entry (the fake Hub writes it into the file).
		"minted": map[string]any{
			"gitea/gitea/carol": cred{"gitea", "gitea", "carol", "9", "2026-12-27T00:00:00Z", "active", fxEncrypt(t, id.Recipient(), "RDSECRET6-gitea-carol")},
		},
	})

	keys := []*fxKey{fxRSA(t, "r1"), fxRSA(t, "r2"), fxEC(t, "e1")}
	byKid := map[string]*fxKey{}
	jwks := map[string]any{}
	for _, k := range keys {
		byKid[k.kid] = k
		jwks[k.kid] = map[string]any{"jwk": k.jwk, "private_pem": string(k.pem)}
	}
	fxJSON(t, dir, "keys.json", jwks)

	type tokSpec struct {
		name string
		kid  string
		edit func(c map[string]any)
	}
	var specs []tokSpec
	n := 100
	for _, user := range []string{"alice", "bob", "carol", "dave", "root"} {
		for _, res := range []string{"gitea", "grafana", "hub", "mcp", "people"} {
			u, r := user, res
			specs = append(specs, tokSpec{u + "_" + r, "r1", func(c map[string]any) {}})
		}
	}
	gitea := fxResources["gitea"]
	specs = append(specs,
		tokSpec{"alice_gitea_es256", "e1", func(c map[string]any) {}},
		tokSpec{"alice_gitea_r2", "r2", func(c map[string]any) {}},
		tokSpec{"bob_gitea_es256", "e1", func(c map[string]any) {}},
		tokSpec{"alice_gitea_expired", "r1", func(c map[string]any) { c["exp"] = fxIat }},
		tokSpec{"alice_gitea_future", "r1", func(c map[string]any) { c["nbf"] = fxExp - 10; c["iat"] = fxExp - 10 }},
		tokSpec{"alice_gitea_no_exp", "r1", func(c map[string]any) { delete(c, "exp") }},
		tokSpec{"alice_gitea_typ_id", "r1", func(c map[string]any) { c["typ"] = "ID" }},
		tokSpec{"alice_gitea_client", "r1", func(c map[string]any) { c["azp"] = "some-other-client" }},
		tokSpec{"alice_gitea_aud_other", "r1", func(c map[string]any) { c["aud"] = []string{fxResources["grafana"][0]} }},
		tokSpec{"alice_gitea_aud_extra", "r1", func(c map[string]any) { c["aud"] = []string{gitea[0], fxResources["grafana"][0]} }},
		tokSpec{"alice_gitea_aud_client", "r1", func(c map[string]any) { c["aud"] = []string{gitea[0], "account"} }},
		tokSpec{"alice_gitea_scope", "r1", func(c map[string]any) { c["scope"] = "openid mcp:grafana.grafana" }},
		tokSpec{"alice_gitea_act", "r1", func(c map[string]any) { c["act"] = map[string]string{"sub": "root"} }},
		tokSpec{"alice_gitea_pc_imp", "r1", func(c map[string]any) { c["pc_imp"] = true }},
		tokSpec{"alice_gitea_pwd", "r1", func(c map[string]any) { c["amr"] = []string{"pwd"} }},
		tokSpec{"alice_gitea_amr_string", "r1", func(c map[string]any) { c["amr"] = "hwk" }},
		tokSpec{"alice_gitea_upper", "r1", func(c map[string]any) { c["preferred_username"] = "Alice" }},
		tokSpec{"alice_gitea_kelvin", "r1", func(c map[string]any) { c["preferred_username"] = "\u212Aelvin" }},
		tokSpec{"alice_gitea_issuer", "r1", func(c map[string]any) { c["iss"] = "https://auth.example.org/realms/portcullis" }},
		tokSpec{"alice_mcp_all_gitea", "r1", func(c map[string]any) { c["scope"] = "openid mcp:all mcp:gitea.gitea" }},
	)
	tokens := map[string]any{}
	for _, s := range specs {
		// <user>_<resource>[_<variant>]
		parts := bytes.SplitN([]byte(s.name), []byte("_"), 3)
		user, res := string(parts[0]), string(parts[1])
		if _, ok := fxResources[res]; !ok {
			t.Fatalf("token %s: unknown resource %s", s.name, res)
		}
		n++
		c := fxClaims(user, res, n)
		s.edit(c)
		tokens[s.name] = map[string]any{"kid": s.kid, "token": fxSign(t, byKid[s.kid], c), "claims": c}
	}
	names := make([]string, 0, len(tokens))
	for k := range tokens {
		names = append(names, k)
	}
	sort.Strings(names)
	fxJSON(t, dir, "tokens.json", map[string]any{"names": names, "tokens": tokens})
}
