package authz

// oracle_jose_test.go: the JOSE / JWKS oracle (Task 7, design M5). The
// gate's own functions over hostile corpora:
//
//   - jose_keys: the fixture RSA keys (1024–16384 bits, odd sizes, odd
//     exponents up to 2^61 − 1). Go's rsa.GenerateKey can't be seeded, and
//     a 16384-bit key takes minutes, so they were made once
//     (MCP_GATE_ORACLE_KEYGEN=1, a seeded prime search with math/big) and
//     are committed; every run reads them back and CHECK compares them as
//     any vector. Test-only keys: each embeds RDSECRET1.
//   - jws: compact tokens (alg forms, kid, crit, b64, an embedded jwk,
//     x5c, nonce, duplicate and case-variant header keys, base64 trailing
//     bits, RS256 over every key size and exponent, ES256 with high-S and
//     r / s at 0 and ≥ n, wrong lengths) → keySet.VerifySignature (no
//     fetch: the set is loaded and the throttle closed) and go-oidc's
//     Verify as Check calls it (oidc_ok);
//   - jwks: key-set answers → keySet.fetch's keys or its error text (every
//     kty, use / alg, EC lengths and off-curve points, RSA sizes and
//     exponents, RSA / EC / OKP / AKP private keys valid and not, x5c /
//     x5t / x5t#S256 / x5u, one bad key, duplicates, the 1 MiB bound),
//     plus keySet.find's choice per kid and algorithm;
//   - claims: payloads through go-oidc's Verify (a key set that returns
//     the payload) and the gate's claims decode, as Check does;
//   - keyset: VerifySignature sequences under an injected clock against a
//     scripted fetcher → fetches (method, URL, Accept), results, log
//     lines.
//
// Signatures are made here with math/big (RSA PKCS #1 v1.5 and ECDSA with
// a seeded nonce), so every run writes the same bytes.

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"math/rand/v2"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/go-jose/go-jose/v4"
)

const (
	joseIssuer  = "http://kc.test/realms/portcullis"
	joseJWKSURL = "http://jwks.test/certs"
	joseMarker  = "RDSECRET1 test-only fixture key (oracle_jose_test.go), never a real key"
)

// ---- fixture keys ----

type joseRSAFixture struct {
	Name    string `json:"name"`
	Bits    int    `json:"bits"`
	E       string `json:"e"` // decimal
	N       string `json:"n"` // hex, as the D, P, Q below
	D       string `json:"d"`
	P       string `json:"p"`
	Q       string `json:"q"`
	Fixture string `json:"fixture"`
}

type joseRSA struct {
	name    string
	n, e, d *big.Int
	p, q    *big.Int
}

var joseRSAPlan = []struct {
	name string
	bits int
	e    string
}{
	{"r2048a", 2048, "65537"},
	{"r2048b", 2048, "65537"},
	{"r1024", 1024, "65537"},
	{"r2047", 2047, "65537"},
	{"r3072", 3072, "65537"},
	{"r4096", 4096, "65537"},
	{"r4097", 4097, "65537"},
	{"r8192", 8192, "65537"},
	{"r16384", 16384, "65537"},
	{"e3", 2048, "3"},
	{"e2p31m1", 2048, "2147483647"},
	{"e2p31p1", 2048, "2147483649"},
	{"e2p32p1", 2048, "4294967297"},
	{"e2p33m1", 2048, "8589934591"},
	{"e2p61m1", 2048, "2305843009213693951"},
}

func joseBig(t *testing.T, s string, base int) *big.Int {
	t.Helper()
	v, ok := new(big.Int).SetString(s, base)
	if !ok {
		t.Fatalf("jose: bad number %q", s)
	}
	return v
}

// josePrime: a seeded search, `bits` long with the top two bits set (so
// p·q has exactly the sum of the lengths), gcd(e, p − 1) = 1.
func josePrime(rng *rand.Rand, bits int, e *big.Int) *big.Int {
	one := big.NewInt(1)
	buf := make([]byte, (bits+7)/8)
	mask := new(big.Int).Sub(new(big.Int).Lsh(one, uint(bits)), one)
	for {
		for i := range buf {
			buf[i] = byte(rng.Uint32())
		}
		p := new(big.Int).SetBytes(buf)
		p.And(p, mask)
		p.SetBit(p, bits-1, 1)
		p.SetBit(p, bits-2, 1)
		p.SetBit(p, 0, 1)
		if !p.ProbablyPrime(20) {
			continue
		}
		pm1 := new(big.Int).Sub(p, one)
		if new(big.Int).GCD(nil, nil, e, pm1).Cmp(one) != 0 {
			continue
		}
		return p
	}
}

func joseGenRSA(rng *rand.Rand, name string, bits int, e *big.Int) joseRSA {
	one := big.NewInt(1)
	for {
		p := josePrime(rng, (bits+1)/2, e)
		q := josePrime(rng, bits/2, e)
		if p.Cmp(q) == 0 {
			continue
		}
		n := new(big.Int).Mul(p, q)
		if n.BitLen() != bits {
			continue
		}
		pm1, qm1 := new(big.Int).Sub(p, one), new(big.Int).Sub(q, one)
		g := new(big.Int).GCD(nil, nil, pm1, qm1)
		lambda := new(big.Int).Div(new(big.Int).Mul(pm1, qm1), g)
		d := new(big.Int).ModInverse(e, lambda)
		if d == nil || d.BitLen() <= bits/2 {
			continue
		}
		return joseRSA{name: name, n: n, e: e, d: d, p: p, q: q}
	}
}

// joseKeys reads the committed jose_keys vector, or makes it once with
// MCP_GATE_ORACLE_KEYGEN=1 (minutes: the 8192- and 16384-bit keys).
func joseKeys(t *testing.T) ([]joseRSAFixture, map[string]joseRSA) {
	t.Helper()
	r := oracleSetup(t)
	path := filepath.Join(r.root, "tests", "vectors", "oracle", "jose_keys.json")
	var fx []joseRSAFixture
	if data, err := os.ReadFile(path); err == nil {
		var v struct {
			Keys []joseRSAFixture `json:"keys"`
		}
		if err := json.Unmarshal(data, &v); err != nil {
			t.Fatal(err)
		}
		fx = v.Keys
	} else if os.Getenv("MCP_GATE_ORACLE_KEYGEN") == "1" {
		rng := rand.New(rand.NewChaCha8([32]byte{'j', 'o', 's', 'e', 1}))
		for _, k := range joseRSAPlan {
			g := joseGenRSA(rng, k.name, k.bits, joseBig(t, k.e, 10))
			fx = append(fx, joseRSAFixture{Name: k.name, Bits: k.bits, E: g.e.String(),
				N: g.n.Text(16), D: g.d.Text(16), P: g.p.Text(16), Q: g.q.Text(16), Fixture: joseMarker})
			t.Logf("jose: generated %s", k.name)
		}
	} else {
		t.Fatalf("jose: %s is missing; make it once with MCP_GATE_ORACLE_KEYGEN=1 MCP_GATE_ORACLE_OUT=$PWD", path)
	}
	keys := map[string]joseRSA{}
	for _, f := range fx {
		k := joseRSA{name: f.Name, n: joseBig(t, f.N, 16), e: joseBig(t, f.E, 10), d: joseBig(t, f.D, 16),
			p: joseBig(t, f.P, 16), q: joseBig(t, f.Q, 16)}
		if new(big.Int).Mul(k.p, k.q).Cmp(k.n) != 0 || k.n.BitLen() != f.Bits || f.Fixture != joseMarker {
			t.Fatalf("jose: fixture %s is inconsistent", f.Name)
		}
		keys[f.Name] = k
	}
	if len(keys) != len(joseRSAPlan) {
		t.Fatalf("jose: %d fixture keys, want %d", len(keys), len(joseRSAPlan))
	}
	return fx, keys
}

func (k joseRSA) private(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	pk := &rsa.PrivateKey{PublicKey: rsa.PublicKey{N: k.n, E: int(k.e.Int64())}, D: k.d, Primes: []*big.Int{k.p, k.q}}
	pk.Precompute()
	if err := pk.Validate(); err != nil {
		t.Fatalf("jose: %s: %v", k.name, err)
	}
	return pk
}

var joseSHA256Prefix = []byte{0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20}

// rs256: PKCS #1 v1.5 with SHA-256 by hand (Go's signer refuses the large
// exponents).
func (k joseRSA) rs256(input []byte) []byte {
	size := (k.n.BitLen() + 7) / 8
	h := sha256.Sum256(input)
	t := append(append([]byte{}, joseSHA256Prefix...), h[:]...)
	em := make([]byte, size)
	em[1] = 1
	for i := 2; i < size-len(t)-1; i++ {
		em[i] = 0xff
	}
	copy(em[size-len(t):], t)
	s := new(big.Int).Exp(new(big.Int).SetBytes(em), k.d, k.n)
	return s.FillBytes(make([]byte, size))
}

// ---- EC, Ed25519, ML-DSA keys from the seed ----

type joseEC struct {
	curve elliptic.Curve
	d     *big.Int
	x, y  *big.Int
}

func joseScalar(rng *rand.Rand, curve elliptic.Curve) *big.Int {
	n := curve.Params().N
	size := (n.BitLen() + 7) / 8
	buf := make([]byte, size)
	for {
		for i := range buf {
			buf[i] = byte(rng.Uint32())
		}
		d := new(big.Int).SetBytes(buf)
		if n.BitLen()%8 != 0 {
			d.Rsh(d, uint(8-n.BitLen()%8))
		}
		if d.Sign() > 0 && d.Cmp(n) < 0 {
			return d
		}
	}
}

func joseBaseMult(t *testing.T, curve elliptic.Curve, d *big.Int) (x, y *big.Int) {
	t.Helper()
	size := (curve.Params().N.BitLen() + 7) / 8
	pk, err := ecdsa.ParseRawPrivateKey(curve, d.FillBytes(make([]byte, size)))
	if err != nil {
		t.Fatal(err)
	}
	return pk.X, pk.Y
}

func joseGenEC(t *testing.T, rng *rand.Rand, curve elliptic.Curve) joseEC {
	d := joseScalar(rng, curve)
	x, y := joseBaseMult(t, curve, d)
	return joseEC{curve: curve, d: d, x: x, y: y}
}

// es256: (r, s) over P-256 with a seeded nonce.
func (k joseEC) es256(t *testing.T, rng *rand.Rand, input []byte) (r, s *big.Int) {
	t.Helper()
	n := k.curve.Params().N
	h := sha256.Sum256(input)
	z := new(big.Int).SetBytes(h[:])
	for {
		kk := joseScalar(rng, k.curve)
		rx, _ := joseBaseMult(t, k.curve, kk)
		r = new(big.Int).Mod(rx, n)
		if r.Sign() == 0 {
			continue
		}
		s = new(big.Int).Mul(r, k.d)
		s.Add(s, z)
		s.Mul(s, new(big.Int).ModInverse(kk, n))
		s.Mod(s, n)
		if s.Sign() == 0 {
			continue
		}
		return r, s
	}
}

func joseRS(r, s *big.Int) []byte {
	out := make([]byte, 64)
	r.FillBytes(out[:32])
	s.FillBytes(out[32:])
	return out
}

func joseEd(rng *rand.Rand) ed25519.PrivateKey {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(rng.Uint32())
	}
	return ed25519.NewKeyFromSeed(seed)
}

func joseMLDSA(t *testing.T, rng *rand.Rand, params mldsa.Parameters) (seed []byte, pub []byte, key *mldsa.PrivateKey) {
	t.Helper()
	seed = make([]byte, 32)
	for i := range seed {
		seed[i] = byte(rng.Uint32())
	}
	key, err := mldsa.NewPrivateKey(params, seed)
	if err != nil {
		t.Fatal(err)
	}
	return seed, key.PublicKey().Bytes(), key
}

// ---- JSON / base64 helpers ----

var joseB64 = base64.RawURLEncoding

func joseU(b []byte) string { return joseB64.EncodeToString(b) }

func joseJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func joseRSAJWK(kid string, k joseRSA, extra map[string]any) map[string]any {
	m := map[string]any{"kty": "RSA", "kid": kid, "n": joseU(k.n.Bytes()), "e": joseU(k.e.Bytes())}
	for a, b := range extra {
		m[a] = b
	}
	return m
}

func joseFixed(v *big.Int, size int) []byte { return v.FillBytes(make([]byte, size)) }

func joseECJWK(kid string, k joseEC, extra map[string]any) map[string]any {
	size := (k.curve.Params().BitSize + 7) / 8
	m := map[string]any{"kty": "EC", "kid": kid, "crv": k.curve.Params().Name,
		"x": joseU(joseFixed(k.x, size)), "y": joseU(joseFixed(k.y, size))}
	for a, b := range extra {
		m[a] = b
	}
	return m
}

// A body (a JWKS answer, a payload) as segments: text when valid UTF-8,
// else hex, repeated count times (count 0 = once).
type joseSeg struct {
	Text  string `json:"text,omitempty"`
	Hex   string `json:"hex,omitempty"`
	Count int    `json:"count,omitempty"`
}

func joseSegs(b []byte) []joseSeg {
	if len(b) == 0 {
		return []joseSeg{}
	}
	if utf8.Valid(b) {
		return []joseSeg{{Text: string(b)}}
	}
	return []joseSeg{{Hex: hex.EncodeToString(b)}}
}

func joseJoin(t testing.TB, segs []joseSeg) []byte {
	t.Helper()
	var b bytes.Buffer
	for _, s := range segs {
		one := []byte(s.Text)
		if s.Hex != "" {
			var err error
			if one, err = hex.DecodeString(s.Hex); err != nil {
				t.Fatal(err)
			}
		}
		for range max(s.Count, 1) {
			b.Write(one)
		}
	}
	return b.Bytes()
}

// ---- the scripted fetcher ----

type joseAnswer struct {
	Status   int       `json:"status,omitempty"`
	Location string    `json:"location,omitempty"`
	Body     []joseSeg `json:"body,omitempty"`
	Err      string    `json:"err,omitempty"`   // the RoundTripper's error
	Block    bool      `json:"block,omitempty"` // held until the step's waiters are in
}

type joseFetch struct {
	Method string `json:"method"`
	URL    string `json:"url"`
	Accept string `json:"accept"`
}

type joseRT struct {
	t       *testing.T
	mu      sync.Mutex
	answers []joseAnswer
	next    int
	fetches []joseFetch
	entered chan struct{}
	release chan struct{}
}

func (rt *joseRT) RoundTrip(req *http.Request) (*http.Response, error) {
	rt.mu.Lock()
	if rt.next >= len(rt.answers) {
		rt.mu.Unlock()
		rt.t.Errorf("jose: unscripted fetch of %s", req.URL)
		return nil, errors.New("unscripted")
	}
	a := rt.answers[rt.next]
	rt.next++
	rt.fetches = append(rt.fetches, joseFetch{Method: req.Method, URL: req.URL.String(), Accept: req.Header.Get("Accept")})
	rt.mu.Unlock()
	if a.Block {
		rt.entered <- struct{}{}
		<-rt.release
	}
	if a.Err != "" {
		return nil, errors.New(a.Err)
	}
	body := joseJoin(rt.t, a.Body)
	h := http.Header{}
	if a.Location != "" {
		h.Set("Location", a.Location)
	}
	return &http.Response{StatusCode: a.Status, Status: fmt.Sprintf("%d x", a.Status), Header: h,
		Body: io.NopCloser(bytes.NewReader(body)), ContentLength: int64(len(body)), Request: req}, nil
}

func (rt *joseRT) take() []joseFetch {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	f := rt.fetches
	rt.fetches = nil
	if f == nil {
		f = []joseFetch{}
	}
	return f
}

type joseClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *joseClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

var joseEpoch = time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)

func joseKeySet(t *testing.T, rt *joseRT, clock *joseClock) *keySet {
	return &keySet{url: joseJWKSURL, hc: jwksClient(&http.Client{Transport: rt}), now: clock.Now}
}

// joseVerdict: VerifySignature's payload (hex) or error text.
type joseVerdict struct {
	Payload *string `json:"payload,omitempty"`
	Err     *string `json:"err,omitempty"`
}

func joseResult(payload []byte, err error) joseVerdict {
	if err != nil {
		s := err.Error()
		return joseVerdict{Err: &s}
	}
	s := hex.EncodeToString(payload)
	return joseVerdict{Payload: &s}
}

// joseCheckToken: Check's token part (after the length and shape checks):
// go-oidc's Verify as Check configures it, then the gate's claims decode.
func joseCheckToken(ks oidc.KeySet, issuer, tok string) error {
	verifier := oidc.NewVerifier(issuer, ks, &oidc.Config{
		SupportedSigningAlgs: []string{oidc.RS256, oidc.ES256},
		SkipClientIDCheck:    true,
		SkipExpiryCheck:      true,
		Now:                  func() time.Time { return joseEpoch },
	})
	idt, err := verifier.Verify(context.Background(), tok)
	if err != nil {
		return err
	}
	var c claims
	return idt.Claims(&c)
}

// ---- the generator ----

type joseFixtures struct {
	rsa              map[string]joseRSA
	ec1, ec2, ec384  joseEC
	ec521, ec224     joseEC
	ed               ed25519.PrivateKey
	mlSeed, mlPub    []byte
	ml65Pub, ml87Pub []byte
	ml               *mldsa.PrivateKey
	certs            map[string][]byte
}

func joseCert(t *testing.T, ca joseRSA, serial int64, pub any) []byte {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: fmt.Sprintf("jose fixture %d", serial)},
		NotBefore:    time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:     time.Date(2036, 1, 1, 0, 0, 0, 0, time.UTC),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.NewChaCha8([32]byte{byte(serial)}), tmpl, tmpl, pub, ca.private(t))
	if err != nil {
		t.Fatalf("jose: cert %d: %v", serial, err)
	}
	return der
}

func TestOracleJOSE(t *testing.T) {
	seed := oracleSeed(t)
	fx, keys := joseKeys(t)
	writeVectors(t, "jose_keys", map[string]any{"fixture": joseMarker, "keys": fx})
	if os.Getenv("MCP_GATE_ORACLE_KEYGEN") == "1" {
		return
	}

	rng := rand.New(rand.NewPCG(seed, 0x6a6f7365))
	f := &joseFixtures{rsa: keys}
	f.ec1 = joseGenEC(t, rng, elliptic.P256())
	f.ec2 = joseGenEC(t, rng, elliptic.P256())
	f.ec384 = joseGenEC(t, rng, elliptic.P384())
	f.ec521 = joseGenEC(t, rng, elliptic.P521())
	f.ec224 = joseGenEC(t, rng, elliptic.P224())
	f.ed = joseEd(rng)
	f.mlSeed, f.mlPub, f.ml = joseMLDSA(t, rng, mldsa.MLDSA44())
	_, f.ml65Pub, _ = joseMLDSA(t, rng, mldsa.MLDSA65())
	_, f.ml87Pub, _ = joseMLDSA(t, rng, mldsa.MLDSA87())
	ca := keys["r2048a"]
	ecPub := func(k joseEC) *ecdsa.PublicKey { return &ecdsa.PublicKey{Curve: k.curve, X: k.x, Y: k.y} }
	f.certs = map[string][]byte{
		"r2048a": joseCert(t, ca, 1, &rsa.PublicKey{N: ca.n, E: 65537}),
		"r2048b": joseCert(t, ca, 2, &rsa.PublicKey{N: keys["r2048b"].n, E: 65537}),
		"ec1":    joseCert(t, ca, 3, ecPub(f.ec1)),
		"ec224":  joseCert(t, ca, 4, ecPub(f.ec224)),
		"ed":     joseCert(t, ca, 5, f.ed.Public()),
		"ml":     joseCert(t, ca, 6, f.ml.PublicKey()),
	}

	writeVectors(t, "jwks", joseJWKSVectors(t, f))
	writeVectors(t, "jws", joseJWSVectors(t, f, rng))
	writeVectors(t, "claims", joseClaimsVectors(t))
	writeVectors(t, "keyset", joseKeysetVectors(t, f, rng))
}

// ---- keyset heads ----

// joseHead: one raw JWKS answer through the gate's own client
// (jwksClient(nil): the real net/http transport) on a loopback listener,
// then VerifySignature of a token the set verifies. Task 20 fix round
// (CI run 52155347613): header lines with a CR at a line edge, which
// textproto's private trim keeps (SP and HT only), so Go refuses the
// answer; the clean and OWS-only shapes are read, a CR inside a key or
// value is refused. The listener's address is "HOST" in the texts.
type joseHead struct {
	Name   string      `json:"name"`
	Answer string      `json:"answer"` // hex
	Out    joseVerdict `json:"out"`
	Logs   []string    `json:"logs"`
}

func joseKeysetHeads(t *testing.T, tok, set string) []joseHead {
	st := "HTTP/1.1 200 OK\r\n"
	lf := "HTTP/1.1 200 OK\n"
	cl := fmt.Sprintf("Content-Length: %d", len(set))
	variants := []struct{ name, head string }{
		{"lead_cr_key", st + "\rX: y\r\n" + cl + "\r\n\r\n"},
		{"lead_cr_cl_key", st + "X: y\r\n\r" + cl + "\r\n\r\n"},
		{"trail_cr_value", st + "X: 1\r\r\n" + cl + "\r\n\r\n"},
		{"trail_cr_cl", st + cl + "\r\r\n\r\n"},
		{"trail_cr_te", st + "Transfer-Encoding: chunked\r\r\n\r\n"},
		{"fold_trail_cr", st + "X: a\r\n b\r\r\n" + cl + "\r\n\r\n"},
		{"fold_lead_cr", st + "X: a\r\n \rb\r\n" + cl + "\r\n\r\n"},
		{"lf_only_lead_cr_key", lf + "\rX: y\n" + cl + "\n\n"},
		{"lf_only_trail_cr", lf + "X: 1\r\r\n" + cl + "\n\n"},
		{"ok_clean", st + "X: y\r\n" + cl + "\r\n\r\n"},
		{"ok_chunked", st + "Transfer-Encoding: chunked\r\n\r\n"},
		{"ok_ows_edges", st + "X: \t y \t\r\n" + cl + " \t\r\n\r\n"},
		{"mid_cr_key", st + "X-Pr\robe: y\r\n" + cl + "\r\n\r\n"},
		{"mid_cr_value", st + "X: a\rb\r\n" + cl + "\r\n\r\n"},
	}
	clock := &joseClock{now: joseEpoch}
	var out []joseHead
	for _, v := range variants {
		body := set
		if strings.Contains(v.head, "chunked") {
			body = fmt.Sprintf("%x\r\n%s\r\n0\r\n\r\n", len(set), set)
		}
		answer := v.head + body
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			// The request head, then the answer, then close.
			var head []byte
			b := make([]byte, 1)
			for !bytes.HasSuffix(head, []byte("\r\n\r\n")) {
				if _, err := c.Read(b); err != nil {
					return
				}
				head = append(head, b[0])
			}
			_, _ = io.WriteString(c, answer)
		}()
		addr := ln.Addr().String()
		ks := &keySet{url: "http://" + addr + "/certs", hc: jwksClient(nil), now: clock.Now}
		var logs []string
		var logMu sync.Mutex
		old := logf
		logf = func(format string, args ...any) {
			logMu.Lock()
			logs = append(logs, strings.ReplaceAll(fmt.Sprintf(format, args...), addr, "HOST"))
			logMu.Unlock()
		}
		p, verr := ks.VerifySignature(context.Background(), tok)
		logf = old
		_ = ln.Close()
		<-done
		res := joseResult(p, verr)
		if res.Err != nil {
			s := strings.ReplaceAll(*res.Err, addr, "HOST")
			res.Err = &s
		}
		logMu.Lock()
		if logs == nil {
			logs = []string{}
		}
		out = append(out, joseHead{Name: v.name, Answer: hex.EncodeToString([]byte(answer)), Out: res, Logs: logs})
		logMu.Unlock()
	}
	return out
}

// ---- jwks ----

type joseKeyOut struct {
	Kid  string `json:"kid"`
	Use  string `json:"use"`
	Alg  string `json:"alg"`
	Type string `json:"type"` // %T of Key
	// The public material: RSA n (hex) and e; EC crv, x, y; Ed25519 x;
	// ML-DSA the parameter set and the sha256 of the encoding.
	N     string `json:"n,omitempty"`
	E     int    `json:"e,omitempty"`
	Crv   string `json:"crv,omitempty"`
	X     string `json:"x,omitempty"`
	Y     string `json:"y,omitempty"`
	Certs int    `json:"certs"`
}

type joseFind struct {
	Kid   string `json:"kid"`
	Alg   string `json:"alg"`
	Index int    `json:"index"` // into keys, or -1
}

func joseDescribe(t *testing.T, keys []josekey) []joseKeyOut {
	out := []joseKeyOut{}
	for _, k := range keys {
		o := joseKeyOut{Kid: k.KeyID, Use: k.Use, Alg: k.Algorithm, Type: fmt.Sprintf("%T", k.Key), Certs: len(k.Certificates)}
		switch p := k.Key.(type) {
		case *rsa.PublicKey:
			o.N, o.E = p.N.Text(16), p.E
		case *ecdsa.PublicKey:
			size := (p.Curve.Params().BitSize + 7) / 8
			o.Crv, o.X, o.Y = p.Curve.Params().Name, hex.EncodeToString(joseFixed(p.X, size)), hex.EncodeToString(joseFixed(p.Y, size))
		case ed25519.PublicKey:
			o.X = hex.EncodeToString(p)
		case *mldsa.PublicKey:
			h := sha256.Sum256(p.Bytes())
			o.Crv, o.X = p.Parameters().String(), hex.EncodeToString(h[:])
		default:
			t.Fatalf("jose: kept key of type %T", k.Key)
		}
		out = append(out, o)
	}
	return out
}

func joseFinds(k *keySet) []joseFind {
	out := []joseFind{}
	seen := map[string]bool{}
	for _, key := range k.keys {
		if seen[key.KeyID] {
			continue
		}
		seen[key.KeyID] = true
		for _, alg := range []string{"RS256", "ES256"} {
			idx := -1
			if got, ok := k.find(key.KeyID, alg); ok {
				for i, c := range k.keys {
					if c.KeyID == key.KeyID && c.Key == got {
						idx = i
						break
					}
				}
			}
			out = append(out, joseFind{Kid: key.KeyID, Alg: alg, Index: idx})
		}
	}
	return out
}

func joseJWKSVectors(t *testing.T, f *joseFixtures) map[string]any {
	type jcase struct {
		Name   string       `json:"name"`
		Status int          `json:"status"`
		Body   []joseSeg    `json:"body"`
		Err    *string      `json:"err,omitempty"`
		Keys   []joseKeyOut `json:"keys,omitempty"`
		Find   []joseFind   `json:"find,omitempty"`
	}
	var cases []jcase
	r := f.rsa
	r1 := joseRSAJWK("r1", r["r2048a"], nil)
	r2 := joseRSAJWK("r2", r["r2048b"], nil)
	e1 := joseECJWK("e1", f.ec1, nil)
	set := func(keys ...any) string { return joseJSON(t, map[string]any{"keys": keys}) }
	raw := func(s string) []joseSeg { return joseSegs([]byte(s)) }
	run := func(name string, status int, body []joseSeg) {
		rt := &joseRT{t: t, answers: []joseAnswer{{Status: status, Body: body}}}
		k := joseKeySet(t, rt, &joseClock{now: joseEpoch})
		keys, err := k.fetch(context.Background())
		c := jcase{Name: name, Status: status, Body: body}
		if err != nil {
			s := err.Error()
			c.Err = &s
		} else {
			k.keys = keys
			c.Keys = joseDescribe(t, keys)
			c.Find = joseFinds(k)
		}
		cases = append(cases, c)
	}
	add := func(name, body string) { run(name, 200, raw(body)) }
	with := func(m map[string]any, kv ...any) map[string]any {
		out := map[string]any{}
		for a, b := range m {
			out[a] = b
		}
		for i := 0; i+1 < len(kv); i += 2 {
			if kv[i+1] == nil {
				delete(out, kv[i].(string))
				continue
			}
			out[kv[i].(string)] = kv[i+1]
		}
		return out
	}
	jsonNull := json.RawMessage("null")

	// The container (stdlib decode).
	add("empty_object", `{}`)
	add("keys_empty", `{"keys":[]}`)
	add("keys_null", `{"keys":null}`)
	add("top_null", `null`)
	add("top_array", `[]`)
	add("top_string", `"x"`)
	add("top_number", `1`)
	add("keys_object", `{"keys":{}}`)
	add("keys_string", `{"keys":"x"}`)
	add("keys_null_element", `{"keys":[null]}`)
	add("keys_number_element", `{"keys":[1]}`)
	add("keys_case_folded", `{"Keys":[`+joseJSON(t, r1)+`]}`)
	add("keys_kelvin_k", "{\"\u212aeys\":["+joseJSON(t, r1)+"]}")
	add("keys_duplicated", `{"keys":[`+joseJSON(t, r1)+`],"keys":[`+joseJSON(t, r2)+`]}`)
	add("keys_duplicated_shorter", `{"keys":[`+joseJSON(t, r1)+`,`+joseJSON(t, r2)+`],"keys":[`+joseJSON(t, e1)+`]}`)
	add("keys_duplicated_first_bad", `{"keys":[{"kty":"RSA"}],"keys":[`+joseJSON(t, r1)+`]}`)
	add("trailing_garbage", set(r1)+`x`)
	add("trailing_value", set(r1)+` {}`)
	add("leading_bom", "\ufeff"+set(r1))
	add("whitespace_around", " \n\t"+set(r1)+"\r\n ")
	add("unknown_fields", `{"other":{"a":[1,2,{"b":null}]},"keys":[`+joseJSON(t, r1)+`]}`)
	add("invalid_utf8_unknown_field", "{\"x\":\"\xff\xfe\",\"keys\":["+joseJSON(t, r1)+"]}")
	add("deep_unknown_field_10000", `{"x":`+strings.Repeat("[", 9999)+strings.Repeat("]", 9999)+`,"keys":[]}`)
	add("deep_unknown_field_10001", `{"x":`+strings.Repeat("[", 10000)+strings.Repeat("]", 10000)+`,"keys":[]}`)
	add("not_json", `keys`)
	add("truncated", set(r1)[:40])
	run("status_500", 500, raw(set(r1)))
	run("status_204", 204, raw(""))
	run("status_201", 201, raw(set(r1)))
	run("status_302", 302, raw(set(r1)))
	add("empty_body", ``)

	// Sizes: exactly 1 MiB is read; one byte more is refused.
	pad := func(n int) []joseSeg {
		s := set(r1)
		return []joseSeg{{Text: s[:len(s)-1]}, {Text: " ", Count: n - len(s)}, {Text: "}"}}
	}
	run("size_1mib", 200, pad(1<<20))
	run("size_1mib_plus_1", 200, pad(1<<20+1))

	// One JWK (jose16 per key, the IsPublic && Valid filter).
	one := func(name string, k any) { add(name, set(k)) }
	one("rsa_ok", r1)
	one("rsa_use_sig_alg_rs256", with(r1, "use", "sig", "alg", "RS256"))
	one("rsa_use_enc", with(r1, "use", "enc"))
	one("rsa_alg_ps256", with(r1, "alg", "PS256"))
	one("rsa_alg_es256", with(r1, "alg", "ES256"))
	one("rsa_use_upper", with(r1, "use", "SIG"))
	one("rsa_key_ops", with(r1, "key_ops", []string{"sign", "verify"}))
	one("rsa_kid_empty", with(r1, "kid", ""))
	one("rsa_kid_missing", with(r1, "kid", nil))
	one("rsa_kid_number", with(r1, "kid", 1))
	one("rsa_kid_null", with(r1, "kid", jsonNull))
	one("rsa_use_number", with(r1, "use", 1))
	one("rsa_n_missing", with(r1, "n", nil))
	one("rsa_e_missing", with(r1, "e", nil))
	one("rsa_n_empty", with(r1, "n", ""))
	one("rsa_n_null", with(r1, "n", jsonNull))
	one("rsa_e_empty", with(r1, "e", ""))
	one("rsa_n_number", with(r1, "n", 5))
	one("rsa_n_padded", with(r1, "n", base64.URLEncoding.EncodeToString(r["r2048a"].n.Bytes())))
	one("rsa_n_std_alphabet", with(r1, "n", strings.ReplaceAll(strings.ReplaceAll(r1["n"].(string), "-", "+"), "_", "/")+"+/"))
	one("rsa_n_leading_zero", with(r1, "n", joseU(append([]byte{0}, r["r2048a"].n.Bytes()...))))
	one("rsa_n_newlines", with(r1, "n", r1["n"].(string)[:10]+"\r\n"+r1["n"].(string)[10:]))
	nTail := r1["n"].(string)
	nBits := []byte(nTail)
	// 2048 bits = 256 bytes: 342 symbols, the last carrying 4 bits of
	// padding; flip one of them.
	last := strings.IndexByte("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_", nBits[len(nBits)-1])
	nBits[len(nBits)-1] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"[last|1]
	one("rsa_n_trailing_bits", with(r1, "n", string(nBits)))
	for _, e := range []struct {
		name string
		e    []byte
	}{
		{"0", []byte{0}}, {"1", []byte{1}}, {"2", []byte{2}}, {"3", []byte{3}}, {"4", []byte{4}},
		{"65536", []byte{1, 0, 0}}, {"65537_leading_zero", []byte{0, 1, 0, 1}},
		{"2p31m1", []byte{0x7f, 0xff, 0xff, 0xff}}, {"2p31", []byte{0x80, 0, 0, 0}}, {"2p32p1", []byte{1, 0, 0, 0, 1}},
		{"2p33m1", []byte{1, 0xff, 0xff, 0xff, 0xff}}, {"2p63m1", []byte{0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}},
		{"2p63", []byte{0x80, 0, 0, 0, 0, 0, 0, 0}}, {"huge", bytes.Repeat([]byte{0xff}, 16)},
	} {
		one("rsa_e_"+e.name, with(r1, "e", joseU(e.e)))
	}
	for _, name := range []string{"r1024", "r2047", "r3072", "r4096", "r4097", "r8192", "r16384"} {
		one("rsa_size_"+name, joseRSAJWK(name, r[name], nil))
	}
	for _, name := range []string{"e3", "e2p31m1", "e2p31p1", "e2p32p1", "e2p33m1", "e2p61m1"} {
		one("rsa_exponent_"+name, joseRSAJWK(name, r[name], nil))
	}
	nEven := new(big.Int).Add(r["r2048a"].n, big.NewInt(1))
	one("rsa_n_even", with(r1, "n", joseU(nEven.Bytes())))

	// RSA private keys (accepted ones are dropped: not public).
	rp := func(k joseRSA) map[string]any {
		one := big.NewInt(1)
		dp := new(big.Int).Mod(k.d, new(big.Int).Sub(k.p, one))
		dq := new(big.Int).Mod(k.d, new(big.Int).Sub(k.q, one))
		qi := new(big.Int).ModInverse(k.q, k.p)
		return joseRSAJWK("RDSECRET1-rsa-private", k, map[string]any{"d": joseU(k.d.Bytes()), "p": joseU(k.p.Bytes()),
			"q": joseU(k.q.Bytes()), "dp": joseU(dp.Bytes()), "dq": joseU(dq.Bytes()), "qi": joseU(qi.Bytes())})
	}
	ka := r["r2048a"]
	priv := rp(ka)
	one("rsa_private_ok", priv)
	add("rsa_private_with_public", set(priv, r1))
	one("rsa_private_no_crt", with(priv, "dp", nil, "dq", nil, "qi", nil))
	one("rsa_private_dp_only", with(priv, "dq", nil, "qi", nil))
	one("rsa_private_d_only", with(priv, "p", nil, "q", nil, "dp", nil, "dq", nil, "qi", nil))
	one("rsa_private_no_q", with(priv, "q", nil))
	one("rsa_private_d_empty", with(priv, "d", ""))
	one("rsa_private_p_swapped", with(priv, "p", priv["q"], "q", priv["p"], "dp", nil, "dq", nil, "qi", nil))
	one("rsa_private_p_swapped_crt", with(priv, "p", priv["q"], "q", priv["p"], "dp", priv["dq"], "dq", priv["dp"],
		"qi", joseU(new(big.Int).ModInverse(ka.p, ka.q).Bytes())))
	one("rsa_private_pq_wrong", with(priv, "q", joseU(r["r2048b"].q.Bytes())))
	one("rsa_private_d_plus_2", with(priv, "d", joseU(new(big.Int).Add(ka.d, big.NewInt(2)).Bytes()), "dp", nil, "dq", nil, "qi", nil))
	one("rsa_private_d_plus_2_crt", with(priv, "d", joseU(new(big.Int).Add(ka.d, big.NewInt(2)).Bytes())))
	one("rsa_private_d_ge_n", with(priv, "d", joseU(new(big.Int).Add(ka.d, ka.n).Bytes()), "dp", nil, "dq", nil, "qi", nil))
	lam := func() *big.Int {
		one := big.NewInt(1)
		pm1, qm1 := new(big.Int).Sub(ka.p, one), new(big.Int).Sub(ka.q, one)
		return new(big.Int).Div(new(big.Int).Mul(pm1, qm1), new(big.Int).GCD(nil, nil, pm1, qm1))
	}()
	one("rsa_private_d_plus_lambda", with(priv, "d", joseU(new(big.Int).Add(ka.d, lam).Bytes())))
	one("rsa_private_dp_wrong", with(priv, "dp", joseU(big.NewInt(3).Bytes())))
	one("rsa_private_dp_ge_pm1", with(priv, "dp", joseU(new(big.Int).Add(new(big.Int).Mod(ka.d, new(big.Int).Sub(ka.p, big.NewInt(1))), new(big.Int).Sub(ka.p, big.NewInt(1))).Bytes())))
	one("rsa_private_qi_wrong", with(priv, "qi", joseU(big.NewInt(5).Bytes())))
	one("rsa_private_qi_ge_p", with(priv, "qi", joseU(new(big.Int).Add(new(big.Int).ModInverse(ka.q, ka.p), ka.p).Bytes())))
	one("rsa_private_qi_zero", with(priv, "qi", ""))
	one("rsa_private_e3", rp(r["e3"]))
	one("rsa_private_e2p31p1", rp(r["e2p31p1"]))
	one("rsa_private_1024", rp(r["r1024"]))
	one("rsa_private_4097", rp(r["r4097"]))
	// Tiny keys whose p − 1 and q − 1 are at most e (bigmod then
	// multiplies e unreduced).
	tiny := func(p, q, e int64) joseRSA {
		k := joseRSA{name: "tiny", p: big.NewInt(p), q: big.NewInt(q), e: big.NewInt(e)}
		k.n = new(big.Int).Mul(k.p, k.q)
		phi := new(big.Int).Mul(new(big.Int).Sub(k.p, big.NewInt(1)), new(big.Int).Sub(k.q, big.NewInt(1)))
		k.d = new(big.Int).ModInverse(k.e, phi)
		return k
	}
	one("rsa_private_tiny_61_53_e65537", rp(tiny(61, 53, 65537)))
	one("rsa_private_tiny_257_263_e65537", rp(tiny(257, 263, 65537)))
	one("rsa_private_tiny_65521_65519_e2p31m1", rp(tiny(65521, 65519, 2147483647)))
	one("rsa_private_tiny_257_263_e65537_no_crt", with(rp(tiny(257, 263, 65537)), "dp", nil, "dq", nil, "qi", nil))
	one("rsa_private_tiny_257_263_dp_wrong", with(rp(tiny(257, 263, 65537)), "dp", joseU(big.NewInt(3).Bytes())))

	// EC.
	one("ec_p256_ok", e1)
	one("ec_p384_ok", joseECJWK("e384", f.ec384, nil))
	one("ec_p521_ok", joseECJWK("e521", f.ec521, nil))
	one("ec_alg_es256_use_sig", with(e1, "alg", "ES256", "use", "sig"))
	one("ec_crv_p224", with(e1, "crv", "P-224"))
	one("ec_crv_lower", with(e1, "crv", "p-256"))
	one("ec_crv_missing", with(e1, "crv", nil))
	one("ec_x_missing", with(e1, "x", nil))
	one("ec_y_null", with(e1, "y", jsonNull))
	x1, y1 := joseFixed(f.ec1.x, 32), joseFixed(f.ec1.y, 32)
	one("ec_x_short", with(e1, "x", joseU(x1[1:])))
	one("ec_x_long", with(e1, "x", joseU(append([]byte{0}, x1...))))
	one("ec_y_short_leading_zero_stripped", with(e1, "y", joseU(new(big.Int).SetBytes(y1).Bytes())))
	yOff := new(big.Int).Add(f.ec1.y, big.NewInt(1))
	one("ec_off_curve", with(e1, "y", joseU(joseFixed(yOff, 32))))
	pP := elliptic.P256().Params().P
	one("ec_x_eq_p", with(e1, "x", joseU(joseFixed(pP, 32))))
	one("ec_y_plus_p_overflow", with(e1, "y", joseU(bytes.Repeat([]byte{0xff}, 32))))
	yNeg := new(big.Int).Sub(pP, f.ec1.y)
	one("ec_y_negated", with(e1, "y", joseU(joseFixed(yNeg, 32))))
	one("ec_zero_point", with(e1, "x", joseU(make([]byte, 32)), "y", joseU(make([]byte, 32))))
	one("ec_p256_coords_on_p384", with(e1, "crv", "P-384"))
	ecPriv := with(e1, "kid", "RDSECRET1-ec-private", "d", joseU(joseFixed(f.ec1.d, 32)))
	one("ec_private_ok", ecPriv)
	one("ec_private_d_short", with(ecPriv, "d", joseU(joseFixed(f.ec1.d, 32)[1:])))
	one("ec_private_d_zero", with(ecPriv, "d", joseU(make([]byte, 32))))
	one("ec_private_d_other", with(ecPriv, "d", joseU(joseFixed(f.ec2.d, 32))))
	one("ec_private_off_curve", with(ecPriv, "y", joseU(joseFixed(yOff, 32))))
	one("ec_private_p521", joseECJWK("RDSECRET1-ec521", f.ec521, map[string]any{"d": joseU(joseFixed(f.ec521.d, 66))}))
	one("ec_private_d_empty", with(ecPriv, "d", ""))

	// OKP.
	edPub := f.ed.Public().(ed25519.PublicKey)
	ed := map[string]any{"kty": "OKP", "crv": "Ed25519", "kid": "ed", "x": joseU(edPub)}
	one("okp_ed25519_ok", ed)
	one("okp_x_short", with(ed, "x", joseU(edPub[1:])))
	one("okp_x_missing", with(ed, "x", nil))
	one("okp_weak_zero", with(ed, "x", joseU(make([]byte, 32))))
	weak := []byte{0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f}
	one("okp_weak_p_minus_1", with(ed, "x", joseU(weak)))
	one("okp_not_a_point", with(ed, "x", joseU(bytes.Repeat([]byte{0x02}, 31))))
	one("okp_crv_x25519", with(ed, "crv", "X25519"))
	one("okp_crv_missing", with(ed, "crv", nil))
	edPriv := with(ed, "kid", "RDSECRET1-ed-private", "d", joseU(f.ed.Seed()))
	one("okp_private_ok", edPriv)
	one("okp_private_wrong_x", with(edPriv, "x", joseU(joseEd(rand.New(rand.NewPCG(9, 9))).Public().(ed25519.PublicKey))))
	one("okp_private_d_short", with(edPriv, "d", joseU(f.ed.Seed()[1:])))
	one("okp_private_x_missing", with(edPriv, "x", nil))

	// oct.
	oct := map[string]any{"kty": "oct", "kid": "RDSECRET1-oct", "k": joseU([]byte("RDSECRET1 hmac key"))}
	one("oct_ok", oct)
	one("oct_k_empty", with(oct, "k", ""))
	one("oct_k_missing", with(oct, "k", nil))
	one("oct_with_x5c", with(oct, "x5c", []string{base64.StdEncoding.EncodeToString(f.certs["r2048a"])}))

	// AKP (ML-DSA).
	ml := map[string]any{"kty": "AKP", "alg": "ML-DSA-44", "kid": "ml", "pub": joseU(f.mlPub)}
	one("akp_mldsa44_ok", ml)
	one("akp_mldsa65_ok", with(ml, "alg", "ML-DSA-65", "pub", joseU(f.ml65Pub)))
	one("akp_mldsa87_ok", with(ml, "alg", "ML-DSA-87", "pub", joseU(f.ml87Pub)))
	one("akp_alg_missing", with(ml, "alg", nil))
	one("akp_alg_unknown", with(ml, "alg", "ML-DSA-99"))
	one("akp_alg_mismatch", with(ml, "alg", "ML-DSA-65"))
	one("akp_pub_missing", with(ml, "pub", nil))
	one("akp_pub_short", with(ml, "pub", joseU(f.mlPub[1:])))
	mlPriv := with(ml, "kid", "RDSECRET1-ml-private", "priv", joseU(f.mlSeed))
	one("akp_private_ok", mlPriv)
	one("akp_private_seed_short", with(mlPriv, "priv", joseU(f.mlSeed[1:])))
	one("akp_private_pub_short", with(mlPriv, "pub", joseU(f.mlPub[1:])))
	// R7 (accepted/): Rust can't derive pub from the seed, so a set
	// whose first fault is a right-length ML-DSA private key is empty
	// there. Go keeps r1 beside a matching pair and refuses a mismatch.
	badSeed := append([]byte(nil), f.mlSeed...)
	badSeed[0] ^= 1
	one("akp_private_seed_mismatch", with(mlPriv, "priv", joseU(badSeed)))
	add("akp_private_ok_beside_rsa", set(mlPriv, r1))
	add("akp_private_mismatch_beside_rsa", set(with(mlPriv, "priv", joseU(badSeed)), r1))
	// A saved type error before the AKP private key: Go refuses the set.
	add("akp_private_after_type_error", `{"keys":5,"keys":[`+joseJSON(t, mlPriv)+`]}`)
	one("akp_with_x5c", with(ml, "x5c", []string{base64.StdEncoding.EncodeToString(f.certs["ml"])}))
	one("akp_with_x5c_rsa", with(ml, "x5c", []string{base64.StdEncoding.EncodeToString(f.certs["r2048a"])}))

	// kty.
	one("kty_missing", with(r1, "kty", nil))
	one("kty_empty", with(r1, "kty", ""))
	one("kty_lower", with(r1, "kty", "rsa"))
	one("kty_unknown", with(r1, "kty", "XYZ"))
	one("kty_number", with(r1, "kty", 1))
	add("jwk_duplicate_kty", `{"keys":[{"kty":"RSA","kty":"RSA","kid":"r1","n":"`+r1["n"].(string)+`","e":"AQAB"}]}`)
	add("jwk_case_variant_kty_only", `{"keys":[{"Kty":"RSA","kid":"r1","n":"`+r1["n"].(string)+`","e":"AQAB"}]}`)
	add("jwk_case_variant_extra", `{"keys":[{"KTY":"EC","kty":"RSA","kid":"r1","n":"`+r1["n"].(string)+`","e":"AQAB"}]}`)
	add("jwk_inner_duplicate_unknown", `{"keys":[{"kty":"RSA","kid":"r1","n":"`+r1["n"].(string)+`","e":"AQAB","z":{"a":1,"a":2}}]}`)
	add("jwk_escaped_names", `{"keys":[{"\u006bty":"RSA","kid":"\u0072\u0031","n":"`+r1["n"].(string)+`","e":"AQAB"}]}`)
	add("jwk_invalid_utf8_kid", "{\"keys\":[{\"kty\":\"RSA\",\"kid\":\"r\xff\",\"n\":\""+r1["n"].(string)+"\",\"e\":\"AQAB\"}]}")
	add("jwk_not_object", `{"keys":["x"]}`)
	add("jwk_array", `{"keys":[[]]}`)

	// x5c, x5t, x5t#S256, x5u.
	c1 := base64.StdEncoding.EncodeToString(f.certs["r2048a"])
	s1 := sha1.Sum(f.certs["r2048a"])
	s256 := sha256.Sum256(f.certs["r2048a"])
	one("x5c_match", with(r1, "x5c", []string{c1}))
	one("x5c_mismatch", with(r1, "x5c", []string{base64.StdEncoding.EncodeToString(f.certs["r2048b"])}))
	one("x5c_chain_two", with(r1, "x5c", []string{c1, base64.StdEncoding.EncodeToString(f.certs["r2048b"])}))
	one("x5c_chain_bad_second", with(r1, "x5c", []string{c1, base64.StdEncoding.EncodeToString([]byte("not a cert"))}))
	one("x5c_empty", with(r1, "x5c", []string{}))
	one("x5c_null", with(r1, "x5c", jsonNull))
	one("x5c_string", with(r1, "x5c", c1))
	one("x5c_bad_base64", with(r1, "x5c", []string{"!!!"}))
	one("x5c_url_base64", with(r1, "x5c", []string{base64.URLEncoding.EncodeToString(f.certs["r2048a"])}))
	one("x5c_raw_std_base64", with(r1, "x5c", []string{base64.RawStdEncoding.EncodeToString(f.certs["r2048a"])}))
	one("x5c_newlines", with(r1, "x5c", []string{c1[:64] + "\n" + c1[64:]}))
	one("x5c_not_der", with(r1, "x5c", []string{base64.StdEncoding.EncodeToString([]byte("RDSECRET1 not der"))}))
	one("x5c_ec_match", with(e1, "x5c", []string{base64.StdEncoding.EncodeToString(f.certs["ec1"])}))
	one("x5c_ec_on_rsa", with(r1, "x5c", []string{base64.StdEncoding.EncodeToString(f.certs["ec1"])}))
	one("x5c_p224_on_ec", with(e1, "x5c", []string{base64.StdEncoding.EncodeToString(f.certs["ec224"])}))
	one("x5c_ed_match", with(ed, "x5c", []string{base64.StdEncoding.EncodeToString(f.certs["ed"])}))
	one("x5c_ed_on_rsa", with(r1, "x5c", []string{base64.StdEncoding.EncodeToString(f.certs["ed"])}))
	one("x5c_private_match", with(priv, "x5c", []string{c1}))
	one("x5c_okp_x25519", with(ed, "crv", "X25519", "x5c", []string{base64.StdEncoding.EncodeToString(f.certs["ed"])}))
	one("x5t_match", with(r1, "x5c", []string{c1}, "x5t", joseU(s1[:])))
	one("x5t_mismatch", with(r1, "x5c", []string{c1}, "x5t", joseU(make([]byte, 20))))
	one("x5t_hex_match", with(r1, "x5c", []string{c1}, "x5t", joseU([]byte(hex.EncodeToString(s1[:])))))
	one("x5t_hex_upper_match", with(r1, "x5c", []string{c1}, "x5t", joseU([]byte(strings.ToUpper(hex.EncodeToString(s1[:]))))))
	one("x5t_hex_bad", with(r1, "x5c", []string{c1}, "x5t", joseU([]byte(strings.Repeat("zz", 20)))))
	one("x5t_wrong_size", with(r1, "x5t", joseU(make([]byte, 19))))
	one("x5t_no_cert", with(r1, "x5t", joseU(make([]byte, 20))))
	one("x5t_bad_base64", with(r1, "x5t", "!!"))
	one("x5t_padded", with(r1, "x5t", base64.URLEncoding.EncodeToString(s1[:])))
	one("x5t_empty", with(r1, "x5t", ""))
	one("x5t256_match", with(r1, "x5c", []string{c1}, "x5t#S256", joseU(s256[:])))
	one("x5t256_mismatch", with(r1, "x5c", []string{c1}, "x5t#S256", joseU(make([]byte, 32))))
	one("x5t256_hex_match", with(r1, "x5c", []string{c1}, "x5t#S256", joseU([]byte(hex.EncodeToString(s256[:])))))
	one("x5t256_wrong_size", with(r1, "x5t#S256", joseU(make([]byte, 20))))
	one("x5t256_no_cert", with(r1, "x5t#S256", joseU(make([]byte, 32))))
	one("x5u_ok", with(r1, "x5u", "https://kc.test/certs"))
	one("x5u_relative", with(r1, "x5u", "certs"))
	one("x5u_bad_escape", with(r1, "x5u", "http://kc.test/%zz"))
	one("x5u_bad_ipv6", with(r1, "x5u", "http://[::1"))
	one("x5u_leading_colon", with(r1, "x5u", ":x"))
	one("x5u_control_char", with(r1, "x5u", "http://kc.test/\x01"))
	one("x5u_space_scheme", with(r1, "x5u", " http://x"))
	one("x5u_number", with(r1, "x5u", 1))

	// Sets.
	add("set_one_bad_key", set(r1, map[string]any{"kty": "RSA", "kid": "bad"}, e1))
	add("set_mixed_ok", set(r1, r2, e1, ed, ml, oct, priv, ecPriv, with(r1, "kid", "enc", "use", "enc")))
	add("set_duplicate_kids", set(with(e1, "kid", "dup"), with(r1, "kid", "dup"), with(r2, "kid", "dup")))
	add("set_duplicate_kids_alg_use", set(with(r1, "kid", "d2", "use", "enc"), with(r1, "kid", "d2", "alg", "RS512"), with(r2, "kid", "d2")))
	add("set_small_then_big", set(joseRSAJWK("sz", r["r1024"], nil), joseRSAJWK("sz", r["r2048b"], nil)))
	add("set_p384_then_p256", set(joseECJWK("pc", f.ec384, nil), joseECJWK("pc", f.ec2, nil)))
	return map[string]any{"url": joseJWKSURL, "cases": cases}
}

// ---- jws ----

type josekey = jose.JSONWebKey

func joseJWSVectors(t *testing.T, f *joseFixtures, rng *rand.Rand) map[string]any {
	r := f.rsa
	ka := r["r2048a"]
	keys := []any{
		joseRSAJWK("r1", ka, nil),
		joseRSAJWK("r2", r["r2048b"], nil),
		joseRSAJWK("r3", r["r3072"], nil),
		joseRSAJWK("r4", r["r4096"], nil),
		joseRSAJWK("small", r["r1024"], nil),
		joseRSAJWK("odd2047", r["r2047"], nil),
		joseRSAJWK("e3", r["e3"], nil),
		joseRSAJWK("e2p31m1", r["e2p31m1"], nil),
		joseRSAJWK("e2p31p1", r["e2p31p1"], nil),
		joseRSAJWK("e2p32p1", r["e2p32p1"], nil),
		joseRSAJWK("e2p33m1", r["e2p33m1"], nil),
		joseRSAJWK("e2p61m1", r["e2p61m1"], nil),
		joseRSAJWK("eeven", ka, map[string]any{"e": joseU([]byte{1, 0, 0})}),
		joseRSAJWK("neven", ka, map[string]any{"n": joseU(new(big.Int).Add(ka.n, big.NewInt(1)).Bytes())}),
		joseRSAJWK("enc1", ka, map[string]any{"use": "enc"}),
		joseRSAJWK("algpin", ka, map[string]any{"alg": "RS512"}),
		joseRSAJWK("algok", ka, map[string]any{"alg": "RS256", "use": "sig"}),
		joseRSAJWK("useSIG", ka, map[string]any{"use": "SIG"}),
		joseRSAJWK("rsaes", ka, map[string]any{"alg": "ES256"}),
		joseECJWK("dup", f.ec1, nil),
		joseRSAJWK("dup", ka, nil),
		joseECJWK("ec1", f.ec1, nil),
		joseECJWK("ec2", f.ec2, nil),
		joseECJWK("ec384", f.ec384, nil),
		joseECJWK("p256alg384", f.ec1, map[string]any{"alg": "ES384"}),
		map[string]any{"kty": "OKP", "crv": "Ed25519", "kid": "ed", "x": joseU(f.ed.Public().(ed25519.PublicKey))},
		map[string]any{"kty": "AKP", "alg": "ML-DSA-44", "kid": "ml", "pub": joseU(f.mlPub)},
		joseRSAJWK("", ka, nil),
	}
	jwks := joseJSON(t, map[string]any{"keys": keys})
	rt := &joseRT{t: t, answers: []joseAnswer{{Status: 200, Body: joseSegs([]byte(jwks))}}}
	clock := &joseClock{now: joseEpoch}
	ks := joseKeySet(t, rt, clock)
	loaded, err := ks.fetch(context.Background())
	if err != nil {
		t.Fatalf("jose: the jws key set: %v", err)
	}
	ks.keys, ks.fetched, ks.ok, ks.last = loaded, true, joseEpoch, joseEpoch
	rt.take()

	payload := []byte(joseJSON(t, map[string]any{"iss": joseIssuer, "typ": "Bearer", "azp": "c", "exp": 1798200000}))
	type wcase struct {
		Name   string      `json:"name"`
		Token  string      `json:"token"`
		Verify joseVerdict `json:"verify"`
		OIDCOk bool        `json:"oidc_ok"`
	}
	var cases []wcase
	addTok := func(name, tok string) {
		if !compactJWS.MatchString(tok) {
			t.Fatalf("jose: %s isn't compact JWS", name)
		}
		p, err := ks.VerifySignature(context.Background(), tok)
		if got := rt.take(); len(got) != 0 {
			t.Fatalf("jose: %s fetched", name)
		}
		c := wcase{Name: name, Token: tok, Verify: joseResult(p, err)}
		c.OIDCOk = joseCheckToken(ks, joseIssuer, tok) == nil
		rt.take()
		cases = append(cases, c)
	}
	rsTok := func(k joseRSA, header string, body []byte) string {
		in := joseU([]byte(header)) + "." + joseU(body)
		return in + "." + joseU(k.rs256([]byte(in)))
	}
	esSig := func(k joseEC, header string, body []byte) (string, *big.Int, *big.Int) {
		in := joseU([]byte(header)) + "." + joseU(body)
		rr, ss := k.es256(t, rng, []byte(in))
		return in, rr, ss
	}
	esTok := func(k joseEC, header string, body []byte) string {
		in, rr, ss := esSig(k, header, body)
		return in + "." + joseU(joseRS(rr, ss))
	}
	hRS := func(kid string) string { return `{"alg":"RS256","kid":"` + kid + `"}` }
	hES := func(kid string) string { return `{"alg":"ES256","kid":"` + kid + `"}` }

	// RS256 over the key sizes and exponents.
	addTok("rs256_r1", rsTok(ka, hRS("r1"), payload))
	addTok("rs256_r1_typ_jwt", rsTok(ka, `{"alg":"RS256","typ":"JWT","kid":"r1"}`, payload))
	addTok("rs256_r2", rsTok(r["r2048b"], hRS("r2"), payload))
	addTok("rs256_r3_3072", rsTok(r["r3072"], hRS("r3"), payload))
	addTok("rs256_r4_4096", rsTok(r["r4096"], hRS("r4"), payload))
	addTok("rs256_small_1024", rsTok(r["r1024"], hRS("small"), payload))
	addTok("rs256_odd_2047", rsTok(r["r2047"], hRS("odd2047"), payload))
	for _, e := range []string{"e3", "e2p31m1", "e2p31p1", "e2p32p1", "e2p33m1", "e2p61m1"} {
		addTok("rs256_exponent_"+e, rsTok(r[e], hRS(e), payload))
	}
	addTok("rs256_exponent_even", rsTok(ka, hRS("eeven"), payload))
	addTok("rs256_modulus_even", rsTok(ka, hRS("neven"), payload))
	addTok("rs256_wrong_key", rsTok(r["r2048b"], hRS("r1"), payload))
	addTok("rs256_use_enc", rsTok(ka, hRS("enc1"), payload))
	addTok("rs256_alg_pinned_rs512", rsTok(ka, hRS("algpin"), payload))
	addTok("rs256_alg_pinned_rs256", rsTok(ka, hRS("algok"), payload))
	addTok("rs256_use_upper", rsTok(ka, hRS("useSIG"), payload))
	addTok("rs256_key_alg_es256", rsTok(ka, hRS("rsaes"), payload))
	addTok("rs256_dup_kid", rsTok(ka, hRS("dup"), payload))
	addTok("rs256_kid_of_ec", rsTok(ka, hRS("ec1"), payload))
	addTok("rs256_kid_unknown", rsTok(ka, hRS("nope"), payload))
	addTok("rs256_kid_empty", rsTok(ka, hRS(""), payload))
	addTok("rs256_kid_missing", rsTok(ka, `{"alg":"RS256"}`, payload))
	addTok("rs256_kid_null", rsTok(ka, `{"alg":"RS256","kid":null}`, payload))
	addTok("rs256_kid_number", rsTok(ka, `{"alg":"RS256","kid":1}`, payload))
	addTok("rs256_kid_escaped", rsTok(ka, `{"alg":"RS256","kid":"\u0072\u0031"}`, payload))
	addTok("rs256_kid_invalid_utf8", rsTok(ka, "{\"alg\":\"RS256\",\"kid\":\"r1\xff\"}", payload))
	addTok("rs256_kid_case", rsTok(ka, hRS("R1"), payload))
	addTok("rs256_payload_other", rsTok(ka, hRS("r1"), []byte(`{"iss":"other"}`)))
	addTok("rs256_payload_not_json", rsTok(ka, hRS("r1"), []byte("RDSECRET1 not json \xff")))

	// RS256 signatures.
	good := rsTok(ka, hRS("r1"), payload)
	parts := strings.Split(good, ".")
	sig, _ := joseB64.DecodeString(parts[2])
	withSig := func(s []byte) string { return parts[0] + "." + parts[1] + "." + joseU(s) }
	addTok("rs256_sig_short", withSig(sig[1:]))
	addTok("rs256_sig_long", withSig(append(append([]byte{}, sig...), 0)))
	addTok("rs256_sig_leading_zero", withSig(append([]byte{0}, sig...)))
	addTok("rs256_sig_zero", withSig(make([]byte, len(sig))))
	addTok("rs256_sig_n", withSig(ka.n.Bytes()))
	addTok("rs256_sig_n_plus_s", withSig(new(big.Int).Add(new(big.Int).SetBytes(sig), ka.n).Bytes()))
	flip := append([]byte{}, sig...)
	flip[len(flip)-1] ^= 1
	addTok("rs256_sig_flipped", withSig(flip))
	addTok("rs256_payload_swapped", parts[0]+"."+joseU([]byte(`{"iss":"x"}`))+"."+parts[2])
	addTok("rs256_signed_other_alg", rsTok(ka, `{"alg":"RS384","kid":"r1"}`, payload))

	// Algorithms.
	for _, alg := range []string{"none", "HS256", "RS384", "RS512", "PS256", "ES384", "ES512", "EdDSA", "ML-DSA-44", "rs256", "RS256 ", "", "RSA256"} {
		h := joseJSON(t, map[string]any{"alg": alg, "kid": "r1"})
		addTok("alg_"+strings.NewReplacer(" ", "_space", "-", "_").Replace(strings.ToLower(alg))+"_"+fmt.Sprint(len(alg)), rsTok(ka, h, payload))
	}
	addTok("alg_missing", rsTok(ka, `{"kid":"r1"}`, payload))
	addTok("alg_null", rsTok(ka, `{"alg":null,"kid":"r1"}`, payload))
	addTok("alg_number", rsTok(ka, `{"alg":1,"kid":"r1"}`, payload))
	addTok("alg_array", rsTok(ka, `{"alg":["RS256"],"kid":"r1"}`, payload))
	addTok("alg_duplicate", rsTok(ka, `{"alg":"RS256","alg":"RS256","kid":"r1"}`, payload))
	addTok("alg_duplicate_other", rsTok(ka, `{"alg":"none","alg":"RS256","kid":"r1"}`, payload))
	addTok("alg_case_variant", rsTok(ka, `{"ALG":"RS256","kid":"r1"}`, payload))
	addTok("alg_case_variant_both", rsTok(ka, `{"ALG":"none","alg":"RS256","kid":"r1"}`, payload))
	addTok("alg_escaped_name", rsTok(ka, `{"\u0061lg":"RS256","kid":"r1"}`, payload))
	addTok("kid_duplicate", rsTok(ka, `{"alg":"RS256","kid":"r2","kid":"r1"}`, payload))
	addTok("hs256_with_rsa_kid", func() string {
		in := joseU([]byte(`{"alg":"HS256","kid":"r1"}`)) + "." + joseU(payload)
		return in + "." + joseU([]byte("RDSECRET1 hmac"))
	}())

	// Header shapes.
	for _, h := range []struct{ name, h string }{
		{"empty_object", `{}`}, {"null", `null`}, {"array", `[]`}, {"string", `"x"`}, {"number", `1`},
		{"trailing_garbage", hRS("r1") + `x`}, {"trailing_value", hRS("r1") + ` {}`}, {"bom", "\ufeff" + hRS("r1")},
		{"whitespace", " \n" + hRS("r1") + " \t"}, {"not_json", `alg`}, {"truncated", `{"alg":"RS256"`},
		{"invalid_utf8_value", "{\"alg\":\"RS256\",\"kid\":\"r1\",\"x\":\"\xff\"}"},
		{"deep_10000", `{"alg":"RS256","kid":"r1","x":` + strings.Repeat("[", 9999) + strings.Repeat("]", 9999) + `}`},
		{"deep_10001", `{"alg":"RS256","kid":"r1","x":` + strings.Repeat("[", 10000) + strings.Repeat("]", 10000) + `}`},
		{"extra_typ_cty", `{"alg":"RS256","kid":"r1","typ":"at+jwt","cty":"x"}`},
		{"extra_inner_duplicate", `{"alg":"RS256","kid":"r1","x":{"a":1,"a":2}}`},
		{"extra_inner_duplicate_array", `{"alg":"RS256","kid":"r1","x":[1,{"b":2,"b":3}]}`},
		{"extra_number_overflow", `{"alg":"RS256","kid":"r1","x":1e999}`},
		{"extra_null", `{"alg":"RS256","kid":"r1","x":null}`},
		{"nonce_string", `{"alg":"RS256","kid":"r1","nonce":"n"}`},
		{"nonce_number", `{"alg":"RS256","kid":"r1","nonce":1}`},
		{"crit_b64", `{"alg":"RS256","kid":"r1","crit":["b64"]}`},
		{"crit_b64_twice", `{"alg":"RS256","kid":"r1","crit":["b64","b64"]}`},
		{"crit_exp", `{"alg":"RS256","kid":"r1","crit":["exp"],"exp":1}`},
		{"crit_empty", `{"alg":"RS256","kid":"r1","crit":[]}`},
		{"crit_null", `{"alg":"RS256","kid":"r1","crit":null}`},
		{"crit_string", `{"alg":"RS256","kid":"r1","crit":"b64"}`},
		{"crit_number_element", `{"alg":"RS256","kid":"r1","crit":[1]}`},
		{"crit_unknown_kid", `{"alg":"RS256","kid":"nope","crit":["exp"]}`},
		{"b64_true", `{"alg":"RS256","kid":"r1","b64":true}`},
		{"b64_string", `{"alg":"RS256","kid":"r1","b64":"false"}`},
		{"b64_null", `{"alg":"RS256","kid":"r1","b64":null}`},
		{"jwk_public", `{"alg":"RS256","kid":"r1","jwk":` + joseJSON(t, joseRSAJWK("r1", ka, nil)) + `}`},
		{"jwk_null", `{"alg":"RS256","kid":"r1","jwk":null}`},
		{"jwk_string", `{"alg":"RS256","kid":"r1","jwk":"x"}`},
		{"jwk_bad", `{"alg":"RS256","kid":"r1","jwk":{"kty":"RSA"}}`},
		{"jwk_oct", `{"alg":"RS256","kid":"r1","jwk":{"kty":"oct","k":"UkRTRUNSRVQx"}}`},
		{"jwk_rsa_private", `{"alg":"RS256","kid":"r1","jwk":` + joseJSON(t, joseRSAJWK("RDSECRET1", ka, map[string]any{"d": joseU(ka.d.Bytes()), "p": joseU(ka.p.Bytes()), "q": joseU(ka.q.Bytes())})) + `}`},
		{"jwk_ec_public", `{"alg":"RS256","kid":"r1","jwk":` + joseJSON(t, joseECJWK("x", f.ec1, nil)) + `}`},
		{"jwk_okp_x25519", `{"alg":"RS256","kid":"r1","jwk":{"kty":"OKP","crv":"X25519","x":"` + joseU(make([]byte, 32)) + `"}}`},
		{"jwk_akp_public", `{"alg":"RS256","kid":"r1","jwk":` + joseJSON(t, map[string]any{"kty": "AKP", "alg": "ML-DSA-44", "pub": joseU(f.mlPub)}) + `}`},
		{"x5c_ok", `{"alg":"RS256","kid":"r1","x5c":["` + base64.StdEncoding.EncodeToString(f.certs["r2048a"]) + `"]}`},
		{"x5c_empty", `{"alg":"RS256","kid":"r1","x5c":[]}`},
		{"x5c_null", `{"alg":"RS256","kid":"r1","x5c":null}`},
		{"x5c_garbage", `{"alg":"RS256","kid":"r1","x5c":["!!"]}`},
		{"x5c_not_der", `{"alg":"RS256","kid":"r1","x5c":["` + base64.StdEncoding.EncodeToString([]byte("x")) + `"]}`},
		{"x5c_string", `{"alg":"RS256","kid":"r1","x5c":"x"}`},
	} {
		addTok("header_"+h.name, rsTok(ka, h.h, payload))
	}

	// b64 false: the signing input holds the decoded payload.
	b64f := func(header string, body []byte) string {
		in := joseU([]byte(header)) + "." + string(body)
		return joseU([]byte(header)) + "." + joseU(body) + "." + joseU(ka.rs256([]byte(in)))
	}
	addTok("b64_false_crit", b64f(`{"alg":"RS256","kid":"r1","b64":false,"crit":["b64"]}`, payload))
	addTok("b64_false_no_crit", b64f(`{"alg":"RS256","kid":"r1","b64":false}`, payload))
	addTok("b64_false_signed_encoded", rsTok(ka, `{"alg":"RS256","kid":"r1","b64":false,"crit":["b64"]}`, payload))
	addTok("b64_true_signed_raw", b64f(`{"alg":"RS256","kid":"r1","b64":true}`, payload))

	// Base64 trailing bits: Go decodes leniently and re-encodes the header
	// and payload for the signing input.
	trail := func(seg string) string {
		const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
		if len(seg)%4 == 0 {
			return ""
		}
		b := []byte(seg)
		i := strings.IndexByte(alpha, b[len(b)-1])
		b[len(b)-1] = alpha[i|1]
		if string(b) == seg {
			b[len(b)-1] = alpha[i&^1|2]
		}
		return string(b)
	}
	for _, body := range [][]byte{payload, append(append([]byte{}, payload...), ' '), append(append([]byte{}, payload...), ' ', ' ')} {
		for _, h := range []string{hRS("r1"), `{"alg":"RS256","kid":"r1" }`, `{"alg":"RS256","kid":"r1"  }`} {
			tok := rsTok(ka, h, body)
			p := strings.Split(tok, ".")
			n := fmt.Sprintf("%d_%d", len(p[0])%4, len(p[1])%4)
			if x := trail(p[0]); x != "" {
				addTok("trailing_bits_header_"+n, x+"."+p[1]+"."+p[2])
			}
			if x := trail(p[1]); x != "" {
				addTok("trailing_bits_payload_"+n, p[0]+"."+x+"."+p[2])
			}
			if x := trail(p[2]); x != "" {
				addTok("trailing_bits_signature_"+n, p[0]+"."+p[1]+"."+x)
			}
		}
	}

	// ES256.
	n := elliptic.P256().Params().N
	in, rr, ss := esSig(f.ec1, hES("ec1"), payload)
	es := func(rv, sv []byte) string { return in + "." + joseU(append(append([]byte{}, rv...), sv...)) }
	r32, s32 := joseFixed(rr, 32), joseFixed(ss, 32)
	addTok("es256_ok", es(r32, s32))
	addTok("es256_high_s", es(r32, joseFixed(new(big.Int).Sub(n, ss), 32)))
	addTok("es256_r_zero", es(make([]byte, 32), s32))
	addTok("es256_s_zero", es(r32, make([]byte, 32)))
	addTok("es256_r_n", es(joseFixed(n, 32), s32))
	addTok("es256_s_n", es(r32, joseFixed(n, 32)))
	addTok("es256_r_max", es(bytes.Repeat([]byte{0xff}, 32), s32))
	addTok("es256_s_max", es(r32, bytes.Repeat([]byte{0xff}, 32)))
	addTok("es256_s_plus_n", func() string {
		sp := new(big.Int).Add(ss, n)
		if sp.BitLen() > 256 {
			return es(r32, joseFixed(new(big.Int).Sub(n, big.NewInt(1)), 32))
		}
		return es(r32, joseFixed(sp, 32))
	}())
	addTok("es256_swapped", es(s32, r32))
	addTok("es256_short_63", in+"."+joseU(append(append([]byte{}, r32...), s32[1:]...)))
	addTok("es256_long_65", in+"."+joseU(append(append(append([]byte{}, r32...), s32...), 0)))
	addTok("es256_der", in+"."+joseU(append([]byte{0x30, 0x44, 0x02, 0x20}, append(append(r32, 0x02, 0x20), s32...)...)))
	addTok("es256_wrong_key", esTok(f.ec2, hES("ec1"), payload))
	addTok("es256_ec2", esTok(f.ec2, hES("ec2"), payload))
	addTok("es256_dup_kid", esTok(f.ec1, hES("dup"), payload))
	addTok("es256_kid_p384", esTok(f.ec1, hES("ec384"), payload))
	addTok("es256_kid_alg_es384", esTok(f.ec1, hES("p256alg384"), payload))
	addTok("es256_kid_rsa", esTok(f.ec1, hES("r1"), payload))
	addTok("es256_kid_ed25519", esTok(f.ec1, hES("ed"), payload))
	addTok("es256_kid_mldsa", esTok(f.ec1, hES("ml"), payload))
	addTok("es256_crit_b64", esTok(f.ec1, `{"alg":"ES256","kid":"ec1","crit":["b64"]}`, payload))
	addTok("es256_crit_other", esTok(f.ec1, `{"alg":"ES256","kid":"ec1","crit":["x"]}`, payload))
	// High-S at every key: Go's crypto/ecdsa accepts (n − s).
	for i := range 4 {
		in2, r2, s2 := esSig(f.ec1, hES("ec1"), append(append([]byte{}, payload...), bytes.Repeat([]byte{' '}, i)...))
		addTok(fmt.Sprintf("es256_high_s_%d", i), in2+"."+joseU(append(joseFixed(r2, 32), joseFixed(new(big.Int).Sub(n, s2), 32)...)))
	}

	return map[string]any{"jwks": joseSegs([]byte(jwks)), "issuer": joseIssuer, "cases": cases}
}

// ---- claims ----

type joseClaimsOut struct {
	Typ               string    `json:"typ"`
	Azp               string    `json:"azp"`
	Aud               *[]string `json:"aud"`
	Scope             string    `json:"scope"`
	Amr               *[]string `json:"amr"`
	PreferredUsername string    `json:"preferred_username"`
	Exp               *int64    `json:"exp"`
	Nbf               *int64    `json:"nbf"`
	Iat               *int64    `json:"iat"`
	Act               *string   `json:"act"`
	PcImp             *string   `json:"pc_imp"`
}

type joseFixedKS struct{ payload []byte }

func (k joseFixedKS) VerifySignature(context.Context, string) ([]byte, error) { return k.payload, nil }

func joseClaimsVectors(t *testing.T) map[string]any {
	type ccase struct {
		Name    string         `json:"name"`
		Issuer  string         `json:"issuer"`
		Payload []joseSeg      `json:"payload"`
		OIDC    string         `json:"oidc"` // "ok" or go-oidc's error
		Iss     *string        `json:"iss,omitempty"`
		Claims  *joseClaimsOut `json:"claims,omitempty"`
		Err     *string        `json:"claims_err,omitempty"`
	}
	var cases []ccase
	add := func(name, issuer string, payload []byte) {
		tok := joseU([]byte(`{"alg":"RS256","kid":"r1"}`)) + "." + joseU(payload) + ".c2ln"
		verifier := oidc.NewVerifier(issuer, joseFixedKS{payload}, &oidc.Config{
			SupportedSigningAlgs: []string{oidc.RS256, oidc.ES256},
			SkipClientIDCheck:    true,
			SkipExpiryCheck:      true,
			Now:                  func() time.Time { return joseEpoch },
		})
		c := ccase{Name: name, Issuer: issuer, Payload: joseSegs(payload), OIDC: "ok"}
		idt, err := verifier.Verify(context.Background(), tok)
		if err != nil {
			c.OIDC = err.Error()
			cases = append(cases, c)
			return
		}
		iss := idt.Issuer
		c.Iss = &iss
		var cl claims
		if err := idt.Claims(&cl); err != nil {
			s := err.Error()
			c.Err = &s
			cases = append(cases, c)
			return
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
		c.Claims = out
		cases = append(cases, c)
	}
	base := `"iss":"` + joseIssuer + `","typ":"Bearer","azp":"claude","aud":"https://app.test/mcp","scope":"openid mcp","amr":["pwd","hwk"],"preferred_username":"Alice","exp":1798200000,"nbf":1798190000,"iat":1798190000`
	obj := func(extra string) []byte {
		if extra == "" {
			return []byte("{" + base + "}")
		}
		return []byte("{" + base + "," + extra + "}")
	}
	add("baseline", joseIssuer, obj(""))
	add("minimal", joseIssuer, []byte(`{"iss":"`+joseIssuer+`"}`))
	add("issuer_other", joseIssuer, obj(""))
	cases[len(cases)-1].Name = "issuer_other_expected"
	add("issuer_mismatch", "http://kc.test/realms/other", obj(""))
	add("issuer_empty_expected", "", []byte(`{"typ":"Bearer"}`))
	add("issuer_trailing_slash", joseIssuer+"/", obj(""))
	add("issuer_google_no_scheme", "https://accounts.google.com", []byte(`{"iss":"accounts.google.com"}`))
	add("issuer_google_scheme", "https://accounts.google.com", []byte(`{"iss":"https://accounts.google.com"}`))
	add("issuer_google_reverse", "accounts.google.com", []byte(`{"iss":"https://accounts.google.com"}`))
	add("iss_number", joseIssuer, []byte(`{"iss":1}`))
	add("iss_null", joseIssuer, []byte(`{"iss":null,"iss":"`+joseIssuer+`"}`))
	add("iss_case_folded_key", joseIssuer, []byte(`{"ISS":"`+joseIssuer+`"}`))
	add("iss_duplicate_last_wins", joseIssuer, []byte(`{"iss":"x","iss":"`+joseIssuer+`"}`))
	add("iss_duplicate_first_ok", joseIssuer, []byte(`{"iss":"`+joseIssuer+`","iss":"x"}`))
	add("iss_escaped", joseIssuer, []byte(`{"iss":"http:\/\/kc.test\/realms\/portcullis"}`))
	add("iss_long_s_key", joseIssuer, []byte("{\"i\u017fs\":\""+joseIssuer+"\"}"))

	add("payload_not_json", joseIssuer, []byte("RDSECRET1 not json"))
	add("payload_null", joseIssuer, []byte("null"))
	add("payload_array", joseIssuer, []byte("[]"))
	add("payload_string", joseIssuer, []byte(`"x"`))
	add("payload_trailing", joseIssuer, append(obj(""), 'x'))
	add("payload_trailing_value", joseIssuer, append(obj(""), []byte(" {}")...))
	add("payload_bom", joseIssuer, append([]byte("\ufeff"), obj("")...))
	add("payload_invalid_utf8", joseIssuer, obj("\"preferred_username\":\"al\xffce\""))
	add("payload_invalid_utf8_key", joseIssuer, obj("\"t\xffp\":\"x\""))
	add("payload_deep_10000", joseIssuer, obj(`"x":`+strings.Repeat("[", 9999)+strings.Repeat("]", 9999)))
	add("payload_deep_10001", joseIssuer, obj(`"x":`+strings.Repeat("[", 10000)+strings.Repeat("]", 10000)))
	add("payload_big_unknown_number", joseIssuer, obj(`"x":1e999999`))

	// Every gate field typed wrong, null, duplicated, case-folded.
	for _, fld := range []string{"typ", "azp", "scope", "preferred_username"} {
		add(fld+"_number", joseIssuer, obj(`"`+fld+`":1`))
		add(fld+"_bool", joseIssuer, obj(`"`+fld+`":true`))
		add(fld+"_null", joseIssuer, obj(`"`+fld+`":null`))
		add(fld+"_object", joseIssuer, obj(`"`+fld+`":{}`))
		add(fld+"_array", joseIssuer, obj(`"`+fld+`":["x"]`))
		add(fld+"_duplicate", joseIssuer, obj(`"`+fld+`":"second"`))
		add(fld+"_upper", joseIssuer, obj(`"`+strings.ToUpper(fld)+`":"upper"`))
		add(fld+"_escaped_unicode", joseIssuer, obj(`"`+fld+`":"\u00e9\ud83d\ude00"`))
		add(fld+"_lone_surrogate", joseIssuer, obj(`"`+fld+`":"\ud800"`))
	}
	add("scope_long_s", joseIssuer, obj("\"\u017fcope\":\"long-s\""))
	add("typ_lower", joseIssuer, obj(`"typ":"bearer"`))
	add("username_kelvin", joseIssuer, obj("\"preferred_username\":\"\u212aelvin\""))
	for _, a := range []string{`"https://app.test/mcp"`, `["https://app.test/mcp"]`, `["https://app.test/mcp","claude"]`, `[]`,
		`["https://app.test/mcp",1]`, `[null]`, `1`, `null`, `{}`, `true`, `[["x"]]`, `""`,
		`["a","a"]`, `[{"x":1,"x":2}]`, `["x",{"y":1}]`} {
		add("aud_"+fmt.Sprint(len(cases)), joseIssuer, obj(`"aud":`+a))
	}
	add("aud_case_folded", joseIssuer, obj(`"AUD":["case"]`))
	add("aud_duplicate_bad_first", joseIssuer, []byte(`{"iss":"`+joseIssuer+`","aud":1,"aud":"x"}`))
	add("aud_invalid_utf8", joseIssuer, obj("\"aud\":\"\xff\""))
	add("aud_oidc_number_list", joseIssuer, []byte(`{"iss":"`+joseIssuer+`","aud":[1]}`))
	for _, fld := range []string{"exp", "nbf", "iat"} {
		for i, v := range []string{"1798200000", "1798200000.9", "-1798200000.9", "1.7982e9", "0", "-0", "-1", "1e18",
			"4611686018427387903", "4611686018427387904", "4.611686018427388e18", "-4611686018427387904", "9223372036854775807",
			"9223372036854775808", "1e400", "-1e400", "1e-400", `"1798200000"`, `"abc"`, `""`, "true", "null", "{}", "[]",
			"1798200000.5e0", "17982000000000000000000"} {
			add(fmt.Sprintf("%s_%d", fld, i), joseIssuer, obj(`"`+fld+`":`+v))
		}
		add(fld+"_case_folded", joseIssuer, obj(`"`+strings.ToUpper(fld)+`":5`))
		add(fld+"_missing_only", joseIssuer, []byte(`{"iss":"`+joseIssuer+`","`+fld+`":7}`))
	}
	for _, v := range []string{"null", "false", "{}", "0", `""`, `{"sub":"x"}`, "[]"} {
		add("act_"+v, joseIssuer, obj(`"act":`+v))
		add("pc_imp_"+v, joseIssuer, obj(`"pc_imp":`+v))
	}
	add("act_case_folded", joseIssuer, obj(`"ACT":1`))
	add("pc_imp_case_folded", joseIssuer, obj(`"PC_IMP":1`))
	add("act_whitespace_kept", joseIssuer, obj(`"act": { "a" : 1 } `))
	for i, v := range []string{`["pwd"]`, `"pwd"`, `["pwd",1]`, `null`, `[]`, `{}`, `1`, `[null]`, `["pwd","pwd"]`, `[["pwd"]]`} {
		add(fmt.Sprintf("amr_%d", i), joseIssuer, obj(`"amr":`+v))
	}
	add("amr_case_folded", joseIssuer, obj(`"AMR":["x"]`))

	// go-oidc's own fields (idToken): sub, nonce, at_hash, the
	// distributed claims.
	for _, v := range []string{`1`, `null`, `{}`} {
		add("sub_"+v, joseIssuer, obj(`"sub":`+v))
		add("nonce_"+v, joseIssuer, obj(`"nonce":`+v))
		add("at_hash_"+v, joseIssuer, obj(`"at_hash":`+v))
	}
	add("claim_names_ok", joseIssuer, obj(`"_claim_names":{"groups":"src1"},"_claim_sources":{"src1":{"endpoint":"https://x","access_token":"RDSECRET1"}}`))
	add("claim_names_empty_source", joseIssuer, obj(`"_claim_names":{"groups":""},"_claim_sources":{"":{}}`))
	add("claim_names_missing_source", joseIssuer, obj(`"_claim_names":{"groups":"src1"}`))
	add("claim_names_other_source", joseIssuer, obj(`"_claim_names":{"groups":"src1"},"_claim_sources":{"src2":{}}`))
	add("claim_names_empty", joseIssuer, obj(`"_claim_names":{}`))
	add("claim_names_null", joseIssuer, obj(`"_claim_names":null`))
	add("claim_names_not_object", joseIssuer, obj(`"_claim_names":[]`))
	add("claim_names_number_value", joseIssuer, obj(`"_claim_names":{"a":1}`))
	add("claim_names_null_value", joseIssuer, obj(`"_claim_names":{"a":null},"_claim_sources":{"":{}}`))
	add("claim_names_null_value_no_source", joseIssuer, obj(`"_claim_names":{"a":null}`))
	add("claim_sources_not_object", joseIssuer, obj(`"_claim_sources":1`))
	add("claim_sources_value_not_object", joseIssuer, obj(`"_claim_sources":{"s":1}`))
	add("claim_sources_endpoint_number", joseIssuer, obj(`"_claim_sources":{"s":{"endpoint":1}}`))
	add("claim_sources_case_folded", joseIssuer, obj(`"_CLAIM_NAMES":{"groups":"src1"},"_Claim_Sources":{"src1":{}}`))
	add("claim_names_duplicate_keys", joseIssuer, obj(`"_claim_names":{"g":"s","g":"t"},"_claim_sources":{"t":{}}`))
	add("claim_names_duplicate_keys_first_missing", joseIssuer, obj(`"_claim_names":{"g":"s","g":"t"},"_claim_sources":{"s":{}}`))
	return map[string]any{"cases": cases}
}

// ---- keyset transcripts ----

type joseStep struct {
	AtMS  int64  `json:"at_ms"`
	Token string `json:"token"` // a name in "tokens"
	// Waiters: also start this many more verifies of the same token while
	// the fetch is held (the answer is a Block one).
	Waiters int `json:"waiters,omitempty"`
}

type joseStepOut struct {
	Fetches []joseFetch   `json:"fetches"`
	Results []joseVerdict `json:"results"`
	Logs    []string      `json:"logs"`
}

func joseKeysetVectors(t *testing.T, f *joseFixtures, rng *rand.Rand) map[string]any {
	r := f.rsa
	ka, kb := r["r2048a"], r["r2048b"]
	payload := []byte(`{"iss":"` + joseIssuer + `","typ":"Bearer"}`)
	rsTok := func(k joseRSA, kid string) string {
		in := joseU([]byte(`{"alg":"RS256","kid":"`+kid+`"}`)) + "." + joseU(payload)
		return in + "." + joseU(k.rs256([]byte(in)))
	}
	esTok := func(k joseEC, kid string) string {
		in := joseU([]byte(`{"alg":"ES256","kid":"`+kid+`"}`)) + "." + joseU(payload)
		rr, ss := k.es256(t, rng, []byte(in))
		return in + "." + joseU(joseRS(rr, ss))
	}
	tokens := map[string]string{
		"r1":         rsTok(ka, "r1"),
		"r2":         rsTok(kb, "r2"),
		"r1_by_r2":   rsTok(kb, "r1"),
		"r9":         rsTok(ka, "r9"),
		"e1":         esTok(f.ec1, "e1"),
		"no_kid":     joseU([]byte(`{"alg":"RS256"}`)) + "." + joseU(payload) + ".c2ln",
		"malformed":  joseU([]byte(`{"alg":"none","kid":"r1"}`)) + "." + joseU(payload) + ".c2ln",
		"r1_bad_sig": joseU([]byte(`{"alg":"RS256","kid":"r1"}`)) + "." + joseU(payload) + ".c2ln",
	}
	set := func(keys ...any) []joseSeg { return joseSegs([]byte(joseJSON(t, map[string]any{"keys": keys}))) }
	j1 := joseRSAJWK("r1", ka, nil)
	j2 := joseRSAJWK("r2", kb, nil)
	je := joseECJWK("e1", f.ec1, nil)
	ok := func(body []joseSeg) joseAnswer { return joseAnswer{Status: 200, Body: body} }
	big1 := func(extra int) []joseSeg {
		s := joseJSON(t, map[string]any{"keys": []any{j1}})
		return []joseSeg{{Text: s[:len(s)-1]}, {Text: " ", Count: 1<<20 + extra - len(s)}, {Text: "}"}}
	}
	type scenario struct {
		Name    string        `json:"name"`
		Answers []joseAnswer  `json:"answers"`
		Steps   []joseStep    `json:"steps"`
		Out     []joseStepOut `json:"out"`
	}
	s := func(ms int64, tok string) joseStep { return joseStep{AtMS: ms, Token: tok} }
	const sec, min = 1000, 60 * 1000
	scenarios := []scenario{
		{Name: "cold_start", Answers: []joseAnswer{ok(set(j1))}, Steps: []joseStep{s(0, "r1"), s(1*sec, "r1"), s(9*min, "r1")}},
		{Name: "unknown_kid_throttled_60s", Answers: []joseAnswer{ok(set(j1)), ok(set(j1, j2))},
			Steps: []joseStep{s(0, "r1"), s(10*sec, "r2"), s(59*sec+999, "r2"), s(60*sec, "r2"), s(61*sec, "r9"), s(120*sec-1, "r9")}},
		{Name: "unknown_kid_after_throttle_fetches", Answers: []joseAnswer{ok(set(j1)), ok(set(j1)), ok(set(j1))},
			Steps: []joseStep{s(0, "r9"), s(60*sec, "r9"), s(119*sec, "r9"), s(120*sec, "r9")}},
		{Name: "before_first_success_5s", Answers: []joseAnswer{{Status: 500}, {Err: "dial tcp 10.0.0.1:8081: connect: connection refused"}, ok(set(j1))},
			Steps: []joseStep{s(0, "r1"), s(4*sec+999, "r1"), s(5*sec, "r1"), s(10*sec, "r1"), s(11*sec, "r1")}},
		{Name: "first_success_then_60s", Answers: []joseAnswer{{Status: 503}, ok(set(j1)), ok(set(j1, j2))},
			Steps: []joseStep{s(0, "r2"), s(5*sec, "r2"), s(10*sec, "r2"), s(64*sec, "r2"), s(65*sec, "r2")}},
		{Name: "rotation_key_removed_at_refresh", Answers: []joseAnswer{ok(set(j1)), ok(set(j2)), ok(set(j2))},
			Steps: []joseStep{s(0, "r1"), s(10*min-1, "r1"), s(10*min, "r1"), s(10*min+1, "r2"), s(11*min, "r1")}},
		{Name: "stale_failed_fetch_keeps_set", Answers: []joseAnswer{ok(set(j1)), {Status: 500}, {Err: "EOF"}, ok(set(j2))},
			Steps: []joseStep{s(0, "r1"), s(10*min, "r1"), s(10*min+1*sec, "r1"), s(11*min, "r1"), s(11*min+30*sec, "r1"), s(12*min, "r1"), s(12*min+1, "r2")}},
		{Name: "stale_bad_set_keeps_set", Answers: []joseAnswer{ok(set(j1)), ok(set(j2, map[string]any{"kty": "RSA", "kid": "bad"})), ok(joseSegs([]byte("not json")))},
			Steps: []joseStep{s(0, "r1"), s(10*min, "r1"), s(10*min, "r2"), s(11*min, "r2")}},
		{Name: "redirect_and_statuses", Answers: []joseAnswer{{Status: 302, Location: "http://evil.test/certs", Body: set(j1)}, {Status: 301, Location: "%zz"},
			{Status: 307, Location: "/x"}, {Status: 404}, ok(set(j1))},
			Steps: []joseStep{s(0, "r1"), s(5*sec, "r1"), s(10*sec, "r1"), s(15*sec, "r1"), s(20*sec, "r1")}},
		{Name: "size_bound", Answers: []joseAnswer{{Status: 200, Body: big1(1)}, {Status: 200, Body: big1(0)}},
			Steps: []joseStep{s(0, "r1"), s(5*sec, "r1")}},
		{Name: "no_fetch_without_kid_or_shape", Answers: []joseAnswer{ok(set(j1))},
			Steps: []joseStep{s(0, "no_kid"), s(1, "malformed"), s(2, "r1"), s(3, "r1_bad_sig"), s(4, "r1_by_r2"), s(5, "no_kid")}},
		{Name: "known_kid_bad_sig_no_fetch", Answers: []joseAnswer{ok(set(j1, je))},
			Steps: []joseStep{s(0, "r1"), s(1*sec, "r1_bad_sig"), s(2*sec, "r1_by_r2"), s(3*sec, "e1")}},
		{Name: "stale_bad_sig_refetches", Answers: []joseAnswer{ok(set(j1)), ok(set(j1))},
			Steps: []joseStep{s(0, "r1"), s(10*min, "r1_bad_sig"), s(10*min+1, "r1_bad_sig")}},
		{Name: "single_flight_waiters", Answers: []joseAnswer{{Status: 200, Body: set(j1, j2), Block: true}},
			Steps: []joseStep{{AtMS: 0, Token: "r2", Waiters: 7}, s(1*sec, "r1")}},
		{Name: "single_flight_waiters_failure", Answers: []joseAnswer{{Status: 500, Block: true}, ok(set(j1))},
			Steps: []joseStep{{AtMS: 0, Token: "r1", Waiters: 5}, s(1*sec, "r1"), s(5*sec, "r1")}},
		{Name: "clock_backwards", Answers: []joseAnswer{ok(set(j1)), ok(set(j1, j2))},
			Steps: []joseStep{s(10*min, "r1"), s(0, "r2"), s(10*min+59*sec, "r2"), s(11*min, "r2")}},
	}
	for i := range scenarios {
		sc := &scenarios[i]
		rt := &joseRT{t: t, answers: sc.Answers, entered: make(chan struct{}, 1), release: make(chan struct{})}
		clock := &joseClock{}
		ks := joseKeySet(t, rt, clock)
		var logs []string
		var logMu sync.Mutex
		old := logf
		logf = func(format string, args ...any) {
			logMu.Lock()
			logs = append(logs, fmt.Sprintf(format, args...))
			logMu.Unlock()
		}
		for _, st := range sc.Steps {
			clock.mu.Lock()
			clock.now = joseEpoch.Add(time.Duration(st.AtMS) * time.Millisecond)
			clock.mu.Unlock()
			tok, okTok := tokens[st.Token]
			if !okTok {
				t.Fatalf("jose: %s: no token %q", sc.Name, st.Token)
			}
			out := joseStepOut{Logs: []string{}}
			if st.Waiters == 0 {
				p, err := ks.VerifySignature(context.Background(), tok)
				out.Results = []joseVerdict{joseResult(p, err)}
			} else {
				res := make([]joseVerdict, st.Waiters+1)
				var wg sync.WaitGroup
				wg.Add(1)
				go func() {
					defer wg.Done()
					p, err := ks.VerifySignature(context.Background(), tok)
					res[0] = joseResult(p, err)
				}()
				<-rt.entered
				for w := 1; w <= st.Waiters; w++ {
					wg.Add(1)
					go func() {
						defer wg.Done()
						p, err := ks.VerifySignature(context.Background(), tok)
						res[w] = joseResult(p, err)
					}()
				}
				// The waiters find the flight (or, if late, the throttle):
				// either way no second fetch and the same answer.
				time.Sleep(50 * time.Millisecond)
				close(rt.release)
				wg.Wait()
				out.Results = res
			}
			out.Fetches = rt.take()
			logMu.Lock()
			out.Logs = append(out.Logs, logs...)
			logs = nil
			logMu.Unlock()
			sc.Out = append(sc.Out, out)
		}
		logf = old
		if rt.next != len(rt.answers) {
			t.Fatalf("jose: %s: %d of %d answers used", sc.Name, rt.next, len(rt.answers))
		}
	}
	heads := joseKeysetHeads(t, tokens["r1"], joseJSON(t, map[string]any{"keys": []any{j1}}))
	return map[string]any{"url": joseJWKSURL, "tokens": tokens, "scenarios": scenarios, "heads": heads,
		"limits": map[string]any{"refresh_every_ms": refreshEvery.Milliseconds(), "refresh_empty_ms": refreshEmpty.Milliseconds(),
			"key_max_age_ms": keyMaxAge.Milliseconds(), "max_bytes": jwksMaxBytes, "timeout_ms": jwksTimeout.Milliseconds()}}
}

// BenchmarkOracleJOSEVerifyRS256 times what VerifySignature does per
// token on the known-kid path (ParseSigned + Verify), with the committed
// jws.json's rs256_r1 token and set: the Go side of the Rust port's
// rs256_timing (tests/jose.rs).
func BenchmarkOracleJOSEVerifyRS256(b *testing.B) {
	data, err := os.ReadFile(filepath.Join("..", "..", "tests", "vectors", "oracle", "jws.json"))
	if err != nil {
		b.Fatal(err)
	}
	var v struct {
		JWKS  []joseSeg `json:"jwks"`
		Cases []struct {
			Name  string `json:"name"`
			Token string `json:"token"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(data, &v); err != nil {
		b.Fatal(err)
	}
	var set jose.JSONWebKeySet
	if err := json.Unmarshal(joseJoin(b, v.JWKS), &set); err != nil {
		b.Fatal(err)
	}
	keys := set.Key("r1")
	if len(keys) != 1 {
		b.Fatalf("r1: %d keys", len(keys))
	}
	tok := ""
	for _, c := range v.Cases {
		if c.Name == "rs256_r1" {
			tok = c.Token
		}
	}
	b.ResetTimer()
	for b.Loop() {
		jws, err := jose.ParseSigned(tok, signingAlgs)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := jws.Verify(keys[0].Key); err != nil {
			b.Fatal(err)
		}
	}
}
