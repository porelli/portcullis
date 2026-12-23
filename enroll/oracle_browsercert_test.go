// oracle_browsercert_test.go: the browser certificates' vectors (Task 15
// of the Rust port).
//
//   - pkcs12_tree.json: go-pkcs12 v0.8.0 Modern2023.Encode of fixed keys,
//     certificates, chains and passwords. Per case: the bytes Encode makes
//     with a fixed random stream (WithRand: the whole .p12, ciphertexts
//     and MAC included, byte for byte), and the ASN.1 tree of an Encode
//     with crypto/rand, its salts, IVs, ciphertexts and MAC masked (their
//     paths listed, their lengths kept) — the parameters (iterations,
//     algorithms, the bag layout and attributes) stay in the tree.
//   - browser_csr.json: the CSR issueBrowserCert builds
//     (x509.CreateCertificateRequest with Subject{CommonName: user}) for a
//     fixed key: its CertificationRequestInfo and signature algorithm
//     (the ECDSA signature itself is random).
//   - browser_password.json: newBrowserPassword's alphabet, length and
//     grouping, and the passwords it makes of known random bytes
//     (testing/cryptotest.SetGlobalRandom replays the same bytes for
//     rand.Read and for newBrowserPassword).
//   - browser_filename.json: browserFilename over hostile inputs and
//     instants.

package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"testing/cryptotest"
	"time"

	"software.sslmate.com/src/go-pkcs12"
)

// p12Node is one element of a DER tree: t = the tag (hex); a constructed
// element has c (its children), a primitive v (hex) — or d, when it is an
// OCTET STRING whose content is exactly one constructed element — and a
// masked element only its tag and content length.
//
// keep lists the paths (see p12MaskPaths) whose OCTET STRING is never
// descended into, so a ciphertext that happens to parse stays one value.
func p12Tree(b []byte, keep map[string]bool) (map[string]any, error) {
	n, rest, err := p12Parse(b, "", keep)
	if err != nil {
		return nil, err
	}
	if len(rest) != 0 {
		return nil, fmt.Errorf("trailing %d bytes", len(rest))
	}
	return n, nil
}

// p12Parse reads one DER element (one-byte tags, definite minimal
// lengths) and returns its node and what follows.
func p12Parse(b []byte, path string, keep map[string]bool) (map[string]any, []byte, error) {
	if len(b) < 2 {
		return nil, nil, fmt.Errorf("short element")
	}
	tag, l := b[0], int(b[1])
	if tag&0x1f == 0x1f {
		return nil, nil, fmt.Errorf("multi-byte tag")
	}
	off := 2
	if l >= 0x80 {
		k := l & 0x7f
		if k == 0 || k > 4 || len(b) < 2+k || b[2] == 0 {
			return nil, nil, fmt.Errorf("bad length")
		}
		l = 0
		for _, x := range b[2 : 2+k] {
			l = l<<8 | int(x)
		}
		if l < 0x80 {
			return nil, nil, fmt.Errorf("non-minimal length")
		}
		off = 2 + k
	}
	if len(b)-off < l {
		return nil, nil, fmt.Errorf("truncated")
	}
	content, rest := b[off:off+l], b[off+l:]
	node := map[string]any{"t": hex.EncodeToString([]byte{tag})}
	if tag&0x20 != 0 {
		kids := []any{}
		for c := content; len(c) > 0; {
			k, r, err := p12Parse(c, p12Join(path, len(kids)), keep)
			if err != nil {
				return nil, nil, err
			}
			kids = append(kids, k)
			c = r
		}
		node["c"] = kids
		return node, rest, nil
	}
	if tag == 0x04 && !keep[path] && len(content) > 0 && content[0]&0x20 != 0 {
		if inner, r, err := p12Parse(content, p12Join(path, 0), keep); err == nil && len(r) == 0 {
			node["d"] = []any{inner}
			return node, rest, nil
		}
	}
	node["v"] = hex.EncodeToString(content)
	return node, rest, nil
}

func p12Join(path string, i int) string {
	if path == "" {
		return strconv.Itoa(i)
	}
	return path + "." + strconv.Itoa(i)
}

// p12Masked: the masked tree of b (the paths from its own unmasked tree).
func p12Masked(b []byte) (map[string]any, []string, error) {
	first, err := p12Tree(b, nil)
	if err != nil {
		return nil, nil, err
	}
	paths := p12MaskPaths(first)
	keep := map[string]bool{}
	for _, p := range paths {
		keep[p] = true
	}
	tree, err := p12Tree(b, keep)
	if err != nil {
		return nil, nil, err
	}
	return tree, paths, p12Mask(tree, paths)
}

func p12Kids(n map[string]any) []any {
	if c, ok := n["c"].([]any); ok {
		return c
	}
	if d, ok := n["d"].([]any); ok {
		return d
	}
	return nil
}

func p12Kid(n map[string]any, i int) map[string]any {
	k := p12Kids(n)
	if i >= len(k) {
		return nil
	}
	m, _ := k[i].(map[string]any)
	return m
}

func p12IsOID(n map[string]any, oid asn1.ObjectIdentifier) bool {
	if n == nil || n["t"] != "06" {
		return false
	}
	b, _ := asn1.Marshal(oid)
	return n["v"] == hex.EncodeToString(b[2:])
}

var (
	p12OIDPBKDF2 = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 12}
	p12OIDPBES2  = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 13}
	p12OIDAES256 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 42}
	p12OIDData   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
)

// p12MaskPaths: the random parts of a Modern2023 PFX — every PBKDF2 salt,
// every AES-256-CBC IV, the encrypted certificates ([0] of an
// EncryptedContentInfo under PBES2), the shrouded key's ciphertext, the
// MAC digest and the MAC salt — as child-index paths from the root.
func p12MaskPaths(root map[string]any) []string {
	var out []string
	var walk func(n map[string]any, path []int)
	at := func(path []int, more ...int) string {
		var s []string
		for _, i := range append(append([]int{}, path...), more...) {
			s = append(s, strconv.Itoa(i))
		}
		return strings.Join(s, ".")
	}
	walk = func(n map[string]any, path []int) {
		k := p12Kids(n)
		if n["t"] == "30" {
			switch {
			case len(k) == 2 && p12IsOID(p12Kid(n, 0), p12OIDPBKDF2):
				out = append(out, at(path, 1, 0))
			case len(k) == 2 && p12IsOID(p12Kid(n, 0), p12OIDAES256):
				out = append(out, at(path, 1))
			case len(k) == 3 && p12IsOID(p12Kid(n, 0), p12OIDData) && p12IsOID(p12Kid(p12Kid(n, 1), 0), p12OIDPBES2) && p12Kid(n, 2)["t"] == "80":
				out = append(out, at(path, 2))
			case len(k) == 2 && p12IsOID(p12Kid(p12Kid(n, 0), 0), p12OIDPBES2) && p12Kid(n, 1)["t"] == "04":
				out = append(out, at(path, 1))
			}
		}
		for i := range k {
			walk(p12Kid(n, i), append(append([]int{}, path...), i))
		}
	}
	walk(root, nil)
	return append(out, "2.0.1", "2.1")
}

// p12Mask replaces the node at each path with its tag and content length.
func p12Mask(root map[string]any, paths []string) error {
	for _, p := range paths {
		n := root
		var parent map[string]any
		idx := -1
		for _, s := range strings.Split(p, ".") {
			i, _ := strconv.Atoi(s)
			parent, idx = n, i
			if n = p12Kid(n, i); n == nil {
				return fmt.Errorf("mask %s: no such node", p)
			}
		}
		l := 0
		if v, ok := n["v"].(string); ok {
			l = len(v) / 2
		} else {
			return fmt.Errorf("mask %s: not a primitive", p)
		}
		p12Kids(parent)[idx] = map[string]any{"t": n["t"], "masked": l}
	}
	return nil
}

func generateBrowserCert(t *testing.T) {
	rng := oracleRand("browsercert")
	alg := xalg("ecdsasha256")
	_, kRoot := xecKey(rng, elliptic.P256())
	_, kCA := xecKey(rng, elliptic.P256())
	privLeaf, kLeaf := xecKey(rng, elliptic.P256())
	privCSR, _ := xecKey(rng, elliptic.P256())

	dnRoot := xname(xcn(xutf8("example.org Root CA")))
	dnCA := xname(xcn(xutf8("example.org Browser Certificate CA")))
	caExts := [][]byte{xext(xoid(2, 5, 29, 19), &xtrue, xseq(xbool(true))), xext(xoid(2, 5, 29, 15), &xtrue, xku(5, 6))}
	root := xcert{serial: xint(1), issuer: dnRoot, subject: dnRoot, validity: xvalidity("260101000000Z", "360101000000Z"),
		spki: kRoot.spki, extList: caExts, alg: alg, signer: kRoot}.build(rng)
	ca := xcert{serial: xint(2), issuer: dnRoot, subject: dnCA, validity: xvalidity("260101000000Z", "310101000000Z"),
		spki: kCA.spki, extList: caExts, alg: alg, signer: kRoot}.build(rng)
	leafExts := [][]byte{xext(xoid(2, 5, 29, 15), &xtrue, xku(0)),
		xext(xoid(2, 5, 29, 37), nil, xseq(xoid(1, 3, 6, 1, 5, 5, 7, 3, 2))),
		xext(xoid(2, 5, 29, 17), nil, xsan(tlv(0x82, []byte("alice"))))}
	leafDER := xcert{serial: xint(0x1a2b3c4d), issuer: dnCA, subject: xname(xcn(xutf8("alice"))),
		validity: xvalidity("270101115930Z", "270131120000Z"), spki: kLeaf.spki, extList: leafExts, alg: alg, signer: kCA}.build(rng)
	parse := func(der []byte) *x509.Certificate {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	leaf, caC, rootC := parse(leafDER), parse(ca), parse(root)
	dLeaf, err := privLeaf.Bytes()
	if err != nil {
		t.Fatal(err)
	}

	type p12Case struct {
		Name     string   `json:"name"`
		Chain    []string `json:"chain"` // hex DER
		Password string   `json:"password"`
		Rand     string   `json:"rand"` // hex: go-pkcs12's whole random stream
		P12      string   `json:"p12"`  // hex: Encode with that stream
		Tree     any      `json:"tree"` // an Encode with crypto/rand, masked
		Masked   []string `json:"masked"`
	}
	var cases []p12Case
	for _, c := range []struct {
		name, password string
		chain          []*x509.Certificate
	}{
		{"browser", "7QX4M-0ZK9D-H3RTV-W8NPA", []*x509.Certificate{caC, rootC}},
		{"no_chain", "7QX4M-0ZK9D-H3RTV-W8NPA", nil},
		{"one_ca", "ABCDE-FGHJK-MNPQR-STVWX", []*x509.Certificate{caC}},
		{"three", "00000-11111-22222-33333", []*x509.Certificate{caC, rootC, caC}},
		{"changeit", pkcs12.DefaultPassword, []*x509.Certificate{caC, rootC}},
		{"empty_password", "", []*x509.Certificate{caC, rootC}},
		{"long_password", strings.Repeat("ZYXWV-", 7) + "TS", []*x509.Certificate{caC, rootC}},
	} {
		stream := xrandBytes(rng, 80)
		s := bytes.NewReader(stream)
		fixed, err := pkcs12.Modern2023.WithRand(s).Encode(privLeaf, leaf, c.chain, c.password)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if s.Len() != 0 {
			t.Fatalf("%s: go-pkcs12 read %d of the 80 random bytes", c.name, 80-s.Len())
		}
		random, err := pkcs12.Modern2023.Encode(privLeaf, leaf, c.chain, c.password)
		if err != nil {
			t.Fatal(err)
		}
		// Both decode to the key, the leaf and the chain.
		for _, b := range [][]byte{fixed, random} {
			k, l, ch, err := pkcs12.DecodeChain(b, c.password)
			if err != nil || !k.(*ecdsa.PrivateKey).Equal(privLeaf) || !l.Equal(leaf) || len(ch) != len(c.chain) {
				t.Fatalf("%s: DecodeChain: %v", c.name, err)
			}
		}
		tree, masked, err := p12Masked(random)
		if err != nil {
			t.Fatalf("%s: tree: %v", c.name, err)
		}
		// The fixed-stream .p12's masked tree is the same.
		ft, fmasked, err := p12Masked(fixed)
		if err != nil {
			t.Fatal(err)
		}
		a, _ := stableJSON(tree)
		b, _ := stableJSON(ft)
		if !bytes.Equal(a, b) || strings.Join(masked, " ") != strings.Join(fmasked, " ") {
			t.Fatalf("%s: the masked trees of two encodes differ", c.name)
		}
		var chain []string
		for _, x := range c.chain {
			chain = append(chain, hex.EncodeToString(x.Raw))
		}
		if chain == nil {
			chain = []string{}
		}
		cases = append(cases, p12Case{Name: c.name, Chain: chain, Password: c.password,
			Rand: hex.EncodeToString(stream), P12: hex.EncodeToString(fixed), Tree: tree, Masked: masked})
	}
	writeVectors(t, "pkcs12_tree", map[string]any{
		"encoder": map[string]any{"name": "go-pkcs12 v0.8.0 Modern2023", "mac_iterations": 2048,
			"encryption_iterations": 2048, "salt_len": 16, "random_bytes": 80},
		"key_d": hex.EncodeToString(dLeaf),
		"leaf":  hex.EncodeToString(leafDER),
		"cases": cases,
	})

	// The CSR issueBrowserCert builds, for every shape of a name.
	dCSR, err := privCSR.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	type csrCase struct {
		User   string `json:"user"`
		TBS    string `json:"tbs"`
		SigAlg string `json:"sig_alg"`
	}
	var csrs []csrCase
	for _, u := range []string{"alice", "a_b", "a.b", "bob-1", "x-", "0", strings.Repeat("a", 64), "",
		"Alice Smith", "a*b", "a&b", "a@b", "ü", "a'(+,-./:=?)b"} {
		der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: u}}, privCSR)
		if err != nil {
			t.Fatal(err)
		}
		var outer struct {
			TBS asn1.RawValue
			Alg asn1.RawValue
			Sig asn1.BitString
		}
		if rest, err := asn1.Unmarshal(der, &outer); err != nil || len(rest) != 0 {
			t.Fatalf("csr %q: %v", u, err)
		}
		csr, err := x509.ParseCertificateRequest(der)
		if err != nil || csr.CheckSignature() != nil {
			t.Fatalf("csr %q: %v", u, err)
		}
		csrs = append(csrs, csrCase{User: u, TBS: hex.EncodeToString(outer.TBS.FullBytes), SigAlg: hex.EncodeToString(outer.Alg.FullBytes)})
	}
	writeVectors(t, "browser_csr", map[string]any{"key_d": hex.EncodeToString(dCSR), "pem_type": "CERTIFICATE REQUEST", "cases": csrs})

	// newBrowserPassword of known bytes.
	type pwCase struct {
		Raw      string `json:"raw"`
		Password string `json:"password"`
	}
	var pws []pwCase
	seen := map[byte]bool{}
	chars := map[rune]bool{}
	for i := 0; i < 256; i++ {
		seed := rng.Uint64()
		cryptotest.SetGlobalRandom(t, seed)
		raw := make([]byte, 20)
		if _, err := rand.Read(raw); err != nil {
			t.Fatal(err)
		}
		cryptotest.SetGlobalRandom(t, seed)
		p, err := newBrowserPassword()
		if err != nil {
			t.Fatal(err)
		}
		for _, b := range raw {
			seen[b] = true
		}
		for _, r := range p {
			chars[r] = true
		}
		pws = append(pws, pwCase{Raw: hex.EncodeToString(raw), Password: p})
	}
	if len(seen) != 256 || len(chars) != 33 {
		t.Fatalf("password corpus covers %d byte values and %d characters", len(seen), len(chars))
	}
	writeVectors(t, "browser_password", map[string]any{
		"alphabet": crockford, "raw_len": 20, "length": 23, "groups": []int{5, 5, 5, 5}, "separator": "-",
		"cases": pws,
	})

	// browserFilename.
	type fnCase struct {
		User string `json:"user"` // hex
		Unix int64  `json:"unix"`
		Name string `json:"name"`
	}
	var fns []fnCase
	inputs := []string{"alice", "Bob.Smith", "_x", "al ice/../", "", "-", ".", "ALICE", "İ", "K", "ß", "\xff\xfe",
		"a\x00b", strings.Repeat("a", 64), strings.Repeat("a", 65), strings.Repeat("é", 40), "-" + strings.Repeat("b", 70),
		"x..y", "a--b", "Z9_.-"}
	pool := []rune("aZ09._- /\\:é İKſ\u00a0\u2010*?%")
	for i := 0; i < 80; i++ {
		var b strings.Builder
		for n := rng.IntN(80); n > 0; n-- {
			b.WriteRune(pool[rng.IntN(len(pool))])
		}
		inputs = append(inputs, b.String())
	}
	instants := []int64{1794441600, 1794527999, 1794441599, 0, -86401, 253402300799}
	for i, in := range inputs {
		u := instants[i%len(instants)]
		fns = append(fns, fnCase{User: hex.EncodeToString([]byte(in)), Unix: u, Name: browserFilename(in, time.Unix(u, 0))})
	}
	writeVectors(t, "browser_filename", map[string]any{"cases": fns})
}
