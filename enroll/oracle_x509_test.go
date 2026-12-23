// Task 12 generator: gocompat/x509_csr.json, gocompat/x509_cert.json and
// validate_csr.json — crypto/x509's ParseCertificateRequest /
// CheckSignature and ParseCertificate / CheckSignatureFrom over a corpus
// built here byte by byte (every key type and size of ruling E10 and the
// ones Go also takes, every signature algorithm with a valid and a broken
// signature, string types, duplicate attributes and extensions, unknown
// critical extensions, odd serials, non-minimal and indefinite lengths,
// encoding/asn1's own leniencies, truncation, trailing bytes, seeded
// mutations), and enroll's validateCSR over PEM framings and identities.
//
// Every key and signature is deterministic (seeded keys, RFC 6979 ECDSA,
// deterministic ML-DSA, RSA signed here with math/big), so two generations
// are byte-identical.
package main

import (
	"bytes"
	"crypto"
	"crypto/dsa"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/md5"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"math/rand/v2"
	"sort"
	"strings"
	"testing"
)

// ---- DER building -------------------------------------------------------

func derLen(n int) []byte {
	if n < 0x80 {
		return []byte{byte(n)}
	}
	var b []byte
	for v := n; v > 0; v >>= 8 {
		b = append([]byte{byte(v)}, b...)
	}
	return append([]byte{0x80 | byte(len(b))}, b...)
}

func cat(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

// tlv is one DER element (minimal length).
func tlv(tag byte, parts ...[]byte) []byte {
	c := cat(parts...)
	return cat([]byte{tag}, derLen(len(c)), c)
}

// tlvL is an element with the given raw length bytes.
func tlvL(tag byte, lenBytes []byte, parts ...[]byte) []byte {
	return cat([]byte{tag}, lenBytes, cat(parts...))
}

func xseq(parts ...[]byte) []byte { return tlv(0x30, parts...) }
func xset(parts ...[]byte) []byte { return tlv(0x31, parts...) }

func xoid(ints ...int) []byte {
	b, err := asn1.Marshal(asn1.ObjectIdentifier(ints))
	if err != nil {
		panic(err)
	}
	return b
}

func xintBig(v *big.Int) []byte {
	b, err := asn1.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

func xint(v int64) []byte { return xintBig(big.NewInt(v)) }

func xoct(b []byte) []byte  { return tlv(0x04, b) }
func xbits(b []byte) []byte { return tlv(0x03, []byte{0}, b) }
func xnull() []byte         { return []byte{0x05, 0x00} }
func xbool(v bool) []byte {
	if v {
		return []byte{0x01, 0x01, 0xff}
	}
	return []byte{0x01, 0x01, 0x00}
}
func xutf8(s string) []byte { return tlv(0x0c, []byte(s)) }

func xatv(oid []byte, value []byte) []byte { return xseq(oid, value) }
func xname(rdns ...[]byte) []byte          { return xseq(rdns...) }
func xrdn(atvs ...[]byte) []byte           { return xset(atvs...) }
func xcn(v []byte) []byte                  { return xrdn(xatv(xoid(2, 5, 4, 3), v)) }

func xext(oid []byte, critical *bool, value []byte) []byte {
	if critical == nil {
		return xseq(oid, xoct(value))
	}
	return xseq(oid, xbool(*critical), xoct(value))
}

var (
	xtrue  = true
	xfalse = false
)

// ---- deterministic keys and signatures ----------------------------------

// xAlg is a signature AlgorithmIdentifier and how to sign for it.
type xAlg struct {
	name string
	ai   []byte
	hash crypto.Hash // 0: no pre-hash
	kind string      // v15, pss, ecdsa, ed25519, mldsa, none
}

// xKey is a SubjectPublicKeyInfo and its signer (nil: signatures are
// random bytes).
type xKey struct {
	name string
	spki []byte
	sign func(rng *rand.Rand, alg xAlg, tbs []byte) []byte
}

var xHashOID = map[crypto.Hash][]int{
	crypto.MD5:    {1, 2, 840, 113549, 2, 5},
	crypto.SHA1:   {1, 3, 14, 3, 2, 26},
	crypto.SHA256: {2, 16, 840, 1, 101, 3, 4, 2, 1},
	crypto.SHA384: {2, 16, 840, 1, 101, 3, 4, 2, 2},
	crypto.SHA512: {2, 16, 840, 1, 101, 3, 4, 2, 3},
}

func xdigest(h crypto.Hash, b []byte) []byte {
	switch h {
	case crypto.MD5:
		s := md5.Sum(b)
		return s[:]
	case crypto.SHA1:
		s := sha1.Sum(b)
		return s[:]
	case crypto.SHA256:
		s := sha256.Sum256(b)
		return s[:]
	case crypto.SHA384:
		s := sha512.Sum384(b)
		return s[:]
	case crypto.SHA512:
		s := sha512.Sum512(b)
		return s[:]
	}
	panic("hash")
}

func xpssParams(h crypto.Hash, salt int) []byte {
	hai := xseq(xoid(xHashOID[h]...), xnull())
	return xseq(tlv(0xa0, hai), tlv(0xa1, xseq(xoid(1, 2, 840, 113549, 1, 1, 8), hai)), tlv(0xa2, xint(int64(salt))))
}

func xalgs() []xAlg {
	rsaAI := func(last int, params ...[]byte) []byte {
		return xseq(xoid(1, 2, 840, 113549, 1, 1, last), cat(params...))
	}
	pss := func(h crypto.Hash, salt int) []byte {
		return xseq(xoid(1, 2, 840, 113549, 1, 1, 10), xpssParams(h, salt))
	}
	return []xAlg{
		{"md5rsa", rsaAI(4, xnull()), crypto.MD5, "v15"},
		{"sha1rsa", rsaAI(5, xnull()), crypto.SHA1, "v15"},
		{"isosha1rsa", xseq(xoid(1, 3, 14, 3, 2, 29), xnull()), crypto.SHA1, "v15"},
		{"sha256rsa", rsaAI(11, xnull()), crypto.SHA256, "v15"},
		{"sha256rsa_noparams", rsaAI(11), crypto.SHA256, "v15"},
		{"sha384rsa", rsaAI(12, xnull()), crypto.SHA384, "v15"},
		{"sha512rsa", rsaAI(13, xnull()), crypto.SHA512, "v15"},
		{"sha224rsa", rsaAI(14, xnull()), crypto.SHA256, "v15"},
		{"pss256", pss(crypto.SHA256, 32), crypto.SHA256, "pss"},
		{"pss384", pss(crypto.SHA384, 48), crypto.SHA384, "pss"},
		{"pss512", pss(crypto.SHA512, 64), crypto.SHA512, "pss"},
		{"pss256_salt20", pss(crypto.SHA256, 20), crypto.SHA256, "pss"},
		{"dsasha1", xseq(xoid(1, 2, 840, 10040, 4, 3)), crypto.SHA1, "none"},
		{"dsasha256", xseq(xoid(2, 16, 840, 1, 101, 3, 4, 3, 2)), crypto.SHA256, "none"},
		{"ecdsasha1", xseq(xoid(1, 2, 840, 10045, 4, 1)), crypto.SHA1, "ecdsa"},
		{"ecdsasha256", xseq(xoid(1, 2, 840, 10045, 4, 3, 2)), crypto.SHA256, "ecdsa"},
		{"ecdsasha384", xseq(xoid(1, 2, 840, 10045, 4, 3, 3)), crypto.SHA384, "ecdsa"},
		{"ecdsasha512", xseq(xoid(1, 2, 840, 10045, 4, 3, 4)), crypto.SHA512, "ecdsa"},
		{"ecdsasha256_null", xseq(xoid(1, 2, 840, 10045, 4, 3, 2), xnull()), crypto.SHA256, "ecdsa"},
		{"ed25519", xseq(xoid(1, 3, 101, 112)), 0, "ed25519"},
		{"ed25519_null", xseq(xoid(1, 3, 101, 112), xnull()), 0, "ed25519"},
		{"mldsa44", xseq(xoid(2, 16, 840, 1, 101, 3, 4, 3, 17)), 0, "mldsa"},
		{"mldsa65", xseq(xoid(2, 16, 840, 1, 101, 3, 4, 3, 18)), 0, "mldsa"},
		{"mldsa87", xseq(xoid(2, 16, 840, 1, 101, 3, 4, 3, 19)), 0, "mldsa"},
		{"unknown", xseq(xoid(1, 2, 3, 4)), crypto.SHA256, "none"},
	}
}

func xalg(name string) xAlg {
	for _, a := range xalgs() {
		if a.name == name {
			return a
		}
	}
	panic(name)
}

func xrandBytes(rng *rand.Rand, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(rng.UintN(256))
	}
	return b
}

// xprime is a deterministic prime of exactly bits bits (top two bits set)
// with gcd(e, p-1) = 1.
func xprime(rng *rand.Rand, bits int, e *big.Int) *big.Int {
	one := big.NewInt(1)
	for {
		b := xrandBytes(rng, (bits+7)/8)
		p := new(big.Int).SetBytes(b)
		p.Rsh(p, uint(len(b)*8-bits))
		p.SetBit(p, bits-1, 1)
		p.SetBit(p, bits-2, 1)
		p.SetBit(p, 0, 1)
		if !p.ProbablyPrime(20) {
			continue
		}
		pm1 := new(big.Int).Sub(p, one)
		if new(big.Int).GCD(nil, nil, e, pm1).Cmp(one) == 0 {
			return p
		}
	}
}

type xRSA struct {
	n, e, d *big.Int
	k       int
}

func xrsaKey(rng *rand.Rand, bits int, e int64) *xRSA {
	E := big.NewInt(e)
	one := big.NewInt(1)
	for {
		p := xprime(rng, (bits+1)/2, E)
		q := xprime(rng, bits/2, E)
		n := new(big.Int).Mul(p, q)
		if n.BitLen() != bits || p.Cmp(q) == 0 {
			continue
		}
		phi := new(big.Int).Mul(new(big.Int).Sub(p, one), new(big.Int).Sub(q, one))
		d := new(big.Int).ModInverse(E, phi)
		if d == nil {
			continue
		}
		return &xRSA{n: n, e: E, d: d, k: (bits + 7) / 8}
	}
}

func (k *xRSA) raw(m *big.Int) []byte {
	s := new(big.Int).Exp(m, k.d, k.n)
	return s.FillBytes(make([]byte, k.k))
}

func xdigestInfo(h crypto.Hash, d []byte) []byte {
	return xseq(xseq(xoid(xHashOID[h]...), xnull()), xoct(d))
}

func (k *xRSA) emV15(h crypto.Hash, tbs []byte) []byte {
	t := xdigestInfo(h, xdigest(h, tbs))
	em := make([]byte, k.k)
	em[1] = 1
	for i := 2; i < k.k-len(t)-1; i++ {
		em[i] = 0xff
	}
	copy(em[k.k-len(t):], t)
	return em
}

func xmgf1(h crypto.Hash, seed []byte, n int) []byte {
	var out []byte
	for c := uint32(0); len(out) < n; c++ {
		out = append(out, xdigest(h, cat(seed, []byte{byte(c >> 24), byte(c >> 16), byte(c >> 8), byte(c)}))...)
	}
	return out[:n]
}

// emPSS is EMSA-PSS-ENCODE (RFC 8017 9.1.1) for emBits = N.BitLen()-1.
func (k *xRSA) emPSS(h crypto.Hash, tbs, salt []byte) []byte {
	emBits := k.n.BitLen() - 1
	emLen := (emBits + 7) / 8
	mHash := xdigest(h, tbs)
	hh := xdigest(h, cat(make([]byte, 8), mHash, salt))
	db := make([]byte, emLen-len(hh)-1)
	db[len(db)-len(salt)-1] = 1
	copy(db[len(db)-len(salt):], salt)
	mask := xmgf1(h, hh, len(db))
	for i := range db {
		db[i] ^= mask[i]
	}
	db[0] &= 0xff >> uint(8*emLen-emBits)
	return cat(db, hh, []byte{0xbc})
}

func (k *xRSA) spki() []byte {
	pub := xseq(xintBig(k.n), xintBig(k.e))
	return xseq(xseq(xoid(1, 2, 840, 113549, 1, 1, 1), xnull()), xbits(pub))
}

func (k *xRSA) signer() func(*rand.Rand, xAlg, []byte) []byte {
	return func(rng *rand.Rand, alg xAlg, tbs []byte) []byte {
		// A key too small for the encoding gets random bytes (Go can't
		// sign that either; its verify refuses).
		switch alg.kind {
		case "v15":
			if len(xdigestInfo(alg.hash, xdigest(alg.hash, tbs)))+11 <= k.k {
				return k.raw(new(big.Int).SetBytes(k.emV15(alg.hash, tbs)))
			}
		case "pss":
			salt := xrandBytes(rng, alg.hash.Size())
			if alg.name == "pss256_salt20" {
				salt = xrandBytes(rng, 20)
			}
			if (k.n.BitLen()+6)/8 >= alg.hash.Size()+len(salt)+2 {
				return k.raw(new(big.Int).SetBytes(k.emPSS(alg.hash, tbs, salt)))
			}
		}
		return xrandBytes(rng, k.k)
	}
}

var xCurveOID = map[string][]int{
	"P-224": {1, 3, 132, 0, 33},
	"P-256": {1, 2, 840, 10045, 3, 1, 7},
	"P-384": {1, 3, 132, 0, 34},
	"P-521": {1, 3, 132, 0, 35},
}

func xecKey(rng *rand.Rand, c elliptic.Curve) (*ecdsa.PrivateKey, xKey) {
	size := (c.Params().BitSize + 7) / 8
	for {
		d := new(big.Int).SetBytes(xrandBytes(rng, size))
		if d.Sign() == 0 || d.Cmp(c.Params().N) >= 0 {
			continue
		}
		priv, err := ecdsa.ParseRawPrivateKey(c, d.FillBytes(make([]byte, size)))
		if err != nil {
			continue
		}
		pt, err := priv.PublicKey.Bytes()
		if err != nil {
			panic(err)
		}
		name := c.Params().Name
		spki := xseq(xseq(xoid(1, 2, 840, 10045, 2, 1), xoid(xCurveOID[name]...)), xbits(pt))
		return priv, xKey{name: "ec" + name, spki: spki, sign: func(rng *rand.Rand, alg xAlg, tbs []byte) []byte {
			if alg.kind != "ecdsa" {
				return xrandBytes(rng, 2*size+8)
			}
			sig, err := priv.Sign(nil, xdigest(alg.hash, tbs), alg.hash)
			if err != nil {
				panic(err)
			}
			return sig
		}}
	}
}

func xedKey(seed []byte) (ed25519.PrivateKey, xKey) {
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	return priv, xKey{name: "ed25519", spki: xseq(xseq(xoid(1, 3, 101, 112)), xbits(pub)), sign: func(rng *rand.Rand, alg xAlg, tbs []byte) []byte {
		if alg.kind != "ed25519" {
			return xrandBytes(rng, 64)
		}
		return ed25519.Sign(priv, tbs)
	}}
}

func xmldsaKey(t *testing.T, p mldsa.Parameters, oidLast int, seed []byte) xKey {
	priv, err := mldsa.NewPrivateKey(p, seed)
	if err != nil {
		t.Fatal(err)
	}
	pub := priv.PublicKey().Bytes()
	return xKey{name: p.String(), spki: xseq(xseq(xoid(2, 16, 840, 1, 101, 3, 4, 3, oidLast)), xbits(pub)), sign: func(rng *rand.Rand, alg xAlg, tbs []byte) []byte {
		if alg.kind != "mldsa" {
			return xrandBytes(rng, 100)
		}
		sig, err := priv.SignDeterministic(tbs, nil)
		if err != nil {
			panic(err)
		}
		return sig
	}}
}

// ---- what enroll and gocompat read, as one line ------------------------

func xh(b []byte) string { return hex.EncodeToString(b) }
func xsha(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:8])
}

func xkeySummary(pub any) string {
	var k string
	switch p := pub.(type) {
	case nil:
		return "nil"
	case *rsa.PublicKey:
		k = fmt.Sprintf("rsa:%d:%d:%s", p.N.BitLen(), p.E, xsha(p.N.Bytes()))
	case *ecdsa.PublicKey:
		b, err := p.Bytes()
		if err != nil {
			k = "ecdsa:" + p.Curve.Params().Name + ":bytes=err"
		} else {
			k = "ecdsa:" + p.Curve.Params().Name + ":" + xsha(b)
		}
	case ed25519.PublicKey:
		k = "ed25519:" + xh(p)
	case *mldsa.PublicKey:
		k = "mldsa:" + p.Parameters().String() + ":" + xsha(p.Bytes())
	case *dsa.PublicKey:
		k = fmt.Sprintf("dsa:%s:%s:%s:%s", p.P.Text(16), p.Q.Text(16), p.G.Text(16), p.Y.Text(16))
	default:
		k = fmt.Sprintf("%T", pub)
	}
	m, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return k + ":m=err"
	}
	return k + ":m=" + xsha(m)
}

func xstrs(ss []string) string {
	var out []string
	for _, s := range ss {
		out = append(out, xh([]byte(s)))
	}
	return strings.Join(out, ",")
}

func xcsrSummary(c *x509.CertificateRequest) string {
	var names []string
	for _, n := range c.Subject.Names {
		v := "o"
		if s, ok := n.Value.(string); ok {
			v = "s" + xh([]byte(s))
		}
		names = append(names, n.Type.String()+"="+v)
	}
	var ips, exts []string
	for _, ip := range c.IPAddresses {
		ips = append(ips, xh(ip))
	}
	for _, e := range c.Extensions {
		exts = append(exts, fmt.Sprintf("%s:%t:%s", e.Id, e.Critical, xh(e.Value)))
	}
	return strings.Join([]string{
		fmt.Sprintf("v=%d", c.Version), fmt.Sprintf("sa=%d", int(c.SignatureAlgorithm)), fmt.Sprintf("pka=%d", int(c.PublicKeyAlgorithm)),
		"key=" + xkeySummary(c.PublicKey), "raw=" + xsha(c.Raw), "tbs=" + xsha(c.RawTBSCertificateRequest),
		"spki=" + xsha(c.RawSubjectPublicKeyInfo), "subj=" + xh(c.RawSubject), "sig=" + xsha(c.Signature),
		"cn=" + xh([]byte(c.Subject.CommonName)), "names=" + strings.Join(names, ","),
		"dns=" + xstrs(c.DNSNames), "email=" + xstrs(c.EmailAddresses), "ip=" + strings.Join(ips, ","),
		fmt.Sprintf("uris=%d", len(c.URIs)), "exts=" + strings.Join(exts, ","),
	}, "|")
}

func xcertSummary(c *x509.Certificate) string {
	var names []string
	for _, n := range c.Subject.Names {
		v := "o"
		if s, ok := n.Value.(string); ok {
			v = "s" + xh([]byte(s))
		}
		names = append(names, n.Type.String()+"="+v)
	}
	var ips, exts, ekus, unk, crit []string
	for _, ip := range c.IPAddresses {
		ips = append(ips, xh(ip))
	}
	for _, e := range c.Extensions {
		exts = append(exts, fmt.Sprintf("%s:%t:%s", e.Id, e.Critical, xsha(e.Value)))
	}
	for _, u := range c.ExtKeyUsage {
		ekus = append(ekus, fmt.Sprint(int(u)))
	}
	for _, u := range c.UnknownExtKeyUsage {
		unk = append(unk, u.String())
	}
	for _, u := range c.UnhandledCriticalExtensions {
		crit = append(crit, u.String())
	}
	serial := c.SerialNumber.Text(16)
	return strings.Join([]string{
		fmt.Sprintf("v=%d", c.Version), "serial=" + serial, fmt.Sprintf("sa=%d", int(c.SignatureAlgorithm)),
		fmt.Sprintf("pka=%d", int(c.PublicKeyAlgorithm)), "key=" + xkeySummary(c.PublicKey),
		"raw=" + xsha(c.Raw), "tbs=" + xsha(c.RawTBSCertificate), "spki=" + xsha(c.RawSubjectPublicKeyInfo),
		"issuer=" + xh(c.RawIssuer), "subj=" + xh(c.RawSubject), "sig=" + xsha(c.Signature),
		"cn=" + xh([]byte(c.Subject.CommonName)), "icn=" + xh([]byte(c.Issuer.CommonName)), "names=" + strings.Join(names, ","),
		fmt.Sprintf("nb=%d", c.NotBefore.Unix()), fmt.Sprintf("na=%d", c.NotAfter.Unix()),
		fmt.Sprintf("bc=%t:%t:%d:%t", c.BasicConstraintsValid, c.IsCA, c.MaxPathLen, c.MaxPathLenZero),
		fmt.Sprintf("ku=%d", int(c.KeyUsage)), "eku=" + strings.Join(ekus, ","), "ueku=" + strings.Join(unk, ","),
		"dns=" + xstrs(c.DNSNames), "email=" + xstrs(c.EmailAddresses), "ip=" + strings.Join(ips, ","),
		fmt.Sprintf("uris=%d", len(c.URIs)), "exts=" + strings.Join(exts, ","), "crit=" + strings.Join(crit, ","),
	}, "|")
}

// ---- the corpus ---------------------------------------------------------

type x509CSRCase struct {
	Name    string `json:"name"`
	DER     string `json:"der"`
	Parse   string `json:"parse"` // ok / err (encoding/asn1's texts hold pointers: not compared)
	Summary string `json:"summary,omitempty"`
	Check   string `json:"check,omitempty"` // CheckSignature: ok / err
}

type x509CertCase struct {
	Name    string `json:"name"`
	DER     string `json:"der"`
	Err     string `json:"err"` // ParseCertificate's error text, "" = parsed
	Summary string `json:"summary,omitempty"`
}

type x509Pair struct {
	Name   string `json:"name"`
	Child  int    `json:"child"`
	Parent int    `json:"parent"`
	Result string `json:"result"` // CheckSignatureFrom: ok / err
}

type validateCSRCase struct {
	Name   string `json:"name"`
	PEM    string `json:"pem"` // hex
	User   string `json:"user"`
	Email  string `json:"email"`
	Result string `json:"result"` // validateCSR's error text, "" = accepted
}

type xKeys struct {
	all              []xKey
	byName           map[string]xKey
	rsa2048, rsa1025 *xRSA
	ec256            *ecdsa.PrivateKey
}

func xmakeKeys(t *testing.T, rng *rand.Rand) *xKeys {
	ks := &xKeys{byName: map[string]xKey{}}
	add := func(k xKey) {
		ks.all = append(ks.all, k)
		ks.byName[k.name] = k
	}
	for _, c := range []struct {
		bits int
		e    int64
	}{{512, 65537}, {1023, 65537}, {1024, 65537}, {1025, 65537}, {2047, 65537}, {2048, 65537}, {2049, 65537}, {3072, 65537}, {4096, 65537}, {4100, 65537}, {2048, 3}, {2048, 1<<31 - 1}, {2048, 1<<31 + 11}, {2048, 1}} {
		k := xrsaKey(rng, c.bits, c.e)
		name := fmt.Sprintf("rsa%d", c.bits)
		if c.e != 65537 {
			name = fmt.Sprintf("rsa%d_e%d", c.bits, c.e)
		}
		if c.bits == 2048 && c.e == 65537 {
			ks.rsa2048 = k
		}
		if c.bits == 1025 {
			ks.rsa1025 = k
		}
		add(xKey{name: name, spki: k.spki(), sign: k.signer()})
	}
	// e = 1: the signature is the encoded message itself.
	{
		k := ks.rsa2048
		one := &xRSA{n: k.n, e: big.NewInt(1), d: big.NewInt(1), k: k.k}
		add(xKey{name: "rsa2048_e1", spki: one.spki(), sign: one.signer()})
		even := &xRSA{n: k.n, e: big.NewInt(65538), d: big.NewInt(1), k: k.k}
		add(xKey{name: "rsa2048_e65538", spki: even.spki(), sign: even.signer()})
		evenN := &xRSA{n: new(big.Int).Lsh(k.n, 1), e: big.NewInt(65537), d: big.NewInt(1), k: k.k + 1}
		add(xKey{name: "rsa_even_n", spki: evenN.spki(), sign: evenN.signer()})
	}
	for _, c := range []elliptic.Curve{elliptic.P224(), elliptic.P256(), elliptic.P384(), elliptic.P521()} {
		priv, k := xecKey(rng, c)
		if c == elliptic.P256() {
			ks.ec256 = priv
		}
		add(k)
	}
	_, ed := xedKey(xrandBytes(rng, 32))
	add(ed)
	add(xmldsaKey(t, mldsa.MLDSA44(), 17, xrandBytes(rng, 32)))
	add(xmldsaKey(t, mldsa.MLDSA65(), 18, xrandBytes(rng, 32)))
	add(xmldsaKey(t, mldsa.MLDSA87(), 19, xrandBytes(rng, 32)))
	return ks
}

// xhostileSPKIs: public keys Go refuses or treats oddly.
func xhostileSPKIs(ks *xKeys) map[string][]byte {
	rsaAlg := func(params ...[]byte) []byte { return xseq(cat(xoid(1, 2, 840, 113549, 1, 1, 1)), cat(params...)) }
	n := ks.rsa2048.n
	ecAlg := func(curve []int) []byte { return xseq(xoid(1, 2, 840, 10045, 2, 1), xoid(curve...)) }
	pt, _ := ks.ec256.PublicKey.Bytes()
	xbig := new(big.Int).Add(elliptic.P256().Params().P, big.NewInt(3)).FillBytes(make([]byte, 32))
	offCurve := append([]byte{}, pt...)
	offCurve[64] ^= 1
	compressed := append([]byte{2 + pt[64]&1}, pt[1:33]...)
	p224 := elliptic.P224().Params()
	p224Off := cat([]byte{4}, p224.Gx.FillBytes(make([]byte, 28)), new(big.Int).Add(p224.Gy, big.NewInt(1)).FillBytes(make([]byte, 28)))
	p224G := cat([]byte{4}, p224.Gx.FillBytes(make([]byte, 28)), p224.Gy.FillBytes(make([]byte, 28)))
	p224Big := cat([]byte{4}, p224.P.FillBytes(make([]byte, 28)), p224.Gy.FillBytes(make([]byte, 28)))
	p384 := elliptic.P384().Params()
	p384Off := cat([]byte{4}, p384.Gx.FillBytes(make([]byte, 48)), new(big.Int).Add(p384.Gy, big.NewInt(1)).FillBytes(make([]byte, 48)))
	p521 := elliptic.P521().Params()
	p521Big := cat([]byte{4}, new(big.Int).Add(p521.P, big.NewInt(1)).FillBytes(make([]byte, 66)), p521.Gy.FillBytes(make([]byte, 66)))
	rsaPub := func(parts ...[]byte) []byte { return xseq(rsaAlg(xnull()), xbits(cat(parts...))) }
	ed := func(params []byte, key []byte) []byte {
		return xseq(xseq(xoid(1, 3, 101, 112), params), xbits(key))
	}
	dsaParams := xseq(xint(23), xint(11), xint(4))
	return map[string][]byte{
		"rsa_no_null":         xseq(rsaAlg(), xbits(xseq(xintBig(n), xint(65537)))),
		"rsa_params_oid":      xseq(rsaAlg(xoid(1, 2)), xbits(xseq(xintBig(n), xint(65537)))),
		"rsa_n_negative":      rsaPub(xseq(xintBig(new(big.Int).Neg(n)), xint(65537))),
		"rsa_n_zero":          rsaPub(xseq(xint(0), xint(65537))),
		"rsa_e_zero":          rsaPub(xseq(xintBig(n), xint(0))),
		"rsa_e_negative":      rsaPub(xseq(xintBig(n), xint(-3))),
		"rsa_e_9bytes":        rsaPub(xseq(xintBig(n), xintBig(new(big.Int).Lsh(big.NewInt(1), 64)))),
		"rsa_e_int64max":      rsaPub(xseq(xintBig(n), xint(1<<63-1))),
		"rsa_not_seq":         rsaPub(xset(xintBig(n), xint(65537))),
		"rsa_trailing_inside": rsaPub(xseq(xintBig(n), xint(65537), xint(7))),
		"rsa_trailing_after":  rsaPub(xseq(xintBig(n), xint(65537)), xint(7)),
		"rsa_n_nonminimal":    rsaPub(xseq(tlv(0x02, []byte{0}, n.FillBytes(make([]byte, 257))), xint(65537))),
		"rsa_missing_e":       rsaPub(xseq(xintBig(n))),
		"rsa_bitstring_pad":   xseq(rsaAlg(xnull()), tlv(0x03, []byte{4}, xseq(xintBig(n), xint(65537)), []byte{0x10})),
		"ec_compressed":       xseq(ecAlg(xCurveOID["P-256"]), xbits(compressed)),
		"ec_infinity":         xseq(ecAlg(xCurveOID["P-256"]), xbits([]byte{0})),
		"ec_offcurve":         xseq(ecAlg(xCurveOID["P-256"]), xbits(offCurve)),
		"ec_x_ge_p":           xseq(ecAlg(xCurveOID["P-256"]), xbits(cat([]byte{4}, xbig, pt[33:]))),
		"ec_short":            xseq(ecAlg(xCurveOID["P-256"]), xbits(pt[:64])),
		"ec_long":             xseq(ecAlg(xCurveOID["P-256"]), xbits(append(append([]byte{}, pt...), 0))),
		"ec_empty":            xseq(ecAlg(xCurveOID["P-256"]), xbits(nil)),
		"ec_prefix5":          xseq(ecAlg(xCurveOID["P-256"]), xbits(append([]byte{5}, pt[1:]...))),
		"ec_p256_point_p384":  xseq(ecAlg(xCurveOID["P-384"]), xbits(pt)),
		"ec_unknown_curve":    xseq(ecAlg([]int{1, 3, 132, 0, 10}), xbits(pt)),
		"ec_no_params":        xseq(xseq(xoid(1, 2, 840, 10045, 2, 1)), xbits(pt)),
		"ec_params_null":      xseq(xseq(xoid(1, 2, 840, 10045, 2, 1), xnull()), xbits(pt)),
		"ec_p224_g":           xseq(ecAlg(xCurveOID["P-224"]), xbits(p224G)),
		"ec_p224_offcurve":    xseq(ecAlg(xCurveOID["P-224"]), xbits(p224Off)),
		"ec_p224_x_ge_p":      xseq(ecAlg(xCurveOID["P-224"]), xbits(p224Big)),
		"ec_p224_short":       xseq(ecAlg(xCurveOID["P-224"]), xbits(p224G[:50])),
		"ec_p384_offcurve":    xseq(ecAlg(xCurveOID["P-384"]), xbits(p384Off)),
		"ec_p521_x_ge_p":      xseq(ecAlg(xCurveOID["P-521"]), xbits(p521Big)),
		"ed_params_null":      ed(xnull(), make([]byte, 32)),
		"ed_short":            ed(nil, make([]byte, 31)),
		"ed_long":             ed(nil, make([]byte, 33)),
		"ed_identity":         ed(nil, append([]byte{1}, make([]byte, 31)...)),
		"ed_offcurve":         ed(nil, append([]byte{2}, make([]byte, 31)...)),
		"x25519":              xseq(xseq(xoid(1, 3, 101, 110)), xbits(make([]byte, 32))),
		"x25519_params":       xseq(xseq(xoid(1, 3, 101, 110), xnull()), xbits(make([]byte, 31))),
		"mldsa44_short":       xseq(xseq(xoid(2, 16, 840, 1, 101, 3, 4, 3, 17)), xbits(make([]byte, 1311))),
		"mldsa65_params":      xseq(xseq(xoid(2, 16, 840, 1, 101, 3, 4, 3, 18), xnull()), xbits(make([]byte, 1952))),
		"mldsa87_zero":        xseq(xseq(xoid(2, 16, 840, 1, 101, 3, 4, 3, 19)), xbits(make([]byte, 2592))),
		"dsa":                 xseq(xseq(xoid(1, 2, 840, 10040, 4, 1), dsaParams), xbits(xint(5))),
		"dsa_y_zero":          xseq(xseq(xoid(1, 2, 840, 10040, 4, 1), dsaParams), xbits(xint(0))),
		"dsa_bad_params":      xseq(xseq(xoid(1, 2, 840, 10040, 4, 1), xseq(xint(23), xint(11))), xbits(xint(5))),
		"dsa_neg_g":           xseq(xseq(xoid(1, 2, 840, 10040, 4, 1), xseq(xint(23), xint(11), xint(-4))), xbits(xint(5))),
		"dsa_no_params":       xseq(xseq(xoid(1, 2, 840, 10040, 4, 1)), xbits(xint(5))),
		"unknown_alg":         xseq(xseq(xoid(1, 2, 3, 4, 5)), xbits([]byte{1, 2, 3})),
		"alg_bad_oid":         xseq(xseq(tlv(0x06, []byte{0x80, 0x01})), xbits([]byte{1})),
		"alg_params_hightag":  xseq(xseq(xoid(1, 2, 840, 113549, 1, 1, 1), []byte{0x1f, 0x22, 0x00}), xbits(xseq(xintBig(n), xint(65537)))),
		"bits_bad_padding":    xseq(rsaAlg(xnull()), tlv(0x03, []byte{1}, xseq(xintBig(n), xint(65537)))),
		"bits_pad8":           xseq(rsaAlg(xnull()), tlv(0x03, []byte{8}, xseq(xintBig(n), xint(65537)))),
		"bits_empty":          xseq(rsaAlg(xnull()), []byte{0x03, 0x00}),
		"spki_extra":          xseq(rsaAlg(xnull()), xbits(xseq(xintBig(n), xint(65537))), xnull()),
		"spki_no_bits":        xseq(rsaAlg(xnull())),
		"spki_octet":          xseq(rsaAlg(xnull()), xoct(xseq(xintBig(n), xint(65537)))),
	}
}

// xstringValues: attribute values of every kind parseName and readASN1Any
// meet.
func xstringValues() map[string][]byte {
	return map[string][]byte{
		"utf8":             xutf8("alice"),
		"utf8_invalid":     tlv(0x0c, []byte{0x61, 0xff}),
		"utf8_nonascii":    xutf8("ålice"),
		"printable":        tlv(0x13, []byte("alice")),
		"printable_star":   tlv(0x13, []byte("a*&")),
		"printable_bad":    tlv(0x13, []byte("a@b")),
		"printable_under":  tlv(0x13, []byte("a_b")),
		"t61":              tlv(0x14, []byte{0x61, 0xe9, 0xff}),
		"ia5":              tlv(0x16, []byte("alice")),
		"ia5_high":         tlv(0x16, []byte{0x61, 0x80}),
		"numeric":          tlv(0x12, []byte("12 3")),
		"numeric_bad":      tlv(0x12, []byte("12a")),
		"bmp":              tlv(0x1e, []byte{0, 'a', 0, 'l', 0x00, 0xe9}),
		"bmp_term":         tlv(0x1e, []byte{0, 'a', 0, 0}),
		"bmp_odd":          tlv(0x1e, []byte{0, 'a', 0}),
		"bmp_surrogate":    tlv(0x1e, []byte{0xd8, 0x00}),
		"bmp_fffe":         tlv(0x1e, []byte{0xff, 0xfe}),
		"bmp_fdd0":         tlv(0x1e, []byte{0xfd, 0xd0}),
		"bmp_empty":        tlv(0x1e),
		"universal":        tlv(0x1c, []byte{0, 0, 0, 'a'}),
		"general":          tlv(0x1b, []byte("alice")),
		"integer":          xint(5),
		"integer_big":      xintBig(new(big.Int).Lsh(big.NewInt(1), 70)),
		"integer_nonmin":   tlv(0x02, []byte{0, 1}),
		"integer_empty":    tlv(0x02),
		"bool":             xbool(true),
		"bool_bad":         tlv(0x01, []byte{1}),
		"octet":            xoct([]byte{1, 2}),
		"oid":              xoid(1, 2, 3),
		"oid_bad":          tlv(0x06, []byte{0x80, 1}),
		"oid_empty":        tlv(0x06),
		"null":             xnull(),
		"null_content":     tlv(0x05, []byte{0}),
		"bitstring":        xbits([]byte{0xff}),
		"bitstring_bad":    tlv(0x03, []byte{3, 0xff}),
		"utctime":          tlv(0x17, []byte("250101000000Z")),
		"utctime_bad":      tlv(0x17, []byte("2501010000Z0")),
		"gentime":          tlv(0x18, []byte("20250101000000Z")),
		"seq":              xseq(xint(1)),
		"context":          tlv(0x80, []byte("a")),
		"constructed_utf8": tlv(0x2c, xutf8("a")),
		"hightag":          []byte{0x1f, 0x20, 0x00},
		"missing":          nil,
	}
}

func xsorted(m map[string][]byte) []string {
	var keys []string
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// csr assembles a CSR: tbs = SEQUENCE{version, subject, spki, attrs...}.
type xcsr struct {
	version, subject, spki, attrs, tbsExtra []byte
	noAttrs                                 bool
	alg                                     xAlg
	aiOverride, sigOverride, outerExtra     []byte
	key                                     xKey
	mutateSig                               func([]byte) []byte
}

func (c xcsr) build(rng *rand.Rand) []byte {
	version := c.version
	if version == nil {
		version = xint(0)
	}
	attrs := c.attrs
	if !c.noAttrs && attrs == nil {
		attrs = tlv(0xa0)
	}
	tbs := xseq(version, c.subject, c.spki, attrs, c.tbsExtra)
	ai := c.alg.ai
	if c.aiOverride != nil {
		ai = c.aiOverride
	}
	sig := c.key.sign(rng, c.alg, tbs)
	if c.mutateSig != nil {
		sig = c.mutateSig(sig)
	}
	bits := xbits(sig)
	if c.sigOverride != nil {
		bits = c.sigOverride
	}
	return xseq(tbs, ai, bits, c.outerExtra)
}

func xextReq(exts ...[]byte) []byte {
	return xseq(xoid(1, 2, 840, 113549, 1, 9, 14), xset(xseq(exts...)))
}

func xsan(names ...[]byte) []byte { return xseq(names...) }

func flipLast(b []byte) []byte {
	out := append([]byte{}, b...)
	out[len(out)-1] ^= 1
	return out
}

// generateX509: the three vector files.
func generateX509(t *testing.T) {
	rng := oracleRand("x509")
	ks := xmakeKeys(t, rng)
	alice := xname(xcn(xutf8("alice")))
	p256 := ks.byName["ecP-256"]

	var csrs []x509CSRCase
	addCSR := func(name string, der []byte) {
		c := x509CSRCase{Name: name, DER: xh(der), Parse: "err"}
		if r, err := x509.ParseCertificateRequest(der); err == nil {
			c.Parse, c.Summary, c.Check = "ok", xcsrSummary(r), "ok"
			if r.CheckSignature() != nil {
				c.Check = "err"
			}
		}
		csrs = append(csrs, c)
	}

	// The signature table: every key × every algorithm, valid and broken.
	for _, k := range ks.all {
		for _, a := range xalgs() {
			base := xcsr{subject: alice, spki: k.spki, alg: a, key: k}
			addCSR("sig_"+k.name+"_"+a.name, base.build(rng))
			base.mutateSig = flipLast
			addCSR("sigbroken_"+k.name+"_"+a.name, base.build(rng))
		}
	}
	// RSA signature edge cases.
	{
		k := ks.rsa2048
		key := ks.byName["rsa2048"]
		tbsOf := func(c xcsr) []byte { return xseq(xint(0), c.subject, c.spki, tlv(0xa0)) }
		base := xcsr{subject: alice, spki: key.spki, alg: xalg("sha256rsa"), key: key}
		tbs := tbsOf(base)
		valid := k.raw(new(big.Int).SetBytes(k.emV15(crypto.SHA256, tbs)))
		plusN := new(big.Int).Add(new(big.Int).SetBytes(valid), k.n)
		withSig := func(name string, sig []byte) {
			c := base
			c.sigOverride = xbits(sig)
			addCSR("rsa_"+name, c.build(rng))
		}
		withSig("valid", valid)
		if plusN.BitLen() <= 8*k.k {
			withSig("plus_n", plusN.FillBytes(make([]byte, k.k)))
		}
		withSig("short", valid[1:])
		withSig("long", append([]byte{0}, valid...))
		withSig("zero", make([]byte, k.k))
		withSig("n", k.n.FillBytes(make([]byte, k.k)))
		em := k.emV15(crypto.SHA256, tbs)
		noNull := xseq(xseq(xoid(xHashOID[crypto.SHA256]...)), xoct(xdigest(crypto.SHA256, tbs)))
		em2 := make([]byte, k.k)
		em2[1] = 1
		for i := 2; i < k.k-len(noNull)-1; i++ {
			em2[i] = 0xff
		}
		copy(em2[k.k-len(noNull):], noNull)
		withSig("v15_no_null", k.raw(new(big.Int).SetBytes(em2)))
		em3 := append([]byte{}, em...)
		em3[5] = 0xfe
		withSig("v15_bad_pad", k.raw(new(big.Int).SetBytes(em3)))
		em4 := append([]byte{}, em...)
		em4[0] = 1
		if new(big.Int).SetBytes(em4).Cmp(k.n) < 0 {
			withSig("v15_lead1", k.raw(new(big.Int).SetBytes(em4)))
		}
		// PSS on a 1025-bit key (emLen = k - 1): a leading 1 byte before a
		// valid encoding (Go refuses it), a valid one, and salts of other
		// lengths.
		k1 := ks.rsa1025
		key1 := ks.byName["rsa1025"]
		b1 := xcsr{subject: alice, spki: key1.spki, alg: xalg("pss256"), key: key1}
		tbs1 := tbsOf(b1)
		with1 := func(name string, sig []byte) {
			c := b1
			c.sigOverride = xbits(sig)
			addCSR("rsa1025_"+name, c.build(rng))
		}
		limit := new(big.Int).Sub(k1.n, new(big.Int).Lsh(big.NewInt(1), uint(8*(k1.k-1))))
		for i := 0; i < 200; i++ {
			emp := k1.emPSS(crypto.SHA256, tbs1, xrandBytes(rng, 32))
			m := new(big.Int).SetBytes(emp)
			if m.Cmp(limit) < 0 {
				with1("pss_valid", k1.raw(m))
				with1("pss_lead1", k1.raw(new(big.Int).Add(m, new(big.Int).Lsh(big.NewInt(1), uint(8*(k1.k-1))))))
				break
			}
		}
		with1("pss_salt0", k1.raw(new(big.Int).SetBytes(k1.emPSS(crypto.SHA256, tbs1, nil))))
		with1("pss_salt31", k1.raw(new(big.Int).SetBytes(k1.emPSS(crypto.SHA256, tbs1, xrandBytes(rng, 31)))))
		emp := k1.emPSS(crypto.SHA256, tbs1, xrandBytes(rng, 32))
		emp[len(emp)-1] = 0xbd
		with1("pss_bad_trailer", k1.raw(new(big.Int).SetBytes(emp)))
		emp = k1.emPSS(crypto.SHA256, tbs1, xrandBytes(rng, 32))
		emp[0] |= 0x80
		if new(big.Int).SetBytes(emp).Cmp(k1.n) < 0 {
			with1("pss_top_bit", k1.raw(new(big.Int).SetBytes(emp)))
		}
	}
	// ECDSA signature encodings.
	{
		priv := ks.ec256
		base := xcsr{subject: alice, spki: p256.spki, alg: xalg("ecdsasha256"), key: p256}
		tbs := xseq(xint(0), alice, p256.spki, tlv(0xa0))
		sig, err := priv.Sign(nil, xdigest(crypto.SHA256, tbs), crypto.SHA256)
		if err != nil {
			t.Fatal(err)
		}
		var rs struct{ R, S *big.Int }
		if _, err := asn1.Unmarshal(sig, &rs); err != nil {
			t.Fatal(err)
		}
		n := elliptic.P256().Params().N
		withSig := func(name string, s []byte) {
			c := base
			c.sigOverride = xbits(s)
			addCSR("ecdsa_"+name, c.build(rng))
		}
		enc := func(r, s *big.Int) []byte { return xseq(xintBig(r), xintBig(s)) }
		withSig("valid", sig)
		withSig("high_s", enc(rs.R, new(big.Int).Sub(n, rs.S)))
		withSig("r_zero", enc(big.NewInt(0), rs.S))
		withSig("s_zero", enc(rs.R, big.NewInt(0)))
		withSig("r_plus_n", enc(new(big.Int).Add(rs.R, n), rs.S))
		withSig("s_plus_n", enc(rs.R, new(big.Int).Add(rs.S, n)))
		withSig("r_n", enc(n, rs.S))
		withSig("r_negative", enc(new(big.Int).Neg(rs.R), rs.S))
		withSig("r_nonminimal", xseq(tlv(0x02, []byte{0}, rs.R.FillBytes(make([]byte, 33))[1:]), xintBig(rs.S)))
		withSig("r_padded33", xseq(tlv(0x02, make([]byte, 2), rs.R.Bytes()), xintBig(rs.S)))
		withSig("trailing", cat(sig, []byte{0}))
		withSig("inner_trailing", xseq(xintBig(rs.R), xintBig(rs.S), xint(0)))
		withSig("set", xset(xintBig(rs.R), xintBig(rs.S)))
		withSig("one_int", xseq(xintBig(rs.R)))
		withSig("empty", nil)
		withSig("raw_rs", cat(rs.R.FillBytes(make([]byte, 32)), rs.S.FillBytes(make([]byte, 32))))
	}
	// Ed25519 signature encodings and small-order keys.
	{
		priv, edk := xedKey(bytes.Repeat([]byte{7}, 32))
		tbs := xseq(xint(0), alice, edk.spki, tlv(0xa0))
		sig := ed25519.Sign(priv, tbs)
		L, _ := new(big.Int).SetString("7237005577332262213973186563042994240857116359379907606001950938285454250989", 10)
		le := func(b []byte) *big.Int {
			r := make([]byte, len(b))
			for i := range b {
				r[len(b)-1-i] = b[i]
			}
			return new(big.Int).SetBytes(r)
		}
		tole := func(v *big.Int, n int) []byte {
			b := v.FillBytes(make([]byte, n))
			for i, j := 0, len(b)-1; i < j; i, j = i+1, j-1 {
				b[i], b[j] = b[j], b[i]
			}
			return b
		}
		base := xcsr{subject: alice, spki: edk.spki, alg: xalg("ed25519"), key: edk}
		withSig := func(name string, s []byte) {
			c := base
			c.sigOverride = xbits(s)
			addCSR("ed_"+name, c.build(rng))
		}
		withSig("valid", sig)
		withSig("s_plus_l", cat(sig[:32], tole(new(big.Int).Add(le(sig[32:]), L), 32)))
		hi := append([]byte{}, sig...)
		hi[63] |= 0x20
		withSig("s_highbit", hi)
		withSig("short", sig[:63])
		withSig("long", append(append([]byte{}, sig...), 0))
		// A small-order public key: [S]B - [k]A = [S]B when [k]A is the
		// identity. With A the identity (y = 1, canonical, y + p, and the
		// sign bit set) every (R = [S]B, S) verifies; S = the seed's
		// scalar mod L, R = that seed's public key.
		seed := bytes.Repeat([]byte{9}, 32)
		h := sha512.Sum512(seed)
		h[0] &= 248
		h[31] &= 127
		h[31] |= 64
		S := new(big.Int).Mod(le(h[:32]), L)
		R := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
		p := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))
		ident := tole(big.NewInt(1), 32)
		identP := tole(new(big.Int).Add(p, big.NewInt(1)), 32)
		identSign := append([]byte{}, ident...)
		identSign[31] |= 0x80
		small := map[string][]byte{"identity": ident, "identity_plus_p": identP, "identity_signbit": identSign}
		for _, name := range xsorted(small) {
			a := small[name]
			spki := xseq(xseq(xoid(1, 3, 101, 112)), xbits(a))
			c := xcsr{subject: alice, spki: spki, alg: xalg("ed25519"), key: edk, sigOverride: xbits(cat(R, tole(S, 32)))}
			addCSR("ed_smallorder_"+name, c.build(rng))
		}
	}
	// encoding/asn1's view of the CSR structure.
	{
		k := p256
		a := xalg("ecdsasha256")
		mk := func(c xcsr) xcsr {
			if c.subject == nil {
				c.subject = alice
			}
			if c.spki == nil {
				c.spki = k.spki
			}
			c.alg, c.key = a, k
			return c
		}
		variants := map[string]xcsr{
			"version1":             {version: xint(1)},
			"version_neg":          {version: xint(-1)},
			"version_max":          {version: xint(1<<63 - 1)},
			"version_9bytes":       {version: xintBig(new(big.Int).Lsh(big.NewInt(1), 64))},
			"version_nonminimal":   {version: tlv(0x02, []byte{0, 0})},
			"version_empty":        {version: tlv(0x02)},
			"version_explicit":     {version: tlv(0xa0, xint(0))},
			"version_enum":         {version: tlv(0x0a, []byte{0})},
			"subject_set":          {subject: xset(xcn(xutf8("alice")))},
			"subject_integer":      {subject: xint(3)},
			"subject_hightag":      {subject: []byte{0x3f, 0x20, 0x00}},
			"subject_empty":        {subject: xseq()},
			"no_attrs":             {noAttrs: true},
			"attrs_primitive":      {attrs: []byte{0x80, 0x00}},
			"attrs_tag1":           {attrs: tlv(0xa1)},
			"attrs_set":            {attrs: xset()},
			"tbs_extra":            {tbsExtra: xint(5)},
			"outer_extra":          {outerExtra: xnull()},
			"attr_not_seq":         {attrs: tlv(0xa0, xint(5))},
			"attr_challenge":       {attrs: tlv(0xa0, xseq(xoid(1, 2, 840, 113549, 1, 9, 7), xset(tlv(0x13, []byte("pw")))))},
			"attr_hightag":         {attrs: tlv(0xa0, []byte{0x1f, 0x20, 0x00})},
			"attr_bad_len":         {attrs: tlv(0xa0, []byte{0x30, 0x81, 0x01, 0x00})},
			"extreq_values_seq":    {attrs: tlv(0xa0, xseq(xoid(1, 2, 840, 113549, 1, 9, 14), xseq(xseq())))},
			"extreq_values_empty":  {attrs: tlv(0xa0, xseq(xoid(1, 2, 840, 113549, 1, 9, 14), xset()))},
			"extreq_value_int":     {attrs: tlv(0xa0, xseq(xoid(1, 2, 840, 113549, 1, 9, 14), xset(xint(1))))},
			"extreq_value_set":     {attrs: tlv(0xa0, xseq(xoid(1, 2, 840, 113549, 1, 9, 14), xset(xset())))},
			"extreq_empty":         {attrs: tlv(0xa0, xextReq())},
			"extreq_two_values":    {attrs: tlv(0xa0, xseq(xoid(1, 2, 840, 113549, 1, 9, 14), xset(xseq(xext(xoid(1, 2, 3), nil, []byte{1})), xint(9))))},
			"extreq_attr_extra":    {attrs: tlv(0xa0, cat(xextReq(xext(xoid(1, 2, 3), nil, []byte{1}))[:0], xseq(xoid(1, 2, 840, 113549, 1, 9, 14), xset(xseq(xext(xoid(1, 2, 3), nil, []byte{1}))), xint(4))))},
			"ext_critical":         {attrs: tlv(0xa0, xextReq(xext(xoid(1, 2, 3), &xtrue, []byte{1})))},
			"ext_critical_false":   {attrs: tlv(0xa0, xextReq(xext(xoid(1, 2, 3), &xfalse, []byte{1})))},
			"ext_bool_01":          {attrs: tlv(0xa0, xextReq(xseq(xoid(1, 2, 3), tlv(0x01, []byte{1}), xoct([]byte{1}))))},
			"ext_bool_empty":       {attrs: tlv(0xa0, xextReq(xseq(xoid(1, 2, 3), tlv(0x01), xoct([]byte{1}))))},
			"ext_bool_constructed": {attrs: tlv(0xa0, xextReq(xseq(xoid(1, 2, 3), tlv(0x21, []byte{0xff}), xoct([]byte{1}))))},
			"ext_value_bits":       {attrs: tlv(0xa0, xextReq(xseq(xoid(1, 2, 3), xbits([]byte{1}))))},
			"ext_value_missing":    {attrs: tlv(0xa0, xextReq(xseq(xoid(1, 2, 3))))},
			"ext_extra":            {attrs: tlv(0xa0, xextReq(xseq(xoid(1, 2, 3), xoct([]byte{1}), xint(2))))},
			"ext_oid_bad":          {attrs: tlv(0xa0, xextReq(xseq(tlv(0x06, []byte{0x80, 1}), xoct([]byte{1}))))},
			"ext_oid_big":          {attrs: tlv(0xa0, xextReq(xseq(tlv(0x06, []byte{0x2a, 0x88, 0x80, 0x80, 0x80, 0x00}), xoct([]byte{1}))))},
			"ext_oid_max":          {attrs: tlv(0xa0, xextReq(xseq(tlv(0x06, []byte{0x2a, 0x87, 0xff, 0xff, 0xff, 0x7f}), xoct([]byte{1}))))},
			"ext_oid_trunc":        {attrs: tlv(0xa0, xextReq(xseq(tlv(0x06, []byte{0x2a, 0x88}), xoct([]byte{1}))))},
			"ext_oid_first80":      {attrs: tlv(0xa0, xextReq(xseq(tlv(0x06, []byte{0x81, 0x00, 0x01}), xoct([]byte{1}))))},
			"ext_not_seq":          {attrs: tlv(0xa0, xextReq(xset(xoid(1, 2, 3), xoct([]byte{1}))))},
			"ext_dup":              {attrs: tlv(0xa0, xextReq(xext(xoid(1, 2, 3), nil, []byte{1}), xext(xoid(1, 2, 3), nil, []byte{2})))},
			"ext_dup_across":       {attrs: tlv(0xa0, xextReq(xext(xoid(1, 2, 3), nil, []byte{1})), xextReq(xext(xoid(1, 2, 3), nil, []byte{2})))},
			"ext_two_reqs":         {attrs: tlv(0xa0, xextReq(xext(xoid(1, 2, 3), nil, []byte{1})), xextReq(xext(xoid(1, 2, 4), nil, []byte{2})))},
			"ext_req_and_junk":     {attrs: tlv(0xa0, xint(3), xextReq(xext(xoid(1, 2, 4), nil, []byte{2})), xnull())},
			"ext_unknown_critical": {attrs: tlv(0xa0, xextReq(xext(xoid(1, 2, 3, 4), &xtrue, []byte{1})))},
		}
		sanExt := func(names ...[]byte) []byte {
			return tlv(0xa0, xextReq(xext(xoid(2, 5, 29, 17), nil, xsan(names...))))
		}
		sans := map[string][]byte{
			"san_dns":          sanExt(tlv(0x82, []byte("a.example.com"))),
			"san_dns_high":     sanExt(tlv(0x82, []byte{0x61, 0x80})),
			"san_email":        sanExt(tlv(0x81, []byte("alice@example.com"))),
			"san_email_upper":  sanExt(tlv(0x81, []byte("ALICE@Example.com"))),
			"san_email_high":   sanExt(tlv(0x81, []byte{0x61, 0xc3, 0xa5})),
			"san_two_emails":   sanExt(tlv(0x81, []byte("alice@example.com")), tlv(0x81, []byte("bob@example.com"))),
			"san_ip4":          sanExt(tlv(0x87, []byte{10, 0, 0, 1})),
			"san_ip6":          sanExt(tlv(0x87, bytes.Repeat([]byte{0x20}, 16))),
			"san_ip_mapped":    sanExt(tlv(0x87, []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 1, 2, 3, 4})),
			"san_ip5":          sanExt(tlv(0x87, []byte{1, 2, 3, 4, 5})),
			"san_uri":          sanExt(tlv(0x86, []byte("https://a.example.com/x"))),
			"san_uri_bad":      sanExt(tlv(0x86, []byte("http://[::1"))),
			"san_uri_baddom":   sanExt(tlv(0x86, []byte("https://a..b/"))),
			"san_uri_trailing": sanExt(tlv(0x86, []byte("https://a.b./"))),
			"san_uri_ctl":      sanExt(tlv(0x86, []byte("https://a\x01b/"))),
			"san_uri_port":     sanExt(tlv(0x86, []byte("https://a.b:8443/"))),
			"san_uri_noscheme": sanExt(tlv(0x86, []byte("//a.b/"))),
			"san_uri_high":     sanExt(tlv(0x86, []byte{0x68, 0x80})),
			"san_other":        sanExt(tlv(0xa0, xseq(xoid(1, 2, 3), tlv(0xa0, xutf8("x"))))),
			"san_dirname":      sanExt(tlv(0xa4, alice)),
			"san_constructed1": sanExt(tlv(0xa1, []byte("x"))),
			"san_empty":        sanExt(),
			"san_not_seq":      tlv(0xa0, xextReq(xext(xoid(2, 5, 29, 17), nil, xset(tlv(0x82, []byte("a")))))),
			"san_trunc":        tlv(0xa0, xextReq(xext(xoid(2, 5, 29, 17), nil, []byte{0x30, 0x05, 0x82, 0x01}))),
			"san_trailing":     tlv(0xa0, xextReq(xext(xoid(2, 5, 29, 17), nil, cat(xsan(tlv(0x82, []byte("a"))), []byte{0, 0})))),
			"san_hightag":      sanExt([]byte{0x9f, 0x20, 0x00}),
			"san_universal":    sanExt(xutf8("a")),
			"san_critical":     tlv(0xa0, xextReq(xext(xoid(2, 5, 29, 17), &xtrue, xsan(tlv(0x82, []byte("a")))))),
		}
		for name, att := range sans {
			variants[name] = xcsr{attrs: att}
		}
		for name, v := range xstringValues() {
			if v == nil {
				variants["cn_missing_value"] = xcsr{subject: xname(xrdn(xseq(xoid(2, 5, 4, 3))))}
				continue
			}
			variants["cn_"+name] = xcsr{subject: xname(xcn(v))}
			variants["o_"+name] = xcsr{subject: xname(xcn(xutf8("alice")), xrdn(xatv(xoid(2, 5, 4, 10), v)))}
			variants["email_"+name] = xcsr{subject: xname(xcn(xutf8("alice")), xrdn(xatv(xoid(1, 2, 840, 113549, 1, 9, 1), v)))}
		}
		for name, spki := range xhostileSPKIs(ks) {
			variants["spki_"+name] = xcsr{spki: spki}
		}
		names := map[string][]byte{
			"two_cn":         xname(xcn(xutf8("alice")), xcn(xutf8("alice"))),
			"two_cn_diff":    xname(xcn(xutf8("bob")), xcn(xutf8("alice"))),
			"cn_multivalued": xname(xrdn(xatv(xoid(2, 5, 4, 3), xutf8("alice")), xatv(xoid(2, 5, 4, 10), xutf8("x")))),
			"empty_rdn":      xname(xrdn(), xcn(xutf8("alice"))),
			"atv_not_seq":    xname(xset(xset(xoid(2, 5, 4, 3), xutf8("alice")))),
			"atv_oid_bad":    xname(xrdn(xseq(tlv(0x06, []byte{0x80}), xutf8("alice")))),
			"atv_trailing":   xname(xrdn(xseq(xoid(2, 5, 4, 3), xutf8("alice"), xint(1)))),
			"rdn_seq":        xname(xseq(xatv(xoid(2, 5, 4, 3), xutf8("alice")))),
			"name_trailing":  cat(xname(xcn(xutf8("alice")))),
			"cn_email":       xname(xcn(xutf8("alice")), xrdn(xatv(xoid(1, 2, 840, 113549, 1, 9, 1), tlv(0x16, []byte("Alice@Example.com"))))),
			"email_first":    xname(xrdn(xatv(xoid(1, 2, 840, 113549, 1, 9, 1), tlv(0x16, []byte("alice@example.com")))), xcn(xutf8("alice"))),
			"cn_int_then":    xname(xrdn(xatv(xoid(2, 5, 4, 3), xint(4))), xcn(xutf8("alice"))),
			"oid_2_x":        xname(xcn(xutf8("alice")), xrdn(xatv(xoid(2, 999, 3), xutf8("x")))),
		}
		for name, n := range names {
			variants["name_"+name] = xcsr{subject: n}
		}
		var keys []string
		for n := range variants {
			keys = append(keys, n)
		}
		sort.Strings(keys)
		for _, n := range keys {
			addCSR("asn1_"+n, mk(variants[n]).build(rng))
		}
	}
	// PSS parameters as encoding/asn1 reads them (explicit tags whose
	// length it doesn't hold the child to, defaults, trailers).
	{
		key := ks.byName["rsa2048"]
		h := xseq(xoid(xHashOID[crypto.SHA256]...), xnull())
		hNoNull := xseq(xoid(xHashOID[crypto.SHA256]...))
		mgf := func(hh []byte) []byte { return tlv(0xa1, xseq(xoid(1, 2, 840, 113549, 1, 1, 8), hh)) }
		salt := tlv(0xa2, xint(32))
		pss := func(params ...[]byte) []byte {
			return xseq(xoid(1, 2, 840, 113549, 1, 1, 10), cat(params...))
		}
		variants := map[string][]byte{
			"go":                pss(xseq(tlv(0xa0, h), mgf(h), salt)),
			"no_null_hash":      pss(xseq(tlv(0xa0, hNoNull), mgf(hNoNull), salt)),
			"trailer1":          pss(xseq(tlv(0xa0, h), mgf(h), salt, tlv(0xa3, xint(1)))),
			"trailer2":          pss(xseq(tlv(0xa0, h), mgf(h), salt, tlv(0xa3, xint(2)))),
			"no_hash":           pss(xseq(mgf(h), salt)),
			"no_salt":           pss(xseq(tlv(0xa0, h), mgf(h))),
			"salt_trailing":     pss(xseq(tlv(0xa0, h), mgf(h), salt, xint(5))),
			"params_trailing":   pss(cat(xseq(tlv(0xa0, h), mgf(h), salt), xint(1))),
			"mgf_sha1":          pss(xseq(tlv(0xa0, h), mgf(xseq(xoid(xHashOID[crypto.SHA1]...), xnull())), salt)),
			"mgf_not_mgf1":      pss(xseq(tlv(0xa0, h), tlv(0xa1, xseq(xoid(1, 2, 3), h)), salt)),
			"mgf_no_params":     pss(xseq(tlv(0xa0, h), tlv(0xa1, xseq(xoid(1, 2, 840, 113549, 1, 1, 8))), salt)),
			"hash_params_int":   pss(xseq(tlv(0xa0, xseq(xoid(xHashOID[crypto.SHA256]...), xint(0))), mgf(h), salt)),
			"explicit_short":    pss(xseq(tlvL(0xa0, []byte{0x05}, h), mgf(h), salt)),
			"explicit_long":     pss(xseq(tlvL(0xa0, []byte{byte(len(h) + 2)}, h), xnull(), mgf(h), salt)),
			"explicit_zero":     pss(xseq(tlvL(0xa0, []byte{0x00}), h, mgf(h), salt)),
			"explicit_prim":     pss(xseq(tlv(0x80, h), mgf(h), salt)),
			"salt_explicit_neg": pss(xseq(tlv(0xa0, h), mgf(h), tlv(0xa2, xint(-32)))),
			"salt_wrong":        pss(xseq(tlv(0xa0, h), mgf(h), tlv(0xa2, xint(48)))),
			"sha384_salt32":     pss(xseq(tlv(0xa0, xseq(xoid(xHashOID[crypto.SHA384]...), xnull())), mgf(xseq(xoid(xHashOID[crypto.SHA384]...), xnull())), salt)),
			"hash_sha1":         pss(xseq(tlv(0xa0, xseq(xoid(xHashOID[crypto.SHA1]...), xnull())), mgf(xseq(xoid(xHashOID[crypto.SHA1]...), xnull())), tlv(0xa2, xint(20)))),
			"params_set":        pss(xset(tlv(0xa0, h), mgf(h), salt)),
			"params_absent":     pss(),
			"params_null":       pss(xnull()),
			"params_hightag":    pss([]byte{0x1f, 0x22, 0x00}),
			"oid_with_null_v15": xseq(xoid(1, 2, 840, 113549, 1, 1, 11), xint(7)),
		}
		for _, n := range xsorted(variants) {
			c := xcsr{subject: alice, spki: key.spki, alg: xalg("pss256"), key: key, aiOverride: variants[n]}
			addCSR("pss_"+n, c.build(rng))
		}
	}
	// Lengths and tags at the outer levels; truncation; seeded mutations.
	base := xcsr{subject: alice, spki: p256.spki, alg: xalg("ecdsasha256"), key: p256}.build(rng)
	rsaBase := xcsr{subject: alice, spki: ks.byName["rsa2048"].spki, alg: xalg("sha256rsa"), key: ks.byName["rsa2048"]}.build(rng)
	lengthForms := func(der []byte) map[string][]byte {
		body := der[2:]
		if der[1]&0x80 != 0 {
			body = der[2+int(der[1]&0x7f):]
		}
		l := len(body)
		return map[string][]byte{
			"indefinite":    cat([]byte{0x30, 0x80}, body, []byte{0, 0}),
			"len_nonmin":    cat([]byte{0x30, 0x84, byte(l >> 24), byte(l >> 16), byte(l >> 8), byte(l)}, body),
			"len_5bytes":    cat([]byte{0x30, 0x85, 0, byte(l >> 24), byte(l >> 16), byte(l >> 8), byte(l)}, body),
			"len_too_long":  cat([]byte{0x30}, derLen(l+1), body),
			"len_too_short": cat([]byte{0x30}, derLen(l-1), body),
			"trailing":      cat(der, []byte{0}),
			"trailing_seq":  cat(der, xseq()),
			"tag_set":       cat([]byte{0x31}, der[1:]),
			"tag_prim":      cat([]byte{0x10}, der[1:]),
			"tag_high":      cat([]byte{0x3f, 0x10}, der[1:]),
			"empty":         {},
			"one_byte":      {0x30},
		}
	}
	for _, src := range []struct {
		name string
		der  []byte
	}{{"ec", base}, {"rsa", rsaBase}} {
		forms := lengthForms(src.der)
		for _, n := range xsorted(forms) {
			addCSR("outer_"+src.name+"_"+n, forms[n])
		}
		for i := 0; i < 50; i++ {
			cut := len(src.der) * i / 50
			addCSR(fmt.Sprintf("trunc_%s_%d", src.name, cut), src.der[:cut])
		}
		// Short-form lengths made long-form inside the TBS (non-minimal).
		inner := src.der
		for pos := 0; pos+1 < len(inner) && pos < 40; pos++ {
			if inner[pos] == 0x02 && inner[pos+1] < 0x80 && pos > 2 {
				nm := cat(inner[:pos+1], []byte{0x81, inner[pos+1]}, inner[pos+2:])
				addCSR(fmt.Sprintf("nonmin_%s_%d", src.name, pos), nm)
			}
		}
		for i := 0; i < 150; i++ {
			m := append([]byte{}, src.der...)
			for j := 0; j <= int(rng.UintN(3)); j++ {
				m[rng.UintN(uint(len(m)))] ^= byte(1 << rng.UintN(8))
			}
			addCSR(fmt.Sprintf("mut_%s_%d", src.name, i), m)
		}
	}
	writeVectors(t, "gocompat/x509_csr", map[string]any{"cases": csrs})

	generateX509Certs(t, rng, ks)
	generateValidateCSR(t, rng, ks)
}

// cert assembles a certificate: tbs = SEQUENCE{[0] version, serial, alg,
// issuer, validity, subject, spki, extra, [3] exts}.
type xcert struct {
	version                 []byte // nil: [0] v3; "v1": absent
	v1                      bool
	serial                  []byte
	innerAI, outerAI        []byte
	issuer, subject         []byte
	validity                []byte
	spki                    []byte
	uids                    []byte
	exts                    []byte // the [3] element; nil: none
	extList                 [][]byte
	tbsExtra                []byte
	alg                     xAlg
	signer                  xKey
	sigOverride, outerExtra []byte
	mutateSig               func([]byte) []byte
}

func xvalidity(nb, na string) []byte {
	return xseq(tlv(0x17, []byte(nb)), tlv(0x17, []byte(na)))
}

func (c xcert) build(rng *rand.Rand) []byte {
	var version []byte
	if !c.v1 {
		version = c.version
		if version == nil {
			version = tlv(0xa0, xint(2))
		}
	}
	serial := c.serial
	if serial == nil {
		serial = xint(0x1234)
	}
	inner := c.innerAI
	if inner == nil {
		inner = c.alg.ai
	}
	outer := c.outerAI
	if outer == nil {
		outer = inner
	}
	validity := c.validity
	if validity == nil {
		validity = xvalidity("250101000000Z", "350101000000Z")
	}
	exts := c.exts
	if exts == nil && c.extList != nil {
		exts = tlv(0xa3, xseq(c.extList...))
	}
	tbs := xseq(version, serial, inner, c.issuer, validity, c.subject, c.spki, c.uids, exts, c.tbsExtra)
	sig := c.signer.sign(rng, c.alg, tbs)
	if c.mutateSig != nil {
		sig = c.mutateSig(sig)
	}
	bits := xbits(sig)
	if c.sigOverride != nil {
		bits = c.sigOverride
	}
	return xseq(tbs, outer, bits, c.outerExtra)
}

func xku(bits ...int) []byte {
	var b [2]byte
	last := -1
	for _, i := range bits {
		b[i/8] |= 0x80 >> uint(i%8)
		if i > last {
			last = i
		}
	}
	n := last/8 + 1
	if last < 0 {
		n = 0
	}
	pad := 0
	if n > 0 {
		for pad < 7 && b[n-1]&(1<<uint(pad)) == 0 {
			pad++
		}
	}
	return tlv(0x03, []byte{byte(pad)}, b[:n])
}

func generateX509Certs(t *testing.T, rng *rand.Rand, ks *xKeys) {
	var certs []x509CertCase
	idx := map[string]int{}
	add := func(name string, der []byte) int {
		c := x509CertCase{Name: name, DER: xh(der)}
		if r, err := x509.ParseCertificate(der); err != nil {
			c.Err = err.Error()
		} else {
			c.Summary = xcertSummary(r)
		}
		idx[name] = len(certs)
		certs = append(certs, c)
		return len(certs) - 1
	}
	parsed := func(i int) *x509.Certificate {
		b, _ := hex.DecodeString(certs[i].DER)
		c, err := x509.ParseCertificate(b)
		if err != nil {
			return nil
		}
		return c
	}

	rsaCA := ks.byName["rsa2048"]
	ecCA := ks.byName["ecP-256"]
	caName := xname(xrdn(xatv(xoid(2, 5, 4, 10), xutf8("Portcullis"))), xcn(xutf8("example.org Intermediate CA")))
	leafName := xname(xcn(xutf8("alice")))
	caExts := [][]byte{
		xext(xoid(2, 5, 29, 19), &xtrue, xseq(xbool(true))),
		xext(xoid(2, 5, 29, 15), &xtrue, xku(0, 5, 6)),
	}
	leafExts := [][]byte{
		xext(xoid(2, 5, 29, 15), &xtrue, xku(0)),
		xext(xoid(2, 5, 29, 37), nil, xseq(xoid(1, 3, 6, 1, 5, 5, 7, 3, 2))),
		xext(xoid(2, 5, 29, 19), &xtrue, xseq()),
	}
	ca := func(key xKey, alg string, name []byte, exts [][]byte) xcert {
		return xcert{alg: xalg(alg), signer: key, issuer: name, subject: name, spki: key.spki, extList: exts}
	}
	leaf := func(issuerKey xKey, alg string, issuer []byte, spki []byte, exts [][]byte) xcert {
		return xcert{alg: xalg(alg), signer: issuerKey, issuer: issuer, subject: leafName, spki: spki, extList: exts}
	}

	// Roots of every key type, self-signed with each matching algorithm;
	// leaves under the RSA and EC roots.
	var pairs []x509Pair
	pair := func(name string, child, parent int) {
		p := x509Pair{Name: name, Child: child, Parent: parent, Result: "err"}
		c, pa := parsed(child), parsed(parent)
		if c != nil && pa != nil && c.CheckSignatureFrom(pa) == nil {
			p.Result = "ok"
		}
		pairs = append(pairs, p)
	}
	for _, k := range ks.all {
		for _, a := range xalgs() {
			name := "root_" + k.name + "_" + a.name
			i := add(name, ca(k, a.name, caName, caExts).build(rng))
			pair(name, i, i)
			c := ca(k, a.name, caName, caExts)
			c.mutateSig = flipLast
			j := add("rootbroken_"+k.name+"_"+a.name, c.build(rng))
			pair("rootbroken_"+k.name+"_"+a.name, j, j)
		}
	}
	rsaRoot := idx["root_rsa2048_sha256rsa"]
	ecRoot := idx["root_ecP-256_ecdsasha256"]
	leafKey := ks.byName["ecP-384"]
	for _, a := range []string{"sha256rsa", "sha1rsa", "md5rsa", "pss256", "sha512rsa"} {
		i := add("leaf_rsaca_"+a, leaf(rsaCA, a, caName, leafKey.spki, leafExts).build(rng))
		pair("leaf_rsaca_"+a, i, rsaRoot)
		pair("leaf_rsaca_"+a+"_wrong_parent", i, ecRoot)
	}
	for _, a := range []string{"ecdsasha256", "ecdsasha1", "ecdsasha512"} {
		i := add("leaf_ecca_"+a, leaf(ecCA, a, caName, leafKey.spki, leafExts).build(rng))
		pair("leaf_ecca_"+a, i, ecRoot)
	}
	// Parent constraints: v1 (no extensions), v3 without basic
	// constraints, not a CA, key usage without certSign.
	leafUnder := add("leaf_under_rsa", leaf(rsaCA, "sha256rsa", caName, leafKey.spki, leafExts).build(rng))
	parents := map[string]xcert{
		"parent_v1":            {v1: true},
		"parent_v2":            {version: tlv(0xa0, xint(1))},
		"parent_v3_no_bc":      {extList: [][]byte{xext(xoid(2, 5, 29, 15), &xtrue, xku(5))}},
		"parent_v3_no_exts":    {},
		"parent_not_ca":        {extList: [][]byte{xext(xoid(2, 5, 29, 19), &xtrue, xseq())}},
		"parent_ku_no_certsig": {extList: [][]byte{xext(xoid(2, 5, 29, 19), &xtrue, xseq(xbool(true))), xext(xoid(2, 5, 29, 15), &xtrue, xku(0))}},
		"parent_ku_zero":       {extList: [][]byte{xext(xoid(2, 5, 29, 19), &xtrue, xseq(xbool(true))), xext(xoid(2, 5, 29, 15), &xtrue, xku())}},
		"parent_ca_only":       {extList: [][]byte{xext(xoid(2, 5, 29, 19), &xtrue, xseq(xbool(true)))}},
	}
	var parentNames []string
	for n := range parents {
		parentNames = append(parentNames, n)
	}
	sort.Strings(parentNames)
	for _, name := range parentNames {
		c := parents[name]
		c.alg, c.signer, c.issuer, c.subject, c.spki = xalg("sha256rsa"), rsaCA, caName, caName, rsaCA.spki
		p := add(name, c.build(rng))
		pair(name, leafUnder, p)
	}
	// Parents of the other key types sign a leaf (P-224, ML-DSA: Go
	// verifies them; the port does not).
	for _, kn := range []string{"ecP-224", "ecP-521", "ed25519", "ML-DSA-44", "rsa4100", "rsa1023"} {
		k := ks.byName[kn]
		alg := map[string]string{"ecP-224": "ecdsasha256", "ecP-521": "ecdsasha512", "ed25519": "ed25519", "ML-DSA-44": "mldsa44", "rsa4100": "sha256rsa", "rsa1023": "sha256rsa"}[kn]
		r := idx["root_"+kn+"_"+alg]
		i := add("leaf_by_"+kn, leaf(k, alg, caName, leafKey.spki, leafExts).build(rng))
		pair("leaf_by_"+kn, i, r)
	}

	// The structure as parseCertificate reads it.
	b := func(mod func(*xcert)) []byte {
		c := leaf(rsaCA, "sha256rsa", caName, leafKey.spki, leafExts)
		mod(&c)
		return c.build(rng)
	}
	variants := map[string]func(*xcert){
		"base":               func(c *xcert) {},
		"v1":                 func(c *xcert) { c.v1 = true; c.extList = nil },
		"v1_with_exts":       func(c *xcert) { c.v1 = true },
		"v2":                 func(c *xcert) { c.version = tlv(0xa0, xint(1)) },
		"v2_exts":            func(c *xcert) { c.version = tlv(0xa0, xint(1)) },
		"v4":                 func(c *xcert) { c.version = tlv(0xa0, xint(3)) },
		"v_neg":              func(c *xcert) { c.version = tlv(0xa0, xint(-1)) },
		"v_explicit_v1":      func(c *xcert) { c.version = tlv(0xa0, xint(0)); c.extList = nil },
		"v_trailing":         func(c *xcert) { c.version = tlv(0xa0, xint(2), xint(0)) },
		"v_prim":             func(c *xcert) { c.version = tlv(0x80, xint(2)) },
		"v_nonmin":           func(c *xcert) { c.version = tlv(0xa0, tlv(0x02, []byte{0, 2})) },
		"v_huge":             func(c *xcert) { c.version = tlv(0xa0, xintBig(new(big.Int).Lsh(big.NewInt(1), 64))) },
		"v_maxint64":         func(c *xcert) { c.version = tlv(0xa0, xint(1<<63-1)) }, // a0 0a 02 08 7f ff .. ff
		"serial_zero":        func(c *xcert) { c.serial = xint(0) },
		"serial_neg":         func(c *xcert) { c.serial = xint(-5) },
		"serial_big":         func(c *xcert) { c.serial = xintBig(new(big.Int).Lsh(big.NewInt(1), 300)) },
		"serial_nonmin":      func(c *xcert) { c.serial = tlv(0x02, []byte{0, 5}) },
		"serial_nonmin_ff":   func(c *xcert) { c.serial = tlv(0x02, []byte{0xff, 0x85}) },
		"serial_empty":       func(c *xcert) { c.serial = tlv(0x02) },
		"serial_missing":     func(c *xcert) { c.serial = xseq() },
		"serial_lead00":      func(c *xcert) { c.serial = tlv(0x02, []byte{0, 0x85}) },
		"alg_mismatch":       func(c *xcert) { c.outerAI = xalg("sha384rsa").ai },
		"alg_mismatch_null":  func(c *xcert) { c.outerAI = xalg("sha256rsa_noparams").ai },
		"alg_bad_oid":        func(c *xcert) { c.innerAI = xseq(tlv(0x06, []byte{0x80})) },
		"alg_params_bad":     func(c *xcert) { c.innerAI = xseq(xoid(1, 2, 840, 113549, 1, 1, 11), []byte{0x05, 0x05}) },
		"alg_params_hightag": func(c *xcert) { c.innerAI = xseq(xoid(1, 2, 840, 113549, 1, 1, 11), []byte{0x1f, 0x22, 0x00}) },
		"alg_extra":          func(c *xcert) { c.innerAI = xseq(xoid(1, 2, 840, 113549, 1, 1, 11), xnull(), xnull()) },
		"alg_not_seq":        func(c *xcert) { c.innerAI = xset(xoid(1, 2, 840, 113549, 1, 1, 11)) },
		"alg_ed_params":      func(c *xcert) { c.innerAI = xalg("ed25519_null").ai },
		"issuer_set":         func(c *xcert) { c.issuer = xset() },
		"issuer_empty":       func(c *xcert) { c.issuer = xseq() },
		"subject_empty":      func(c *xcert) { c.subject = xseq() },
		"subject_set":        func(c *xcert) { c.subject = xset() },
		"uids":               func(c *xcert) { c.uids = cat(tlv(0x81, []byte{0, 1}), tlv(0x82, []byte{0, 2})) },
		"uid_constructed":    func(c *xcert) { c.uids = tlv(0xa1, []byte{0, 1}) },
		"uid_v1":             func(c *xcert) { c.v1 = true; c.extList = nil; c.uids = tlv(0x81, []byte{0, 1}) },
		"uid_bad_len":        func(c *xcert) { c.uids = []byte{0x81, 0x81, 0x01, 0x00} },
		"tbs_extra":          func(c *xcert) { c.tbsExtra = xint(1) },
		"tbs_extra_v1":       func(c *xcert) { c.v1 = true; c.extList = nil; c.tbsExtra = xint(1) },
		"outer_extra":        func(c *xcert) { c.outerExtra = xnull() },
		"exts_empty":         func(c *xcert) { c.exts = tlv(0xa3, xseq()) },
		"exts_prim":          func(c *xcert) { c.exts = tlv(0x83, xseq()) },
		"exts_not_seq":       func(c *xcert) { c.exts = tlv(0xa3, xset()) },
		"exts_trailing":      func(c *xcert) { c.exts = tlv(0xa3, xseq(leafExts...), xnull()) },
		"exts_v2":            func(c *xcert) { c.version = tlv(0xa0, xint(1)) },
		"sig_bad_padding":    func(c *xcert) { c.sigOverride = tlv(0x03, []byte{1, 0xff}) },
		"sig_pad3":           func(c *xcert) { c.sigOverride = tlv(0x03, []byte{3, 0xf8}) },
		"sig_empty":          func(c *xcert) { c.sigOverride = []byte{0x03, 0x00} },
		"sig_octet":          func(c *xcert) { c.sigOverride = xoct([]byte{1}) },
		"validity_gen": func(c *xcert) {
			c.validity = xseq(tlv(0x18, []byte("20250101000000Z")), tlv(0x18, []byte("99991231235959Z")))
		},
		"validity_one": func(c *xcert) { c.validity = xseq(tlv(0x17, []byte("250101000000Z"))) },
		"validity_extra": func(c *xcert) {
			c.validity = xseq(tlv(0x17, []byte("250101000000Z")), tlv(0x17, []byte("350101000000Z")), xnull())
		},
		"validity_int":     func(c *xcert) { c.validity = xseq(xint(1), xint(2)) },
		"validity_not_seq": func(c *xcert) { c.validity = xset() },
		"validity_generalized": func(c *xcert) {
			c.validity = xseq(tlv(0x18, []byte("19500101000000Z")), tlv(0x18, []byte("20500101000000Z")))
		},
	}
	for name, spki := range xhostileSPKIs(ks) {
		s := spki
		variants["spki_"+name] = func(c *xcert) { c.spki = s }
	}
	for _, k := range ks.all {
		s := k.spki
		variants["spki_key_"+k.name] = func(c *xcert) { c.spki = s }
	}
	for name, v := range xstringValues() {
		if v == nil {
			continue
		}
		vv := v
		variants["cn_"+name] = func(c *xcert) { c.subject = xname(xcn(vv)) }
		variants["issuer_cn_"+name] = func(c *xcert) { c.issuer = xname(xcn(vv)) }
	}
	for _, s := range []string{
		"250101000000Z", "2501010000Z", "250101000000+0100", "250101000000-0130", "2501010000+0100", "250101000000+0000", "250101000000-0000",
		"250101000000+2400", "250101000000+2500", "250101000000+0160", "250101000000+0099", "250229000000Z", "240229000000Z", "000229000000Z",
		"500101000000Z", "491231235959Z", "690101000000Z", "680101000000Z", "991231235959Z", "000101000000Z", "250132000000Z", "251301000000Z",
		"250001000000Z", "250100000000Z", "250101240000Z", "250101236000Z", "250101235960Z", "250101000000", "250101000000z", "250101000000.5Z",
		"25010100000Z", "2501010000000Z", "250101000000Z0", "+50101000000Z", "-50101000000Z", "25010100 000Z", "250101000000+01", "250101000000+010",
		"250101000000 0100", "520229000000Z", "510229000000Z", "",
	} {
		ts := s
		variants["utc_"+s] = func(c *xcert) { c.validity = xseq(tlv(0x17, []byte(ts)), tlv(0x17, []byte("350101000000Z"))) }
	}
	for _, s := range []string{
		"20250101000000Z", "20250101000000+0100", "20250101000000.5Z", "20250101000000", "202501010000Z", "00000101000000Z", "99991231235959Z",
		"20240229000000Z", "21000229000000Z", "20000229000000Z", "20250101000000+0000", "20250101000000-2400", "2025010100000Z", "+2025010100000Z",
		"20250101000000Z ", "20250101000060Z", "20251231235959-0001",
	} {
		ts := s
		variants["gen_"+s] = func(c *xcert) { c.validity = xseq(tlv(0x17, []byte("250101000000Z")), tlv(0x18, []byte(ts))) }
	}
	variants["validity_hightag"] = func(c *xcert) { c.validity = xseq([]byte{0x1f, 0x17, 0x01, 0x30}, tlv(0x17, []byte("350101000000Z"))) }

	// Every extension processExtensions knows, valid and not.
	extVariants := map[string][]byte{
		"ku_empty":            xext(xoid(2, 5, 29, 15), &xtrue, tlv(0x03, []byte{0})),
		"ku_all":              xext(xoid(2, 5, 29, 15), &xtrue, xku(0, 1, 2, 3, 4, 5, 6, 7, 8)),
		"ku_bad":              xext(xoid(2, 5, 29, 15), &xtrue, xoct([]byte{1})),
		"ku_bad_pad":          xext(xoid(2, 5, 29, 15), &xtrue, tlv(0x03, []byte{7, 0xff})),
		"ku_bit9":             xext(xoid(2, 5, 29, 15), &xtrue, tlv(0x03, []byte{6, 0x00, 0x40})),
		"ku_trailing":         xext(xoid(2, 5, 29, 15), &xtrue, cat(xku(0), xnull())),
		"bc_ca":               xext(xoid(2, 5, 29, 19), &xtrue, xseq(xbool(true))),
		"bc_ca_path0":         xext(xoid(2, 5, 29, 19), &xtrue, xseq(xbool(true), xint(0))),
		"bc_ca_path3":         xext(xoid(2, 5, 29, 19), &xtrue, xseq(xbool(true), xint(3))),
		"bc_path_neg":         xext(xoid(2, 5, 29, 19), &xtrue, xseq(xbool(true), xint(-1))),
		"bc_path_huge":        xext(xoid(2, 5, 29, 19), &xtrue, xseq(xbool(true), xintBig(new(big.Int).Lsh(big.NewInt(1), 63)))),
		"bc_path_u64":         xext(xoid(2, 5, 29, 19), &xtrue, xseq(xbool(true), xintBig(new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 64), big.NewInt(1))))),
		"bc_false_explicit":   xext(xoid(2, 5, 29, 19), &xtrue, xseq(xbool(false))),
		"bc_bool_bad":         xext(xoid(2, 5, 29, 19), &xtrue, xseq(tlv(0x01, []byte{1}))),
		"bc_not_seq":          xext(xoid(2, 5, 29, 19), &xtrue, xset(xbool(true))),
		"bc_path_only":        xext(xoid(2, 5, 29, 19), &xtrue, xseq(xint(2))),
		"bc_trailing":         xext(xoid(2, 5, 29, 19), &xtrue, xseq(xbool(true), xint(1), xnull())),
		"bc_noncritical":      xext(xoid(2, 5, 29, 19), nil, xseq(xbool(true))),
		"san_dns":             xext(xoid(2, 5, 29, 17), nil, xsan(tlv(0x82, []byte("a.example.com")), tlv(0x82, []byte("b.example.com")))),
		"san_empty_critical":  xext(xoid(2, 5, 29, 17), &xtrue, xsan()),
		"san_other_critical":  xext(xoid(2, 5, 29, 17), &xtrue, xsan(tlv(0xa0, xseq(xoid(1, 2, 3), tlv(0xa0, xutf8("x")))))),
		"san_email":           xext(xoid(2, 5, 29, 17), nil, xsan(tlv(0x81, []byte("alice@example.com")))),
		"san_ip":              xext(xoid(2, 5, 29, 17), nil, xsan(tlv(0x87, []byte{1, 2, 3, 4}), tlv(0x87, bytes.Repeat([]byte{0xfe}, 16)))),
		"san_ip_mapped":       xext(xoid(2, 5, 29, 17), nil, xsan(tlv(0x87, []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 1, 2, 3, 4}))),
		"san_ip_len3":         xext(xoid(2, 5, 29, 17), nil, xsan(tlv(0x87, []byte{1, 2, 3}))),
		"san_uri":             xext(xoid(2, 5, 29, 17), nil, xsan(tlv(0x86, []byte("spiffe://a.b/c")))),
		"san_uri_bad":         xext(xoid(2, 5, 29, 17), nil, xsan(tlv(0x86, []byte("%zz")))),
		"san_uri_baddom":      xext(xoid(2, 5, 29, 17), nil, xsan(tlv(0x86, []byte("https://a..b/")))),
		"san_uri_ipv6":        xext(xoid(2, 5, 29, 17), nil, xsan(tlv(0x86, []byte("https://[::1]:8443/")))),
		"san_uri_ctl":         xext(xoid(2, 5, 29, 17), nil, xsan(tlv(0x86, []byte("a\tb")))),
		"san_dns_high":        xext(xoid(2, 5, 29, 17), nil, xsan(tlv(0x82, []byte{0xc3, 0xa5}))),
		"san_email_bad":       xext(xoid(2, 5, 29, 17), nil, xsan(tlv(0x81, []byte{0x80}))),
		"san_bad":             xext(xoid(2, 5, 29, 17), nil, []byte{0x30, 0x03, 0x82, 0x05, 0x61}),
		"nc_dns":              xext(xoid(2, 5, 29, 30), &xtrue, xseq(tlv(0xa0, xseq(tlv(0x82, []byte("example.com")))))),
		"nc_dns_dot":          xext(xoid(2, 5, 29, 30), &xtrue, xseq(tlv(0xa0, xseq(tlv(0x82, []byte(".example.com")))))),
		"nc_dns_trailing_dot": xext(xoid(2, 5, 29, 30), &xtrue, xseq(tlv(0xa0, xseq(tlv(0x82, []byte("example.com.")))))),
		"nc_dns_empty":        xext(xoid(2, 5, 29, 30), &xtrue, xseq(tlv(0xa0, xseq(tlv(0x82))))),
		"nc_dns_double":       xext(xoid(2, 5, 29, 30), &xtrue, xseq(tlv(0xa0, xseq(tlv(0x82, []byte("a..b")))))),
		"nc_dns_high":         xext(xoid(2, 5, 29, 30), &xtrue, xseq(tlv(0xa0, xseq(tlv(0x82, []byte{0x80}))))),
		"nc_ip4":              xext(xoid(2, 5, 29, 30), &xtrue, xseq(tlv(0xa1, xseq(tlv(0x87, []byte{10, 0, 0, 0, 255, 0, 0, 0}))))),
		"nc_ip4_badmask":      xext(xoid(2, 5, 29, 30), &xtrue, xseq(tlv(0xa1, xseq(tlv(0x87, []byte{10, 0, 0, 0, 255, 0, 255, 0}))))),
		"nc_ip6":              xext(xoid(2, 5, 29, 30), &xtrue, xseq(tlv(0xa0, xseq(tlv(0x87, cat(bytes.Repeat([]byte{0x20}, 16), bytes.Repeat([]byte{0xff}, 8), make([]byte, 8))))))),
		"nc_ip6_mapped":       xext(xoid(2, 5, 29, 30), &xtrue, xseq(tlv(0xa0, xseq(tlv(0x87, cat(make([]byte, 10), []byte{0xff, 0xff, 1, 2, 3, 4}, bytes.Repeat([]byte{0xff}, 16))))))),
		"nc_ip_len5":          xext(xoid(2, 5, 29, 30), &xtrue, xseq(tlv(0xa0, xseq(tlv(0x87, []byte{1, 2, 3, 4, 5}))))),
		"nc_email":            xext(xoid(2, 5, 29, 30), &xtrue, xseq(tlv(0xa0, xseq(tlv(0x81, []byte("a@example.com")))))),
		"nc_email_quoted":     xext(xoid(2, 5, 29, 30), &xtrue, xseq(tlv(0xa0, xseq(tlv(0x81, []byte("\"a b\\\"\"@example.com")))))),
		"nc_email_bad":        xext(xoid(2, 5, 29, 30), &xtrue, xseq(tlv(0xa0, xseq(tlv(0x81, []byte("a..b@example.com")))))),
		"nc_email_domain":     xext(xoid(2, 5, 29, 30), &xtrue, xseq(tlv(0xa0, xseq(tlv(0x81, []byte(".example.com")))))),
		"nc_email_two_at":     xext(xoid(2, 5, 29, 30), &xtrue, xseq(tlv(0xa0, xseq(tlv(0x81, []byte("a@b@c")))))),
		"nc_email_esc":        xext(xoid(2, 5, 29, 30), &xtrue, xseq(tlv(0xa0, xseq(tlv(0x81, []byte("a\\@b@c")))))),
		"nc_email_qbad":       xext(xoid(2, 5, 29, 30), &xtrue, xseq(tlv(0xa0, xseq(tlv(0x81, []byte("\"a\x00\"@c")))))),
		"nc_email_dot":        xext(xoid(2, 5, 29, 30), &xtrue, xseq(tlv(0xa0, xseq(tlv(0x81, []byte(".a@c")))))),
		"nc_uri":              xext(xoid(2, 5, 29, 30), &xtrue, xseq(tlv(0xa0, xseq(tlv(0x86, []byte("example.com")))))),
		"nc_uri_ip":           xext(xoid(2, 5, 29, 30), &xtrue, xseq(tlv(0xa0, xseq(tlv(0x86, []byte("10.0.0.1")))))),
		"nc_uri_ip6":          xext(xoid(2, 5, 29, 30), &xtrue, xseq(tlv(0xa0, xseq(tlv(0x86, []byte("::1")))))),
		"nc_uri_bad":          xext(xoid(2, 5, 29, 30), &xtrue, xseq(tlv(0xa0, xseq(tlv(0x86, []byte("a b")))))),
		"nc_dirname":          xext(xoid(2, 5, 29, 30), &xtrue, xseq(tlv(0xa0, xseq(tlv(0xa4, xname()))))),
		"nc_dirname_nc":       xext(xoid(2, 5, 29, 30), nil, xseq(tlv(0xa0, xseq(tlv(0xa4, xname()))))),
		"nc_empty":            xext(xoid(2, 5, 29, 30), &xtrue, xseq()),
		"nc_empty_subtrees":   xext(xoid(2, 5, 29, 30), &xtrue, xseq(tlv(0xa0))),
		"nc_trailing":         xext(xoid(2, 5, 29, 30), &xtrue, cat(xseq(tlv(0xa0, xseq(tlv(0x82, []byte("a"))))), xnull())),
		"nc_inner_trailing":   xext(xoid(2, 5, 29, 30), &xtrue, xseq(tlv(0xa0, xseq(tlv(0x82, []byte("a")))), xnull())),
		"nc_wrong_order":      xext(xoid(2, 5, 29, 30), &xtrue, xseq(tlv(0xa1, xseq(tlv(0x82, []byte("a")))), tlv(0xa0, xseq(tlv(0x82, []byte("b")))))),
		"nc_subtree_bad":      xext(xoid(2, 5, 29, 30), &xtrue, xseq(tlv(0xa0, xint(1)))),
		"nc_min_max":          xext(xoid(2, 5, 29, 30), &xtrue, xseq(tlv(0xa0, xseq(tlv(0x82, []byte("a")), tlv(0x80, []byte{0}), tlv(0x81, []byte{5}))))),
		"crldp":               xext(xoid(2, 5, 29, 31), nil, xseq(xseq(tlv(0xa0, tlv(0xa0, tlv(0x86, []byte("http://crl/x"))))))),
		"crldp_no_name":       xext(xoid(2, 5, 29, 31), nil, xseq(xseq(tlv(0x81, []byte{0})))),
		"crldp_rdn":           xext(xoid(2, 5, 29, 31), nil, xseq(xseq(tlv(0xa0, tlv(0xa1, xset()))))),
		"crldp_bad":           xext(xoid(2, 5, 29, 31), nil, xseq(xint(1))),
		"crldp_not_seq":       xext(xoid(2, 5, 29, 31), nil, xset()),
		"crldp_dns_then_uri":  xext(xoid(2, 5, 29, 31), nil, xseq(xseq(tlv(0xa0, tlv(0xa0, tlv(0x82, []byte("x")), tlv(0x86, []byte("y"))))))),
		"crldp_uri_bad_len":   xext(xoid(2, 5, 29, 31), nil, xseq(xseq(tlv(0xa0, tlv(0xa0, []byte{0x86, 0x05, 0x61}))))),
		"akid":                xext(xoid(2, 5, 29, 35), nil, xseq(tlv(0x80, []byte{1, 2}))),
		"akid_critical":       xext(xoid(2, 5, 29, 35), &xtrue, xseq(tlv(0x80, []byte{1, 2}))),
		"akid_empty":          xext(xoid(2, 5, 29, 35), nil, xseq()),
		"akid_bad":            xext(xoid(2, 5, 29, 35), nil, xoct([]byte{1})),
		"pc":                  xext(xoid(2, 5, 29, 36), &xtrue, xseq(tlv(0x80, []byte{0}), tlv(0x81, []byte{2}))),
		"pc_big":              xext(xoid(2, 5, 29, 36), &xtrue, xseq(tlv(0x80, bytes.Repeat([]byte{0x7f}, 9)))),
		"pc_nonmin":           xext(xoid(2, 5, 29, 36), &xtrue, xseq(tlv(0x81, []byte{0, 1}))),
		"pc_bad":              xext(xoid(2, 5, 29, 36), &xtrue, xset()),
		"pc_neg":              xext(xoid(2, 5, 29, 36), &xtrue, xseq(tlv(0x80, []byte{0xff}))),
		"eku_many":            xext(xoid(2, 5, 29, 37), nil, xseq(xoid(1, 3, 6, 1, 5, 5, 7, 3, 1), xoid(2, 5, 29, 37, 0), xoid(1, 3, 6, 1, 4, 1, 311, 61, 1, 1), xoid(1, 2, 3))),
		"eku_server":          xext(xoid(2, 5, 29, 37), nil, xseq(xoid(1, 3, 6, 1, 5, 5, 7, 3, 2), xoid(1, 3, 6, 1, 5, 5, 7, 3, 1))),
		"eku_empty":           xext(xoid(2, 5, 29, 37), nil, xseq()),
		"eku_bad":             xext(xoid(2, 5, 29, 37), nil, xseq(xint(1))),
		"eku_not_seq":         xext(xoid(2, 5, 29, 37), nil, xoid(1, 2, 3)),
		"eku_critical":        xext(xoid(2, 5, 29, 37), &xtrue, xseq(xoid(1, 3, 6, 1, 5, 5, 7, 3, 2))),
		"skid":                xext(xoid(2, 5, 29, 14), nil, xoct([]byte{1, 2})),
		"skid_critical":       xext(xoid(2, 5, 29, 14), &xtrue, xoct([]byte{1, 2})),
		"skid_bad":            xext(xoid(2, 5, 29, 14), nil, xint(1)),
		"policies":            xext(xoid(2, 5, 29, 32), nil, xseq(xseq(xoid(2, 23, 140, 1, 2, 1)), xseq(xoid(1, 2, 3), xseq()))),
		"policies_dup":        xext(xoid(2, 5, 29, 32), nil, xseq(xseq(xoid(1, 2, 3)), xseq(xoid(1, 2, 3)))),
		"policies_bad_oid":    xext(xoid(2, 5, 29, 32), nil, xseq(xseq(tlv(0x06, []byte{0x2a, 0x80})))),
		"policies_oid_lead80": xext(xoid(2, 5, 29, 32), nil, xseq(xseq(tlv(0x06, []byte{0x2a, 0x80, 0x01})))),
		"policies_big_oid":    xext(xoid(2, 5, 29, 32), nil, xseq(xseq(tlv(0x06, []byte{0x2a, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f})))),
		"policies_empty_oid":  xext(xoid(2, 5, 29, 32), nil, xseq(xseq(tlv(0x06)))),
		"policies_not_seq":    xext(xoid(2, 5, 29, 32), nil, xset()),
		"policies_critical":   xext(xoid(2, 5, 29, 32), &xtrue, xseq(xseq(xoid(1, 2, 3)))),
		"mappings":            xext(xoid(2, 5, 29, 33), nil, xseq(xseq(xoid(1, 2, 3), xoid(1, 2, 4)))),
		"mappings_bad":        xext(xoid(2, 5, 29, 33), nil, xseq(xseq(xoid(1, 2, 3)))),
		"mappings_not_seq":    xext(xoid(2, 5, 29, 33), nil, xoct(nil)),
		"inhibit_any":         xext(xoid(2, 5, 29, 54), &xtrue, xint(0)),
		"inhibit_any_big":     xext(xoid(2, 5, 29, 54), &xtrue, xintBig(new(big.Int).Lsh(big.NewInt(1), 64))),
		"inhibit_any_bad":     xext(xoid(2, 5, 29, 54), &xtrue, xnull()),
		"aia":                 xext(xoid(1, 3, 6, 1, 5, 5, 7, 1, 1), nil, xseq(xseq(xoid(1, 3, 6, 1, 5, 5, 7, 48, 1), tlv(0x86, []byte("http://ocsp"))), xseq(xoid(1, 3, 6, 1, 5, 5, 7, 48, 2), tlv(0x86, []byte("http://ca"))), xseq(xoid(1, 2, 3), tlv(0x82, []byte("x"))))),
		"aia_critical":        xext(xoid(1, 3, 6, 1, 5, 5, 7, 1, 1), &xtrue, xseq()),
		"aia_bad":             xext(xoid(1, 3, 6, 1, 5, 5, 7, 1, 1), nil, xseq(xseq(xint(1)))),
		"aia_bad_uri":         xext(xoid(1, 3, 6, 1, 5, 5, 7, 1, 1), nil, xseq(xseq(xoid(1, 2, 3), []byte{0x86, 0x05}))),
		"aia_not_seq":         xext(xoid(1, 3, 6, 1, 5, 5, 7, 1, 1), nil, xnull()),
		"unknown_29":          xext(xoid(2, 5, 29, 99), &xtrue, []byte{1}),
		"unknown_29_nc":       xext(xoid(2, 5, 29, 99), nil, []byte{1}),
		"unknown_crit":        xext(xoid(1, 2, 3, 4), &xtrue, []byte{1}),
		"unknown_nc":          xext(xoid(1, 2, 3, 4), nil, []byte{1}),
		"crl_number":          xext(xoid(2, 5, 29, 20), &xtrue, xint(1)),
		"oid_2_5_29":          xext(xoid(2, 5, 29), &xtrue, []byte{1}),
		"oid_2_5_29_15_1":     xext(xoid(2, 5, 29, 15, 1), &xtrue, []byte{1}),
		"ext_bool_bad":        xseq(xoid(1, 2, 3), tlv(0x01, []byte{1}), xoct([]byte{1})),
		"ext_no_value":        xseq(xoid(1, 2, 3)),
		"ext_value_bits":      xseq(xoid(1, 2, 3), xbits([]byte{1})),
		"ext_bad_oid":         xseq(tlv(0x06, []byte{0x80}), xoct([]byte{1})),
		"ext_extra":           xseq(xoid(1, 2, 3), xoct([]byte{1}), xnull()),
		"ext_bool_then_bool":  xseq(xoid(1, 2, 3), xbool(true), xbool(true), xoct([]byte{1})),
		"ext_not_seq":         xset(xoid(1, 2, 3), xoct([]byte{1})),
	}
	for _, n := range xsorted(extVariants) {
		e := extVariants[n]
		variants["ext_"+n] = func(c *xcert) { c.extList = [][]byte{e} }
		variants["extlead_"+n] = func(c *xcert) { c.extList = append([][]byte{e}, leafExts...) }
	}
	variants["ext_dup"] = func(c *xcert) { c.extList = append(append([][]byte{}, leafExts...), leafExts[0]) }
	variants["ext_dup_unknown"] = func(c *xcert) {
		c.extList = [][]byte{xext(xoid(1, 2, 3), nil, []byte{1}), xext(xoid(1, 2, 3), nil, []byte{2})}
	}
	variants["ext_dup_oid_2x"] = func(c *xcert) {
		c.extList = [][]byte{xext(xoid(2, 99), nil, []byte{1}), xext(xoid(2, 99), nil, []byte{2})}
	}
	for _, n := range func() []string {
		var k []string
		for n := range variants {
			k = append(k, n)
		}
		sort.Strings(k)
		return k
	}() {
		add("cert_"+n, b(variants[n]))
	}
	// Outer lengths, truncation, seeded mutations.
	baseDER := b(func(*xcert) {})
	ecLeaf := leaf(ecCA, "ecdsasha256", caName, ks.byName["ed25519"].spki, leafExts).build(rng)
	for _, src := range []struct {
		name string
		der  []byte
	}{{"rsa", baseDER}, {"ec", ecLeaf}} {
		body := src.der[2:]
		if src.der[1]&0x80 != 0 {
			body = src.der[2+int(src.der[1]&0x7f):]
		}
		l := len(body)
		forms := map[string][]byte{
			"indefinite":    cat([]byte{0x30, 0x80}, body, []byte{0, 0}),
			"len_nonmin":    cat([]byte{0x30, 0x84, byte(l >> 24), byte(l >> 16), byte(l >> 8), byte(l)}, body),
			"len_5bytes":    cat([]byte{0x30, 0x85, 0, byte(l >> 24), byte(l >> 16), byte(l >> 8), byte(l)}, body),
			"len_too_long":  cat([]byte{0x30}, derLen(l+1), body),
			"len_too_short": cat([]byte{0x30}, derLen(l-1), body),
			"trailing":      cat(src.der, []byte{0}),
			"tag_high":      cat([]byte{0x3f, 0x10}, src.der[1:]),
			"tag_set":       cat([]byte{0x31}, src.der[1:]),
			"empty":         {},
		}
		for _, n := range xsorted(forms) {
			add("outer_"+src.name+"_"+n, forms[n])
		}
		for i := 0; i < 50; i++ {
			cut := len(src.der) * i / 50
			add(fmt.Sprintf("trunc_%s_%d", src.name, cut), src.der[:cut])
		}
		for i := 0; i < 200; i++ {
			m := append([]byte{}, src.der...)
			for j := 0; j <= int(rng.UintN(3)); j++ {
				m[rng.UintN(uint(len(m)))] ^= byte(1 << rng.UintN(8))
			}
			add(fmt.Sprintf("mut_%s_%d", src.name, i), m)
		}
	}
	writeVectors(t, "gocompat/x509_cert", map[string]any{"certs": certs, "pairs": pairs})
}

func generateValidateCSR(t *testing.T, rng *rand.Rand, ks *xKeys) {
	var cases []validateCSRCase
	add := func(name, pemText, user, email string) {
		r := ""
		if err := validateCSR(pemText, user, email); err != nil {
			r = err.Error()
		}
		cases = append(cases, validateCSRCase{Name: name, PEM: xh([]byte(pemText)), User: user, Email: email, Result: r})
	}
	pemOf := func(typ string, der []byte) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}))
	}
	csr := func(subject []byte, attrs []byte, key xKey, alg string) []byte {
		return xcsr{subject: subject, spki: key.spki, attrs: attrs, alg: xalg(alg), key: key}.build(rng)
	}
	p256 := ks.byName["ecP-256"]
	email := func(v []byte) []byte { return xrdn(xatv(xoid(1, 2, 840, 113549, 1, 9, 1), v)) }
	san := func(names ...[]byte) []byte {
		return tlv(0xa0, xextReq(xext(xoid(2, 5, 29, 17), nil, xsan(names...))))
	}
	subjects := map[string][]byte{
		"cn":               xname(xcn(xutf8("alice"))),
		"cn_printable":     xname(xcn(tlv(0x13, []byte("alice")))),
		"cn_bmp":           xname(xcn(tlv(0x1e, []byte{0, 'a', 0, 'l', 0, 'i', 0, 'c', 0, 'e'}))),
		"cn_t61":           xname(xcn(tlv(0x14, []byte("alice")))),
		"cn_upper":         xname(xcn(xutf8("Alice"))),
		"cn_other":         xname(xcn(xutf8("bob"))),
		"cn_empty":         xname(xcn(xutf8(""))),
		"cn_int":           xname(xcn(xint(1))),
		"cn_int_and_cn":    xname(xcn(xint(1)), xcn(xutf8("alice"))),
		"two_cn":           xname(xcn(xutf8("alice")), xcn(xutf8("alice"))),
		"two_cn_one_rdn":   xname(xrdn(xatv(xoid(2, 5, 4, 3), xutf8("alice")), xatv(xoid(2, 5, 4, 3), xutf8("alice")))),
		"cn_bob_alice":     xname(xcn(xutf8("bob")), xcn(xutf8("alice"))),
		"cn_email":         xname(xcn(xutf8("alice")), email(tlv(0x16, []byte("alice@example.com")))),
		"cn_email_fold":    xname(xcn(xutf8("alice")), email(tlv(0x16, []byte("ALICE@EXAMPLE.COM")))),
		"cn_email_utf8":    xname(xcn(xutf8("alice")), email(xutf8("alice@example.com"))),
		"cn_email_other":   xname(xcn(xutf8("alice")), email(tlv(0x16, []byte("bob@example.com")))),
		"cn_email_int":     xname(xcn(xutf8("alice")), email(xint(1))),
		"cn_email_twice":   xname(xcn(xutf8("alice")), email(tlv(0x16, []byte("alice@example.com"))), email(tlv(0x16, []byte("alice@example.com")))),
		"email_first":      xname(email(tlv(0x16, []byte("alice@example.com"))), xcn(xutf8("alice"))),
		"cn_o":             xname(xcn(xutf8("alice")), xrdn(xatv(xoid(2, 5, 4, 10), xutf8("x")))),
		"cn_uid":           xname(xcn(xutf8("alice")), xrdn(xatv(xoid(0, 9, 2342, 19200300, 100, 1, 1), xutf8("x")))),
		"cn_oid_2":         xname(xcn(xutf8("alice")), xrdn(xatv(xoid(2, 999, 1), xutf8("x")))),
		"cn_empty_rdn":     xname(xcn(xutf8("alice")), xrdn()),
		"no_subject":       xname(),
		"cn_nonascii":      xname(xcn(xutf8("ålice"))),
		"cn_kelvin":        xname(xcn(xutf8("\u212alice"))),
		"cn_trailing_nul":  xname(xcn(xutf8("alice\x00"))),
		"cn_bmp_nul_term":  xname(xcn(tlv(0x1e, []byte{0, 'a', 0, 'l', 0, 'i', 0, 'c', 0, 'e', 0, 0}))),
		"cn_multivalue_ok": xname(xrdn(xatv(xoid(2, 5, 4, 3), xutf8("alice")), xatv(xoid(1, 2, 840, 113549, 1, 9, 1), tlv(0x16, []byte("alice@example.com"))))),
	}
	sans := map[string][]byte{
		"none":         nil,
		"own_email":    san(tlv(0x81, []byte("alice@example.com"))),
		"email_fold":   san(tlv(0x81, []byte("Alice@Example.COM"))),
		"other_email":  san(tlv(0x81, []byte("bob@example.com"))),
		"two_emails":   san(tlv(0x81, []byte("alice@example.com")), tlv(0x81, []byte("bob@example.com"))),
		"dns":          san(tlv(0x82, []byte("hub.example.com"))),
		"ip":           san(tlv(0x87, []byte{10, 0, 0, 1})),
		"uri":          san(tlv(0x86, []byte("https://a.example.com/"))),
		"other_name":   san(tlv(0xa0, xseq(xoid(1, 2, 3), tlv(0xa0, xutf8("x"))))),
		"empty":        san(),
		"bad":          tlv(0xa0, xextReq(xext(xoid(2, 5, 29, 17), nil, []byte{0x30, 0x02, 0x82}))),
		"critical_ext": tlv(0xa0, xextReq(xext(xoid(1, 2, 3), &xtrue, []byte{1}))),
	}
	ids := []struct{ user, email string }{{"alice", "alice@example.com"}, {"alice", ""}, {"Alice", "alice@example.com"}, {"", ""}}
	for _, sn := range xsorted(subjects) {
		for _, an := range xsorted(sans) {
			der := csr(subjects[sn], sans[an], p256, "ecdsasha256")
			for i, id := range ids {
				if an != "none" && i > 1 {
					continue
				}
				add(fmt.Sprintf("%s_%s_%d", sn, an, i), pemOf("CERTIFICATE REQUEST", der), id.user, id.email)
			}
		}
	}
	// Every key type × a valid and a broken signature.
	alice := xname(xcn(xutf8("alice")))
	for _, k := range ks.all {
		for _, a := range xalgs() {
			der := csr(alice, nil, k, a.name)
			add("key_"+k.name+"_"+a.name, pemOf("CERTIFICATE REQUEST", der), "alice", "")
			c := xcsr{subject: alice, spki: k.spki, alg: xalg(a.name), key: k, mutateSig: flipLast}
			add("keybroken_"+k.name+"_"+a.name, pemOf("CERTIFICATE REQUEST", c.build(rng)), "alice", "")
		}
	}
	hostile := xhostileSPKIs(ks)
	for _, name := range xsorted(hostile) {
		spki := hostile[name]
		der := xcsr{subject: alice, spki: spki, alg: xalg("ecdsasha256"), key: p256}.build(rng)
		add("spki_"+name, pemOf("CERTIFICATE REQUEST", der), "alice", "")
	}
	// PEM framings.
	der := csr(alice, nil, p256, "ecdsasha256")
	good := pemOf("CERTIFICATE REQUEST", der)
	framings := map[string]string{
		"pem":             good,
		"new_type":        pemOf("NEW CERTIFICATE REQUEST", der),
		"cert_type":       pemOf("CERTIFICATE", der),
		"lower_type":      pemOf("certificate request", der),
		"leading_text":    "hello\n" + good,
		"trailing_text":   good + "trailing",
		"two_blocks":      good + pemOf("CERTIFICATE REQUEST", csr(xname(xcn(xutf8("bob"))), nil, p256, "ecdsasha256")),
		"cert_then_csr":   pemOf("CERTIFICATE", []byte{1}) + good,
		"crlf":            strings.ReplaceAll(good, "\n", "\r\n"),
		"headers":         string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Headers: map[string]string{"A": "b"}, Bytes: der})),
		"garbage":         "garbage",
		"empty":           "",
		"der_raw":         string(der),
		"trailing_der":    pemOf("CERTIFICATE REQUEST", cat(der, []byte{0})),
		"truncated_pem":   good[:len(good)/2],
		"no_end":          strings.TrimSuffix(good, "-----END CERTIFICATE REQUEST-----\n"),
		"bad_base64":      strings.Replace(good, "M", "!", 1),
		"spaces":          strings.ReplaceAll(good, "\n", " \n"),
		"empty_block":     "-----BEGIN CERTIFICATE REQUEST-----\n-----END CERTIFICATE REQUEST-----\n",
		"indented_header": "  " + good,
	}
	for _, n := range func() []string {
		var k []string
		for n := range framings {
			k = append(k, n)
		}
		sort.Strings(k)
		return k
	}() {
		add("pem_"+n, framings[n], "alice", "alice@example.com")
	}
	writeVectors(t, "validate_csr", map[string]any{"cases": cases})
}
