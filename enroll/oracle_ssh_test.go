// oracle_ssh_test.go: the SSH vectors (Task 17 of the Rust port).
//
//   - gocompat/ssh_authorized_key.json: x/crypto/ssh ParseAuthorizedKey
//     over a corpus (every key type, RSA sizes and exponents, sk- keys,
//     ML-DSA lengths, certificates of each key type and hand-built broken
//     ones, options, comments, whitespace, line ends, bad base64, trailing
//     data, type mismatches) and seeded mutations of it: the error text,
//     or the type, comment, options, rest, MarshalAuthorizedKey, the
//     SHA-256 fingerprint and, for a certificate, the signed bytes
//     (bytesForSigning), serial and ValidBefore.
//   - gocompat/netip_prefix.json: netip.ParsePrefix, Masked, String, Bits.
//   - ssh.json: sshRoundRoleTTL's edges (the overflow ruling: 0, -1,
//     MinInt64, 43200, 43201, the first wrapping value, MaxInt64),
//     sshHostRoleMaxTTL, verifyEd25519Strict over every refusal edge and
//     good / bad signatures (with crypto/ed25519's own answer),
//     checkSignedCert over certificates signed by a fixed-seed CA and
//     their lies (signer, format, signature edges, type, key, key id,
//     principals, extensions, critical options, lifetime), and the six
//     routes over real sockets against a canned Vault (as
//     oracle_nodes_test.go's): the raw request, Vault's requests in order,
//     the whole answer (Date masked) and the log.
//
// Every key, nonce and mutation comes from this generator's PCG streams
// (oracleRand("ssh…")), so two generations are byte-identical.

package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math"
	"math/big"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// ---------------------------------------------------------------- wire

func wStr(b []byte) []byte {
	out := binary.BigEndian.AppendUint32(nil, uint32(len(b)))
	return append(out, b...)
}

func wS(s string) []byte { return wStr([]byte(s)) }

func wU32(v uint32) []byte { return binary.BigEndian.AppendUint32(nil, v) }

func wU64(v uint64) []byte { return binary.BigEndian.AppendUint64(nil, v) }

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

// mpintOf: n's minimal ssh mpint contents (a 0 byte before a high bit).
func mpintOf(n *big.Int) []byte {
	b := n.Bytes()
	if len(b) > 0 && b[0]&0x80 != 0 {
		b = append([]byte{0}, b...)
	}
	return b
}

// rsaBlob: an ssh-rsa key with the given e and an n of bits bits (odd,
// top bit set; parseRSA checks sizes, not primality).
func rsaBlob(rng *rand.Rand, e int64, bits int) []byte {
	nb := xrandBytes(rng, (bits+7)/8)
	if r := bits % 8; r != 0 {
		nb[0] &= byte(1<<r - 1)
		nb[0] |= byte(1 << (r - 1))
	} else {
		nb[0] |= 0x80
	}
	nb[len(nb)-1] |= 1
	return cat(wS("ssh-rsa"), wStr(mpintOf(big.NewInt(e))), wStr(mpintOf(new(big.Int).SetBytes(nb))))
}

func ecPoint(t *testing.T, rng *rand.Rand, c ecdh.Curve, n int) []byte {
	for {
		k, err := c.NewPrivateKey(xrandBytes(rng, n))
		if err == nil {
			return k.PublicKey().Bytes()
		}
	}
}

// ---------------------------------------------------------------- authorized keys

type akRecord struct {
	Name        string   `json:"name"`
	In          string   `json:"in"` // hex
	OK          bool     `json:"ok"`
	Err         string   `json:"err"`
	Type        string   `json:"type"`
	Comment     string   `json:"comment"` // hex
	Options     []string `json:"options"` // hex each
	Rest        *string  `json:"rest"`    // hex; null = nil
	Marshal     string   `json:"marshal"` // hex
	Fingerprint string   `json:"fingerprint"`
	Signed      string   `json:"signed"` // hex, certificates: bytesForSigning
	Serial      string   `json:"serial"`
	ValidBefore string   `json:"valid_before"`
}

func akRecordOf(name string, in []byte) akRecord {
	r := akRecord{Name: name, In: hex.EncodeToString(in), Options: []string{}}
	k, comment, opts, rest, err := ssh.ParseAuthorizedKey(in)
	if err != nil {
		r.Err = err.Error()
		return r
	}
	r.OK = true
	r.Type = k.Type()
	r.Comment = hex.EncodeToString([]byte(comment))
	for _, o := range opts {
		r.Options = append(r.Options, hex.EncodeToString([]byte(o)))
	}
	if rest != nil {
		h := hex.EncodeToString(rest)
		r.Rest = &h
	}
	r.Marshal = hex.EncodeToString(ssh.MarshalAuthorizedKey(k))
	r.Fingerprint = ssh.FingerprintSHA256(k)
	if c, ok := k.(*ssh.Certificate); ok {
		r.Signed = hex.EncodeToString(sshBytesForSigning(c))
		r.Serial = strconv.FormatUint(c.Serial, 10)
		r.ValidBefore = signedAnswer(c).ValidBefore
	}
	return r
}

// certParts is a certificate blob built field by field (to make the
// shapes Certificate.Marshal never writes).
type certParts struct {
	typ        string
	nonce      []byte
	key        []byte // the key's fields without its name
	serial     uint64
	ctype      uint32
	keyID      []byte
	principals []byte // the packed list's contents
	va, vb     uint64
	crit, ext  []byte // the tuples' contents
	reserved   []byte
	sigKey     []byte // a key blob
	sig        []byte // the signature's contents
	tail       []byte
}

func (p certParts) blob() []byte {
	return cat(wS(p.typ), wStr(p.nonce), p.key, wU64(p.serial), wU32(p.ctype), wStr(p.keyID), wStr(p.principals),
		wU64(p.va), wU64(p.vb), wStr(p.crit), wStr(p.ext), wStr(p.reserved), wStr(p.sigKey), wStr(p.sig), p.tail)
}

func tuples(kv ...string) []byte {
	var out []byte
	for i := 0; i+1 < len(kv); i += 2 {
		v := []byte{}
		if kv[i+1] != "" {
			v = wS(kv[i+1])
		}
		out = append(out, cat(wS(kv[i]), wStr(v))...)
	}
	return out
}

func packed(ss ...string) []byte {
	var out []byte
	for _, s := range ss {
		out = append(out, wS(s)...)
	}
	return out
}

func generateSSHAuthorizedKey(t *testing.T) {
	rng := oracleRand("ssh_authorized_key")
	var recs []akRecord
	add := func(name string, in []byte) { recs = append(recs, akRecordOf(name, in)) }
	line := func(typ string, blob []byte, tail string) []byte {
		return []byte(typ + " " + b64(blob) + tail)
	}

	edPub := xrandBytes(rng, 32)
	ed := cat(wS("ssh-ed25519"), wStr(edPub))
	p256 := ecPoint(t, rng, ecdh.P256(), 32)
	p384 := ecPoint(t, rng, ecdh.P384(), 48)
	p521 := ecPoint(t, rng, ecdh.P521(), 66)
	ec := func(n, id string, pt []byte) []byte { return cat(wS("ecdsa-sha2-"+n), wS(id), wStr(pt)) }
	e256, e384, e521 := ec("nistp256", "nistp256", p256), ec("nistp384", "nistp384", p384), ec("nistp521", "nistp521", p521)
	skEC := cat(wS(ssh.KeyAlgoSKECDSA256), wS("nistp256"), wStr(p256), wS("ssh:"))
	skED := cat(wS(ssh.KeyAlgoSKED25519), wStr(edPub), wS("ssh:"))
	rsa2048 := rsaBlob(rng, 65537, 2048)

	// Key types.
	add("ed25519", line("ssh-ed25519", ed, " alice@example"))
	add("ed25519_no_comment", line("ssh-ed25519", ed, ""))
	add("ecdsa256", line("ecdsa-sha2-nistp256", e256, " c"))
	add("ecdsa384", line("ecdsa-sha2-nistp384", e384, " c"))
	add("ecdsa521", line("ecdsa-sha2-nistp521", e521, " c"))
	add("sk_ecdsa", line(ssh.KeyAlgoSKECDSA256, skEC, " c"))
	add("sk_ed25519", line(ssh.KeyAlgoSKED25519, skED, " c"))
	add("sk_ecdsa_no_application", line(ssh.KeyAlgoSKECDSA256, cat(wS(ssh.KeyAlgoSKECDSA256), wS("nistp256"), wStr(p256)), ""))
	add("sk_ed25519_no_application", line(ssh.KeyAlgoSKED25519, cat(wS(ssh.KeyAlgoSKED25519), wStr(edPub)), ""))
	add("sk_ecdsa_384", line(ssh.KeyAlgoSKECDSA256, cat(wS(ssh.KeyAlgoSKECDSA256), wS("nistp384"), wStr(p384), wS("ssh:")), ""))
	add("sk_ecdsa_trailing", line(ssh.KeyAlgoSKECDSA256, append(bytes.Clone(skEC), 0), ""))
	add("sk_ed25519_trailing", line(ssh.KeyAlgoSKED25519, append(bytes.Clone(skED), 0), ""))
	for _, bits := range []int{512, 1023, 1024, 2048, 3072, 4096, 8192, 16384, 16385} {
		add(fmt.Sprintf("rsa_%d", bits), line("ssh-rsa", rsaBlob(rng, 65537, bits), " r"))
	}
	for _, e := range []int64{1, 2, 3, 4, 65537, 65536, 1<<24 - 1, 1 << 24, 1<<24 + 1, 1 << 25} {
		add(fmt.Sprintf("rsa_e_%d", e), line("ssh-rsa", rsaBlob(rng, e, 2048), ""))
	}
	negE := cat(wS("ssh-rsa"), wStr([]byte{0xff, 0xfd}), wStr(mpintOf(big.NewInt(1<<62+1))))
	add("rsa_negative_e", line("ssh-rsa", negE, ""))
	add("rsa_e_leading_zeros", line("ssh-rsa", cat(wS("ssh-rsa"), wStr([]byte{0, 0, 1, 0, 1}), wStr(mpintOf(new(big.Int).Lsh(big.NewInt(3), 2046)))), ""))
	add("rsa_empty_n", line("ssh-rsa", cat(wS("ssh-rsa"), wStr([]byte{1, 0, 1}), wStr(nil)), ""))
	add("rsa_trailing", line("ssh-rsa", append(bytes.Clone(rsa2048), 1, 2), ""))
	add("rsa_short", line("ssh-rsa", rsa2048[:40], ""))
	for _, c := range []struct {
		name  string
		field string
		blob  []byte
	}{
		{"ecdsa_curve_mismatch", "ecdsa-sha2-nistp256", ec("nistp256", "nistp384", p256)},
		{"ecdsa_unknown_curve", "ecdsa-sha2-nistp256", ec("nistp256", "nistp192", p256)},
		{"ecdsa_point_off_curve", "ecdsa-sha2-nistp256", ec("nistp256", "nistp256", append([]byte{4}, xrandBytes(rng, 64)...))},
		{"ecdsa_compressed", "ecdsa-sha2-nistp256", ec("nistp256", "nistp256", append([]byte{2}, p256[1:33]...))},
		{"ecdsa_infinity", "ecdsa-sha2-nistp256", ec("nistp256", "nistp256", []byte{0})},
		{"ecdsa_wrong_length", "ecdsa-sha2-nistp256", ec("nistp256", "nistp256", p256[:64])},
		{"ecdsa_p384_point_on_256", "ecdsa-sha2-nistp256", ec("nistp256", "nistp256", p384)},
		{"ecdsa_trailing", "ecdsa-sha2-nistp256", append(bytes.Clone(e256), 9)},
		{"ed25519_short", "ssh-ed25519", cat(wS("ssh-ed25519"), wStr(edPub[:31]))},
		{"ed25519_long", "ssh-ed25519", cat(wS("ssh-ed25519"), wStr(append(bytes.Clone(edPub), 1)))},
		{"ed25519_trailing", "ssh-ed25519", append(bytes.Clone(ed), 0)},
		{"ed25519_empty", "ssh-ed25519", wS("ssh-ed25519")},
		{"unknown_type", "ssh-dss", cat(wS("ssh-dss"), wStr(edPub))},
		{"type_mismatch", "ssh-rsa", ed},
		{"type_mismatch_ecdsa", "ecdsa-sha2-nistp384", e256},
		{"field_unknown_blob_ed", "ssh-foo", ed},
		{"empty_blob", "ssh-ed25519", nil},
		{"name_only_truncated", "ssh-ed25519", []byte{0, 0, 0, 11, 's', 's', 'h'}},
		{"mldsa44", "ssh-mldsa-44", cat(wS("ssh-mldsa-44"), wStr(xrandBytes(rng, 1312)))},
		{"mldsa44_short", "ssh-mldsa-44", cat(wS("ssh-mldsa-44"), wStr(xrandBytes(rng, 1311)))},
		{"mldsa65", "ssh-mldsa-65", cat(wS("ssh-mldsa-65"), wStr(xrandBytes(rng, 1952)))},
		{"mldsa65_long", "ssh-mldsa-65", cat(wS("ssh-mldsa-65"), wStr(xrandBytes(rng, 1953)))},
		{"mldsa87", "ssh-mldsa-87", cat(wS("ssh-mldsa-87"), wStr(xrandBytes(rng, 2592)))},
		{"mldsa87_trailing", "ssh-mldsa-87", cat(wS("ssh-mldsa-87"), wStr(xrandBytes(rng, 2592)), []byte{0})},
		{"composite", "ssh-mldsa44-ed25519", cat(wS("ssh-mldsa44-ed25519"), wStr(xrandBytes(rng, 1344)))},
		{"composite_short", "ssh-mldsa44-ed25519", cat(wS("ssh-mldsa44-ed25519"), wStr(xrandBytes(rng, 1343)))},
		{"composite_split", "ssh-mldsa44-ed25519", cat(wS("ssh-mldsa44-ed25519"), wStr(xrandBytes(rng, 1312)), wStr(xrandBytes(rng, 32)))},
	} {
		add(c.name, line(c.field, c.blob, ""))
	}

	// Line shapes.
	edLine := "ssh-ed25519 " + b64(ed)
	shapes := map[string]string{
		"leading_spaces":            "   " + edLine + " c",
		"leading_tab":               "\t" + edLine,
		"tabs_between":              "ssh-ed25519\t" + b64(ed) + "\tc d",
		"trailing_space":            edLine + " ",
		"trailing_spaces_comment":   edLine + "   comment with  spaces  ",
		"crlf":                      edLine + " c\r\n",
		"lf":                        edLine + " c\n",
		"cr_only":                   edLine + " c\r",
		"two_lines":                 edLine + " a\n" + edLine + " b\n",
		"comment_then_key":          "# a comment\n" + edLine + " c\nrest",
		"blank_then_key":            "\n\n  \n" + edLine,
		"only_comment":              "# only\n",
		"empty":                     "",
		"spaces_only":               "   \t ",
		"bad_then_good":             "ssh-ed25519 !!!\n" + edLine,
		"bad_only":                  "ssh-ed25519 !!!",
		"bad_base64_char":           "ssh-ed25519 " + b64(ed)[:20] + "*" + b64(ed)[21:],
		"base64_no_padding":         "ssh-ed25519 " + strings.TrimRight(base64.StdEncoding.EncodeToString(append(bytes.Clone(ed), 1)), "="),
		"base64_url":                "ssh-ed25519 " + base64.URLEncoding.EncodeToString(ed),
		"base64_split_space":        "ssh-ed25519 " + b64(ed)[:16] + " " + b64(ed)[16:],
		"base64_cr_inside":          "ssh-ed25519 " + b64(ed)[:16] + "\r" + b64(ed)[16:],
		"type_only":                 "ssh-ed25519",
		"type_space":                "ssh-ed25519 ",
		"no_type":                   b64(ed),
		"type_case":                 "SSH-ED25519 " + b64(ed),
		"comment_non_utf8":          edLine + " \xff\xfe",
		"comment_unicode":           edLine + " ñ@例え",
		"nul_in_comment":            edLine + " a\x00b",
		"option_command":            `command="echo hi" ` + edLine + " c",
		"options_several":           `no-pty,from="10.0.0.0/8,192.0.2.1",permitopen="host:22" ` + edLine,
		"option_escaped_quote":      `command="a\"b c" ` + edLine,
		"option_unterminated":       `command="abc ` + edLine,
		"option_space_in_quote":     `environment="A=b c d" ` + edLine,
		"option_tab_sep":            "no-pty\t" + edLine,
		"options_only":              `no-pty,no-agent-forwarding`,
		"option_trailing_comma":     `no-pty, ` + edLine,
		"option_type_name":          `ssh-rsa ` + edLine,
		"option_bad_key":            `no-pty ssh-ed25519 !!!`,
		"option_then_bad_then_good": "no-pty ssh-ed25519 !!!\n" + edLine,
		"cert_authority":            "@cert-authority *.example.com " + edLine,
		"revoked":                   "@revoked " + edLine,
		"hash_mid_line":             edLine + " # not a comment",
		"vertical_tab":              "\v" + edLine,
		"nbsp":                      "\u00a0" + edLine,
	}
	for _, k := range sortedKeys(shapes) {
		add("shape_"+k, []byte(shapes[k]))
	}

	// Certificates: Go-signed ones of each key type, then hand-built.
	_, caPriv, _ := ed25519.GenerateKey(bytes.NewReader(xrandBytes(rng, 32)))
	ca, err := ssh.NewSignerFromKey(caPriv)
	if err != nil {
		t.Fatal(err)
	}
	pk := func(b []byte) ssh.PublicKey {
		k, err := ssh.ParsePublicKey(b)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	sign := func(k ssh.PublicKey, mut func(*ssh.Certificate)) []byte {
		c := &ssh.Certificate{Key: k, Serial: rng.Uint64(), CertType: ssh.UserCert, KeyId: "pc:alice:web:0123456789abcdef",
			ValidPrincipals: []string{"u:alice@web", "s:deploy@web"}, ValidAfter: 1798804770, ValidBefore: 1798808400,
			Permissions: ssh.Permissions{Extensions: map[string]string{"permit-pty": ""}, CriticalOptions: map[string]string{"source-address": "192.0.2.0/24"}}}
		if mut != nil {
			mut(c)
		}
		if err := signCert(c, rngReader{rng}, ca); err != nil {
			t.Fatal(err)
		}
		return c.Marshal()
	}
	certLine := func(name string, blob []byte) {
		k, err := ssh.ParsePublicKey(blob)
		typ := "ssh-ed25519-cert-v01@openssh.com"
		if err == nil {
			typ = k.Type()
		} else {
			// The name in the blob, whatever it is.
			if n := binary.BigEndian.Uint32(blob); int(n)+4 <= len(blob) {
				typ = string(blob[4 : 4+n])
			}
		}
		add(name, line(typ, blob, " cert"))
	}
	certLine("cert_ed25519", sign(pk(ed), nil))
	certLine("cert_ecdsa256", sign(pk(e256), nil))
	certLine("cert_ecdsa384", sign(pk(e384), nil))
	certLine("cert_ecdsa521", sign(pk(e521), nil))
	certLine("cert_sk_ecdsa", sign(pk(skEC), nil))
	certLine("cert_sk_ed25519", sign(pk(skED), nil))
	certLine("cert_rsa", sign(pk(rsa2048), nil))
	certLine("cert_host", sign(pk(ed), func(c *ssh.Certificate) {
		c.CertType = ssh.HostCert
		c.ValidPrincipals = []string{"web-1.example.com", "192.0.2.11"}
		c.Permissions = ssh.Permissions{}
	}))
	certLine("cert_infinity", sign(pk(ed), func(c *ssh.Certificate) { c.ValidBefore = ssh.CertTimeInfinity }))
	certLine("cert_1_63", sign(pk(ed), func(c *ssh.Certificate) { c.ValidBefore = 1 << 63 }))
	certLine("cert_no_principals", sign(pk(ed), func(c *ssh.Certificate) { c.ValidPrincipals = nil }))
	certLine("cert_options_values", sign(pk(ed), func(c *ssh.Certificate) {
		c.CriticalOptions = map[string]string{"force-command": "sh -c 'x'", "source-address": "10.0.0.1/32", "verify-required": ""}
		c.Extensions = map[string]string{"permit-pty": "", "permit-X11-forwarding": "", "z": "v"}
	}))
	certLine("cert_unicode_key_id", sign(pk(ed), func(c *ssh.Certificate) { c.KeyId = "ключ\xff" }))
	edCert := sign(pk(ed), nil)
	certLine("cert_trailing", append(bytes.Clone(edCert), 0))
	certLine("cert_truncated", edCert[:len(edCert)-10])
	// A key line whose blob is a certificate under a key name.
	add("cert_under_key_name", line("ssh-ed25519", edCert, ""))

	caBlob := ca.PublicKey().Marshal()
	goodSig := cat(wS("ssh-ed25519"), wStr(xrandBytes(rng, 64)))
	base := certParts{typ: ssh.CertAlgoED25519v01, nonce: xrandBytes(rng, 32), key: wStr(edPub), serial: 7, ctype: 1,
		keyID: []byte("id"), principals: packed("u:alice@web"), va: 1, vb: 2, crit: tuples("source-address", "10.0.0.0/8"),
		ext: tuples("permit-pty", ""), sigKey: caBlob, sig: goodSig}
	hand := map[string]func(*certParts){
		"ok":                      nil,
		"options_out_of_order":    func(p *certParts) { p.ext = tuples("permit-pty", "", "permit-agent-forwarding", "") },
		"options_duplicate":       func(p *certParts) { p.ext = tuples("permit-pty", "", "permit-pty", "") },
		"option_trailing_data":    func(p *certParts) { p.crit = cat(wS("force-command"), wStr(cat(wS("sh"), []byte{1}))) },
		"option_value_not_string": func(p *certParts) { p.crit = cat(wS("force-command"), wStr([]byte{0, 0})) },
		"option_empty_name":       func(p *certParts) { p.ext = tuples("", "") },
		"options_short":           func(p *certParts) { p.ext = []byte{0, 0, 0, 9, 'a'} },
		"principals_short":        func(p *certParts) { p.principals = []byte{0, 0, 0, 5, 'u'} },
		"principals_empty_one":    func(p *certParts) { p.principals = packed("") },
		"sig_key_cert":            func(p *certParts) { p.sigKey = edCert },
		"sig_key_bad":             func(p *certParts) { p.sigKey = cat(wS("ssh-ed25519"), wStr(edPub[:5])) },
		"sig_key_rsa":             func(p *certParts) { p.sigKey = rsa2048 },
		"sig_trailing":            func(p *certParts) { p.sig = append(bytes.Clone(goodSig), 0) },
		"sig_sk_rest": func(p *certParts) {
			p.sig = cat(wS(ssh.KeyAlgoSKED25519), wStr(xrandBytes(rng, 64)), []byte{1, 0, 0, 0, 5})
		},
		"sig_sk_ecdsa_rest": func(p *certParts) {
			p.sig = cat(wS(ssh.KeyAlgoSKECDSA256), wStr(xrandBytes(rng, 70)), []byte{1, 0, 0, 0, 5})
		},
		"sig_rsa_sha256":       func(p *certParts) { p.sig = cat(wS("rsa-sha2-256"), wStr(xrandBytes(rng, 256))) },
		"sig_empty":            func(p *certParts) { p.sig = nil },
		"sig_format_only":      func(p *certParts) { p.sig = wS("ssh-ed25519") },
		"reserved_set":         func(p *certParts) { p.reserved = []byte("x") },
		"nonce_empty":          func(p *certParts) { p.nonce = nil },
		"key_short":            func(p *certParts) { p.key = wStr(edPub[:30]) },
		"type_rsa_with_ed_key": func(p *certParts) { p.typ = ssh.CertAlgoRSAv01 },
		"type_unknown":         func(p *certParts) { p.typ = "foo-cert-v01@openssh.com" },
		"type_rsa_sha256_cert": func(p *certParts) { p.typ = "rsa-sha2-256-cert-v01@openssh.com"; p.key = rsa2048[11:] },
		"trailing":             func(p *certParts) { p.tail = []byte{0} },
		"cert_type_3":          func(p *certParts) { p.ctype = 3 },
		"window_backwards":     func(p *certParts) { p.va, p.vb = 9, 3 },
	}
	for _, k := range sortedKeys(hand) {
		p := base
		if hand[k] != nil {
			hand[k](&p)
		}
		add("hand_"+k, line(p.typ, p.blob(), ""))
	}

	// Seeded mutations of the corpus so far: truncations, byte flips of
	// the decoded blob, whitespace and line-end splices.
	n := len(recs)
	for i := 0; i < 400; i++ {
		src, _ := hex.DecodeString(recs[rng.IntN(n)].In)
		var out []byte
		switch rng.IntN(5) {
		case 0:
			out = src[:rng.IntN(len(src)+1)]
		case 1:
			f := strings.Fields(string(src))
			if len(f) >= 2 {
				if b, err := base64.StdEncoding.DecodeString(f[1]); err == nil && len(b) > 0 {
					b[rng.IntN(len(b))] ^= byte(1 << rng.IntN(8))
					f[1] = b64(b)
				}
			}
			out = []byte(strings.Join(f, " "))
		case 2:
			f := strings.Fields(string(src))
			if len(f) >= 2 {
				if b, err := base64.StdEncoding.DecodeString(f[1]); err == nil && len(b) > 4 {
					cut := rng.IntN(len(b))
					f[1] = b64(b[:cut])
				}
			}
			out = []byte(strings.Join(f, " "))
		case 3:
			pos := rng.IntN(len(src) + 1)
			ins := []string{" ", "\t", "\n", "\r\n", "\r", "#", ",", "\"", "\x00"}[rng.IntN(9)]
			out = cat(src[:pos], []byte(ins), src[pos:])
		default:
			out = bytes.Clone(src)
			if len(out) > 0 {
				out[rng.IntN(len(out))] = byte(rng.IntN(256))
			}
		}
		add(fmt.Sprintf("mut_%03d", i), out)
	}
	writeVectors(t, "gocompat/ssh_authorized_key", map[string]any{"records": recs})
}

// signCert is ssh.Certificate.SignCert without its refusal of an empty
// principal list (Vault's answer may carry one; enroll must refuse it):
// the nonce from rand, the CA as signature key, its signature over the
// certificate's signed bytes.
func signCert(c *ssh.Certificate, rand io.Reader, authority ssh.Signer) error {
	c.Nonce = make([]byte, 32)
	if _, err := io.ReadFull(rand, c.Nonce); err != nil {
		return err
	}
	c.SignatureKey = authority.PublicKey()
	sig, err := authority.Sign(rand, sshBytesForSigning(c))
	if err != nil {
		return err
	}
	c.Signature = sig
	return nil
}

// rngReader reads the PCG stream (signCert's nonce).
type rngReader struct{ r *rand.Rand }

func (r rngReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = byte(r.r.Uint32())
	}
	return len(p), nil
}

// ---------------------------------------------------------------- netip prefix

type prefixRecord struct {
	In     string `json:"in"`
	OK     bool   `json:"ok"`
	Err    string `json:"err"`
	String string `json:"string"`
	Masked string `json:"masked"`
	Bits   int    `json:"bits"`
}

func generateNetipPrefix(t *testing.T) {
	rng := oracleRand("netip_prefix")
	ins := []string{
		"192.0.2.0/24", "192.0.2.1/24", "192.0.2.1/32", "0.0.0.0/0", "10.0.0.0/8", "10.1.2.3/0", "255.255.255.255/32",
		"192.0.2.0/33", "192.0.2.0/-1", "192.0.2.0/+8", "192.0.2.0/08", "192.0.2.0/0", "192.0.2.0/00", "192.0.2.0/", "192.0.2.0",
		"/24", "", "/", "192.0.2.0//24", "192.0.2.0/24/", "192.0.2.0/2 4", " 192.0.2.0/24", "192.0.2.0/24 ", "192.0.2.0/٢٤",
		"192.0.2.0/1e1", "192.0.2.0/0x10", "192.0.2.0/9999999999999999999999", "192.0.2.0/2147483648", "192.0.2.0/1_6",
		"2001:db8::/32", "2001:db8::1/32", "2001:db8::1/128", "::/0", "::1/128", "2001:db8::/129", "2001:db8::/0",
		"::ffff:192.0.2.1/96", "::ffff:192.0.2.1/120", "::ffff:192.0.2.1/128", "::ffff:192.0.2.0/24", "::ffff:c000:0201/112",
		"fe80::1%eth0/64", "fe80::1%/64", "2001:DB8::/32", "2001:0db8::/32", "2001:db8:0:0:0:0:0:0/32", "2001:db8::/032",
		"01.2.3.4/8", "1.2.3/24", "1.2.3.4.5/24", "256.0.0.0/8", "1.2.3.04/8", "::ffff:1.2.3.4%x/96", "1:2:3:4:5:6:7:8:9/64",
		"[2001:db8::]/32", "2001:db8::/3 2", "2001:db8::/-0", "192.0.2.0/\x00", "\xff/8",
	}
	for i := 0; i < 200; i++ {
		if rng.IntN(2) == 0 {
			a := netip.AddrFrom4([4]byte(xrandBytes(rng, 4)))
			ins = append(ins, fmt.Sprintf("%s/%d", a, rng.IntN(36)))
		} else {
			a := netip.AddrFrom16([16]byte(xrandBytes(rng, 16)))
			if rng.IntN(4) == 0 {
				a = netip.AddrFrom16([16]byte(append(append(make([]byte, 10), 0xff, 0xff), xrandBytes(rng, 4)...)))
			}
			ins = append(ins, fmt.Sprintf("%s/%d", a, rng.IntN(132)))
		}
	}
	var recs []prefixRecord
	for _, in := range ins {
		r := prefixRecord{In: hex.EncodeToString([]byte(in))}
		p, err := netip.ParsePrefix(in)
		if err != nil {
			r.Err = err.Error()
		} else {
			r.OK, r.String, r.Masked, r.Bits = true, p.String(), p.Masked().String(), p.Bits()
		}
		recs = append(recs, r)
	}
	writeVectors(t, "gocompat/netip_prefix", map[string]any{"records": recs})
}

// ---------------------------------------------------------------- ssh.json

type edVector struct {
	Name   string `json:"name"`
	Pub    string `json:"pub"` // hex
	Msg    string `json:"msg"` // hex
	Sig    string `json:"sig"` // hex
	Strict bool   `json:"strict"`
	Go     bool   `json:"go"` // crypto/ed25519.Verify (nil if the key's length is wrong)
}

type signedCheck struct {
	Name         string            `json:"name"`
	Signed       string            `json:"signed"`
	CA           string            `json:"ca"` // "" = none
	Want         string            `json:"want"`
	CertType     uint32            `json:"cert_type"`
	Principals   []string          `json:"principals"`
	KeyID        string            `json:"key_id"`
	Ext          map[string]string `json:"ext"` // null = host
	ValidSeconds int               `json:"valid_seconds"`
	NowSec       int64             `json:"now_sec"`
	NowNsec      int64             `json:"now_nsec"`
	Err          string            `json:"err"`
	Answer       *sshSigned        `json:"answer"`
}

type sshScenario struct {
	Name    string                `json:"name"`
	Request string                `json:"request"`  // hex
	Unwired bool                  `json:"unwired"`  // s.ssh nil
	NoUsers bool                  `json:"no_users"` // s.sshUserExists nil
	Answers map[string][]clAnswer `json:"answers"`
}

type sshRecord struct {
	sshScenario
	Requests []ykReq `json:"requests"`
	Response string  `json:"response"`
	Log      string  `json:"log"`
}

func edVec(name string, pub, msg, sig []byte) edVector {
	v := edVector{Name: name, Pub: hex.EncodeToString(pub), Msg: hex.EncodeToString(msg), Sig: hex.EncodeToString(sig)}
	v.Strict = verifyEd25519Strict(pub, msg, sig)
	if len(pub) == ed25519.PublicKeySize {
		v.Go = ed25519.Verify(pub, msg, sig)
	}
	return v
}

func generateSSH(t *testing.T) {
	rng := oracleRand("ssh")

	// ---- role TTLs
	type ttlCase struct {
		In  int  `json:"in"`
		Out int  `json:"out"`
		OK  bool `json:"ok"`
	}
	var ttls []ttlCase
	for _, in := range []int{math.MinInt64, math.MinInt64 + 1, -3600, -1, 0, 1, 2, 3599, 3600, 3601, 7199, 7200, 39601, 43199, 43200, 43201, 46800,
		1 << 31, 1 << 32, 9223372036854772207, 9223372036854772208, 9223372036854772209, 9223372036854775000, math.MaxInt64 - 1, math.MaxInt64} {
		out, ok := sshRoundRoleTTL(in)
		ttls = append(ttls, ttlCase{in, out, ok})
	}

	// ---- verifyEd25519Strict
	seed := xrandBytes(rng, 32)
	priv := ed25519.NewKeyFromSeed(seed)
	pub := []byte(priv.Public().(ed25519.PublicKey))
	msg := []byte("certificate bytes")
	sig := ed25519.Sign(priv, msg)
	with := func(f func(s []byte)) []byte { s := bytes.Clone(sig); f(s); return s }
	var eds []edVector
	eds = append(eds, edVec("good", pub, msg, sig), edVec("good_empty_message", pub, nil, ed25519.Sign(priv, nil)))
	eds = append(eds, edVec("bad_bit", pub, msg, with(func(s []byte) { s[0] ^= 1 })),
		edVec("other_message", pub, []byte("x"), sig),
		edVec("short", pub, msg, sig[:63]), edVec("long", pub, msg, append(bytes.Clone(sig), 0)),
		edVec("short_key", pub[:31], msg, sig), edVec("long_key", append(bytes.Clone(pub), 0), msg, sig),
		edVec("s_plus_l", pub, msg, with(func(s []byte) { addL(s[32:]) })),
		edVec("s_eq_l", pub, msg, with(func(s []byte) { copy(s[32:], ed25519L[:]) })),
		edVec("s_l_minus_1", pub, msg, with(func(s []byte) { copy(s[32:], ed25519L[:]); s[32]-- })),
		edVec("s_high_bit", pub, msg, with(func(s []byte) { s[63] |= 0x80 })),
		edVec("s_all_ff", pub, msg, with(func(s []byte) { copy(s[32:], bytes.Repeat([]byte{0xff}, 32)) })),
		edVec("s_zero", pub, msg, with(func(s []byte) { copy(s[32:], make([]byte, 32)) })))
	for i, p := range ed25519SmallOrder {
		eds = append(eds, edVec(fmt.Sprintf("small_order_a_%d", i), p[:], msg, sig),
			edVec(fmt.Sprintf("small_order_r_%d", i), pub, msg, with(func(s []byte) { copy(s[:32], p[:]) })))
	}
	for k := 0; k <= 18; k++ {
		for _, sg := range []byte{0, 0x80} {
			nc := ed25519NonCanonical(k, sg)
			eds = append(eds, edVec(fmt.Sprintf("non_canonical_a_p%d_%x", k, sg), nc, msg, sig),
				edVec(fmt.Sprintf("non_canonical_r_p%d_%x", k, sg), pub, msg, with(func(s []byte) { copy(s[:32], nc) })))
		}
	}
	for _, y := range [][32]byte{ed25519SmallOrder[0], ed25519SmallOrder[1]} {
		neg := y
		neg[31] |= 0x80
		eds = append(eds, edVec(fmt.Sprintf("negative_zero_a_%x", y[0]), neg[:], msg, sig),
			edVec(fmt.Sprintf("negative_zero_r_%x", y[0]), pub, msg, with(func(s []byte) { copy(s[:32], neg[:]) })))
	}
	edges := ed25519GoValidEdges(xrandBytes(rng, 32))
	for _, name := range sortedKeys(edges) {
		e := edges[name]
		eds = append(eds, edVec("go_valid_"+strings.ReplaceAll(name, " ", "_"), e.Pub, e.Msg, e.Sig))
	}
	for i := 0; i < 64; i++ {
		s := xrandBytes(rng, 32)
		p := ed25519.NewKeyFromSeed(s)
		m := xrandBytes(rng, rng.IntN(200))
		sg := ed25519.Sign(p, m)
		pb := []byte(p.Public().(ed25519.PublicKey))
		eds = append(eds, edVec(fmt.Sprintf("random_%02d_good", i), pb, m, sg))
		bad := bytes.Clone(sg)
		bad[rng.IntN(64)] ^= byte(1 << rng.IntN(8))
		eds = append(eds, edVec(fmt.Sprintf("random_%02d_flip", i), pb, m, bad))
		rp := xrandBytes(rng, 32)
		eds = append(eds, edVec(fmt.Sprintf("random_%02d_random_key", i), rp, m, sg))
	}

	// ---- keys, CA, clock
	caSeed := xrandBytes(rng, 32)
	caPriv := ed25519.NewKeyFromSeed(caSeed)
	ca, _ := ssh.NewSignerFromKey(caPriv)
	caLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(ca.PublicKey())))
	_, otherPriv, _ := ed25519.GenerateKey(bytes.NewReader(xrandBytes(rng, 32)))
	other, _ := ssh.NewSignerFromKey(otherPriv)
	otherLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(other.PublicKey())))
	userPriv := ed25519.NewKeyFromSeed(xrandBytes(rng, 32))
	userKey, _ := ssh.NewPublicKey(userPriv.Public())
	userLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(userKey)))
	user2Priv := ed25519.NewKeyFromSeed(xrandBytes(rng, 32))
	user2Key, _ := ssh.NewPublicKey(user2Priv.Public())
	p256 := ecPoint(t, rng, ecdh.P256(), 32)
	ecKey, _ := ssh.ParsePublicKey(cat(wS("ecdsa-sha2-nistp256"), wS("nistp256"), wStr(p256)))
	ecLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(ecKey)))
	skKey, _ := ssh.ParsePublicKey(cat(wS(ssh.KeyAlgoSKED25519), wStr(xrandBytes(rng, 32)), wS("ssh:")))
	skLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(skKey)))
	p384 := ecPoint(t, rng, ecdh.P384(), 48)
	e384Key, _ := ssh.ParsePublicKey(cat(wS("ecdsa-sha2-nistp384"), wS("nistp384"), wStr(p384)))
	e384Line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(e384Key)))
	rsaKey, _ := ssh.ParsePublicKey(rsaBlob(rng, 65537, 2048))
	rsaLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(rsaKey)))
	now := ykNow
	nowS := uint64(now.Unix())

	// signCert: Vault's certificate for key (user: principals, ttl,
	// extensions; host: names), then mut, signed by signer, then post.
	type certSpec struct {
		key        ssh.PublicKey
		host       bool
		principals []string
		keyID      string
		ttl        int
		ext        []string
		mut        func(*ssh.Certificate)
		signer     ssh.Signer
		post       func(*ssh.Certificate)
	}
	signCert := func(s certSpec) string {
		c := &ssh.Certificate{Key: s.key, Serial: 1234567890123, KeyId: s.keyID, ValidPrincipals: s.principals,
			ValidAfter: nowS - 30}
		if s.host {
			c.CertType = ssh.HostCert
			c.ValidBefore = nowS + 2160*3600
		} else {
			c.CertType = ssh.UserCert
			c.ValidBefore = nowS + uint64(s.ttl)
			c.Permissions.Extensions = map[string]string{}
			for _, e := range s.ext {
				c.Permissions.Extensions[e] = ""
			}
		}
		if s.mut != nil {
			s.mut(c)
		}
		signer := ca
		if s.signer != nil {
			signer = s.signer
		}
		if err := signCert(c, rngReader{rng}, signer); err != nil {
			t.Fatal(err)
		}
		if s.post != nil {
			s.post(c)
		}
		return string(ssh.MarshalAuthorizedKey(c))
	}
	// resignEd: c's signature replaced by sig over its signed bytes with
	// SignatureKey sk (the edges crypto/ed25519 accepts).
	smallOrderCA := func(enc []byte) (ssh.PublicKey, string) {
		k, err := ssh.ParsePublicKey(cat(wS("ssh-ed25519"), wStr(enc)))
		if err != nil {
			t.Fatal(err)
		}
		return k, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))
	}
	a := edSecretScalar(caSeed)
	caPub := []byte(caPriv.Public().(ed25519.PublicKey))
	userBase := certSpec{key: userKey, principals: []string{"u:alice@web"}, keyID: "pc:alice:web:0123456789abcdef", ttl: 3600, ext: []string{"permit-pty"}}
	hostBase := certSpec{key: userKey, host: true, principals: []string{"web-1.example.com"}, keyID: "pc-host:web-1"}
	userExt := map[string]string{"permit-pty": ""}

	var checks []signedCheck
	check := func(name, signed, caL string, host bool) {
		c := signedCheck{Name: name, Signed: signed, CA: caL, Want: userLine, CertType: ssh.UserCert, Principals: []string{"u:alice@web"},
			KeyID: "pc:alice:web:0123456789abcdef", Ext: userExt, ValidSeconds: 3600, NowSec: now.Unix(), NowNsec: int64(now.Nanosecond())}
		if host {
			c.CertType, c.Principals, c.KeyID, c.Ext, c.ValidSeconds = ssh.HostCert, []string{"web-1.example.com"}, "pc-host:web-1", nil, sshHostRoleMaxTTL
		}
		var caK ssh.PublicKey
		if caL != "" {
			k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(caL))
			if err != nil {
				t.Fatal(err)
			}
			caK = k
		}
		got, err := checkSignedCert(signed, caK, userKey, c.CertType, c.Principals, c.KeyID, c.Ext, c.ValidSeconds, now)
		if err != nil {
			c.Err = err.Error()
		} else {
			c.Answer = signedAnswer(got)
		}
		checks = append(checks, c)
	}
	withMut := func(b certSpec, mut func(*ssh.Certificate)) certSpec { b.mut = mut; return b }
	withPost := func(b certSpec, post func(*ssh.Certificate)) certSpec { b.post = post; return b }
	check("user_good", signCert(userBase), caLine, false)
	check("host_good", signCert(hostBase), caLine, true)
	check("user_no_ca", signCert(userBase), "", false)
	check("user_other_ca", signCert(func() certSpec { b := userBase; b.signer = other; return b }()), caLine, false)
	check("host_other_ca", signCert(func() certSpec { b := hostBase; b.signer = other; return b }()), caLine, true)
	check("user_ca_is_other", signCert(userBase), otherLine, false)
	check("user_ca_rsa", signCert(userBase), rsaLine, false)
	check("user_sig_key_changed", signCert(withPost(userBase, func(c *ssh.Certificate) { c.SignatureKey = other.PublicKey() })), caLine, false)
	for _, f := range []string{ssh.KeyAlgoRSASHA256, ssh.KeyAlgoSKED25519, "ssh-ed25519 ", "", "SSH-ED25519"} {
		check("user_format_"+mustJSONs(f), signCert(withPost(userBase, func(c *ssh.Certificate) { c.Signature.Format = f })), caLine, false)
	}
	check("user_sig_rest", signCert(withPost(userBase, func(c *ssh.Certificate) { c.Signature.Rest = []byte{1} })), caLine, false)
	for _, i := range []int{0, 5, 31, 32, 40, 63} {
		check(fmt.Sprintf("user_bad_sig_byte_%d", i), signCert(withPost(userBase, func(c *ssh.Certificate) { c.Signature.Blob[i] ^= 1 })), caLine, false)
	}
	check("host_bad_sig", signCert(withPost(hostBase, func(c *ssh.Certificate) { c.Signature.Blob[40] ^= 1 })), caLine, true)
	check("user_short_sig", signCert(withPost(userBase, func(c *ssh.Certificate) { c.Signature.Blob = c.Signature.Blob[:63] })), caLine, false)
	check("user_long_sig", signCert(withPost(userBase, func(c *ssh.Certificate) { c.Signature.Blob = append(c.Signature.Blob, 0) })), caLine, false)
	check("user_changed_serial", signCert(withPost(userBase, func(c *ssh.Certificate) { c.Serial++ })), caLine, false)
	check("user_changed_nonce", signCert(withPost(userBase, func(c *ssh.Certificate) { c.Nonce[0] ^= 1 })), caLine, false)
	check("user_changed_valid_before", signCert(withPost(userBase, func(c *ssh.Certificate) { c.ValidBefore-- })), caLine, false)
	check("user_s_plus_l", signCert(withPost(userBase, func(c *ssh.Certificate) { addL(c.Signature.Blob[32:]) })), caLine, false)
	for k := 0; k <= 18; k += 6 {
		check(fmt.Sprintf("user_non_canonical_r_p%d", k), signCert(withPost(userBase, func(c *ssh.Certificate) { copy(c.Signature.Blob[:32], ed25519NonCanonical(k, 0)) })), caLine, false)
	}
	for i, p := range ed25519SmallOrder {
		check(fmt.Sprintf("user_small_order_r_%d", i), signCert(withPost(userBase, func(c *ssh.Certificate) { copy(c.Signature.Blob[:32], p[:]) })), caLine, false)
	}
	// The edges crypto/ed25519 accepts: a small-order CA key (the eight
	// and the non-canonical identity), the serial ground until 8 | k; the
	// identity as R with S = k·a.
	smalls := map[string][]byte{"non_canonical_identity": ed25519NonCanonical(1, 0)}
	for i, p := range ed25519SmallOrder {
		smalls[fmt.Sprintf("%d", i)] = bytes.Clone(p[:])
	}
	for _, name := range sortedKeys(smalls) {
		sk, skLine := smallOrderCA(smalls[name])
		signed := signCert(withPost(userBase, func(c *ssh.Certificate) {
			c.SignatureKey = sk
			for s := uint64(1); ; s++ {
				c.Serial = s
				c.Signature = &ssh.Signature{Format: ssh.KeyAlgoED25519, Blob: make([]byte, 64)}
				m := sshBytesForSigning(c)
				if new(big.Int).Mod(edChallenge(caPub, smalls[name], m), big.NewInt(8)).Sign() == 0 {
					c.Signature.Blob = append(bytes.Clone(caPub), bigLE32(a)...)
					if !ed25519.Verify(smalls[name], m, c.Signature.Blob) {
						t.Fatalf("small-order CA %s: crypto/ed25519 refuses the edge", name)
					}
					return
				}
			}
		}))
		check("user_small_order_ca_"+name, signed, skLine, false)
	}
	check("user_identity_r", signCert(withPost(userBase, func(c *ssh.Certificate) {
		id := bytes.Clone(ed25519SmallOrder[0][:])
		m := sshBytesForSigning(c)
		k := edChallenge(id, caPub, m)
		s := new(big.Int).Mod(new(big.Int).Mul(k, a), ed25519LBig)
		c.Signature.Blob = append(id, bigLE32(s)...)
		if !ed25519.Verify(caPub, m, c.Signature.Blob) {
			t.Fatal("identity R: crypto/ed25519 refuses the edge")
		}
	})), caLine, false)
	// The other checks, signed by the right CA.
	for _, c := range []struct {
		name string
		host bool
		mut  func(*ssh.Certificate)
	}{
		{"user_host_type", false, func(c *ssh.Certificate) { c.CertType = ssh.HostCert }},
		{"host_user_type", true, func(c *ssh.Certificate) { c.CertType = ssh.UserCert }},
		{"user_type_3", false, func(c *ssh.Certificate) { c.CertType = 3 }},
		{"user_other_key", false, func(c *ssh.Certificate) { c.Key = user2Key }},
		{"user_other_key_id", false, func(c *ssh.Certificate) { c.KeyId = "vault-approle-x" }},
		{"user_key_id_case", false, func(c *ssh.Certificate) { c.KeyId = "PC:alice:web:0123456789abcdef" }},
		{"user_other_principal", false, func(c *ssh.Certificate) { c.ValidPrincipals = []string{"u:bob@web"} }},
		{"user_extra_principal", false, func(c *ssh.Certificate) { c.ValidPrincipals = []string{"u:alice@web", "s:x@web"} }},
		{"user_no_principals", false, func(c *ssh.Certificate) { c.ValidPrincipals = nil }},
		{"user_principal_twice", false, func(c *ssh.Certificate) { c.ValidPrincipals = []string{"u:alice@web", "u:alice@web"} }},
		{"host_principals_reordered", true, func(c *ssh.Certificate) {}},
		{"user_extra_extension", false, func(c *ssh.Certificate) { c.Permissions.Extensions["permit-user-rc"] = "" }},
		{"user_extension_value", false, func(c *ssh.Certificate) { c.Permissions.Extensions["permit-pty"] = "x" }},
		{"user_no_extensions", false, func(c *ssh.Certificate) { c.Permissions.Extensions = nil }},
		{"user_force_command", false, func(c *ssh.Certificate) { c.CriticalOptions = map[string]string{"force-command": "sh"} }},
		{"user_source_address", false, func(c *ssh.Certificate) { c.CriticalOptions = map[string]string{"source-address": "10.0.0.0/8"} }},
		{"host_force_command", true, func(c *ssh.Certificate) { c.CriticalOptions = map[string]string{"force-command": "sh"} }},
		{"host_extensions", true, func(c *ssh.Certificate) { c.Permissions.Extensions = map[string]string{"permit-pty": ""} }},
		{"user_too_long", false, func(c *ssh.Certificate) { c.ValidBefore = nowS + 3600 + 61 }},
		{"user_at_limit", false, func(c *ssh.Certificate) { c.ValidBefore = nowS + 3600 + 60 }},
		{"user_infinity", false, func(c *ssh.Certificate) { c.ValidBefore = ssh.CertTimeInfinity }},
		{"user_1_63", false, func(c *ssh.Certificate) { c.ValidBefore = 1 << 63 }},
		{"user_valid_after_skew", false, func(c *ssh.Certificate) { c.ValidAfter = nowS + 300 }},
		{"user_valid_after_past_skew", false, func(c *ssh.Certificate) { c.ValidAfter = nowS + 301 }},
		{"user_valid_after_infinity", false, func(c *ssh.Certificate) { c.ValidAfter = ssh.CertTimeInfinity }},
		{"user_window_one_second", false, func(c *ssh.Certificate) { c.ValidAfter, c.ValidBefore = nowS+300, nowS+301 }},
		{"user_empty_window", false, func(c *ssh.Certificate) { c.ValidAfter = c.ValidBefore }},
		{"user_window_backwards", false, func(c *ssh.Certificate) { c.ValidAfter, c.ValidBefore = c.ValidBefore, c.ValidAfter }},
		{"user_empty_window_past", false, func(c *ssh.Certificate) { c.ValidAfter, c.ValidBefore = nowS-30, nowS-30 }},
		{"user_zero_window", false, func(c *ssh.Certificate) { c.ValidAfter, c.ValidBefore = 0, 0 }},
		{"user_expired", false, func(c *ssh.Certificate) { c.ValidAfter, c.ValidBefore = 1, 2 }},
		{"host_at_limit", true, func(c *ssh.Certificate) { c.ValidBefore = nowS + sshHostRoleMaxTTL + 60 }},
		{"host_past_limit", true, func(c *ssh.Certificate) { c.ValidBefore = nowS + sshHostRoleMaxTTL + 61 }},
		{"host_infinity", true, func(c *ssh.Certificate) { c.ValidBefore = ssh.CertTimeInfinity }},
		{"host_1_63", true, func(c *ssh.Certificate) { c.ValidBefore = 1 << 63 }},
		{"host_empty_window", true, func(c *ssh.Certificate) { c.ValidAfter = c.ValidBefore }},
	} {
		b := userBase
		if c.host {
			b = hostBase
		}
		check(c.name, signCert(withMut(b, c.mut)), caLine, c.host)
	}
	check("not_a_certificate", userLine+"\n", caLine, false)
	check("not_parsable", "ssh-ed25519-cert-v01@openssh.com AAAA", caLine, false)
	check("empty", "", caLine, false)
	check("two_lines", signCert(userBase)+signCert(userBase), caLine, false)
	check("comment_line_first", "# x\n"+signCert(userBase), caLine, false)
	check("with_options", "no-pty "+signCert(userBase), caLine, false)

	// ---- HTTP scenarios
	js := func(v any) clAnswer {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return clAnswer{Status: 200, Body: hex.EncodeToString(b)}
	}
	raw := func(status int, body string) clAnswer {
		return clAnswer{Status: status, Body: hex.EncodeToString([]byte(body))}
	}
	one := func(a clAnswer) []clAnswer { return []clAnswer{a} }
	data := func(d map[string]any) clAnswer { return js(map[string]any{"data": d}) }
	e500 := raw(500, `{"errors":["internal error"]}`)
	e403 := raw(403, `{"errors":["permission denied"]}`)
	noContent := raw(204, ``)
	const (
		uCA, hCA       = "GET /v1/ssh_user/config/ca", "GET /v1/ssh_host/config/ca"
		uTune, hTune   = "GET /v1/sys/mounts/ssh_user/tune", "GET /v1/sys/mounts/ssh_host/tune"
		hRole          = "GET /v1/ssh_host/roles/host"
		roleW, roleR   = "PUT /v1/ssh_user/roles/hg-web", "GET /v1/ssh_user/roles/hg-web"
		roleD          = "DELETE /v1/ssh_user/roles/hg-web"
		listL, listG   = "LIST /v1/ssh_user/roles", "GET /v1/ssh_user/roles?list=true"
		uSign, hSign   = "PUT /v1/ssh_user/sign/hg-web", "PUT /v1/ssh_host/sign/host"
		putRole, roles = "/internal/ssh-roles/web", "/internal/ssh-roles"
		userT, hostT   = "/internal/ssh-certificates", "/internal/ssh-host-certificates"
		caT            = "/internal/ssh-ca"
	)
	caAns := data(map[string]any{"public_key": caLine + "\n"})
	cas := func(m map[string][]clAnswer) map[string][]clAnswer {
		if m == nil {
			m = map[string][]clAnswer{}
		}
		for _, k := range []string{uCA, hCA} {
			if _, ok := m[k]; !ok {
				m[k] = one(caAns)
			}
		}
		return m
	}
	request := func(method, target string, auth []string, body string) string {
		var h [][2]string
		for _, a := range auth {
			h = append(h, [2]string{"Authorization", a})
		}
		if body != "" || method == "POST" || method == "PUT" {
			h = append(h, [2]string{"Content-Type", "application/json"})
		}
		r := capiReq{Method: method, Target: target, Header: h}
		r.Body, r.PadN, r.PadChar, r.Tail = capiBody(body)
		return hex.EncodeToString(r.bytes())
	}
	hub := []string{"Bearer " + testAPISecret}
	var sc []sshScenario
	add := func(name, method, target string, auth []string, body string, ans map[string][]clAnswer) *sshScenario {
		if ans == nil {
			ans = map[string][]clAnswer{}
		}
		sc = append(sc, sshScenario{Name: name, Request: request(method, target, auth, body), Answers: ans})
		return &sc[len(sc)-1]
	}

	// Bearer, unwired, the loopback-free routes' 405s.
	routes := []struct{ name, method, target, body string }{
		{"put_role", "PUT", putRole, `{}`}, {"delete_role", "DELETE", putRole, ""}, {"list_roles", "GET", roles, ""},
		{"sign_user", "POST", userT, `{}`}, {"sign_host", "POST", hostT, `{}`}, {"ca", "GET", caT, ""},
	}
	for _, r := range routes {
		add("bearer_none_"+r.name, r.method, r.target, nil, r.body, nil)
		add("bearer_wrong_"+r.name, r.method, r.target, []string{"Bearer wrong"}, r.body, nil)
		add("bearer_basic_"+r.name, r.method, r.target, []string{"Basic " + testAPISecret}, r.body, nil)
		add("unwired_"+r.name, r.method, r.target, hub, r.body, nil).Unwired = true
	}
	add("method_post_roles", "POST", roles, hub, `{}`, nil)
	add("method_get_role", "GET", putRole, hub, "", nil)
	add("method_put_ca", "PUT", caT, hub, `{}`, nil)
	add("method_get_certificates", "GET", userT, hub, "", nil)
	add("path_roles_slash", "GET", roles+"/", hub, "", nil)
	add("path_role_empty", "PUT", roles+"/", hub, `{}`, nil)
	add("path_role_nested", "PUT", roles+"/web/x", hub, `{}`, nil)

	// ---- role PUT
	rb := func(principals []string, ext string, cidrs []string, ttl int) string {
		return roleBody(principals, ext, cidrs, ttl)
	}
	readBack := func(d map[string]any) map[string][]clAnswer {
		return map[string][]clAnswer{roleW: one(noContent), roleR: one(data(d))}
	}
	goodBack := map[string]any{"key_type": "ca", "allow_host_certificates": false, "allowed_users": "s:deploy@web,u:alice@web",
		"allowed_extensions": "permit-pty", "default_critical_options": map[string]any{"source-address": "192.0.2.0/24"},
		"default_extensions": map[string]any{}, "max_ttl": 7200, "ttl": 7200}
	good := rb([]string{"s:deploy@web", "u:alice@web"}, "permit-pty", []string{"192.0.2.0/24"}, 3601)
	add("role_good", "PUT", putRole, hub, good, readBack(goodBack))
	add("role_good_empty", "PUT", putRole, hub, rb(nil, "permit-pty,permit-port-forwarding,permit-agent-forwarding", nil, 43200),
		readBack(map[string]any{"key_type": "ca", "allowed_users": "", "allowed_extensions": "permit-pty,permit-port-forwarding,permit-agent-forwarding", "max_ttl": 43200}))
	add("role_good_sp_up", "PUT", putRole, hub, rb([]string{"up:alice@web", "sp:deploy@web", "u:_x.y-z@web"}, "permit-pty,permit-agent-forwarding", []string{"2001:db8::/32", "10.0.0.0/8"}, 1),
		readBack(map[string]any{"key_type": "ca", "allowed_users": " up:alice@web , sp:deploy@web,,u:_x.y-z@web ", "allowed_extensions": "permit-pty,permit-agent-forwarding",
			"default_critical_options": map[string]any{"source-address": "2001:db8::/32, 10.0.0.0/8"}, "max_ttl": "3600"}))
	many := make([]string, 4097)
	for i := range many {
		many[i] = fmt.Sprintf("u:a%d@web", i)
	}
	cidrs := make([]string, 17)
	for i := range cidrs {
		cidrs[i] = fmt.Sprintf("192.0.2.%d/32", i)
	}
	refusals := []struct{ name, target, body string }{
		{"id_grammar", roles + "/Web", rb([]string{"u:alice@Web"}, "permit-pty", nil, 3600)},
		{"id_reserved", roles + "/portcullis-servers", rb([]string{"u:alice@portcullis-servers"}, "permit-pty", nil, 3600)},
		{"id_too_long", roles + "/" + strings.Repeat("w", 32), rb(nil, "permit-pty", nil, 3600)},
		{"id_escaped", roles + "/w%65b", rb([]string{"u:alice@web"}, "permit-pty", nil, 3600)},
		{"id_escaped_slash", roles + "/w%2Fb", rb(nil, "permit-pty", nil, 3600)},
		{"id_unicode", roles + "/w%C3%A9b", rb(nil, "permit-pty", nil, 3600)},
		{"principal_grammar", putRole, rb([]string{"alice@web"}, "permit-pty", nil, 3600)},
		{"principal_other_group", putRole, rb([]string{"u:alice@all"}, "permit-pty", nil, 3600)},
		{"principal_twice", putRole, rb([]string{"u:alice@web", "u:alice@web"}, "permit-pty", nil, 3600)},
		{"principal_long", putRole, rb([]string{"u:" + strings.Repeat("a", 300) + "@web"}, "permit-pty", nil, 3600)},
		{"principal_invalid_utf8", putRole, `{"principals":["u:\xff@web"],"extensions":"permit-pty","source_address":[],"max_ttl_s":3600}`},
		{"principal_quote", putRole, rb([]string{"u:a\"b@web"}, "permit-pty", nil, 3600)},
		{"principals_4097", putRole, rb(many, "permit-pty", nil, 3600)},
		{"extension_set", putRole, rb([]string{"u:alice@web"}, "permit-pty,permit-X11-forwarding", nil, 3600)},
		{"extension_order", putRole, rb([]string{"u:alice@web"}, "permit-port-forwarding,permit-pty", nil, 3600)},
		{"extension_empty", putRole, rb([]string{"u:alice@web"}, "", nil, 3600)},
		{"cidrs_17", putRole, rb([]string{"u:alice@web"}, "permit-pty", cidrs, 3600)},
		{"cidr_not_masked", putRole, rb([]string{"u:alice@web"}, "permit-pty", []string{"192.0.2.1/24"}, 3600)},
		{"cidr_no_bits", putRole, rb(nil, "permit-pty", []string{"192.0.2.1"}, 3600)},
		{"cidr_v6_upper", putRole, rb(nil, "permit-pty", []string{"2001:DB8::/32"}, 3600)},
		{"cidr_4in6", putRole, rb(nil, "permit-pty", []string{"::ffff:192.0.2.0/120"}, 3600)},
		{"cidr_zone", putRole, rb(nil, "permit-pty", []string{"fe80::%eth0/64"}, 3600)},
		{"cidr_leading_zero_bits", putRole, rb(nil, "permit-pty", []string{"10.0.0.0/08"}, 3600)},
		{"cidr_long", putRole, rb(nil, "permit-pty", []string{strings.Repeat("1", 300)}, 3600)},
		{"ttl_43201", putRole, rb(nil, "permit-pty", nil, 43201)},
		{"ttl_0", putRole, rb(nil, "permit-pty", nil, 0)},
		{"ttl_minus_1", putRole, rb(nil, "permit-pty", nil, -1)},
		{"ttl_min_int64", putRole, rb(nil, "permit-pty", nil, math.MinInt64)},
		{"ttl_first_wrapping", putRole, rb(nil, "permit-pty", nil, 9223372036854772209)},
		{"ttl_max_int64", putRole, rb(nil, "permit-pty", nil, math.MaxInt64)},
		{"ttl_float", putRole, `{"principals":[],"extensions":"permit-pty","source_address":[],"max_ttl_s":3600.5}`},
		{"ttl_string", putRole, `{"principals":[],"extensions":"permit-pty","source_address":[],"max_ttl_s":"3600"}`},
		{"ttl_overflow", putRole, `{"principals":[],"extensions":"permit-pty","source_address":[],"max_ttl_s":9223372036854775808}`},
		{"unknown_field", putRole, `{"principals":[],"extensions":"permit-pty","source_address":[],"max_ttl_s":3600,"ttl":"99h"}`},
		{"trailing_data", putRole, rb(nil, "permit-pty", nil, 3600) + " {}"},
		{"not_json", putRole, `nope`},
		{"empty_body", putRole, ``},
		{"array_body", putRole, `[]`},
		{"principals_null", putRole, `{"principals":null,"extensions":"permit-pty","source_address":null,"max_ttl_s":3600}`},
		{"principal_not_string", putRole, `{"principals":[5],"extensions":"permit-pty","source_address":[],"max_ttl_s":3600}`},
		{"too_large", putRole, `{"principals":["` + strings.Repeat("a", 512<<10) + `"]}`},
	}
	for _, r := range refusals {
		ans := readBack(goodBack)
		add("role_refused_"+r.name, "PUT", r.target, hub, r.body, ans)
	}
	// L-A2: the longest role fits the 512 KiB cap (past 64 KiB).
	ps := make([]string, 0, sshMaxPrincipals)
	for i := 0; i < sshMaxPrincipals; i++ {
		ps = append(ps, fmt.Sprintf("u:%s%05d@%s", strings.Repeat("a", 27), i, strings.Repeat("w", 31)))
	}
	bigHG := strings.Repeat("w", 31)
	add("role_max_principals", "PUT", roles+"/"+bigHG, hub, rb(ps, "permit-pty", nil, 3600), map[string][]clAnswer{
		"PUT /v1/ssh_user/roles/hg-" + bigHG: one(noContent),
		"GET /v1/ssh_user/roles/hg-" + bigHG: one(data(map[string]any{"key_type": "ca", "allowed_users": strings.Join(ps[:3], ","), "allowed_extensions": "permit-pty", "max_ttl": 3600})),
	})
	// Vault's read-backs.
	lies := map[string]map[string]any{
		"wildcard":               {"key_type": "ca", "allowed_users": "u:alice@web,*", "allowed_extensions": "permit-pty", "max_ttl": 3600},
		"default_extension":      {"key_type": "ca", "allowed_users": "u:alice@web", "allowed_extensions": "permit-pty", "max_ttl": 3600, "default_extensions": map[string]any{"permit-pty": ""}},
		"default_extension_list": {"key_type": "ca", "allowed_users": "u:alice@web", "allowed_extensions": "permit-pty", "max_ttl": 3600, "default_extensions": []any{"permit-pty"}},
		"template":               {"key_type": "ca", "allowed_users": "u:alice@web", "allowed_extensions": "permit-pty", "max_ttl": 3600, "allowed_users_template": true},
		"template_string":        {"key_type": "ca", "allowed_users": "u:alice@web", "allowed_extensions": "permit-pty", "max_ttl": 3600, "allowed_users_template": "true"},
		"host_certs":             {"key_type": "ca", "allowed_users": "u:alice@web", "allowed_extensions": "permit-pty", "max_ttl": 3600, "allow_host_certificates": true},
		"host_certs_string":      {"key_type": "ca", "allowed_users": "u:alice@web", "allowed_extensions": "permit-pty", "max_ttl": 3600, "allow_host_certificates": "true"},
		"key_type_otp":           {"key_type": "otp", "allowed_users": "u:alice@web", "max_ttl": 3600},
		"key_type_missing":       {"allowed_users": "u:alice@web", "max_ttl": 3600},
		"key_type_quote":         {"key_type": "c\"a", "max_ttl": 3600},
		"no_max_ttl":             {"key_type": "ca", "allowed_users": "u:alice@web"},
		"max_ttl_string":         {"key_type": "ca", "max_ttl": "7200"},
		"max_ttl_bad_string":     {"key_type": "ca", "max_ttl": "2h"},
		"max_ttl_float":          {"key_type": "ca", "max_ttl": 3600.5},
		"max_ttl_float_whole":    {"key_type": "ca", "max_ttl": 3600.0},
		"max_ttl_exp":            {"key_type": "ca", "max_ttl": json.Number("36e2")},
		"max_ttl_huge":           {"key_type": "ca", "max_ttl": json.Number("9223372036854775808")},
		"max_ttl_negative":       {"key_type": "ca", "max_ttl": -5},
		"max_ttl_bool":           {"key_type": "ca", "max_ttl": true},
		"users_not_string":       {"key_type": "ca", "allowed_users": []any{"u:alice@web"}, "max_ttl": 3600},
		"bad_principal":          {"key_type": "ca", "allowed_users": "u:alice@web,root", "max_ttl": 3600},
		"long_bad_principal":     {"key_type": "ca", "allowed_users": strings.Repeat("x", 300), "max_ttl": 3600},
		"source_not_string":      {"key_type": "ca", "max_ttl": 3600, "default_critical_options": map[string]any{"source-address": 5}},
		"crit_not_map":           {"key_type": "ca", "max_ttl": 3600, "default_critical_options": "source-address"},
		"extensions_not_string":  {"key_type": "ca", "max_ttl": 3600, "allowed_extensions": 5},
		"html_extensions":        {"key_type": "ca", "max_ttl": 3600, "allowed_extensions": "<a>&\u2028"},
	}
	for _, k := range sortedKeys(lies) {
		add("role_back_"+k, "PUT", putRole, hub, good, readBack(lies[k]))
	}
	add("role_back_data_null", "PUT", putRole, hub, good, map[string][]clAnswer{roleW: one(noContent), roleR: one(raw(200, `{"data":null}`))})
	add("role_back_missing", "PUT", putRole, hub, good, map[string][]clAnswer{roleW: one(noContent)})
	add("role_back_500", "PUT", putRole, hub, good, map[string][]clAnswer{roleW: one(noContent), roleR: one(e500)})
	add("role_write_500", "PUT", putRole, hub, good, map[string][]clAnswer{roleW: one(e500), roleR: one(data(goodBack))})
	add("role_write_403_then_ok", "PUT", putRole, hub, good, map[string][]clAnswer{roleW: {e403, noContent}, roleR: one(data(goodBack))})
	add("role_read_403_then_ok", "PUT", putRole, hub, good, map[string][]clAnswer{roleW: one(noContent), roleR: {e403, data(goodBack)}})
	add("role_403_twice", "PUT", putRole, hub, good, map[string][]clAnswer{roleW: one(e403), roleR: one(data(goodBack))})
	add("role_login_500", "PUT", putRole, hub, good, map[string][]clAnswer{ykLogin: one(e500)})
	add("role_write_not_json", "PUT", putRole, hub, good, map[string][]clAnswer{roleW: one(raw(200, `nope`)), roleR: one(data(goodBack))})

	// ---- delete / list
	add("delete_good", "DELETE", putRole, hub, "", map[string][]clAnswer{roleD: one(noContent)})
	add("delete_404", "DELETE", putRole, hub, "", nil)
	add("delete_500", "DELETE", putRole, hub, "", map[string][]clAnswer{roleD: one(e500)})
	add("delete_403_then_ok", "DELETE", putRole, hub, "", map[string][]clAnswer{roleD: {e403, noContent}})
	add("delete_bad_id", "DELETE", roles+"/Web", hub, "", nil)
	add("delete_reserved_id", "DELETE", roles+"/portcullis-x", hub, "", nil)
	add("delete_with_body", "DELETE", putRole, hub, `{"x":1}`, map[string][]clAnswer{roleD: one(noContent)})
	keys := data(map[string]any{"keys": []any{"hg-web", "hg-all", "other", "hg-Bad", "hg-portcullis-x", 5, "hg-", "hg-" + strings.Repeat("a", 31), "hg-" + strings.Repeat("a", 32), "hg-zz", "hg-a"}})
	listAns := func(a clAnswer) map[string][]clAnswer { return map[string][]clAnswer{listL: one(a), listG: one(a)} }
	add("list_good", "GET", roles, hub, "", listAns(keys))
	add("list_404", "GET", roles, hub, "", nil)
	add("list_data_null", "GET", roles, hub, "", listAns(raw(200, `{"data":null}`)))
	add("list_keys_not_array", "GET", roles, hub, "", listAns(data(map[string]any{"keys": "hg-web"})))
	add("list_500", "GET", roles, hub, "", listAns(e500))
	add("list_403_then_ok", "GET", roles, hub, "", map[string][]clAnswer{listL: {e403, keys}, listG: {e403, keys}})
	add("list_with_query", "GET", roles+"?x=1", hub, "", listAns(keys))

	// ---- user sign
	sb := func(mut func(*sshUserSign)) string {
		r := sshUserSign{User: "alice", HostGroup: "web", PublicKey: userLine, Principals: []string{"u:alice@web", "s:deploy@web"},
			ValidSeconds: 28800, Extensions: []string{"permit-pty"}, KeyID: "pc:alice:web:0123456789abcdef"}
		if mut != nil {
			mut(&r)
		}
		b, _ := json.Marshal(r)
		return string(b)
	}
	goodUser := certSpec{key: userKey, principals: []string{"u:alice@web", "s:deploy@web"}, keyID: "pc:alice:web:0123456789abcdef", ttl: 28800, ext: []string{"permit-pty"}}
	signAns := func(signed string) clAnswer {
		return data(map[string]any{"signed_key": signed, "serial_number": "11f71fb0447"})
	}
	userOK := func(s certSpec) map[string][]clAnswer {
		return cas(map[string][]clAnswer{uSign: one(signAns(signCert(s)))})
	}
	add("user_good", "POST", userT, hub, sb(nil), userOK(goodUser))
	add("user_good_ecdsa", "POST", userT, hub, sb(func(r *sshUserSign) { r.PublicKey = ecLine + " a comment" }),
		userOK(func() certSpec { b := goodUser; b.key = ecKey; return b }()))
	add("user_good_sk", "POST", userT, hub, sb(func(r *sshUserSign) { r.PublicKey = "  " + skLine }),
		userOK(func() certSpec { b := goodUser; b.key = skKey; return b }()))
	add("user_good_all_extensions", "POST", userT, hub, sb(func(r *sshUserSign) {
		r.Extensions = []string{"permit-pty", "permit-port-forwarding", "permit-agent-forwarding"}
		r.ValidSeconds = 300
	}), userOK(func() certSpec {
		b := goodUser
		b.ext = []string{"permit-pty", "permit-port-forwarding", "permit-agent-forwarding"}
		b.ttl = 300
		return b
	}()))
	add("user_good_max_ttl", "POST", userT, hub, sb(func(r *sshUserSign) { r.ValidSeconds = 43200; r.Principals = []string{"up:alice@web", "sp:x@web"} }),
		userOK(func() certSpec {
			b := goodUser
			b.ttl = 43200
			b.principals = []string{"up:alice@web", "sp:x@web"}
			return b
		}()))
	add("user_upper_user", "POST", userT, hub, sb(func(r *sshUserSign) { r.User = "Alice" }), userOK(goodUser))
	userRefusals := map[string]func(*sshUserSign){
		"protected_admin": func(r *sshUserSign) {
			r.User = "admin"
			r.Principals = []string{"s:deploy@web"}
			r.KeyID = "pc:admin:web:0123456789abcdef"
		},
		"protected_hub":    func(r *sshUserSign) { r.User = "portcullis-hub" },
		"protected_prefix": func(r *sshUserSign) { r.User = "Portcullis-x" },
		"not_in_lldap": func(r *sshUserSign) {
			r.User = "carol"
			r.Principals = []string{"u:carol@web"}
			r.KeyID = "pc:carol:web:0123456789abcdef"
		},
		"ldap_down": func(r *sshUserSign) {
			r.User = "ldapdown"
			r.Principals = []string{"s:deploy@web"}
			r.KeyID = "pc:ldapdown:web:0123456789abcdef"
		},
		"user_grammar":          func(r *sshUserSign) { r.User = "Al ice" },
		"user_empty":            func(r *sshUserSign) { r.User = "" },
		"rsa_key":               func(r *sshUserSign) { r.PublicKey = rsaLine },
		"ecdsa384_key":          func(r *sshUserSign) { r.PublicKey = e384Line },
		"bad_key":               func(r *sshUserSign) { r.PublicKey = "ssh-ed25519 AAAA" },
		"empty_key":             func(r *sshUserSign) { r.PublicKey = "" },
		"two_lines":             func(r *sshUserSign) { r.PublicKey += "\nssh-ed25519 AAAA" },
		"cr":                    func(r *sshUserSign) { r.PublicKey += "\r" },
		"options":               func(r *sshUserSign) { r.PublicKey = `command="x" ` + r.PublicKey },
		"certificate_key":       func(r *sshUserSign) { r.PublicKey = strings.TrimSpace(signCert(goodUser)) },
		"comment_only":          func(r *sshUserSign) { r.PublicKey = "# " + r.PublicKey },
		"principal_grammar":     func(r *sshUserSign) { r.Principals = []string{"alice@web"} },
		"principal_other_group": func(r *sshUserSign) { r.Principals = []string{"u:alice@all"} },
		"principal_long":        func(r *sshUserSign) { r.Principals = []string{strings.Repeat("z", 400)} },
		"another_person":        func(r *sshUserSign) { r.Principals = []string{"u:bob@web"} },
		"another_person_up":     func(r *sshUserSign) { r.Principals = []string{"up:bob@web"} },
		"principal_twice":       func(r *sshUserSign) { r.Principals = []string{"s:a@web", "s:a@web"} },
		"no_principals":         func(r *sshUserSign) { r.Principals = nil },
		"principals_4097": func(r *sshUserSign) {
			r.Principals = make([]string, 4097)
			for i := range r.Principals {
				r.Principals[i] = fmt.Sprintf("s:a%d@web", i)
			}
		},
		"ttl_299":            func(r *sshUserSign) { r.ValidSeconds = 299 },
		"ttl_43201":          func(r *sshUserSign) { r.ValidSeconds = 43201 },
		"ttl_min_int64":      func(r *sshUserSign) { r.ValidSeconds = math.MinInt64 },
		"ttl_max_int64":      func(r *sshUserSign) { r.ValidSeconds = math.MaxInt64 },
		"extension":          func(r *sshUserSign) { r.Extensions = []string{"permit-pty", "permit-user-rc"} },
		"extension_comma":    func(r *sshUserSign) { r.Extensions = []string{"permit-pty,permit-port-forwarding"} },
		"no_extensions":      func(r *sshUserSign) { r.Extensions = nil },
		"key_id_form":        func(r *sshUserSign) { r.KeyID = "pc:alice:web:0123" },
		"key_id_other_user":  func(r *sshUserSign) { r.KeyID = "pc:bob:web:0123456789abcdef" },
		"key_id_other_group": func(r *sshUserSign) { r.KeyID = "pc:alice:all:0123456789abcdef" },
		"key_id_upper_hex":   func(r *sshUserSign) { r.KeyID = "pc:alice:web:0123456789ABCDEF" },
		"reserved_group": func(r *sshUserSign) {
			r.HostGroup = "portcullis-servers"
			r.Principals = []string{"u:alice@portcullis-servers"}
		},
		"group_grammar": func(r *sshUserSign) { r.HostGroup = "Web" },
	}
	for _, k := range sortedKeys(userRefusals) {
		add("user_refused_"+k, "POST", userT, hub, sb(userRefusals[k]), userOK(goodUser))
	}
	add("user_no_directory", "POST", userT, hub, sb(nil), userOK(goodUser)).NoUsers = true
	add("user_unknown_field", "POST", userT, hub, strings.TrimSuffix(sb(nil), "}")+`,"ttl":"1h"}`, userOK(goodUser))
	add("user_too_large", "POST", userT, hub, `{"user":"`+strings.Repeat("a", 64<<10)+`"}`, nil)
	add("user_ttl_string", "POST", userT, hub, strings.Replace(sb(nil), `"valid_seconds":28800`, `"valid_seconds":"28800"`, 1), nil)
	// Vault's answers.
	signed := func(mut, post func(*ssh.Certificate)) map[string][]clAnswer {
		s := goodUser
		s.mut, s.post = mut, post
		return userOK(s)
	}
	userVault := map[string]map[string][]clAnswer{
		"sign_500":               cas(map[string][]clAnswer{uSign: one(e500)}),
		"sign_403_then_ok":       cas(map[string][]clAnswer{uSign: {e403, signAns(signCert(goodUser))}}),
		"sign_no_signed_key":     cas(map[string][]clAnswer{uSign: one(data(map[string]any{"serial_number": "1"}))}),
		"sign_signed_key_number": cas(map[string][]clAnswer{uSign: one(data(map[string]any{"signed_key": 5}))}),
		"sign_data_null":         cas(map[string][]clAnswer{uSign: one(raw(200, `{"data":null}`))}),
		"sign_204":               cas(map[string][]clAnswer{uSign: one(noContent)}),
		"sign_plain_key":         cas(map[string][]clAnswer{uSign: one(signAns(userLine))}),
		"sign_garbage":           cas(map[string][]clAnswer{uSign: one(signAns("ssh-ed25519-cert-v01@openssh.com AAAA"))}),
		"ca_missing":             {uSign: one(signAns(signCert(goodUser)))},
		"ca_500":                 cas(map[string][]clAnswer{uCA: one(e500), uSign: one(signAns(signCert(goodUser)))}),
		"ca_403_then_ok":         cas(map[string][]clAnswer{uCA: {e403, caAns}, uSign: one(signAns(signCert(goodUser)))}),
		"ca_empty":               cas(map[string][]clAnswer{uCA: one(data(map[string]any{"public_key": " \n"})), uSign: one(signAns(signCert(goodUser)))}),
		"ca_not_parsing":         cas(map[string][]clAnswer{uCA: one(data(map[string]any{"public_key": "ssh-ed25519 AAAA"})), uSign: one(signAns(signCert(goodUser)))}),
		"ca_other":               cas(map[string][]clAnswer{uCA: one(data(map[string]any{"public_key": otherLine})), uSign: one(signAns(signCert(goodUser)))}),
		"ca_rsa":                 cas(map[string][]clAnswer{uCA: one(data(map[string]any{"public_key": rsaLine})), uSign: one(signAns(signCert(goodUser)))}),
		"ca_with_comment":        cas(map[string][]clAnswer{uCA: one(data(map[string]any{"public_key": "\t" + caLine + " vault CA\n"})), uSign: one(signAns(signCert(goodUser)))}),
		"other_ca":               cas(map[string][]clAnswer{uSign: one(signAns(signCert(func() certSpec { b := goodUser; b.signer = other; return b }())))}),
		"bad_signature":          signed(nil, func(c *ssh.Certificate) { c.Signature.Blob[5] ^= 1 }),
		"format_rsa":             signed(nil, func(c *ssh.Certificate) { c.Signature.Format = ssh.KeyAlgoRSASHA256 }),
		"sig_key_changed":        signed(nil, func(c *ssh.Certificate) { c.SignatureKey = other.PublicKey() }),
		"other_principal":        signed(func(c *ssh.Certificate) { c.ValidPrincipals = []string{"u:bob@web"} }, nil),
		"host_type":              signed(func(c *ssh.Certificate) { c.CertType = ssh.HostCert }, nil),
		"other_key_id":           signed(func(c *ssh.Certificate) { c.KeyId = "vault-approle-x" }, nil),
		"extra_extension":        signed(func(c *ssh.Certificate) { c.Permissions.Extensions["permit-user-rc"] = "" }, nil),
		"force_command":          signed(func(c *ssh.Certificate) { c.CriticalOptions = map[string]string{"force-command": "sh"} }, nil),
		"too_long":               signed(func(c *ssh.Certificate) { c.ValidBefore += 3600 }, nil),
		"infinity":               signed(func(c *ssh.Certificate) { c.ValidBefore = ssh.CertTimeInfinity }, nil),
		"not_yet_valid":          signed(func(c *ssh.Certificate) { c.ValidAfter = nowS + 360 }, nil),
		"empty_window":           signed(func(c *ssh.Certificate) { c.ValidAfter = c.ValidBefore }, nil),
		"other_key":              signed(func(c *ssh.Certificate) { c.Key = user2Key }, nil),
		"principals_reordered":   signed(func(c *ssh.Certificate) { c.ValidPrincipals = []string{"s:deploy@web", "u:alice@web"} }, nil),
	}
	for _, k := range sortedKeys(userVault) {
		add("user_vault_"+k, "POST", userT, hub, sb(nil), userVault[k])
	}

	// ---- host sign
	hb := func(mut func(*sshHostSign)) string {
		r := sshHostSign{PublicKey: userLine, Principals: []string{"web-1.example.com", "192.0.2.11"}, HostGroup: "web", HostID: "web-1"}
		if mut != nil {
			mut(&r)
		}
		b, _ := json.Marshal(r)
		return string(b)
	}
	goodHost := certSpec{key: userKey, host: true, principals: []string{"web-1.example.com", "192.0.2.11"}, keyID: "pc-host:web-1"}
	hostOK := func(s certSpec) map[string][]clAnswer {
		return cas(map[string][]clAnswer{hSign: one(signAns(signCert(s)))})
	}
	add("host_good", "POST", hostT, hub, hb(nil), hostOK(goodHost))
	add("host_good_v6", "POST", hostT, hub, hb(func(r *sshHostSign) { r.Principals = []string{"2001:db8::1", "A-b.Example.COM", "::ffff:192.0.2.1"} }),
		hostOK(func() certSpec {
			b := goodHost
			b.principals = []string{"2001:db8::1", "A-b.Example.COM", "::ffff:192.0.2.1"}
			return b
		}()))
	names := make([]string, 65)
	for i := range names {
		names[i] = fmt.Sprintf("h%d.example.com", i)
	}
	hostRefusals := map[string]func(*sshHostSign){
		"ecdsa_key":     func(r *sshHostSign) { r.PublicKey = ecLine },
		"sk_key":        func(r *sshHostSign) { r.PublicKey = skLine },
		"no_names":      func(r *sshHostSign) { r.Principals = nil },
		"names_65":      func(r *sshHostSign) { r.Principals = names },
		"wildcard":      func(r *sshHostSign) { r.Principals = []string{"*.example.com"} },
		"zone":          func(r *sshHostSign) { r.Principals = []string{"fe80::1%eth0"} },
		"trailing_dot":  func(r *sshHostSign) { r.Principals = []string{"web.example.com."} },
		"label_hyphen":  func(r *sshHostSign) { r.Principals = []string{"-web.example.com"} },
		"label_64":      func(r *sshHostSign) { r.Principals = []string{strings.Repeat("a", 64) + ".com"} },
		"name_254":      func(r *sshHostSign) { r.Principals = []string{strings.Repeat("a.", 126) + "ab"} },
		"underscore":    func(r *sshHostSign) { r.Principals = []string{"we_b.example.com"} },
		"empty_name":    func(r *sshHostSign) { r.Principals = []string{""} },
		"unicode_name":  func(r *sshHostSign) { r.Principals = []string{"wéb.example.com"} },
		"host_id":       func(r *sshHostSign) { r.HostID = "Web 1" },
		"host_id_empty": func(r *sshHostSign) { r.HostID = "" },
		"host_group":    func(r *sshHostSign) { r.HostGroup = "portcullis-x" },
		"bad_key":       func(r *sshHostSign) { r.PublicKey = "nope" },
	}
	for _, k := range sortedKeys(hostRefusals) {
		add("host_refused_"+k, "POST", hostT, hub, hb(hostRefusals[k]), hostOK(goodHost))
	}
	add("host_name_253", "POST", hostT, hub, hb(func(r *sshHostSign) { r.Principals = []string{strings.Repeat("a.", 125) + "abc"} }),
		hostOK(func() certSpec { b := goodHost; b.principals = []string{strings.Repeat("a.", 125) + "abc"}; return b }()))
	hsigned := func(mut, post func(*ssh.Certificate)) map[string][]clAnswer {
		s := goodHost
		s.mut, s.post = mut, post
		return hostOK(s)
	}
	hostVault := map[string]map[string][]clAnswer{
		"user_type":     hsigned(func(c *ssh.Certificate) { c.CertType = ssh.UserCert }, nil),
		"too_long":      hsigned(func(c *ssh.Certificate) { c.ValidBefore = nowS + sshHostRoleMaxTTL + 61 }, nil),
		"at_limit":      hsigned(func(c *ssh.Certificate) { c.ValidBefore = nowS + sshHostRoleMaxTTL + 60 }, nil),
		"infinity":      hsigned(func(c *ssh.Certificate) { c.ValidBefore = ssh.CertTimeInfinity }, nil),
		"other_ca":      cas(map[string][]clAnswer{hSign: one(signAns(signCert(func() certSpec { b := goodHost; b.signer = other; return b }())))}),
		"user_ca":       cas(map[string][]clAnswer{hCA: one(data(map[string]any{"public_key": otherLine})), hSign: one(signAns(signCert(goodHost)))}),
		"ca_missing":    {uCA: one(caAns), hSign: one(signAns(signCert(goodHost)))},
		"bad_signature": hsigned(nil, func(c *ssh.Certificate) { c.Signature.Blob[40] ^= 1 }),
		"extensions":    hsigned(func(c *ssh.Certificate) { c.Permissions.Extensions = map[string]string{"permit-pty": ""} }, nil),
		"sign_500":      cas(map[string][]clAnswer{hSign: one(e500)}),
		"other_names":   hsigned(func(c *ssh.Certificate) { c.ValidPrincipals = []string{"web-1.example.com"} }, nil),
	}
	for _, k := range sortedKeys(hostVault) {
		add("host_vault_"+k, "POST", hostT, hub, hb(nil), hostVault[k])
	}

	// ---- CA
	caGood := func() map[string][]clAnswer {
		return map[string][]clAnswer{
			uTune: one(data(map[string]any{"max_lease_ttl": 43200})), hTune: one(data(map[string]any{"max_lease_ttl": 7776000})),
			uCA: one(caAns), hCA: one(data(map[string]any{"public_key": otherLine + "\n"})),
			hRole: one(data(map[string]any{"key_type": "ca", "allow_host_certificates": true, "allow_user_certificates": false, "allow_user_key_ids": true})),
		}
	}
	caCases := map[string]func(map[string][]clAnswer){
		"good":        nil,
		"user_cap":    func(m map[string][]clAnswer) { m[uTune] = one(data(map[string]any{"max_lease_ttl": 86400})) },
		"host_cap":    func(m map[string][]clAnswer) { m[hTune] = one(data(map[string]any{"max_lease_ttl": 2764800})) },
		"cap_string":  func(m map[string][]clAnswer) { m[uTune] = one(data(map[string]any{"max_lease_ttl": "43200"})) },
		"cap_float":   func(m map[string][]clAnswer) { m[uTune] = one(data(map[string]any{"max_lease_ttl": 43200.5})) },
		"cap_missing": func(m map[string][]clAnswer) { m[uTune] = one(data(map[string]any{})) },
		"cap_null":    func(m map[string][]clAnswer) { m[uTune] = one(data(map[string]any{"max_lease_ttl": nil})) },
		"cap_object": func(m map[string][]clAnswer) {
			m[uTune] = one(data(map[string]any{"max_lease_ttl": map[string]any{"a": []any{1, "b"}}}))
		},
		"no_user_mount":      func(m map[string][]clAnswer) { delete(m, uTune) },
		"tune_data_null":     func(m map[string][]clAnswer) { m[hTune] = one(raw(200, `{"data":null}`)) },
		"tune_403":           func(m map[string][]clAnswer) { m[uTune] = one(e403) },
		"no_host_ca":         func(m map[string][]clAnswer) { delete(m, hCA) },
		"user_ca_blank":      func(m map[string][]clAnswer) { m[uCA] = one(data(map[string]any{"public_key": "  "})) },
		"user_ca_not_string": func(m map[string][]clAnswer) { m[uCA] = one(data(map[string]any{"public_key": 5})) },
		"user_ca_bad":        func(m map[string][]clAnswer) { m[uCA] = one(data(map[string]any{"public_key": "ssh-ed25519 AAAA"})) },
		"user_ca_rsa":        func(m map[string][]clAnswer) { m[uCA] = one(data(map[string]any{"public_key": rsaLine})) },
		"user_ca_ecdsa":      func(m map[string][]clAnswer) { m[uCA] = one(data(map[string]any{"public_key": ecLine + " c\n"})) },
		"user_ca_cert":       func(m map[string][]clAnswer) { m[uCA] = one(data(map[string]any{"public_key": signCert(goodUser)})) },
		"user_ca_options":    func(m map[string][]clAnswer) { m[uCA] = one(data(map[string]any{"public_key": "no-pty " + caLine})) },
		"host_role_users": func(m map[string][]clAnswer) {
			m[hRole] = one(data(map[string]any{"key_type": "ca", "allow_host_certificates": true, "allow_user_certificates": true, "allow_user_key_ids": true}))
		},
		"host_role_no_host": func(m map[string][]clAnswer) {
			m[hRole] = one(data(map[string]any{"key_type": "ca", "allow_user_key_ids": true}))
		},
		"host_role_strings": func(m map[string][]clAnswer) {
			m[hRole] = one(data(map[string]any{"key_type": "ca", "allow_host_certificates": "true", "allow_user_certificates": "false", "allow_user_key_ids": "true"}))
		},
		"host_role_otp": func(m map[string][]clAnswer) {
			m[hRole] = one(data(map[string]any{"key_type": "otp", "allow_host_certificates": true, "allow_user_key_ids": true}))
		},
		"no_host_role":       func(m map[string][]clAnswer) { delete(m, hRole) },
		"host_role_403":      func(m map[string][]clAnswer) { m[hRole] = one(e403) },
		"everything_missing": func(m map[string][]clAnswer) { clear(m) },
		"login_500":          func(m map[string][]clAnswer) { m[ykLogin] = one(e500) },
		"login_no_token":     func(m map[string][]clAnswer) { m[ykLogin] = one(js(map[string]any{"auth": nil})) },
	}
	for _, k := range sortedKeys(caCases) {
		m := caGood()
		if caCases[k] != nil {
			caCases[k](m)
		}
		add("ca_"+k, "GET", caT, hub, "", m)
	}

	// ---- run
	s, _ := testInvites(t)
	var logs bytes.Buffer
	var logMu sync.Mutex
	prevOut, prevFlags := log.Writer(), log.Flags()
	log.SetOutput(lockedWriter{&logMu, &logs})
	log.SetFlags(0)
	defer func() { log.SetOutput(prevOut); log.SetFlags(prevFlags) }()
	api := httptest.NewServer(s.apiHandler(false))
	defer api.Close()
	dir := t.TempDir()
	roleFile, secretFile := filepath.Join(dir, "role-id"), filepath.Join(dir, "secret-id")
	if err := os.WriteFile(roleFile, []byte("role"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(secretFile, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	loginOK := js(map[string]any{"auth": map[string]any{"client_token": "tok", "lease_duration": 3600}})
	var recs []sshRecord
	for _, scn := range sc {
		if _, ok := scn.Answers[ykLogin]; !ok {
			scn.Answers[ykLogin] = one(loginOK)
		}
		var mu sync.Mutex
		var reqs []ykReq
		seen := map[string]int{}
		vs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			k := r.Method + " " + r.RequestURI
			b, _ := io.ReadAll(r.Body)
			mu.Lock()
			rec := ykReq{Method: r.Method, URI: r.RequestURI, Body: hex.EncodeToString(b)}
			if k == ykLogin {
				rec.Body = ""
			}
			reqs = append(reqs, rec)
			n := seen[k]
			seen[k]++
			mu.Unlock()
			a := raw(404, `{"errors":[]}`)
			if list, ok := scn.Answers[k]; ok && len(list) > 0 {
				a = list[min(n, len(list)-1)]
			}
			out, _ := hex.DecodeString(a.Body)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(a.Status)
			w.Write(out)
		}))
		cfg := &Config{
			VaultAddr:  vs.URL,
			vault:      newVaultAuth(vs.URL, "approle", roleFile, secretFile),
			lookupUser: ykUsers,
			now:        func() time.Time { return ykNow },
		}
		s.ssh = cfg
		s.sshUserExists = func(u string) error { _, err := cfg.existingUser(u); return err }
		if scn.Unwired {
			s.ssh = nil
		}
		if scn.NoUsers {
			s.sshUserExists = nil
		}
		logMu.Lock()
		logs.Reset()
		logMu.Unlock()
		req, _ := hex.DecodeString(scn.Request)
		resp := capiRaw(t, strings.TrimPrefix(api.URL, "http://"), req)
		vs.Close()
		logMu.Lock()
		lg := capiLoopbackPort.ReplaceAll(logs.Bytes(), []byte("127.0.0.1:*"))
		logMu.Unlock()
		mu.Lock()
		rq := append([]ykReq{}, reqs...)
		mu.Unlock()
		recs = append(recs, sshRecord{sshScenario: scn, Requests: rq, Response: hex.EncodeToString(capiMaskDate(resp)), Log: hex.EncodeToString(lg)})
	}
	writeVectors(t, "ssh", map[string]any{
		"api_secret": testAPISecret, "now": ykNow.Format(time.RFC3339), "role_id": "role", "secret_id": "secret",
		"host_role_max_ttl": sshHostRoleMaxTTL, "sign_skew_s": int(signSkew / time.Second), "clock_slack_s": int(sshClockSlack / time.Second),
		"role_ttls": ttls, "ed25519": eds, "small_order": func() []string {
			var out []string
			for _, p := range ed25519SmallOrder {
				out = append(out, hex.EncodeToString(p[:]))
			}
			return out
		}(), "signed_checks": checks, "scenarios": recs,
	})
}
