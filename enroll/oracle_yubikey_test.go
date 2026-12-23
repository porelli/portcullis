// oracle_yubikey_test.go: the YubiKey certificate operations' vectors
// (Task 14 of the Rust port): yubikey.json, POST
// /internal/yubikey-certificates, /internal/yubikey-certificates/renew
// and /internal/certificates/revoke over real sockets with the real
// operations (issueYubiKeyCert, renewYubiKeyCert, revokeCert and what
// they call: signOn, caCert, lookupIssued, checkRenewal, vaultSerial)
// against a canned Vault (AppRole login included, so vaultAuth.do's 403
// retry runs) and a fixed LLDAP stub and clock. Every certificate and CSR
// is built by the x509 oracle's builders from this generator's PCG
// stream (deterministic ECDSA, Ed25519 and ML-DSA signatures), so two
// generations are byte-identical. Per scenario: the Vault requests in
// order (method, request URI, body; the login's body left out), the
// whole answer (Date masked) and the log (loopback ports masked).
//
// The scenarios include the hostile Vault answers ("Vault lies"), each
// refused: wrong CN, another key, no certificate, a leaf of another
// issuer, a server or CA leaf, other SANs, a validity that isn't the one
// asked for, a serial_number that isn't the leaf's (signOn); a
// cert/<serial> answer for another serial, unreadable revocation state
// (lookupIssued); a revoke answer that doesn't confirm it (revokeCert);
// and a rotate without success, which is only the WARNING.

package main

import (
	"bytes"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// ykNow is the operations' clock in these vectors.
var ykNow = time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)

type ykScenario struct {
	Name   string `json:"name"`
	Target string `json:"target"`
	Body   string `json:"body"` // hex
	// Answers: "<method> <request URI>" → the answers in turn (the last
	// one repeats); a missing key answers 404 {"errors":[]}.
	Answers map[string][]clAnswer `json:"answers"`
}

type ykReq struct {
	Method string `json:"method"`
	URI    string `json:"uri"`
	Body   string `json:"body"` // hex; "" for the login
}

type ykRecord struct {
	ykScenario
	Requests []ykReq `json:"requests"`
	Response string  `json:"response"` // hex, Date masked
	Log      string  `json:"log"`      // hex, loopback ports masked
}

const (
	ykLogin = "PUT /v1/auth/approle/login"
	ykSign  = "PUT /v1/pki_int/sign/client-cert"
	ykCA    = "GET /v1/pki_int/cert/ca"
)

// ykUsers is the LLDAP stub (newFakePKI's).
func ykUsers(u string) (*User, error) {
	switch u {
	case "alice", "bob", "a_b":
		return &User{Username: u, Email: u + "@example.org"}, nil
	case "ldapdown":
		return nil, errYkLDAPDown
	}
	return nil, errNoUser
}

var errYkLDAPDown = errors.New("ldap dial: refused")

func generateYubiKey(t *testing.T) {
	rng := oracleRand("yubikey")
	alg := xalg("ecdsasha256")
	_, kInt := xecKey(rng, elliptic.P256())
	_, kFile := xecKey(rng, elliptic.P256())
	_, kImp := xecKey(rng, elliptic.P256())
	_, kElse := xecKey(rng, elliptic.P256())
	_, kA := xecKey(rng, elliptic.P256())
	_, kO := xecKey(rng, elliptic.P256())
	_, kEd := xedKey(xrandBytes(rng, 32))
	_, k224 := xecKey(rng, elliptic.P224())
	kML := xmldsaKey(t, mldsa.MLDSA44(), 17, xrandBytes(rng, 32))

	dnInt := xname(xcn(xutf8("example.org Intermediate CA")))
	dnFile := xname(xcn(xutf8("example.org Browser Certificate CA")))
	dnElse := xname(xcn(xutf8("Elsewhere CA")))
	tru := true
	caVal := xvalidity("260101000000Z", "360101000000Z")
	caDER := func(dn []byte, k xKey) []byte {
		exts := [][]byte{xext(xoid(2, 5, 29, 19), &tru, xseq(xbool(true))), xext(xoid(2, 5, 29, 15), &tru, xku(5, 6))}
		return xcert{serial: xint(1), issuer: dn, subject: dn, validity: caVal, spki: k.spki, extList: exts, alg: alg, signer: k}.build(rng)
	}
	pemOf := func(typ string, der []byte) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}))
	}
	cert := func(der []byte) string { return pemOf("CERTIFICATE", der) }
	caInt, caFile, caImp := caDER(dnInt, kInt), caDER(dnFile, kFile), caDER(dnInt, kImp)
	const ekuClient, ekuServer = 2, 1
	type lf struct {
		issuer  []byte
		signer  xKey
		subject []byte
		spki    []byte
		serial  []byte
		val     []byte
		ekus    []int
		ca      bool
		extra   [][]byte
		san     []byte // the SAN extension's value (leaf: Vault's DNS:<cn> by default)
		noSAN   bool
		// ku: the key usage bits (nil = digitalSignature); ekuRaw: more
		// EKU OIDs after ekus; bc / bcCrit: a basicConstraints value.
		ku     []int
		ekuRaw [][]byte
		bc     []byte
		bcCrit *bool
	}
	leafDER := func(l lf) []byte {
		if l.issuer == nil {
			l.issuer, l.signer = dnInt, kInt
		}
		if l.spki == nil {
			l.spki = kA.spki
		}
		if l.serial == nil {
			l.serial = xint(0x1a2b3c)
		}
		if l.val == nil {
			// What the client-cert role makes at ykNow: 30 s back, 720h on.
			l.val = xvalidity("270101115930Z", "270131120000Z")
		}
		if l.ekus == nil {
			l.ekus = []int{ekuClient}
		}
		if l.ku == nil {
			l.ku = []int{0}
		}
		exts := [][]byte{xext(xoid(2, 5, 29, 15), &tru, xku(l.ku...))}
		if l.ca {
			exts = append(exts, xext(xoid(2, 5, 29, 19), &tru, xseq(xbool(true))))
		}
		if l.bc != nil {
			exts = append(exts, xext(xoid(2, 5, 29, 19), l.bcCrit, l.bc))
		}
		if len(l.ekus) == 0 || l.ekus[0] >= 0 { // -1: no EKU extension
			var oids [][]byte
			for _, e := range l.ekus {
				oids = append(oids, xoid(1, 3, 6, 1, 5, 5, 7, 3, e))
			}
			oids = append(oids, l.ekuRaw...)
			exts = append(exts, xext(xoid(2, 5, 29, 37), nil, xseq(oids...)))
		}
		if l.san != nil && !l.noSAN {
			exts = append(exts, xext(xoid(2, 5, 29, 17), nil, l.san))
		}
		exts = append(exts, l.extra...)
		return xcert{serial: l.serial, issuer: l.issuer, subject: l.subject, validity: l.val, spki: l.spki,
			extList: exts, alg: alg, signer: l.signer}.build(rng)
	}
	cn := func(s string) []byte { return xname(xcn(xutf8(s))) }
	leaf := func(name string, l lf) []byte {
		l.subject = cn(name)
		if l.san == nil && vaultHostnameRe.MatchString(name) {
			l.san = xsan(tlv(0x82, []byte(name)))
		}
		return leafDER(l)
	}
	csrPEM := func(subject []byte, k xKey, a xAlg) string {
		return pemOf("CERTIFICATE REQUEST", xcsr{subject: subject, spki: k.spki, alg: a, key: k}.build(rng))
	}
	emailRDN := func(e string) []byte { return xrdn(xatv(xoid(1, 2, 840, 113549, 1, 9, 1), tlv(0x16, []byte(e)))) }

	csrA := csrPEM(cn("alice"), kA, alg)
	csrAO := csrPEM(cn("alice"), kO, alg)
	csrB := csrPEM(cn("bob"), kA, alg)
	csrAEd := csrPEM(cn("alice"), kEd, xalg("ed25519"))
	csrA224 := csrPEM(cn("alice"), k224, alg)
	csrAML := csrPEM(cn("alice"), kML, xalg("mldsa44"))
	// ML-DSA-65 / -87 CSRs (and one with a broken signature) from their
	// own stream, so the other fixtures' bytes don't move.
	rngML := oracleRand("yubikey/mldsa")
	mlCSR := func(p mldsa.Parameters, oidLast int, a string, mutate func([]byte) []byte) string {
		k := xmldsaKey(t, p, oidLast, xrandBytes(rngML, 32))
		return pemOf("CERTIFICATE REQUEST", xcsr{subject: cn("alice"), spki: k.spki, alg: xalg(a), key: k, mutateSig: mutate}.build(rngML))
	}
	csrAML65 := mlCSR(mldsa.MLDSA65(), 18, "mldsa65", nil)
	csrAML87 := mlCSR(mldsa.MLDSA87(), 19, "mldsa87", nil)
	csrAML65Bad := mlCSR(mldsa.MLDSA65(), 18, "mldsa65", flipLast)
	// csrA under the PEM type "NEW CERTIFICATE REQUEST" (older tools').
	csrANew := func() string {
		b, _ := pem.Decode([]byte(csrA))
		return pemOf("NEW CERTIFICATE REQUEST", b.Bytes)
	}()
	csrAMail := csrPEM(xname(xcn(xutf8("alice")), emailRDN("Alice@Example.org")), kA, alg)
	csrAMailBad := csrPEM(xname(xcn(xutf8("alice")), emailRDN("mallory@example.org")), kA, alg)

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
	// signed is Vault's sign answer for der: serial_number is der's.
	signed := func(der []byte) clAnswer {
		sn := "1a:2b:3c"
		if c, err := x509.ParseCertificate(der); err == nil {
			sn = vaultSerial(c.SerialNumber)
		}
		return js(map[string]any{"data": map[string]any{"certificate": cert(der), "issuing_ca": cert(caInt),
			"ca_chain": []string{cert(caInt)}, "serial_number": sn}})
	}
	data := func(d map[string]any) clAnswer { return js(map[string]any{"data": d}) }
	issued := func(der []byte, rt any) clAnswer {
		return data(map[string]any{"certificate": cert(der), "revocation_time": rt})
	}
	caAns := data(map[string]any{"certificate": cert(caInt)})
	e500 := raw(500, `{"errors":["internal error"]}`)
	e403 := raw(403, `{"errors":["permission denied"]}`)

	body := func(kv ...string) string {
		m := map[string]string{}
		for i := 0; i+1 < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		b, _ := json.Marshal(m)
		return string(b)
	}
	var sc []ykScenario
	add := func(name, target, b string, ans map[string][]clAnswer) {
		if ans == nil {
			ans = map[string][]clAnswer{}
		}
		sc = append(sc, ykScenario{Name: name, Target: target, Body: hex.EncodeToString([]byte(b)), Answers: ans})
	}

	// ---- issue
	const issueT = "/internal/yubikey-certificates"
	good := leaf("alice", lf{})
	// issue answers cert/ca with pki_int's CA unless the scenario says
	// otherwise (the issue reads it before signing, to check the leaf).
	issue := func(name, user, csr string, ans map[string][]clAnswer) {
		if ans == nil {
			ans = map[string][]clAnswer{}
		}
		if _, ok := ans[ykCA]; !ok {
			ans[ykCA] = one(caAns)
		}
		add("issue_"+name, issueT, body("user", user, "csr", csr), ans)
	}
	issue("ok", "alice", csrA, map[string][]clAnswer{ykSign: one(signed(good))})
	issue("ok_ed25519", "alice", csrAEd, map[string][]clAnswer{ykSign: one(signed(leaf("alice", lf{spki: kEd.spki})))})
	issue("ok_email", "alice", csrAMail, map[string][]clAnswer{ykSign: one(signed(good))})
	issue("email_mismatch", "alice", csrAMailBad, nil)
	issue("wrong_cn", "alice", csrB, nil)
	issue("garbage", "alice", "garbage", nil)
	issue("empty_csr", "alice", "", nil)
	issue("p224", "alice", csrA224, nil)
	issue("mldsa44", "alice", csrAML, nil)
	issue("mldsa65", "alice", csrAML65, nil)
	issue("mldsa87", "alice", csrAML87, nil)
	issue("mldsa65_bad_signature", "alice", csrAML65Bad, nil)
	issue("csr_new_certificate_request", "alice", csrANew, map[string][]clAnswer{ykSign: one(signed(good))})
	// A 403 on the sign, then the fresh login fails: the login's error.
	issue("sign_403_then_login_fails", "alice", csrA, map[string][]clAnswer{ykSign: one(e403),
		ykLogin: {js(map[string]any{"auth": map[string]any{"client_token": "tok", "lease_duration": 3600}}), raw(500, `{"errors":["sealed"]}`)}})
	issue("unknown_user", "carol", csrPEM(cn("carol"), kA, alg), nil)
	issue("ldap_down", "ldapdown", csrPEM(cn("ldapdown"), kA, alg), nil)
	issue("login_fails", "alice", csrA, map[string][]clAnswer{ykLogin: one(raw(500, `{"errors":["sealed"]}`))})
	issue("ca_500", "alice", csrA, map[string][]clAnswer{ykCA: one(e500), ykSign: one(signed(good))})
	issue("ca_404", "alice", csrA, map[string][]clAnswer{ykCA: one(raw(404, `{"errors":[]}`)), ykSign: one(signed(good))})
	issue("ca_garbage", "alice", csrA, map[string][]clAnswer{ykCA: one(data(map[string]any{"certificate": "garbage"})), ykSign: one(signed(good))})
	issue("ca_is_browser_ca", "alice", csrA, map[string][]clAnswer{ykCA: one(data(map[string]any{"certificate": cert(caFile)})), ykSign: one(signed(good))})
	issue("ca_403_then_ok", "alice", csrA, map[string][]clAnswer{ykCA: {e403, caAns}, ykSign: one(signed(good))})
	issue("sign_500", "alice", csrA, map[string][]clAnswer{ykSign: one(e500)})
	issue("sign_403_then_ok", "alice", csrA, map[string][]clAnswer{ykSign: {e403, signed(good)}})
	issue("sign_403_twice", "alice", csrA, map[string][]clAnswer{ykSign: {e403}})
	issue("sign_404", "alice", csrA, map[string][]clAnswer{ykSign: one(raw(404, `{"errors":[]}`))})
	issue("sign_404_data", "alice", csrA, map[string][]clAnswer{ykSign: one(raw(404, `{"data":{"certificate":"x"}}`))})
	issue("sign_204", "alice", csrA, map[string][]clAnswer{ykSign: one(raw(204, ``))})
	issue("sign_empty_object", "alice", csrA, map[string][]clAnswer{ykSign: one(raw(200, `{}`))})
	issue("sign_data_null", "alice", csrA, map[string][]clAnswer{ykSign: one(raw(200, `{"data":null}`))})
	issue("sign_not_json", "alice", csrA, map[string][]clAnswer{ykSign: one(raw(200, `<html>`))})
	issue("sign_no_certificate", "alice", csrA, map[string][]clAnswer{ykSign: one(data(map[string]any{"serial_number": "1a:2b:3c"}))})
	issue("sign_certificate_number", "alice", csrA, map[string][]clAnswer{ykSign: one(data(map[string]any{"certificate": 5}))})
	issue("sign_certificate_garbage", "alice", csrA, map[string][]clAnswer{ykSign: one(data(map[string]any{"certificate": "garbage"}))})
	issue("sign_certificate_typed", "alice", csrA, map[string][]clAnswer{ykSign: one(data(map[string]any{"certificate": pemOf("FOO", good)}))})
	issue("sign_bad_der", "alice", csrA, map[string][]clAnswer{ykSign: one(data(map[string]any{"certificate": cert([]byte{0x30, 0x03, 0x02, 0x01, 0x01})}))})
	issue("sign_truncated", "alice", csrA, map[string][]clAnswer{ykSign: one(data(map[string]any{"certificate": cert(good[:60])}))})
	issue("sign_wrong_cn", "alice", csrA, map[string][]clAnswer{ykSign: one(signed(leaf("mallory", lf{})))})
	issue("sign_cn_case", "alice", csrA, map[string][]clAnswer{ykSign: one(signed(leaf("Alice", lf{})))})
	issue("sign_cn_quoted", "alice", csrA, map[string][]clAnswer{ykSign: one(signed(leaf("al\"ice\u00e9\x01", lf{})))})
	issue("sign_no_cn", "alice", csrA, map[string][]clAnswer{ykSign: one(signed(leafDER(lf{subject: xname()})))})
	issue("sign_other_key", "alice", csrA, map[string][]clAnswer{ykSign: one(signed(leaf("alice", lf{spki: kO.spki})))})
	issue("sign_two_blocks", "alice", csrA, map[string][]clAnswer{ykSign: one(data(map[string]any{"certificate": cert(good) + cert(caInt), "serial_number": "1a:2b:3c"}))})
	// Answers whose CN and key match but whose leaf isn't what the role
	// makes: signOn refuses each (the issuer, the client shape, the SANs,
	// the validity, serial_number).
	issue("sign_foreign_issuer", "alice", csrA, map[string][]clAnswer{ykSign: one(signed(leaf("alice", lf{issuer: dnElse, signer: kElse})))})
	issue("sign_server_leaf", "alice", csrA, map[string][]clAnswer{ykSign: one(signed(leaf("alice", lf{ekus: []int{ekuServer}})))})
	issue("sign_ca_leaf", "alice", csrA, map[string][]clAnswer{ykSign: one(signed(leaf("alice", lf{ca: true})))})
	issue("sign_extra_san", "alice", csrA, map[string][]clAnswer{ykSign: one(signed(leaf("alice", lf{noSAN: true, extra: [][]byte{xext(xoid(2, 5, 29, 17), nil, xsan(tlv(0x82, []byte("alice")), tlv(0x82, []byte("evil.example.org"))))}})))})
	issue("sign_expired_leaf", "alice", csrA, map[string][]clAnswer{ykSign: one(signed(leaf("alice", lf{val: xvalidity("200101000000Z", "200201000000Z")})))})
	issue("sign_serial_mismatch", "alice", csrA, map[string][]clAnswer{ykSign: one(data(map[string]any{"certificate": cert(good), "serial_number": "ff:ff"}))})
	issue("sign_no_serial", "alice", csrA, map[string][]clAnswer{ykSign: one(data(map[string]any{"certificate": cert(good)}))})
	issue("sign_serial_number_type", "alice", csrA, map[string][]clAnswer{ykSign: one(data(map[string]any{"certificate": cert(good), "serial_number": 0x1a2b3c}))})
	issue("sign_serial_upper", "alice", csrA, map[string][]clAnswer{ykSign: one(data(map[string]any{"certificate": cert(good), "serial_number": "1A:2B:3C"}))})
	issue("sign_impostor_issuer", "alice", csrA, map[string][]clAnswer{ykSign: one(signed(leaf("alice", lf{issuer: dnInt, signer: kImp})))})
	issue("sign_browser_ca_leaf", "alice", csrA, map[string][]clAnswer{ykSign: one(signed(leaf("alice", lf{issuer: dnFile, signer: kFile})))})
	issue("sign_both_usages", "alice", csrA, map[string][]clAnswer{ykSign: one(signed(leaf("alice", lf{ekus: []int{ekuClient, ekuServer}})))})
	issue("sign_no_eku", "alice", csrA, map[string][]clAnswer{ykSign: one(signed(leaf("alice", lf{ekus: []int{-1}})))})
	issue("sign_no_san", "alice", csrA, map[string][]clAnswer{ykSign: one(signed(leaf("alice", lf{noSAN: true})))})
	issue("sign_other_dns_san", "alice", csrA, map[string][]clAnswer{ykSign: one(signed(leaf("alice", lf{san: xsan(tlv(0x82, []byte("bob")))})))})
	issue("sign_email_san", "alice", csrA, map[string][]clAnswer{ykSign: one(signed(leaf("alice", lf{san: xsan(tlv(0x82, []byte("alice")), tlv(0x81, []byte("alice@example.org")))})))})
	issue("sign_critical_san", "alice", csrA, map[string][]clAnswer{ykSign: one(signed(leaf("alice", lf{noSAN: true, extra: [][]byte{xext(xoid(2, 5, 29, 17), &tru, xsan(tlv(0x82, []byte("alice"))))}})))})
	issue("sign_not_yet_valid", "alice", csrA, map[string][]clAnswer{ykSign: one(signed(leaf("alice", lf{val: xvalidity("270101120501Z", "270131120000Z")})))})
	issue("sign_too_long", "alice", csrA, map[string][]clAnswer{ykSign: one(signed(leaf("alice", lf{val: xvalidity("270101115930Z", "270131120501Z")})))})
	issue("sign_not_after_now", "alice", csrA, map[string][]clAnswer{ykSign: one(signed(leaf("alice", lf{val: xvalidity("261201000000Z", "270101120000Z")})))})
	// The edges signOn allows: 5 minutes of skew either way.
	issue("sign_skew_not_before_ok", "alice", csrA, map[string][]clAnswer{ykSign: one(signed(leaf("alice", lf{val: xvalidity("270101120500Z", "270131120000Z")})))})
	issue("sign_skew_not_after_ok", "alice", csrA, map[string][]clAnswer{ykSign: one(signed(leaf("alice", lf{val: xvalidity("270101115930Z", "270131120500Z")})))})
	issue("sign_underscore_user_no_san", "a_b", csrPEM(cn("a_b"), kA, alg), map[string][]clAnswer{ykSign: one(signed(leaf("a_b", lf{})))})
	issue("sign_underscore_user_san", "a_b", csrPEM(cn("a_b"), kA, alg), map[string][]clAnswer{ykSign: one(signed(leaf("a_b", lf{san: xsan(tlv(0x82, []byte("a_b")))})))})
	big20, _ := new(big.Int).SetString("ff0102030405060708090a0b0c0d0e0f10111213", 16)
	issue("sign_big_serial", "alice", csrA, map[string][]clAnswer{ykSign: one(signed(leaf("alice", lf{serial: xintBig(big20)})))})
	issue("sign_serial_5", "alice", csrA, map[string][]clAnswer{ykSign: one(signed(leaf("alice", lf{serial: xint(5)})))})
	issue("sign_serial_0", "alice", csrA, map[string][]clAnswer{ykSign: one(signed(leaf("alice", lf{serial: xint(0)})))})
	issue("sign_generalized_time", "alice", csrA, map[string][]clAnswer{ykSign: one(signed(leaf("alice", lf{val: xseq(tlv(0x18, []byte("20270101115930Z")), tlv(0x18, []byte("20270131120000Z")))})))})
	issue("sign_generalized_time_too_long", "alice", csrA, map[string][]clAnswer{ykSign: one(signed(leaf("alice", lf{val: xseq(tlv(0x18, []byte("20261201000000Z")), tlv(0x18, []byte("20991231235959Z")))})))})
	for i, chain := range []any{"x", 5, nil, []any{5, "garbage", nil}, []any{cert(caInt) + cert(caFile), "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"}, map[string]any{"a": 1}} {
		issue("sign_ca_chain_"+string(rune('a'+i)), "alice", csrA, map[string][]clAnswer{ykSign: one(data(map[string]any{"certificate": cert(good), "ca_chain": chain, "serial_number": "1a:2b:3c"}))})
	}

	// ---- renew
	const renewT = "/internal/yubikey-certificates/renew"
	cur := good
	curS := "1a:2b:3c"
	renew := func(name, user, presented, csr string, ans map[string][]clAnswer) {
		if ans == nil {
			ans = map[string][]clAnswer{}
		}
		add("renew_"+name, renewT, body("user", user, "presented", presented, "csr", csr), ans)
	}
	std := func(extra map[string][]clAnswer) map[string][]clAnswer {
		m := map[string][]clAnswer{ykCA: one(caAns), "GET /v1/pki_int/cert/" + curS: one(issued(cur, 0)),
			ykSign: one(signed(leaf("alice", lf{serial: xint(0x77)})))}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	renew("ok", "alice", cert(cur), csrA, std(nil))
	renew("ok_email", "alice", cert(cur), csrAMail, std(nil))
	presented := map[string]string{
		"empty":       "",
		"base64_only": strings.Join(strings.Split(strings.TrimSpace(cert(cur)), "\n")[1:3], ""),
		"a_csr":       csrA,
		"two_blocks":  cert(cur) + cert(cur),
		"bad_der":     cert([]byte("nope")),
		"trailing":    cert(cur) + "x",
		"trailing_ws": cert(cur) + " \n\t",
		"typed":       pemOf("X509 CERTIFICATE", cur),
		"leading":     "junk\n" + cert(cur),
		"negative":    cert(leaf("alice", lf{serial: xint(-5)})),
	}
	for _, name := range sortedKeys(presented) {
		renew("presented_"+name, "alice", presented[name], csrA, std(nil))
	}
	renew("ca_500", "alice", cert(cur), csrA, std(map[string][]clAnswer{ykCA: one(e500)}))
	renew("ca_403_then_ok", "alice", cert(cur), csrA, std(map[string][]clAnswer{ykCA: {e403, caAns}}))
	renew("ca_404", "alice", cert(cur), csrA, std(map[string][]clAnswer{ykCA: one(raw(404, `{"errors":[]}`))}))
	renew("ca_data_empty", "alice", cert(cur), csrA, std(map[string][]clAnswer{ykCA: one(raw(200, `{"data":{}}`))}))
	renew("ca_garbage", "alice", cert(cur), csrA, std(map[string][]clAnswer{ykCA: one(data(map[string]any{"certificate": "garbage"}))}))
	renew("ca_bad_der", "alice", cert(cur), csrA, std(map[string][]clAnswer{ykCA: one(data(map[string]any{"certificate": cert([]byte{0x30, 0x00})}))}))
	renew("ca_is_browser_ca", "alice", cert(cur), csrA, std(map[string][]clAnswer{ykCA: one(data(map[string]any{"certificate": cert(caFile)}))}))
	renew("browser_leaf", "alice", cert(leaf("alice", lf{issuer: dnFile, signer: kFile})), csrA, std(nil))
	forged := leaf("alice", lf{issuer: dnInt, signer: kImp, serial: xint(0x99)})
	renew("forged_issuer", "alice", cert(forged), csrA, std(map[string][]clAnswer{"GET /v1/pki_int/cert/99": one(issued(forged, 0))}))
	renew("foreign_ca", "alice", cert(leaf("alice", lf{issuer: dnElse, signer: kElse})), csrA, std(nil))
	renew("impostor_ca", "alice", cert(cur), csrA, std(map[string][]clAnswer{ykCA: one(data(map[string]any{"certificate": cert(caImp)}))}))
	renew("unknown_user", "carol", cert(cur), csrA, std(nil))
	renew("ldap_down", "ldapdown", cert(cur), csrA, std(nil))
	bobs := leaf("bob", lf{serial: xint(0x12)})
	renew("bobs_cert", "alice", cert(bobs), csrA, std(map[string][]clAnswer{"GET /v1/pki_int/cert/12": one(issued(bobs, 0))}))
	secretCN := leaf("bob-secret-cn", lf{serial: xint(0x13)})
	renew("no_echo", "alice", cert(secretCN), csrA, std(nil))
	renew("cn_case", "alice", cert(leaf("Alice", lf{})), csrA, std(nil))
	expired := leaf("alice", lf{serial: xint(0x11), val: xvalidity("261101000000Z", "261201000000Z")})
	renew("expired", "alice", cert(expired), csrA, std(nil))
	notYet := leaf("alice", lf{serial: xint(0x14), val: xvalidity("270101120001Z", "270301000000Z")})
	renew("not_yet_valid", "alice", cert(notYet), csrA, std(nil))
	edgeAfter := leaf("alice", lf{serial: xint(0x15), val: xvalidity("261201000000Z", "270101120000Z")})
	renew("not_after_is_now", "alice", cert(edgeAfter), csrA, std(map[string][]clAnswer{"GET /v1/pki_int/cert/15": one(issued(edgeAfter, 0))}))
	edgeBefore := leaf("alice", lf{serial: xint(0x16), val: xvalidity("270101120000Z", "270201000000Z")})
	renew("not_before_is_now", "alice", cert(edgeBefore), csrA, std(map[string][]clAnswer{"GET /v1/pki_int/cert/16": one(issued(edgeBefore, 0))}))
	renew("lookup_404", "alice", cert(cur), csrA, std(map[string][]clAnswer{"GET /v1/pki_int/cert/" + curS: one(raw(404, `{"errors":[]}`))}))
	twin := leaf("alice", lf{val: xvalidity("261202000000Z", "270201000000Z")})
	renew("not_what_vault_has", "alice", cert(twin), csrA, std(nil))
	renew("revoked", "alice", cert(cur), csrA, std(map[string][]clAnswer{"GET /v1/pki_int/cert/" + curS: one(issued(cur, 1767225600))}))
	lookups := map[string]clAnswer{
		"500":          e500,
		"403_twice":    e403,
		"rt_missing":   data(map[string]any{"certificate": cert(cur)}),
		"rt_string":    issued(cur, "0"),
		"rt_null":      issued(cur, nil),
		"rt_float":     raw(200, `{"data":{"certificate":`+string(mustJSON(cert(cur)))+`,"revocation_time":0.5}}`),
		"no_cert":      data(map[string]any{"revocation_time": 0}),
		"cert_garbage": data(map[string]any{"certificate": "garbage", "revocation_time": 0}),
		"data_null":    raw(200, `{"data":null}`),
		"not_json":     raw(200, `nope`),
	}
	for _, name := range sortedKeys(lookups) {
		renew("lookup_"+name, "alice", cert(cur), csrA, std(map[string][]clAnswer{"GET /v1/pki_int/cert/" + curS: one(lookups[name])}))
	}
	renew("lookup_other_serial", "alice", cert(cur), csrA, std(map[string][]clAnswer{"GET /v1/pki_int/cert/" + curS: one(issued(leaf("alice", lf{serial: xint(0x0999)}), 0))}))
	renew("lookup_403_then_ok", "alice", cert(cur), csrA, std(map[string][]clAnswer{"GET /v1/pki_int/cert/" + curS: {e403, issued(cur, 0)}}))
	renew("csr_other_key", "alice", cert(cur), csrAO, std(nil))
	renew("csr_wrong_cn", "alice", cert(cur), csrB, std(nil))
	renew("csr_garbage", "alice", cert(cur), "garbage", std(nil))
	renew("csr_p224", "alice", cert(cur), csrA224, std(nil))
	renew("csr_mldsa44", "alice", cert(cur), csrAML, std(nil))
	renew("csr_mldsa65", "alice", cert(cur), csrAML65, std(nil))
	renew("csr_mldsa87", "alice", cert(cur), csrAML87, std(nil))
	renew("csr_mldsa65_bad_signature", "alice", cert(cur), csrAML65Bad, std(nil))
	renew("csr_new_certificate_request", "alice", cert(cur), csrANew, std(nil))
	renew("lookup_data_empty", "alice", cert(cur), csrA, std(map[string][]clAnswer{"GET /v1/pki_int/cert/" + curS: one(raw(200, `{"data":{}}`))}))
	renew("csr_email_mismatch", "alice", cert(cur), csrAMailBad, std(nil))
	renew("sign_other_key", "alice", cert(cur), csrA, std(map[string][]clAnswer{ykSign: one(signed(leaf("alice", lf{spki: kO.spki})))}))
	renew("sign_wrong_cn", "alice", cert(cur), csrA, std(map[string][]clAnswer{ykSign: one(signed(leaf("bob", lf{})))}))
	renew("sign_500", "alice", cert(cur), csrA, std(map[string][]clAnswer{ykSign: one(e500)}))
	renew("sign_foreign_issuer", "alice", cert(cur), csrA, std(map[string][]clAnswer{ykSign: one(signed(leaf("alice", lf{issuer: dnElse, signer: kElse})))}))
	renew("sign_server_leaf", "alice", cert(cur), csrA, std(map[string][]clAnswer{ykSign: one(signed(leaf("alice", lf{ekus: []int{ekuServer}})))}))
	renew("sign_extra_san", "alice", cert(cur), csrA, std(map[string][]clAnswer{ykSign: one(signed(leaf("alice", lf{san: xsan(tlv(0x82, []byte("alice")), tlv(0x82, []byte("evil.example.org")))})))}))
	renew("sign_too_long", "alice", cert(cur), csrA, std(map[string][]clAnswer{ykSign: one(signed(leaf("alice", lf{val: xvalidity("270101115930Z", "270131120501Z")})))}))
	renew("sign_serial_mismatch", "alice", cert(cur), csrA, std(map[string][]clAnswer{ykSign: one(data(map[string]any{"certificate": cert(leaf("alice", lf{serial: xint(0x77)})), "serial_number": "78"}))}))
	bigLeaf := leaf("alice", lf{serial: xintBig(big20)})
	renew("big_serial", "alice", cert(bigLeaf), csrA, std(map[string][]clAnswer{"GET /v1/pki_int/cert/ff:01:02:03:04:05:06:07:08:09:0a:0b:0c:0d:0e:0f:10:11:12:13": one(issued(bigLeaf, 0))}))
	s5 := leaf("alice", lf{serial: xint(5)})
	renew("serial_5", "alice", cert(s5), csrA, std(map[string][]clAnswer{"GET /v1/pki_int/cert/05": one(issued(s5, 0))}))
	s0 := leaf("alice", lf{serial: xint(0)})
	renew("serial_0", "alice", cert(s0), csrA, std(map[string][]clAnswer{"GET /v1/pki_int/cert/00": one(issued(s0, 0))}))
	sOdd := leaf("alice", lf{serial: xint(0xabc)})
	renew("serial_odd", "alice", cert(sOdd), csrA, std(map[string][]clAnswer{"GET /v1/pki_int/cert/0a:bc": one(issued(sOdd, 0))}))

	// ---- revoke
	const revokeT = "/internal/certificates/revoke"
	revoke := func(name, user, serial string, ans map[string][]clAnswer) {
		add("revoke_"+name, revokeT, body("user", user, "serial", serial), ans)
	}
	ri := func(s string) string { return "GET /v1/pki_int/cert/" + s }
	rf := func(s string) string { return "GET /v1/pki_file/cert/" + s }
	const revI, revF, rotI, rotF = "PUT /v1/pki_int/revoke", "PUT /v1/pki_file/revoke", "GET /v1/pki_int/crl/rotate", "GET /v1/pki_file/crl/rotate"
	// Vault 2.2.2's revoke answer (TestLiveCertVault).
	revOK := js(map[string]any{"data": map[string]any{"revocation_time": 1767225600, "revocation_time_rfc3339": "2026-01-01T00:00:00Z", "state": "revoked"}})
	rotOK := js(map[string]any{"data": map[string]any{"success": true}})
	bLeaf := leaf("alice", lf{issuer: dnFile, signer: kFile, serial: xint(0x0102)})
	yLeaf := leaf("alice", lf{serial: xint(0x0304)})
	revoke("yubikey", "alice", "03:04", map[string][]clAnswer{ri("03:04"): one(issued(yLeaf, 0)), revI: one(revOK), rotI: one(rotOK)})
	revoke("browser", "alice", "01:02", map[string][]clAnswer{rf("01:02"): one(issued(bLeaf, 0)), revF: one(revOK), rotF: one(rotOK)})
	revoke("upper_trim", "alice", "  01:02\n", map[string][]clAnswer{rf("01:02"): one(issued(bLeaf, 0)), revF: one(revOK), rotF: one(rotOK)})
	revoke("upper", "alice", "AB:CD", map[string][]clAnswer{ri("ab:cd"): one(issued(leaf("alice", lf{serial: xint(0xabcd)}), 0)), revI: one(revOK), rotI: one(rotOK)})
	refused := map[string]string{
		"not_a_serial": "not-a-serial", "dotdot": "../ca", "empty": "", "single_digit": "1",
		"three": "abc", "colon_end": "ab:", "space_inside": "ab: cd", "unicode": "ａｂ", "kelvin": "\u212a0",
		"too_long": strings.TrimSuffix(strings.Repeat("ab:", 65), ":"), "nul": "ab\x00",
	}
	for _, name := range sortedKeys(refused) {
		revoke("refused_"+name, "alice", refused[name], nil)
	}
	revoke("max_len", "alice", strings.TrimSuffix(strings.Repeat("ab:", 64), ":"), nil)
	revoke("not_found", "alice", "de:ad:be:ef", nil)
	revoke("other_user", "bob", "01:02", map[string][]clAnswer{rf("01:02"): one(issued(bLeaf, 0))})
	revoke("cn_case", "alice", "05:06", map[string][]clAnswer{ri("05:06"): one(issued(leaf("Alice", lf{serial: xint(0x0506)}), 0))})
	revoke("ca_cert", "alice", "07:08", map[string][]clAnswer{ri("07:08"): one(issued(leaf("alice", lf{serial: xint(0x0708), ca: true, ekus: []int{-1}}), 0))})
	revoke("server_leaf", "alice", "07:09", map[string][]clAnswer{ri("07:09"): one(issued(leaf("alice", lf{serial: xint(0x0709), ekus: []int{ekuServer}}), 0))})
	revoke("both_usages", "alice", "07:0a", map[string][]clAnswer{ri("07:0a"): one(issued(leaf("alice", lf{serial: xint(0x070a), ekus: []int{ekuClient, ekuServer}}), 0))})
	revoke("already_revoked", "alice", "01:02", map[string][]clAnswer{rf("01:02"): one(issued(bLeaf, 1767225600))})
	revoke("already_revoked_yubikey", "alice", "03:04", map[string][]clAnswer{ri("03:04"): one(issued(yLeaf, 5))})
	revoke("lookup_500", "alice", "01:02", map[string][]clAnswer{ri("01:02"): one(e500), rf("01:02"): one(issued(bLeaf, 0))})
	revoke("lookup_file_500", "alice", "01:02", map[string][]clAnswer{rf("01:02"): one(e500)})
	revoke("lookup_403_twice", "alice", "01:02", map[string][]clAnswer{ri("01:02"): one(e403)})
	revoke("lookup_rt_missing", "alice", "03:04", map[string][]clAnswer{ri("03:04"): one(data(map[string]any{"certificate": cert(yLeaf)}))})
	revoke("lookup_rt_bool", "alice", "03:04", map[string][]clAnswer{ri("03:04"): one(issued(yLeaf, true))})
	revoke("lookup_no_cert", "alice", "03:04", map[string][]clAnswer{ri("03:04"): one(data(map[string]any{"revocation_time": 0}))})
	revoke("lookup_bad_der", "alice", "03:04", map[string][]clAnswer{ri("03:04"): one(data(map[string]any{"certificate": cert([]byte{0x30, 0x03, 0x02, 0x01, 0x01}), "revocation_time": 0}))})
	revoke("lookup_data_empty", "alice", "03:04", map[string][]clAnswer{ri("03:04"): one(raw(200, `{"data":{}}`))})
	revoke("lookup_data_null_then_file", "alice", "01:02", map[string][]clAnswer{ri("01:02"): one(raw(200, `{"data":null}`)), rf("01:02"): one(issued(bLeaf, 0)), revF: one(revOK), rotF: one(rotOK)})
	revoke("revoke_500", "alice", "03:04", map[string][]clAnswer{ri("03:04"): one(issued(yLeaf, 0)), revI: one(e500)})
	revoke("revoke_400", "alice", "03:04", map[string][]clAnswer{ri("03:04"): one(issued(yLeaf, 0)), revI: one(raw(400, `{"errors":["no such serial"]}`))})
	revoke("revoke_403_then_ok", "alice", "03:04", map[string][]clAnswer{ri("03:04"): one(issued(yLeaf, 0)), revI: {e403, revOK}, rotI: one(rotOK)})
	revoke("revoke_204", "alice", "03:04", map[string][]clAnswer{ri("03:04"): one(issued(yLeaf, 0)), revI: one(raw(204, ``)), rotI: one(rotOK)})
	// The revoke answer must confirm it (state revoked, a positive
	// revocation_time), else 503 and no "revoked" line.
	revAns := map[string]string{
		"no_state":     `{"data":{"revocation_time":1767225600}}`,
		"state_active": `{"data":{"revocation_time":1767225600,"state":"active"}}`,
		"rt_zero":      `{"data":{"revocation_time":0,"state":"revoked"}}`,
		"rt_negative":  `{"data":{"revocation_time":-5,"state":"revoked"}}`,
		"rt_string":    `{"data":{"revocation_time":"1767225600","state":"revoked"}}`,
		"rt_float":     `{"data":{"revocation_time":1.5,"state":"revoked"}}`,
		"rt_missing":   `{"data":{"state":"revoked"}}`,
		"data_null":    `{"data":null}`,
		"empty":        `{}`,
		"not_json":     `nope`,
	}
	for _, name := range sortedKeys(revAns) {
		revoke("revoke_answer_"+name, "alice", "03:04", map[string][]clAnswer{ri("03:04"): one(issued(yLeaf, 0)), revI: one(raw(200, revAns[name])), rotI: one(rotOK)})
	}
	// Expired: 409 before any revoke only past NotAfter + signSkew (5 min,
	// by enroll's clock ykNow); within the margin Vault is always asked, a
	// confirmed answer is 204 and Vault's own "already expired" answer the
	// 409 when ykNow is within signSkew of NotAfter (nearExpiry), else the
	// 503; any other shape of that answer the 503.
	expY := leaf("alice", lf{serial: xint(0x0b01), val: xvalidity("261101000000Z", "261201000000Z")})
	edgeY := leaf("alice", lf{serial: xint(0x0b02), val: xvalidity("261201000000Z", "270101120000Z")})
	expF := leaf("alice", lf{issuer: dnFile, signer: kFile, serial: xint(0x0b03), val: xvalidity("261101000000Z", "261201000000Z")})
	revoke("expired", "alice", "0b:01", map[string][]clAnswer{ri("0b:01"): one(issued(expY, 0)), revI: one(revOK), rotI: one(rotOK)})
	revoke("expired_browser", "alice", "0b:03", map[string][]clAnswer{rf("0b:03"): one(issued(expF, 0)), revF: one(revOK), rotF: one(rotOK)})
	expAnswer := func(serial string) clAnswer {
		return raw(200, `{"data":null,"warnings":["certificate with serial `+serial+` already expired; refusing to add to CRL"]}`)
	}
	for _, e := range []struct {
		name, serial, notAfter string
		serialInt              int64
	}{
		{"skew_before_6m", "0b:09", "270101120600Z", 0x0b09},    // NotAfter = ykNow + 6 min: Vault's expired answer is 503
		{"skew_before_5m1s", "0b:0a", "270101120501Z", 0x0b0a},  // just outside nearExpiry: 503
		{"skew_before_5m", "0b:0b", "270101120500Z", 0x0b0b},    // nearExpiry's edge: 409
		{"skew_before_1m", "0b:04", "270101120100Z", 0x0b04},    // NotAfter = ykNow + 1 min
		{"skew_at_not_after", "0b:02", "270101120000Z", 0x0b02}, // NotAfter = ykNow
		{"skew_after_1m", "0b:05", "270101115900Z", 0x0b05},     // ykNow = NotAfter + 1 min
		{"skew_after_5m", "0b:06", "270101115500Z", 0x0b06},     // ykNow = NotAfter + 5 min: still asked
		{"skew_after_5m1s", "0b:07", "270101115459Z", 0x0b07},   // past the margin: not asked
		{"skew_after_6m", "0b:08", "270101115400Z", 0x0b08},     // not asked
	} {
		l := edgeY
		if e.serial != "0b:02" {
			l = leaf("alice", lf{serial: xint(e.serialInt), val: xvalidity("261201000000Z", e.notAfter)})
		}
		revoke("expired_"+e.name+"_confirmed", "alice", e.serial, map[string][]clAnswer{ri(e.serial): one(issued(l, 0)), revI: one(revOK), rotI: one(rotOK)})
		revoke("expired_"+e.name+"_vault_expired", "alice", e.serial, map[string][]clAnswer{ri(e.serial): one(issued(l, 0)), revI: one(expAnswer(e.serial)), rotI: one(rotOK)})
	}
	revoke("expired_already_revoked", "alice", "0b:01", map[string][]clAnswer{ri("0b:01"): one(issued(expY, 1767225600))})
	revoke("expired_other_user", "bob", "0b:01", map[string][]clAnswer{ri("0b:01"): one(issued(expY, 0))})
	expWarn := func(serial string) string {
		return "certificate with serial " + serial + " already expired; refusing to add to CRL"
	}
	race := map[string]string{
		"data_null":             `{"data":null,"warnings":["` + expWarn("0c:01") + `"]}`,
		"no_data":               `{"warnings":["` + expWarn("0c:01") + `"]}`,
		"data_empty":            `{"data":{},"warnings":["` + expWarn("0c:01") + `"]}`,
		"other_serial":          `{"data":null,"warnings":["` + expWarn("0c:02") + `"]}`,
		"two_warnings":          `{"data":null,"warnings":["` + expWarn("0c:01") + `","x"]}`,
		"other_warning":         `{"data":null,"warnings":["` + expWarn("0c:01") + `."]}`,
		"with_data":             `{"data":{"state":"active"},"warnings":["` + expWarn("0c:01") + `"]}`,
		"no_warning":            `{"data":null,"warnings":[]}`,
		"trailing_space_serial": `{"data":null,"warnings":["` + expWarn("0c:01") + `"]}`,
	}
	// The race shapes on a certificate one minute from its end (nearExpiry).
	nearY := leaf("alice", lf{serial: xint(0x0c01), val: xvalidity("261201000000Z", "270101120100Z")})
	for _, name := range sortedKeys(race) {
		serial := "0c:01"
		if name == "trailing_space_serial" {
			serial = "0c:01 "
		}
		revoke("race_expired_"+name, "alice", serial, map[string][]clAnswer{ri("0c:01"): one(issued(nearY, 0)), revI: one(raw(200, race[name])), rotI: one(rotOK)})
	}
	// Vault calls a valid certificate (30 days left) expired: 503.
	revoke("race_expired_valid_cert", "alice", "03:04", map[string][]clAnswer{ri("03:04"): one(issued(yLeaf, 0)), revI: one(expAnswer("03:04")), rotI: one(rotOK)})
	revoke("rotate_success_false", "alice", "03:04", map[string][]clAnswer{ri("03:04"): one(issued(yLeaf, 0)), revI: one(revOK), rotI: one(raw(200, `{"data":{"success":false}}`))})
	revoke("rotate_success_string", "alice", "03:04", map[string][]clAnswer{ri("03:04"): one(issued(yLeaf, 0)), revI: one(revOK), rotI: one(raw(200, `{"data":{"success":"true"}}`))})
	revoke("rotate_empty_data", "alice", "03:04", map[string][]clAnswer{ri("03:04"): one(issued(yLeaf, 0)), revI: one(revOK), rotI: one(raw(200, `{"data":{}}`))})
	revoke("rotate_500", "alice", "03:04", map[string][]clAnswer{ri("03:04"): one(issued(yLeaf, 0)), revI: one(revOK), rotI: one(raw(500, `{"errors":["rotate failed"]}`))})
	revoke("rotate_file_500", "alice", "01:02", map[string][]clAnswer{rf("01:02"): one(issued(bLeaf, 0)), revF: one(revOK), rotF: one(raw(500, `{"errors":["rotate failed"]}`))})
	revoke("rotate_404", "alice", "03:04", map[string][]clAnswer{ri("03:04"): one(issued(yLeaf, 0)), revI: one(revOK)})
	revoke("rotate_not_json", "alice", "03:04", map[string][]clAnswer{ri("03:04"): one(issued(yLeaf, 0)), revI: one(revOK), rotI: one(raw(200, `nope`))})
	revoke("rotate_403_twice", "alice", "03:04", map[string][]clAnswer{ri("03:04"): one(issued(yLeaf, 0)), revI: one(revOK), rotI: one(e403)})
	// A cert/<serial> answer whose certificate has another serial is an
	// error (lookupIssued), never a revoke of the requested serial.
	revoke("lookup_other_serial", "alice", "03:04", map[string][]clAnswer{ri("03:04"): one(issued(leaf("alice", lf{serial: xint(0x0999)}), 0)), revI: one(revOK), rotI: one(rotOK)})
	revoke("login_fails", "alice", "03:04", map[string][]clAnswer{ykLogin: one(raw(500, `{"errors":["sealed"]}`))})

	// ---- the client roles' leaf shape (appended last, so the stream above
	// and its scenarios' bytes are unchanged): a CN, not a CA (no CA:true,
	// keyCertSign or cRLSign) and exactly client auth, as a set; refused
	// in signOn after the issuer with "isn't a client certificate".
	ekuAny := xoid(2, 5, 29, 37, 0)
	for _, v := range []struct {
		name string
		l    lf
	}{
		{"vault_key_usage_ok", lf{ku: []int{0, 2, 4}}},
		{"ca_false_ok", lf{bc: xseq(), bcCrit: &tru}},
		{"key_cert_sign", lf{ku: []int{0, 5}}},
		{"crl_sign", lf{ku: []int{0, 6}}},
		{"crl_sign_only", lf{ku: []int{6}}},
		{"ca_noncritical", lf{bc: xseq(xbool(true))}},
		{"code_signing", lf{ekus: []int{ekuClient, 3}}},
		{"email_protection", lf{ekus: []int{ekuClient, 4}}},
		{"any_eku", lf{ekus: []int{ekuClient}, ekuRaw: [][]byte{ekuAny}}},
		{"any_eku_only", lf{ekus: []int{}, ekuRaw: [][]byte{ekuAny}}},
		{"unknown_eku", lf{ekus: []int{ekuClient}, ekuRaw: [][]byte{xoid(1, 2, 3, 4)}}},
		{"client_twice", lf{ekus: []int{ekuClient, ekuClient}}},
		{"empty_eku", lf{ekus: []int{}}},
		{"server_then_client", lf{ekus: []int{ekuServer, ekuClient}}},
	} {
		issue("shape_"+v.name, "alice", csrA, map[string][]clAnswer{ykSign: one(signed(leaf("alice", v.l)))})
		renew("shape_"+v.name, "alice", cert(cur), csrA, std(map[string][]clAnswer{ykSign: one(signed(leaf("alice", v.l)))}))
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
	var recs []ykRecord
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
			CertTTL:    "720h",
			PKIRole:    "client-cert",
			lookupUser: ykUsers,
			now:        func() time.Time { return ykNow },
		}
		s.issueYubiKey = cfg.issueYubiKeyCert
		s.renewYubiKey = cfg.renewYubiKeyCert
		s.revoke = cfg.revokeCert
		logMu.Lock()
		logs.Reset()
		logMu.Unlock()
		b, _ := hex.DecodeString(scn.Body)
		req := capiReq{Method: "POST", Target: scn.Target, Body: hex.EncodeToString(b),
			Header: [][2]string{{"Authorization", "Bearer " + testAPISecret}, {"Content-Type", "application/json"}}}
		resp := capiRaw(t, strings.TrimPrefix(api.URL, "http://"), req.bytes())
		vs.Close()
		logMu.Lock()
		lg := capiLoopbackPort.ReplaceAll(logs.Bytes(), []byte("127.0.0.1:*"))
		logMu.Unlock()
		mu.Lock()
		rq := append([]ykReq{}, reqs...)
		mu.Unlock()
		recs = append(recs, ykRecord{ykScenario: scn, Requests: rq, Response: hex.EncodeToString(capiMaskDate(resp)), Log: hex.EncodeToString(lg)})
	}
	writeVectors(t, "yubikey", map[string]any{
		"api_secret": testAPISecret, "now": ykNow.Format(time.RFC3339), "cert_ttl": "720h", "pki_role": "client-cert",
		"users": map[string]string{"alice": "alice@example.org", "bob": "bob@example.org"}, "ldap_down": "ldapdown",
		"ldap_down_error": errYkLDAPDown.Error(), "role_id": "role", "secret_id": "secret", "scenarios": recs,
	})
}
