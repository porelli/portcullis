// oracle_nodes_test.go: the node certificates' vectors (Task 16 of the
// Rust port): nodes.json.
//
//   - checks: checkNodeRequest (nodes.go) over every role × common name ×
//     bearer (nodeadm or not) with a good CSR for that name, and every CSR
//     shape (keys: P-256 / P-384 / P-224 / Ed25519 / RSA / ML-DSA, broken
//     signatures; subjects; SANs, a raw SAN extension among them; PEM
//     framings) for each role's own name; its status and text, or ok.
//   - scenarios: POST /internal/nodes/sign and /internal/nodes/revoke over
//     real sockets with the real operations (signNodeCert, revokeNodeCert
//     and what they call: checkNodeRequest, caCert, signOn, lookupIssued,
//     revokeConfirmed, revokeRefusedExpired, rotateCRL) against a canned
//     Vault (as oracle_yubikey_test.go's) and a fixed clock: the bearer
//     matrix (every Authorization shape × nodeadm's secret set, unset or
//     equal to the invites' one × both routes), the hostile Vault answers
//     the node path refuses, and the revoke's edges. Per scenario: the raw
//     request, the Vault requests in order, the whole answer (Date masked)
//     and the log (loopback ports masked).
//
// Every key, CSR and certificate comes from this generator's PCG stream
// (oracleRand("nodes")), so two generations are byte-identical.

package main

import (
	"bytes"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type nodeCheckCase struct {
	Name    string `json:"name"`
	Role    string `json:"role"`
	CN      string `json:"cn"`
	CSR     string `json:"csr"` // a key of "csrs"
	Nodeadm bool   `json:"nodeadm"`
	Status  int    `json:"status"` // 0 = accepted
	Msg     string `json:"msg"`
}

type nodeScenario struct {
	Name    string `json:"name"`
	Request string `json:"request"` // hex: the raw request sent
	// Nodeadm is the service's nodeadm secret ("" = none).
	Nodeadm string `json:"nodeadm"`
	// Unwired: signNode / revokeNode nil.
	Unwired bool                  `json:"unwired"`
	Answers map[string][]clAnswer `json:"answers"`
}

type nodeRecord struct {
	nodeScenario
	Requests []ykReq `json:"requests"`
	Response string  `json:"response"` // hex, Date masked
	Log      string  `json:"log"`      // hex, loopback ports masked
}

const oracleNodeadmSecret = "fedcba9876543210fedcba9876543210-nodeadm"

func generateNodes(t *testing.T) {
	rng := oracleRand("nodes")
	alg := xalg("ecdsasha256")
	_, kNode := xecKey(rng, elliptic.P256())
	_, kElse := xecKey(rng, elliptic.P256())
	_, kImp := xecKey(rng, elliptic.P256())
	_, kN := xecKey(rng, elliptic.P256())
	_, kO := xecKey(rng, elliptic.P256())
	_, k384 := xecKey(rng, elliptic.P384())
	_, k521 := xecKey(rng, elliptic.P521())
	_, k224 := xecKey(rng, elliptic.P224())
	_, kEd := xedKey(xrandBytes(rng, 32))
	rk := xrsaKey(rng, 2048, 65537)
	kRSA := xKey{name: "rsa2048", spki: rk.spki(), sign: rk.signer()}
	kML := xmldsaKey(t, mldsa.MLDSA44(), 17, xrandBytes(rng, 32))

	tru := true
	pemOf := func(typ string, der []byte) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}))
	}
	cert := func(der []byte) string { return pemOf("CERTIFICATE", der) }
	cnName := func(s string) []byte { return xname(xcn(xutf8(s))) }
	dnNode := cnName("example.org Node CA")
	dnElse := cnName("Elsewhere CA")
	dnInt := cnName("example.org Intermediate CA")
	caVal := xvalidity("260101000000Z", "360101000000Z")
	caDER := func(dn []byte, k xKey) []byte {
		exts := [][]byte{xext(xoid(2, 5, 29, 19), &tru, xseq(xbool(true))), xext(xoid(2, 5, 29, 15), &tru, xku(5, 6))}
		return xcert{serial: xint(1), issuer: dn, subject: dn, validity: caVal, spki: k.spki, extList: exts, alg: alg, signer: k}.build(rng)
	}
	caNode, caImp, caElse := caDER(dnNode, kNode), caDER(dnNode, kImp), caDER(dnElse, kElse)
	_ = caElse

	// ---- CSRs
	csrs := map[string]string{}
	csrOf := func(subject []byte, k xKey, a xAlg, attrs []byte, mutate func([]byte) []byte) string {
		return pemOf("CERTIFICATE REQUEST", xcsr{subject: subject, spki: k.spki, alg: a, key: k, attrs: attrs, mutateSig: mutate}.build(rng))
	}
	san := func(critical *bool, names ...[]byte) []byte {
		return tlv(0xa0, xextReq(xext(xoid(2, 5, 29, 17), critical, xsan(names...))))
	}
	good := func(cn string) string {
		k := "good:" + cn
		if _, ok := csrs[k]; !ok {
			csrs[k] = csrOf(cnName(cn), kN, alg, nil, nil)
		}
		return k
	}
	otherName := tlv(0xa0, xseq(xoid(1, 2, 3, 4), tlv(0xa0, xutf8("x"))))
	// shapes: the CSR for cn in every shape checkNodeRequest tells apart.
	shapes := func(cn string) []string {
		var names []string
		put := func(n, p string) {
			k := n + ":" + cn
			csrs[k] = p
			names = append(names, k)
		}
		sub := cnName(cn)
		put("p256", csrOf(sub, kN, alg, nil, nil))
		put("p256_sha384", csrOf(sub, kN, xalg("ecdsasha384"), nil, nil))
		put("p256_bad_signature", csrOf(sub, kN, alg, nil, flipLast))
		put("p384", csrOf(sub, k384, xalg("ecdsasha384"), nil, nil))
		put("p521", csrOf(sub, k521, xalg("ecdsasha512"), nil, nil))
		put("p224", csrOf(sub, k224, alg, nil, nil))
		put("p224_bad_signature", csrOf(sub, k224, alg, nil, flipLast))
		put("ed25519", csrOf(sub, kEd, xalg("ed25519"), nil, nil))
		put("rsa2048", csrOf(sub, kRSA, xalg("sha256rsa"), nil, nil))
		put("rsa2048_bad_signature", csrOf(sub, kRSA, xalg("sha256rsa"), nil, flipLast))
		put("mldsa44", csrOf(sub, kML, xalg("mldsa44"), nil, nil))
		put("other_cn", csrOf(cnName("x"+cn), kN, alg, nil, nil))
		put("upper_cn", csrOf(cnName(strings.ToUpper(cn)), kN, alg, nil, nil))
		put("cn_printable", csrOf(xname(xcn(tlv(0x13, []byte(cn)))), kN, alg, nil, nil))
		put("cn_int", csrOf(xname(xcn(xint(1))), kN, alg, nil, nil))
		put("two_cn", csrOf(xname(xcn(xutf8(cn)), xcn(xutf8(cn))), kN, alg, nil, nil))
		put("cn_and_o", csrOf(xname(xcn(xutf8(cn)), xrdn(xatv(xoid(2, 5, 4, 10), xutf8("x")))), kN, alg, nil, nil))
		put("o_then_cn", csrOf(xname(xrdn(xatv(xoid(2, 5, 4, 10), xutf8("x"))), xcn(xutf8(cn))), kN, alg, nil, nil))
		put("cn_email", csrOf(xname(xcn(xutf8(cn)), xrdn(xatv(xoid(1, 2, 840, 113549, 1, 9, 1), tlv(0x16, []byte("a@example.org"))))), kN, alg, nil, nil))
		put("cn_empty_rdn", csrOf(xname(xcn(xutf8(cn)), xrdn()), kN, alg, nil, nil))
		put("no_subject", csrOf(xname(), kN, alg, nil, nil))
		put("san_dns_cn", csrOf(sub, kN, alg, san(nil, tlv(0x82, []byte(cn))), nil))
		put("san_dns_other", csrOf(sub, kN, alg, san(nil, tlv(0x82, []byte("hub.example.org"))), nil))
		put("san_ip", csrOf(sub, kN, alg, san(nil, tlv(0x87, []byte{10, 214, 0, 10})), nil))
		put("san_email", csrOf(sub, kN, alg, san(nil, tlv(0x81, []byte("a@example.org"))), nil))
		put("san_uri", csrOf(sub, kN, alg, san(nil, tlv(0x86, []byte("spiffe://x"))), nil))
		// A raw SAN extension x509 surfaces no name of.
		put("san_other_name", csrOf(sub, kN, alg, san(nil, otherName), nil))
		put("san_empty", csrOf(sub, kN, alg, san(nil), nil))
		put("san_critical_other_name", csrOf(sub, kN, alg, san(&tru, otherName), nil))
		put("san_malformed", csrOf(sub, kN, alg, tlv(0xa0, xextReq(xext(xoid(2, 5, 29, 17), nil, []byte{0x30, 0x02, 0x82}))), nil))
		put("ext_key_usage", csrOf(sub, kN, alg, tlv(0xa0, xextReq(xext(xoid(2, 5, 29, 15), &tru, xku(0)))), nil))
		put("ext_unknown_critical", csrOf(sub, kN, alg, tlv(0xa0, xextReq(xext(xoid(1, 2, 3, 4), &tru, []byte{1}))), nil))
		g := csrOf(sub, kN, alg, nil, nil)
		b, _ := pem.Decode([]byte(g))
		put("pem_new_type", pemOf("NEW CERTIFICATE REQUEST", b.Bytes))
		put("pem_cert_type", pemOf("CERTIFICATE", b.Bytes))
		put("pem_two_blocks", g+g)
		put("pem_trailing_text", g+"x")
		put("pem_trailing_space", g+" \n\t")
		put("pem_leading_text", "hello\n"+g)
		put("pem_crlf", strings.ReplaceAll(g, "\n", "\r\n"))
		put("pem_headers", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Headers: map[string]string{"A": "b"}, Bytes: b.Bytes})))
		put("pem_trailing_der", pemOf("CERTIFICATE REQUEST", cat(b.Bytes, []byte{0})))
		put("pem_garbage", "garbage")
		put("pem_empty", "")
		put("der_raw", string(b.Bytes))
		return names
	}

	// ---- checkNodeRequest
	var checks []nodeCheckCase
	check := func(name, role, cn, csrKey string, nodeadm bool) {
		c := nodeCheckCase{Name: name, Role: role, CN: cn, CSR: csrKey, Nodeadm: nodeadm}
		if err := checkNodeRequest(role, cn, csrs[csrKey], nodeadm); err != nil {
			oe, ok := err.(*opError)
			if !ok {
				t.Fatalf("checkNodeRequest %s: %v is no refusal", name, err)
			}
			c.Status, c.Msg = oe.status, oe.msg
		}
		checks = append(checks, c)
	}
	roles := []string{roleNodeWorker, roleNodeControl, roleNodeCluster, roleNodeFrontdoor, roleNodeNodeadm,
		"node-link", "client-cert", "", "Node-Worker", "node-worker ", "node-cluster\n"}
	label31 := "a" + strings.Repeat("b", 30)
	label32 := label31 + "c"
	cns := []string{
		"w1.node.portcullis.internal", "primary.node.portcullis.internal", "primary1.node.portcullis.internal",
		"a.b.node.portcullis.internal", "W1.node.portcullis.internal", "node.portcullis.internal",
		"w1.node.portcullis.internal.", "1w.node.portcullis.internal", "w-.node.portcullis.internal",
		"w_1.node.portcullis.internal", label31 + ".node.portcullis.internal", label32 + ".node.portcullis.internal",
		"\u1e831.node.portcullis.internal", "w1.node.portcullis.internal\n", " w1.node.portcullis.internal",
		"hub.control", "HUB.control", "hub.control.", "link.control", "frontdoor.control", "nodeadm.control",
		"nodeadm.portcullis-nodeadm.svc", "n4.cluster.portcullis.internal", "primary.cluster.portcullis.internal",
		"N4.cluster.portcullis.internal", label32 + ".cluster.portcullis.internal", "n4.node.cluster.portcullis.internal",
		"", "x\x00",
	}
	for _, role := range roles {
		for _, cn := range cns {
			for _, na := range []bool{false, true} {
				check("role "+mustJSONs(role)+" cn "+mustJSONs(cn)+" nodeadm "+boolS(na), role, cn, good(cn), na)
			}
		}
	}
	own := []struct {
		role, cn string
		nodeadm  bool
	}{
		{roleNodeWorker, "w1.node.portcullis.internal", false},
		{roleNodeControl, controlCN, false},
		{roleNodeCluster, "n4.cluster.portcullis.internal", true},
		{roleNodeFrontdoor, frontdoorCN, true},
		{roleNodeNodeadm, nodeadmCN, true},
	}
	for _, o := range own {
		for _, k := range shapes(o.cn) {
			check("shape "+k+" role "+o.role, o.role, o.cn, k, o.nodeadm)
		}
	}
	// The order: a bad role or name wins over a bad CSR.
	csrs["garbage"] = "garbage"
	check("order bad role, bad csr", "node-link", "hub.control", "garbage", false)
	check("order wrong bearer, bad csr", roleNodeCluster, "n4.cluster.portcullis.internal", "garbage", false)
	check("order bad cn, bad csr", roleNodeControl, "link.control", "garbage", false)
	check("order bad cn, p224 csr", roleNodeControl, "link.control", "p224:hub.control", false)

	// ---- the handlers over sockets
	type nl struct {
		issuer []byte
		signer xKey
		spki   []byte
		serial []byte
		val    []byte
		ekus   []int
		ca     bool
		san    []byte
		noSAN  bool
		extra  [][]byte
		// ku: the key usage bits (nil = digitalSignature); ekuRaw: more
		// EKU OIDs after ekus; bc / bcCrit: a basicConstraints value.
		ku     []int
		ekuRaw [][]byte
		bc     []byte
		bcCrit *bool
	}
	const ekuClient, ekuServer = 2, 1
	leafDER := func(cn string, l nl) []byte {
		if l.issuer == nil {
			l.issuer, l.signer = dnNode, kNode
		}
		if l.spki == nil {
			l.spki = kN.spki
		}
		if l.serial == nil {
			l.serial = xint(0x4e01)
		}
		if l.val == nil {
			// What the node roles make at ykNow: 30 s back, 720h on.
			l.val = xvalidity("270101115930Z", "270131120000Z")
		}
		if l.ekus == nil {
			l.ekus = []int{ekuServer, ekuClient}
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
		if len(l.ekus) == 0 || l.ekus[0] >= 0 {
			var oids [][]byte
			for _, e := range l.ekus {
				oids = append(oids, xoid(1, 3, 6, 1, 5, 5, 7, 3, e))
			}
			oids = append(oids, l.ekuRaw...)
			exts = append(exts, xext(xoid(2, 5, 29, 37), nil, xseq(oids...)))
		}
		if l.san == nil && !l.noSAN {
			if cn == nodeadmCN {
				l.san = xsan(tlv(0x82, []byte(nodeadmSAN)))
			} else if vaultHostnameRe.MatchString(cn) {
				l.san = xsan(tlv(0x82, []byte(cn)))
			}
		}
		if l.san != nil && !l.noSAN {
			exts = append(exts, xext(xoid(2, 5, 29, 17), nil, l.san))
		}
		exts = append(exts, l.extra...)
		return xcert{serial: l.serial, issuer: l.issuer, subject: cnName(cn), validity: l.val, spki: l.spki,
			extList: exts, alg: alg, signer: l.signer}.build(rng)
	}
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
	signed := func(der []byte) clAnswer {
		sn := "4e:01"
		if c, err := x509.ParseCertificate(der); err == nil {
			sn = vaultSerial(c.SerialNumber)
		}
		return data(map[string]any{"certificate": cert(der), "issuing_ca": cert(caNode),
			"ca_chain": []string{cert(caNode)}, "serial_number": sn})
	}
	issued := func(der []byte, rt any) clAnswer {
		return data(map[string]any{"certificate": cert(der), "revocation_time": rt})
	}
	caAns := data(map[string]any{"certificate": cert(caNode)})
	e500 := raw(500, `{"errors":["internal error"]}`)
	e403 := raw(403, `{"errors":["permission denied"]}`)
	revOK := js(map[string]any{"data": map[string]any{"revocation_time": 1767225600, "revocation_time_rfc3339": "2026-01-01T00:00:00Z", "state": "revoked"}})
	rotOK := js(map[string]any{"data": map[string]any{"success": true}})
	const nCA, nRev, nRot = "GET /v1/pki_node/cert/ca", "PUT /v1/pki_node/revoke", "GET /v1/pki_node/crl/rotate"
	nSign := func(role string) string { return "PUT /v1/pki_node/sign/" + role }
	nCert := func(s string) string { return "GET /v1/pki_node/cert/" + s }

	request := func(target string, auth []string, body string) string {
		var h [][2]string
		for _, a := range auth {
			h = append(h, [2]string{"Authorization", a})
		}
		h = append(h, [2]string{"Content-Type", "application/json"})
		return hex.EncodeToString(capiReq{Method: "POST", Target: target, Header: h, Body: hex.EncodeToString([]byte(body))}.bytes())
	}
	var sc []nodeScenario
	add := func(name, target string, auth []string, nodeadm, body string, ans map[string][]clAnswer) {
		if ans == nil {
			ans = map[string][]clAnswer{}
		}
		sc = append(sc, nodeScenario{Name: name, Request: request(target, auth, body), Nodeadm: nodeadm, Answers: ans})
	}
	const signT, revokeT = "/internal/nodes/sign", "/internal/nodes/revoke"
	hub := []string{"Bearer " + testAPISecret}
	nadm := []string{"Bearer " + oracleNodeadmSecret}
	signBody := func(role, cn, csr string) string { return nodeSignBody(role, cn, csr) }
	csrW := csrs[good("w1.node.portcullis.internal")]
	csrCl := csrs[good("n4.cluster.portcullis.internal")]
	csrC := csrs[good(controlCN)]
	csrF := csrs[good(frontdoorCN)]
	csrNa := csrs[good(nodeadmCN)]
	leafW := leafDER("w1.node.portcullis.internal", nl{})
	leafCl := leafDER("n4.cluster.portcullis.internal", nl{serial: xint(0x4e02)})
	leafC := leafDER(controlCN, nl{serial: xint(0x4e03), ekus: []int{ekuClient}})
	leafF := leafDER(frontdoorCN, nl{serial: xint(0x4e04), ekus: []int{ekuClient}})
	leafNa := leafDER(nodeadmCN, nl{serial: xint(0x4e05)})
	signAns := func(role string, der []byte) map[string][]clAnswer {
		return map[string][]clAnswer{nCA: one(caAns), nSign(role): one(signed(der))}
	}

	// The bearer matrix: every Authorization shape × nodeadm's secret
	// (set, unset, the invites' one) × a sign and a revoke for a role each
	// bearer may and may not use, every operation's Vault answers canned
	// so an allowed request runs to its end.
	auths := []struct {
		name string
		h    []string
	}{
		{"none", nil},
		{"bearer_empty", []string{"Bearer "}},
		{"bearer_only", []string{"Bearer"}},
		{"basic_api", []string{"Basic " + testAPISecret}},
		{"lower_bearer_api", []string{"bearer " + testAPISecret}},
		{"double_space_api", []string{"Bearer  " + testAPISecret}},
		{"wrong", []string{"Bearer wrong"}},
		{"api_prefix", []string{"Bearer " + testAPISecret[:len(testAPISecret)-1]}},
		{"api_longer", []string{"Bearer " + testAPISecret + "x"}},
		{"api_space", []string{"Bearer " + testAPISecret + " "}},
		{"api", hub},
		{"nodeadm", nadm},
		{"nodeadm_space", []string{"Bearer " + oracleNodeadmSecret + " "}},
		{"nodeadm_prefix", []string{"Bearer " + oracleNodeadmSecret[:len(oracleNodeadmSecret)-1]}},
		{"wrong_then_api", []string{"Bearer wrong", "Bearer " + testAPISecret}},
		{"api_then_wrong", []string{"Bearer " + testAPISecret, "Bearer wrong"}},
		{"wrong_then_nodeadm", []string{"Bearer wrong", "Bearer " + oracleNodeadmSecret}},
		{"nodeadm_then_api", []string{"Bearer " + oracleNodeadmSecret, "Bearer " + testAPISecret}},
	}
	secrets := []struct{ name, v string }{{"set", oracleNodeadmSecret}, {"unset", ""}, {"same", testAPISecret}}
	revAns := func(der []byte, s string) map[string][]clAnswer {
		return map[string][]clAnswer{nCert(s): one(issued(der, 0)), nCA: one(caAns), nRev: one(revOK), nRot: one(rotOK)}
	}
	for _, a := range auths {
		for _, sec := range secrets {
			p := "bearer_" + a.name + "_" + sec.name + "_"
			add(p+"sign_worker", signT, a.h, sec.v, signBody(roleNodeWorker, "w1.node.portcullis.internal", csrW), signAns(roleNodeWorker, leafW))
			add(p+"sign_cluster", signT, a.h, sec.v, signBody(roleNodeCluster, "n4.cluster.portcullis.internal", csrCl), signAns(roleNodeCluster, leafCl))
			add(p+"revoke_worker", revokeT, a.h, sec.v, `{"serial":"4e:01"}`, revAns(leafW, "4e:01"))
			add(p+"revoke_cluster", revokeT, a.h, sec.v, `{"serial":"4e:02"}`, revAns(leafCl, "4e:02"))
		}
	}

	// ---- sign
	sign := func(name string, auth []string, role, cn, csr string, ans map[string][]clAnswer) {
		add("sign_"+name, signT, auth, oracleNodeadmSecret, signBody(role, cn, csr), ans)
	}
	sign("ok_worker", hub, roleNodeWorker, "w1.node.portcullis.internal", csrW, signAns(roleNodeWorker, leafW))
	sign("ok_control", hub, roleNodeControl, controlCN, csrC, signAns(roleNodeControl, leafC))
	sign("ok_cluster", nadm, roleNodeCluster, "n4.cluster.portcullis.internal", csrCl, signAns(roleNodeCluster, leafCl))
	sign("ok_frontdoor", nadm, roleNodeFrontdoor, frontdoorCN, csrF, signAns(roleNodeFrontdoor, leafF))
	sign("ok_nodeadm", nadm, roleNodeNodeadm, nodeadmCN, csrNa, signAns(roleNodeNodeadm, leafNa))
	// Refused before Vault (checkNodeRequest, with the request's text).
	sign("node_link", hub, "node-link", "link.control", csrs[good("link.control")], nil)
	sign("hub_cluster", hub, roleNodeCluster, "n4.cluster.portcullis.internal", csrCl, nil)
	sign("nodeadm_worker", nadm, roleNodeWorker, "w1.node.portcullis.internal", csrW, nil)
	sign("primary", hub, roleNodeWorker, "primary.node.portcullis.internal", csrs[good("primary.node.portcullis.internal")], nil)
	sign("csr_other_cn", hub, roleNodeWorker, "w1.node.portcullis.internal", csrs[good("w2.node.portcullis.internal")], nil)
	sign("csr_p224", hub, roleNodeControl, controlCN, csrs["p224:hub.control"], nil)
	sign("csr_rsa", hub, roleNodeControl, controlCN, csrs["rsa2048:hub.control"], nil)
	sign("csr_san_other_name", hub, roleNodeControl, controlCN, csrs["san_other_name:hub.control"], nil)
	sign("csr_garbage", hub, roleNodeControl, controlCN, "garbage", nil)
	sign("csr_quoted_cn_text", nadm, roleNodeFrontdoor, frontdoorCN, csrs["cn_and_o:frontdoor.control"], nil)
	// Vault's failures.
	sign("ca_500", hub, roleNodeWorker, "w1.node.portcullis.internal", csrW, map[string][]clAnswer{nCA: one(e500), nSign(roleNodeWorker): one(signed(leafW))})
	sign("ca_404", hub, roleNodeWorker, "w1.node.portcullis.internal", csrW, map[string][]clAnswer{nCA: one(raw(404, `{"errors":[]}`)), nSign(roleNodeWorker): one(signed(leafW))})
	sign("ca_garbage", hub, roleNodeWorker, "w1.node.portcullis.internal", csrW, map[string][]clAnswer{nCA: one(data(map[string]any{"certificate": "garbage"})), nSign(roleNodeWorker): one(signed(leafW))})
	sign("ca_403_then_ok", hub, roleNodeWorker, "w1.node.portcullis.internal", csrW, map[string][]clAnswer{nCA: {e403, caAns}, nSign(roleNodeWorker): one(signed(leafW))})
	sign("sign_500", hub, roleNodeWorker, "w1.node.portcullis.internal", csrW, map[string][]clAnswer{nCA: one(caAns), nSign(roleNodeWorker): one(e500)})
	sign("sign_403_then_ok", hub, roleNodeWorker, "w1.node.portcullis.internal", csrW, map[string][]clAnswer{nCA: one(caAns), nSign(roleNodeWorker): {e403, signed(leafW)}})
	sign("sign_data_null", hub, roleNodeWorker, "w1.node.portcullis.internal", csrW, map[string][]clAnswer{nCA: one(caAns), nSign(roleNodeWorker): one(raw(200, `{"data":null}`))})
	sign("sign_no_certificate", hub, roleNodeWorker, "w1.node.portcullis.internal", csrW, map[string][]clAnswer{nCA: one(caAns), nSign(roleNodeWorker): one(data(map[string]any{"serial_number": "4e:01"}))})
	// Vault's lies.
	lie := func(name string, auth []string, role, cn, csr string, der []byte) {
		sign("lie_"+name, auth, role, cn, csr, signAns(role, der))
	}
	w := "w1.node.portcullis.internal"
	lie("wrong_cn", hub, roleNodeWorker, w, csrW, leafDER("w2.node.portcullis.internal", nl{}))
	lie("other_key", hub, roleNodeWorker, w, csrW, leafDER(w, nl{spki: kO.spki}))
	lie("foreign_issuer", hub, roleNodeWorker, w, csrW, leafDER(w, nl{issuer: dnElse, signer: kElse}))
	lie("impostor_issuer", hub, roleNodeWorker, w, csrW, leafDER(w, nl{issuer: dnNode, signer: kImp}))
	lie("pki_int_issuer", hub, roleNodeWorker, w, csrW, leafDER(w, nl{issuer: dnInt, signer: kElse}))
	lie("not_yet_valid", hub, roleNodeWorker, w, csrW, leafDER(w, nl{val: xvalidity("270101120501Z", "270131120000Z")}))
	lie("too_long", hub, roleNodeWorker, w, csrW, leafDER(w, nl{val: xvalidity("270101115930Z", "270131120501Z")}))
	lie("expired", hub, roleNodeWorker, w, csrW, leafDER(w, nl{val: xvalidity("261201000000Z", "270101120000Z")}))
	lie("skew_ahead_ok", hub, roleNodeWorker, w, csrW, leafDER(w, nl{val: xvalidity("270101120500Z", "270131120000Z")}))
	lie("skew_longer_ok", hub, roleNodeWorker, w, csrW, leafDER(w, nl{val: xvalidity("270101115930Z", "270131120500Z")}))
	sign("lie_serial_mismatch", hub, roleNodeWorker, w, csrW, map[string][]clAnswer{nCA: one(caAns), nSign(roleNodeWorker): one(data(map[string]any{"certificate": cert(leafW), "serial_number": "ff:ff"}))})
	sign("lie_no_serial", hub, roleNodeWorker, w, csrW, map[string][]clAnswer{nCA: one(caAns), nSign(roleNodeWorker): one(data(map[string]any{"certificate": cert(leafW)}))})
	lie("extra_dns", hub, roleNodeWorker, w, csrW, leafDER(w, nl{san: xsan(tlv(0x82, []byte(w)), tlv(0x82, []byte("evil.example.org")))}))
	lie("other_dns", hub, roleNodeWorker, w, csrW, leafDER(w, nl{san: xsan(tlv(0x82, []byte("evil.example.org")))}))
	lie("no_san_ok", hub, roleNodeWorker, w, csrW, leafDER(w, nl{noSAN: true}))
	lie("ip_san", hub, roleNodeWorker, w, csrW, leafDER(w, nl{san: xsan(tlv(0x82, []byte(w)), tlv(0x87, []byte{10, 0, 0, 1}))}))
	lie("email_san", hub, roleNodeWorker, w, csrW, leafDER(w, nl{san: xsan(tlv(0x82, []byte(w)), tlv(0x81, []byte("a@example.org")))}))
	lie("uri_san", hub, roleNodeWorker, w, csrW, leafDER(w, nl{san: xsan(tlv(0x82, []byte(w)), tlv(0x86, []byte("spiffe://x")))}))
	lie("other_name_san", hub, roleNodeWorker, w, csrW, leafDER(w, nl{san: xsan(tlv(0x82, []byte(w)), otherName)}))
	lie("critical_san", hub, roleNodeWorker, w, csrW, leafDER(w, nl{noSAN: true, extra: [][]byte{xext(xoid(2, 5, 29, 17), &tru, xsan(tlv(0x82, []byte(w))))}}))
	lie("ca_leaf", hub, roleNodeWorker, w, csrW, leafDER(w, nl{ca: true}))
	lie("client_only", hub, roleNodeWorker, w, csrW, leafDER(w, nl{ekus: []int{ekuClient}}))
	lie("control_dns_twice", hub, roleNodeControl, controlCN, csrC, leafDER(controlCN, nl{serial: xint(0x4e03), san: xsan(tlv(0x82, []byte(controlCN)), tlv(0x82, []byte(controlCN)))}))
	lie("nodeadm_no_san", nadm, roleNodeNodeadm, nodeadmCN, csrNa, leafDER(nodeadmCN, nl{serial: xint(0x4e05), noSAN: true}))
	lie("nodeadm_cn_san", nadm, roleNodeNodeadm, nodeadmCN, csrNa, leafDER(nodeadmCN, nl{serial: xint(0x4e05), san: xsan(tlv(0x82, []byte(nodeadmCN)))}))
	lie("nodeadm_both_sans", nadm, roleNodeNodeadm, nodeadmCN, csrNa, leafDER(nodeadmCN, nl{serial: xint(0x4e05), san: xsan(tlv(0x82, []byte(nodeadmCN)), tlv(0x82, []byte(nodeadmSAN)))}))
	lie("nodeadm_san_upper", nadm, roleNodeNodeadm, nodeadmCN, csrNa, leafDER(nodeadmCN, nl{serial: xint(0x4e05), san: xsan(tlv(0x82, []byte(strings.ToUpper(nodeadmSAN))))}))
	lie("cluster_impostor_ca", nadm, roleNodeCluster, "n4.cluster.portcullis.internal", csrCl, leafDER("n4.cluster.portcullis.internal", nl{serial: xint(0x4e02), issuer: dnNode, signer: kImp}))
	sign("ca_is_impostor", hub, roleNodeWorker, w, csrW, map[string][]clAnswer{nCA: one(data(map[string]any{"certificate": cert(caImp)})), nSign(roleNodeWorker): one(signed(leafW))})
	// Bodies.
	sign("unknown_field", hub, roleNodeControl, controlCN, csrC, nil)
	sc[len(sc)-1].Request = request(signT, hub, strings.TrimSuffix(signBody(roleNodeControl, controlCN, csrC), "}")+`,"alt_names":"x"}`)
	add("sign_ttl_field", signT, hub, oracleNodeadmSecret, strings.TrimSuffix(signBody(roleNodeControl, controlCN, csrC), "}")+`,"ttl":"87600h"}`, nil)
	add("sign_trailing_data", signT, hub, oracleNodeadmSecret, signBody(roleNodeControl, controlCN, csrC)+"{}", nil)
	add("sign_not_json", signT, hub, oracleNodeadmSecret, "nope", nil)
	add("sign_empty_body", signT, hub, oracleNodeadmSecret, "", nil)
	add("sign_role_number", signT, hub, oracleNodeadmSecret, `{"role":5,"common_name":"hub.control","csr":""}`, nil)
	add("sign_too_large", signT, hub, oracleNodeadmSecret, signBody(roleNodeControl, controlCN, csrC+strings.Repeat("A", 64<<10)), nil)
	add("sign_too_large_nodeadm", signT, nadm, oracleNodeadmSecret, signBody(roleNodeFrontdoor, frontdoorCN, csrF+strings.Repeat("A", 64<<10)), nil)
	add("sign_unwired", signT, hub, oracleNodeadmSecret, signBody(roleNodeControl, controlCN, csrC), nil)
	sc[len(sc)-1].Unwired = true
	add("sign_unwired_no_bearer", signT, nil, oracleNodeadmSecret, signBody(roleNodeControl, controlCN, csrC), nil)
	sc[len(sc)-1].Unwired = true
	add("sign_unwired_bad_body", signT, nadm, oracleNodeadmSecret, "nope", nil)
	sc[len(sc)-1].Unwired = true

	// ---- revoke
	revoke := func(name string, auth []string, serial string, ans map[string][]clAnswer) {
		b, _ := json.Marshal(map[string]string{"serial": serial})
		add("revoke_"+name, revokeT, auth, oracleNodeadmSecret, string(b), ans)
	}
	full := func(der []byte, s string, extra map[string][]clAnswer) map[string][]clAnswer {
		m := revAns(der, s)
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	revoke("ok_worker", hub, "4e:01", revAns(leafW, "4e:01"))
	revoke("ok_upper_spaces", hub, " 4E:01\n", revAns(leafW, "4e:01"))
	revoke("ok_control", hub, "4e:03", revAns(leafC, "4e:03"))
	revoke("hub_revokes_cluster", hub, "4e:02", revAns(leafCl, "4e:02"))
	revoke("nodeadm_cluster", nadm, "4e:02", revAns(leafCl, "4e:02"))
	revoke("nodeadm_frontdoor", nadm, "4e:04", revAns(leafF, "4e:04"))
	revoke("nodeadm_nodeadm", nadm, "4e:05", revAns(leafNa, "4e:05"))
	revoke("nodeadm_worker", nadm, "4e:01", revAns(leafW, "4e:01"))
	revoke("nodeadm_control", nadm, "4e:03", revAns(leafC, "4e:03"))
	leafLink := leafDER("link.control", nl{serial: xint(0x4e06), ekus: []int{ekuClient}})
	revoke("hub_link", hub, "4e:06", revAns(leafLink, "4e:06"))
	revoke("nodeadm_link", nadm, "4e:06", revAns(leafLink, "4e:06"))
	revoke("already_revoked", hub, "4e:01", full(leafW, "4e:01", map[string][]clAnswer{nCert("4e:01"): one(issued(leafW, 1767225600))}))
	revoke("already_revoked_nodeadm_worker", nadm, "4e:01", full(leafW, "4e:01", map[string][]clAnswer{nCert("4e:01"): one(issued(leafW, 1767225600))}))
	for _, name := range sortedKeys(map[string]string{"not_a_serial": "", "dotdot": "", "empty": "", "single": "", "colon_end": "", "unicode": "", "too_long": "", "nul": ""}) {
		v := map[string]string{"not_a_serial": "not-a-serial", "dotdot": "../crl", "empty": "", "single": "1", "colon_end": "4e:",
			"unicode": "ａｂ", "too_long": strings.TrimSuffix(strings.Repeat("ab:", 65), ":"), "nul": "4e\x00"}[name]
		revoke("refused_"+name, hub, v, nil)
	}
	revoke("unknown", hub, "0a:0b", nil)
	revoke("lookup_500", hub, "4e:01", full(leafW, "4e:01", map[string][]clAnswer{nCert("4e:01"): one(e500)}))
	revoke("lookup_403_then_ok", hub, "4e:01", full(leafW, "4e:01", map[string][]clAnswer{nCert("4e:01"): {e403, issued(leafW, 0)}}))
	revoke("lookup_other_serial", hub, "4e:01", full(leafW, "4e:01", map[string][]clAnswer{nCert("4e:01"): one(issued(leafCl, 0))}))
	revoke("lookup_unparsable", hub, "4e:01", full(leafW, "4e:01", map[string][]clAnswer{nCert("4e:01"): one(data(map[string]any{"certificate": cert([]byte{0x30, 0x03, 0x02, 0x01, 0x01}), "revocation_time": 0}))}))
	revoke("lookup_rt_string", hub, "4e:01", full(leafW, "4e:01", map[string][]clAnswer{nCert("4e:01"): one(issued(leafW, "0"))}))
	revoke("lookup_no_cert", hub, "4e:01", full(leafW, "4e:01", map[string][]clAnswer{nCert("4e:01"): one(data(map[string]any{"revocation_time": 0}))}))
	revoke("lookup_data_null", hub, "4e:01", full(leafW, "4e:01", map[string][]clAnswer{nCert("4e:01"): one(raw(200, `{"data":null}`))}))
	foreign := leafDER(w, nl{serial: xint(0x4e07), issuer: dnElse, signer: kElse})
	revoke("not_chaining", hub, "4e:07", revAns(foreign, "4e:07"))
	impostor := leafDER(w, nl{serial: xint(0x4e08), issuer: dnNode, signer: kImp})
	revoke("impostor_chain", hub, "4e:08", revAns(impostor, "4e:08"))
	// nodeadm's bearer on certificates that don't chain: issuedBy's 403
	// comes before nodeadmMayHold's, for a CN nodeadm may hold and one it
	// may not.
	revoke("nodeadm_not_chaining", nadm, "4e:07", revAns(foreign, "4e:07"))
	foreignF := leafDER(frontdoorCN, nl{serial: xint(0x4e09), issuer: dnElse, signer: kElse})
	revoke("nodeadm_not_chaining_frontdoor", nadm, "4e:09", revAns(foreignF, "4e:09"))
	revoke("ca_500", hub, "4e:01", full(leafW, "4e:01", map[string][]clAnswer{nCA: one(e500)}))
	revoke("revoke_500", hub, "4e:01", full(leafW, "4e:01", map[string][]clAnswer{nRev: one(e500)}))
	revoke("revoke_403_then_ok", hub, "4e:01", full(leafW, "4e:01", map[string][]clAnswer{nRev: {e403, revOK}}))
	revoke("rotate_500", hub, "4e:01", full(leafW, "4e:01", map[string][]clAnswer{nRot: one(e500)}))
	revoke("rotate_success_false", hub, "4e:01", full(leafW, "4e:01", map[string][]clAnswer{nRot: one(data(map[string]any{"success": false}))}))
	revoke("rotate_data_null", hub, "4e:01", full(leafW, "4e:01", map[string][]clAnswer{nRot: one(raw(200, `{"data":null}`))}))
	unconfirmed := map[string]string{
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
	for _, name := range sortedKeys(unconfirmed) {
		revoke("unconfirmed_"+name, hub, "4e:01", full(leafW, "4e:01", map[string][]clAnswer{nRev: one(raw(200, unconfirmed[name]))}))
	}
	// Expired: 409 before any revoke only past NotAfter + signSkew (by
	// ykNow); within it Vault is asked; its own expired answer is the 409
	// only near the certificate's end (nearExpiry), else 503.
	expAnswer := func(serial string) clAnswer {
		return raw(200, `{"data":null,"warnings":["certificate with serial `+serial+` already expired; refusing to add to CRL"]}`)
	}
	for _, e := range []struct {
		name, notAfter string
		serial         int64
	}{
		{"before_6m", "270101120600Z", 0x4f01},
		{"before_5m1s", "270101120501Z", 0x4f02},
		{"before_5m", "270101120500Z", 0x4f03},
		{"before_1m", "270101120100Z", 0x4f04},
		{"at_not_after", "270101120000Z", 0x4f05},
		{"after_1m", "270101115900Z", 0x4f06},
		{"after_5m", "270101115500Z", 0x4f07},
		{"after_5m1s", "270101115459Z", 0x4f08},
		{"after_6m", "270101115400Z", 0x4f09},
	} {
		l := leafDER(w, nl{serial: xint(e.serial), val: xvalidity("261201000000Z", e.notAfter)})
		s := vaultSerialHex(e.serial)
		revoke("skew_"+e.name, hub, s, revAns(l, s))
		revoke("skew_"+e.name+"_vault_expired", hub, s, full(l, s, map[string][]clAnswer{nRev: one(expAnswer(s))}))
		revoke("skew_"+e.name+"_nodeadm_worker", nadm, s, revAns(l, s))
	}
	expCl := leafDER("n5.cluster.portcullis.internal", nl{serial: xint(0x4f10), val: xvalidity("261101000000Z", "261201000000Z")})
	revoke("expired_cluster_nodeadm", nadm, "4f:10", revAns(expCl, "4f:10"))
	revoke("expired_already_revoked", hub, "4f:10", full(expCl, "4f:10", map[string][]clAnswer{nCert("4f:10"): one(issued(expCl, 1767225600))}))
	nearW := leafDER(w, nl{serial: xint(0x4f11), val: xvalidity("261201000000Z", "270101120100Z")})
	warn := func(s string) string {
		return "certificate with serial " + s + " already expired; refusing to add to CRL"
	}
	race := map[string]string{
		"data_null":     `{"data":null,"warnings":["` + warn("4f:11") + `"]}`,
		"no_data":       `{"warnings":["` + warn("4f:11") + `"]}`,
		"data_empty":    `{"data":{},"warnings":["` + warn("4f:11") + `"]}`,
		"other_serial":  `{"data":null,"warnings":["` + warn("4f:12") + `"]}`,
		"two_warnings":  `{"data":null,"warnings":["` + warn("4f:11") + `","x"]}`,
		"other_warning": `{"data":null,"warnings":["` + warn("4f:11") + `."]}`,
		"with_data":     `{"data":{"state":"active"},"warnings":["` + warn("4f:11") + `"]}`,
		"no_warning":    `{"data":null,"warnings":[]}`,
		"auth":          `{"data":null,"auth":{"client_token":"x"},"warnings":["` + warn("4f:11") + `"]}`,
	}
	for _, name := range sortedKeys(race) {
		revoke("race_"+name, hub, "4f:11", full(nearW, "4f:11", map[string][]clAnswer{nRev: one(raw(200, race[name]))}))
	}
	validW := leafDER(w, nl{serial: xint(0x4f13)})
	revoke("race_valid_certificate", hub, "4f:13", full(validW, "4f:13", map[string][]clAnswer{nRev: one(expAnswer("4f:13"))}))
	// Bodies.
	add("revoke_unknown_field", revokeT, hub, oracleNodeadmSecret, `{"serial":"4e:01","user":"x"}`, revAns(leafW, "4e:01"))
	add("revoke_trailing_data", revokeT, hub, oracleNodeadmSecret, `{"serial":"4e:01"} x`, revAns(leafW, "4e:01"))
	add("revoke_serial_number", revokeT, hub, oracleNodeadmSecret, `{"serial":5}`, nil)
	add("revoke_too_large", revokeT, hub, oracleNodeadmSecret, `{"serial":"`+strings.Repeat("a", 64<<10)+`"}`, nil)
	add("revoke_unwired", revokeT, hub, oracleNodeadmSecret, `{"serial":"4e:01"}`, nil)
	sc[len(sc)-1].Unwired = true

	// ---- sign: a node leaf's shape on every role (appended last, so the
	// stream above and its scenarios' bytes are unchanged). Not a CA (no
	// CA:true, no keyCertSign) and exactly the role's EKUs as a set
	// (pki.sh: client auth, plus server auth for worker, cluster and
	// nodeadm); refused in signOn after the issuer, CA first.
	const ekuCode = 3
	ekuAny, ekuUnknown := xoid(2, 5, 29, 37, 0), xoid(1, 2, 3, 4)
	fls := false
	for _, r := range []struct {
		short, role, cn, csr string
		auth                 []string
		serial               int64
		server               bool
	}{
		{"worker", roleNodeWorker, w, csrW, hub, 0x4e01, true},
		{"control", roleNodeControl, controlCN, csrC, hub, 0x4e03, false},
		{"cluster", roleNodeCluster, "n4.cluster.portcullis.internal", csrCl, nadm, 0x4e02, true},
		{"frontdoor", roleNodeFrontdoor, frontdoorCN, csrF, nadm, 0x4e04, false},
		{"nodeadm", roleNodeNodeadm, nodeadmCN, csrNa, nadm, 0x4e05, true},
	} {
		own, other := []int{ekuClient}, []int{ekuServer, ekuClient}
		if r.server {
			own, other = other, own
		}
		with := func(e ...int) []int { return append(append([]int{}, own...), e...) }
		shape := func(name string, l nl) {
			l.serial = xint(r.serial)
			if l.ekus == nil {
				l.ekus = own
			}
			lie("shape_"+r.short+"_"+name, r.auth, r.role, r.cn, r.csr, leafDER(r.cn, l))
		}
		shape("ok", nl{})
		shape("ca_leaf", nl{ca: true})
		shape("ca_leaf_noncritical", nl{bc: xseq(xbool(true))})
		shape("ca_leaf_pathlen0", nl{bc: xseq(xbool(true), xint(0)), bcCrit: &tru})
		shape("ca_leaf_key_cert_sign", nl{ca: true, ku: []int{0, 5}})
		shape("key_cert_sign", nl{ku: []int{0, 5}})
		shape("key_cert_sign_only", nl{ku: []int{5}})
		shape("key_cert_sign_ca_false", nl{ku: []int{0, 5}, bc: xseq(), bcCrit: &tru})
		shape("crl_sign", nl{ku: []int{0, 6}})
		shape("key_agreement_ok", nl{ku: []int{0, 4}})
		shape("ca_false_ok", nl{bc: xseq(), bcCrit: &tru})
		shape("ca_false_explicit_ok", nl{bc: xseq(xbool(false)), bcCrit: &fls})
		shape("server_only", nl{ekus: []int{ekuServer}})
		shape("other_role_shape", nl{ekus: other})
		shape("extra_eku", nl{ekus: with(ekuCode)})
		shape("any_eku", nl{ekus: with(), ekuRaw: [][]byte{ekuAny}})
		shape("any_eku_only", nl{ekus: []int{}, ekuRaw: [][]byte{ekuAny}})
		shape("unknown_eku", nl{ekus: with(), ekuRaw: [][]byte{ekuUnknown}})
		shape("client_twice", nl{ekus: with(ekuClient)})
		shape("no_eku", nl{ekus: []int{-1}})
		shape("empty_eku", nl{ekus: []int{}})
		shape("ca_leaf_wrong_eku", nl{ca: true, ekus: []int{ekuServer}})
		if r.server {
			shape("client_first_ok", nl{ekus: []int{ekuClient, ekuServer}})
			shape("server_twice", nl{ekus: with(ekuServer)})
		}
		// The shape checks come after the issuer's.
		shape("ca_leaf_foreign_issuer", nl{ca: true, issuer: dnElse, signer: kElse})
	}
	// lie_control_dns_twice's leaf has the worker's EKUs, so the shape
	// check now refuses it first; the duplicate SAN again on a leaf with
	// node-control's own usage.
	lie("control_dns_twice_client_eku", hub, roleNodeControl, controlCN, csrC, leafDER(controlCN, nl{serial: xint(0x4e03), ekus: []int{ekuClient},
		san: xsan(tlv(0x82, []byte(controlCN)), tlv(0x82, []byte(controlCN)))}))
	// ---- sign: a node leaf's SANs on every role (appended last): exactly
	// one non-critical SAN extension holding only DNS:<cn>, or for
	// node-nodeadm only DNS:nodeadm.portcullis-nodeadm.svc.
	for _, r := range []struct {
		short, role, cn, csr, san string
		auth                      []string
		serial                    int64
		server                    bool
	}{
		{"worker", roleNodeWorker, w, csrW, w, hub, 0x4e01, true},
		{"control", roleNodeControl, controlCN, csrC, controlCN, hub, 0x4e03, false},
		{"cluster", roleNodeCluster, "n4.cluster.portcullis.internal", csrCl, "n4.cluster.portcullis.internal", nadm, 0x4e02, true},
		{"frontdoor", roleNodeFrontdoor, frontdoorCN, csrF, frontdoorCN, nadm, 0x4e04, false},
		{"nodeadm", roleNodeNodeadm, nodeadmCN, csrNa, nodeadmSAN, nadm, 0x4e05, true},
	} {
		own := []int{ekuClient}
		if r.server {
			own = []int{ekuServer, ekuClient}
		}
		dn := tlv(0x82, []byte(r.san))
		sanCase := func(name string, l nl) {
			l.serial, l.ekus = xint(r.serial), own
			lie("san_"+r.short+"_"+name, r.auth, r.role, r.cn, r.csr, leafDER(r.cn, l))
		}
		sanCase("ok", nl{san: xsan(dn)})
		sanCase("none", nl{noSAN: true})
		sanCase("extra_dns", nl{san: xsan(dn, tlv(0x82, []byte("evil.example.org")))})
		sanCase("other_dns", nl{san: xsan(tlv(0x82, []byte("evil.example.org")))})
		sanCase("twice", nl{san: xsan(dn, dn)})
		sanCase("cn_beside", nl{san: xsan(dn, tlv(0x82, []byte(r.cn)))})
		sanCase("upper", nl{san: xsan(tlv(0x82, []byte(strings.ToUpper(r.san))))})
		sanCase("ip", nl{san: xsan(dn, tlv(0x87, []byte{10, 0, 0, 1}))})
		sanCase("uri", nl{san: xsan(dn, tlv(0x86, []byte("spiffe://x")))})
		sanCase("email", nl{san: xsan(dn, tlv(0x81, []byte("a@example.org")))})
		sanCase("other_name_only", nl{san: xsan(otherName)})
		sanCase("other_name_beside", nl{san: xsan(dn, otherName)})
		sanCase("critical", nl{noSAN: true, extra: [][]byte{xext(xoid(2, 5, 29, 17), &tru, xsan(dn))}})
		sanCase("explicit_noncritical_ok", nl{noSAN: true, extra: [][]byte{xext(xoid(2, 5, 29, 17), &fls, xsan(dn))}})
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
	var recs []nodeRecord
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
			VaultAddr: vs.URL,
			vault:     newVaultAuth(vs.URL, "approle", roleFile, secretFile),
			now:       func() time.Time { return ykNow },
		}
		s.nodeadmSecret = scn.Nodeadm
		s.signNode, s.revokeNode = cfg.signNodeCert, cfg.revokeNodeCert
		if scn.Unwired {
			s.signNode, s.revokeNode = nil, nil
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
		recs = append(recs, nodeRecord{nodeScenario: scn, Requests: rq, Response: hex.EncodeToString(capiMaskDate(resp)), Log: hex.EncodeToString(lg)})
	}
	csrHex := map[string]string{}
	for k, v := range csrs {
		csrHex[k] = hex.EncodeToString([]byte(v))
	}
	writeVectors(t, "nodes", map[string]any{
		"api_secret": testAPISecret, "nodeadm_secret": oracleNodeadmSecret, "now": ykNow.Format(time.RFC3339),
		"role_id": "role", "secret_id": "secret", "csrs": csrHex, "checks": checks, "scenarios": recs,
	})
}

// mustJSONs: s as a JSON string (a readable, unambiguous name part).
func mustJSONs(s string) string { return string(mustJSON(s)) }

func boolS(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

// vaultSerialHex: Vault's form of a small positive serial.
func vaultSerialHex(n int64) string {
	h := strings.TrimLeft(hex.EncodeToString([]byte{byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)}), "0")
	if len(h)%2 == 1 {
		h = "0" + h
	}
	var parts []string
	for i := 0; i < len(h); i += 2 {
		parts = append(parts, h[i:i+2])
	}
	return strings.Join(parts, ":")
}
