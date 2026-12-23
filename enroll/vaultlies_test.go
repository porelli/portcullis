package main

// Vault's sign and lookup answers are checked, never trusted: every lie
// signOn and lookupIssued refuse, on each path that reaches them (YubiKey
// issue and renewal, browser certificates, node certificates, revoke),
// with a fixed text and the 503 class of the other sign / lookup
// failures (a plain error, never an *opError), and nothing issued or
// revoked. TestLiveCertVault measures what the real roles make.

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"net"
	"net/url"
	"strings"
	"testing"
	"time"
)

// sanExt is a raw subjectAltName extension of the given general names.
func sanExt(t *testing.T, critical bool, names ...asn1.RawValue) pkix.Extension {
	t.Helper()
	v, err := asn1.Marshal(names)
	if err != nil {
		t.Fatal(err)
	}
	return pkix.Extension{Id: oidSubjectAltName, Critical: critical, Value: v}
}

func dnsName(s string) asn1.RawValue {
	return asn1.RawValue{Tag: 2, Class: asn1.ClassContextSpecific, Bytes: []byte(s)}
}

// otherName is an otherName general name (type-id 1.2.3.4, a UTF8String),
// a SAN type x509.Certificate doesn't surface.
func otherName(t *testing.T) asn1.RawValue {
	t.Helper()
	inner, err := asn1.Marshal(struct {
		ID    asn1.ObjectIdentifier
		Value asn1.RawValue `asn1:"explicit,tag:0"`
	}{asn1.ObjectIdentifier{1, 2, 3, 4}, asn1.RawValue{Tag: asn1.TagUTF8String, Bytes: []byte("alice")}})
	if err != nil {
		t.Fatal(err)
	}
	var seq asn1.RawValue
	if _, err := asn1.Unmarshal(inner, &seq); err != nil {
		t.Fatal(err)
	}
	return asn1.RawValue{Tag: 0, Class: asn1.ClassContextSpecific, IsCompound: true, Bytes: seq.Bytes}
}

// nodeFakePKI is nodePKI's fake Vault with its Config.
func nodeFakePKI(t *testing.T) (*fakePKI, *Config) {
	t.Helper()
	fp, cfg := newFakePKI(t)
	fp.cas[mountNode] = newFakeCA(t, "example.org Node CA", nil)
	fp.certs[mountNode] = map[string]*fakeIssued{}
	return fp, cfg
}

type vaultLie struct {
	name string
	// generic: the node path refuses it too (issuer, validity, serial);
	// else only the client roles' shape (clientLeaf, SANs).
	generic bool
	mutate  func(fp *fakePKI, mount string, tmpl *x509.Certificate) *fakeCA
	serial  string
	text    string
}

func vaultLies(t *testing.T) []vaultLie {
	keep := func(f func(*x509.Certificate)) func(*fakePKI, string, *x509.Certificate) *fakeCA {
		return func(_ *fakePKI, _ string, tm *x509.Certificate) *fakeCA { f(tm); return nil }
	}
	elsewhere := newFakeCA(t, "Elsewhere CA", nil)
	return []vaultLie{
		{name: "another CA", generic: true, text: "the certificate isn't issued by %s's CA",
			mutate: func(*fakePKI, string, *x509.Certificate) *fakeCA { return elsewhere }},
		{name: "an impostor with the mount CA's name", generic: true, text: "the certificate isn't issued by %s's CA",
			mutate: func(fp *fakePKI, mount string, _ *x509.Certificate) *fakeCA {
				imp := newFakeCA(t, fp.cas[mount].cert.Subject.CommonName, fp.root)
				if string(imp.cert.RawSubject) != string(fp.cas[mount].cert.RawSubject) {
					t.Fatal("the impostor's DN differs")
				}
				return imp
			}},
		{name: "the other mount's CA", text: "the certificate isn't issued by %s's CA",
			mutate: func(fp *fakePKI, mount string, _ *x509.Certificate) *fakeCA {
				if mount == mountYubiKey {
					return fp.cas[mountBrowser]
				}
				return fp.cas[mountYubiKey]
			}},
		{name: "server auth only", text: "the certificate isn't a client certificate",
			mutate: keep(func(tm *x509.Certificate) { tm.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth} })},
		{name: "client and server auth", text: "the certificate isn't a client certificate",
			mutate: keep(func(tm *x509.Certificate) {
				tm.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}
			})},
		{name: "any extended key usage", text: "the certificate isn't a client certificate",
			mutate: keep(func(tm *x509.Certificate) {
				tm.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageAny}
			})},
		{name: "no extended key usage", text: "the certificate isn't a client certificate",
			mutate: keep(func(tm *x509.Certificate) { tm.ExtKeyUsage = nil })},
		{name: "a CA certificate", text: "the certificate isn't a client certificate",
			mutate: keep(func(tm *x509.Certificate) { tm.IsCA, tm.BasicConstraintsValid = true, true })},
		{name: "keyCertSign", text: "the certificate isn't a client certificate",
			mutate: keep(func(tm *x509.Certificate) { tm.KeyUsage |= x509.KeyUsageCertSign })},
		{name: "cRLSign", text: "the certificate isn't a client certificate",
			mutate: keep(func(tm *x509.Certificate) { tm.KeyUsage |= x509.KeyUsageCRLSign })},
		{name: "code signing beside client auth", text: "the certificate isn't a client certificate",
			mutate: keep(func(tm *x509.Certificate) {
				tm.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageCodeSigning}
			})},
		{name: "email protection beside client auth", text: "the certificate isn't a client certificate",
			mutate: keep(func(tm *x509.Certificate) {
				tm.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageEmailProtection}
			})},
		{name: "an unknown extended key usage", text: "the certificate isn't a client certificate",
			mutate: keep(func(tm *x509.Certificate) { tm.UnknownExtKeyUsage = []asn1.ObjectIdentifier{{1, 2, 3, 4}} })},
		{name: "client auth twice", text: "the certificate isn't a client certificate",
			mutate: keep(func(tm *x509.Certificate) {
				tm.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageClientAuth}
			})},
		{name: "any extended key usage only", text: "the certificate isn't a client certificate",
			mutate: keep(func(tm *x509.Certificate) { tm.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageAny} })},
		{name: "an empty extended key usage", text: "the certificate isn't a client certificate",
			mutate: keep(func(tm *x509.Certificate) {
				tm.ExtKeyUsage = nil
				tm.ExtraExtensions = append(tm.ExtraExtensions, pkix.Extension{Id: asn1.ObjectIdentifier{2, 5, 29, 37}, Value: []byte{0x30, 0x00}})
			})},
		{name: "an extra DNS name", text: "the certificate names other alternative names",
			mutate: keep(func(tm *x509.Certificate) { tm.DNSNames = append(tm.DNSNames, "evil.example.org") })},
		{name: "another DNS name only", text: "the certificate names other alternative names",
			mutate: keep(func(tm *x509.Certificate) { tm.DNSNames = []string{"bob"} })},
		{name: "no DNS name where Vault adds the CN", text: "the certificate names other alternative names",
			mutate: keep(func(tm *x509.Certificate) { tm.DNSNames = nil })},
		{name: "an email name", text: "the certificate names other alternative names",
			mutate: keep(func(tm *x509.Certificate) { tm.EmailAddresses = []string{"alice@example.org"} })},
		{name: "an IP name", text: "the certificate names other alternative names",
			mutate: keep(func(tm *x509.Certificate) { tm.IPAddresses = []net.IP{net.IPv4(127, 0, 0, 1)} })},
		{name: "a URI name", text: "the certificate names other alternative names",
			mutate: keep(func(tm *x509.Certificate) { tm.URIs = []*url.URL{{Scheme: "spiffe", Host: "x", Path: "/alice"}} })},
		{name: "an otherName beside the CN", text: "the certificate names other alternative names",
			mutate: keep(func(tm *x509.Certificate) {
				tm.DNSNames = nil
				tm.ExtraExtensions = []pkix.Extension{sanExt(t, false, dnsName("alice"), otherName(t))}
			})},
		{name: "a critical SAN extension", text: "the certificate names other alternative names",
			mutate: keep(func(tm *x509.Certificate) {
				tm.DNSNames = nil
				tm.ExtraExtensions = []pkix.Extension{sanExt(t, true, dnsName("alice"))}
			})},
		{name: "not valid for 10 more minutes", generic: true, text: "the certificate's validity isn't the one asked for",
			mutate: keep(func(tm *x509.Certificate) { tm.NotBefore = time.Now().Add(10 * time.Minute) })},
		{name: "expired", generic: true, text: "the certificate's validity isn't the one asked for",
			mutate: keep(func(tm *x509.Certificate) {
				tm.NotBefore, tm.NotAfter = time.Now().Add(-2*time.Hour), time.Now().Add(-time.Hour)
			})},
		{name: "10 minutes longer than asked", generic: true, text: "the certificate's validity isn't the one asked for",
			mutate: keep(func(tm *x509.Certificate) { tm.NotAfter = tm.NotAfter.Add(10 * time.Minute) })},
		{name: "serial_number of another certificate", generic: true, serial: "01:02", text: "serial_number isn't the certificate's"},
		{name: "no serial_number", generic: true, serial: "-", text: "serial_number isn't the certificate's"},
	}
}

func (fp *fakePKI) setLie(mount string, l vaultLie) {
	fp.mu.Lock()
	defer fp.mu.Unlock()
	fp.lie, fp.lieSerial = nil, l.serial
	if l.mutate != nil {
		fp.lie = func(tm *x509.Certificate) *fakeCA { return l.mutate(fp, mount, tm) }
	}
}

// refusedLie checks err is the lie's fixed text on mount, in the 503
// class, with no Vault body in it.
func refusedLie(t *testing.T, path string, l vaultLie, mount string, err error) {
	t.Helper()
	want := "vault sign on " + mount + ": " + strings.ReplaceAll(l.text, "%s", mount)
	if err == nil || err.Error() != want || statusOf(err) != 0 {
		t.Errorf("%s, %s: %v (status %d), want %q (503)", path, l.name, err, statusOf(err), want)
	}
}

func TestSignOnRefusesVaultLies(t *testing.T) {
	logs := captureLog(t)
	ctx := context.Background()
	for _, l := range vaultLies(t) {
		fp, cfg := newFakePKI(t)
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		csr := csrPEMFor(t, "alice", k)
		cur, _ := fp.issue(mountYubiKey, "alice", &k.PublicKey, time.Now().Add(24*time.Hour), false)
		before := len(fp.certs[mountYubiKey]) + len(fp.certs[mountBrowser])

		fp.setLie(mountYubiKey, l)
		_, err := cfg.issueYubiKeyCert(ctx, "alice", csr)
		refusedLie(t, "issue", l, mountYubiKey, err)
		_, err = cfg.renewYubiKeyCert(ctx, "alice", pemCert(cur), csr)
		refusedLie(t, "renew", l, mountYubiKey, err)
		fp.setLie(mountBrowser, l)
		_, err = cfg.issueBrowserCert(ctx, "alice", 5, 30, 0)
		refusedLie(t, "browser", l, mountBrowser, err)
		// The fake stores what it signed: 3 signs, none handed out.
		if n := len(fp.certs[mountYubiKey]) + len(fp.certs[mountBrowser]) - before; n != 3 {
			t.Errorf("%s: %d signs, want 3", l.name, n)
		}
	}
	if s := logs.String(); strings.Contains(s, "certificate ") && strings.Contains(s, " for alice") {
		t.Errorf("a lie was logged as issued:\n%s", s)
	}
}

// nodeRoles: the five roles enroll signs, each with a CN it may hold,
// whether nodeadm's bearer signs it, and its usages (scripts/lib/pki.sh:
// client_flag=true, server_flag the 5th argument of _pki_write_node_role).
var nodeRoles = []struct {
	role, cn string
	nodeadm  bool
	server   bool
}{
	{roleNodeWorker, "w1.node.portcullis.internal", false, true},
	{roleNodeControl, controlCN, false, false},
	{roleNodeCluster, "c1.cluster.portcullis.internal", true, true},
	{roleNodeFrontdoor, frontdoorCN, true, false},
	{roleNodeNodeadm, nodeadmCN, true, true},
}

// nodeShapeLies: the leaves a node role must not take — a CA, or other
// extended key usages than exactly the role's (server: client and
// server auth, else client auth only).
func nodeShapeLies(server bool) []vaultLie {
	keep := func(f func(*x509.Certificate)) func(*fakePKI, string, *x509.Certificate) *fakeCA {
		return func(_ *fakePKI, _ string, tm *x509.Certificate) *fakeCA { f(tm); return nil }
	}
	const ca, usage = "vault returned a CA certificate", "vault returned a certificate with the wrong key usage"
	eku := func(u ...x509.ExtKeyUsage) func(*x509.Certificate) {
		return func(tm *x509.Certificate) { tm.ExtKeyUsage = u }
	}
	cs := []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
	if !server {
		cs = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	}
	other := []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	if !server {
		other = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
	}
	with := func(u ...x509.ExtKeyUsage) []x509.ExtKeyUsage {
		return append(append([]x509.ExtKeyUsage{}, cs...), u...)
	}
	return []vaultLie{
		{name: "a CA certificate", text: ca, mutate: keep(func(tm *x509.Certificate) { tm.IsCA, tm.BasicConstraintsValid = true, true })},
		{name: "a CA certificate with path length 0", text: ca, mutate: keep(func(tm *x509.Certificate) {
			tm.IsCA, tm.BasicConstraintsValid, tm.MaxPathLenZero = true, true, true
		})},
		{name: "keyCertSign", text: ca, mutate: keep(func(tm *x509.Certificate) { tm.KeyUsage |= x509.KeyUsageCertSign })},
		{name: "cRLSign", text: ca, mutate: keep(func(tm *x509.Certificate) { tm.KeyUsage |= x509.KeyUsageCRLSign })},
		{name: "keyCertSign and CA:false", text: ca, mutate: keep(func(tm *x509.Certificate) {
			tm.KeyUsage |= x509.KeyUsageCertSign
			tm.BasicConstraintsValid = true
		})},
		{name: "server auth only", text: usage, mutate: keep(eku(x509.ExtKeyUsageServerAuth))},
		{name: "the other role shape", text: usage, mutate: keep(eku(other...))},
		{name: "an extra extended key usage", text: usage, mutate: keep(eku(with(x509.ExtKeyUsageCodeSigning)...))},
		{name: "any extended key usage", text: usage, mutate: keep(eku(with(x509.ExtKeyUsageAny)...))},
		{name: "any extended key usage only", text: usage, mutate: keep(eku(x509.ExtKeyUsageAny))},
		{name: "an unknown extended key usage", text: usage, mutate: keep(func(tm *x509.Certificate) {
			tm.UnknownExtKeyUsage = []asn1.ObjectIdentifier{{1, 2, 3, 4}}
		})},
		{name: "client auth twice", text: usage, mutate: keep(eku(with(x509.ExtKeyUsageClientAuth)...))},
		{name: "no extended key usage", text: usage, mutate: keep(eku())},
	}
}

// nodeSANLies: the SANs a node role must not take — anything but one
// non-critical SAN extension holding only DNS:<san> (the CN, or
// node-nodeadm's alt name).
func nodeSANLies(t *testing.T, cn, san string) []vaultLie {
	keep := func(f func(*x509.Certificate)) func(*fakePKI, string, *x509.Certificate) *fakeCA {
		return func(_ *fakePKI, _ string, tm *x509.Certificate) *fakeCA { f(tm); return nil }
	}
	const text = "the certificate names other alternative names"
	raw := func(critical bool, names ...asn1.RawValue) func(*x509.Certificate) {
		return func(tm *x509.Certificate) {
			tm.DNSNames = nil
			tm.ExtraExtensions = []pkix.Extension{sanExt(t, critical, names...)}
		}
	}
	return []vaultLie{
		{name: "no SAN", text: text, mutate: keep(func(tm *x509.Certificate) { tm.DNSNames = nil })},
		{name: "an extra DNS name", text: text, mutate: keep(func(tm *x509.Certificate) { tm.DNSNames = append(tm.DNSNames, "evil.example.org") })},
		{name: "another DNS name only", text: text, mutate: keep(func(tm *x509.Certificate) { tm.DNSNames = []string{"evil.example.org"} })},
		{name: "the CN beside", text: text, mutate: keep(func(tm *x509.Certificate) { tm.DNSNames = []string{san, cn} })},
		{name: "the name in upper case", text: text, mutate: keep(func(tm *x509.Certificate) { tm.DNSNames = []string{strings.ToUpper(san)} })},
		{name: "an IP name beside", text: text, mutate: keep(func(tm *x509.Certificate) { tm.IPAddresses = []net.IP{net.IPv4(10, 0, 0, 1)} })},
		{name: "a URI name beside", text: text, mutate: keep(func(tm *x509.Certificate) { tm.URIs = []*url.URL{{Scheme: "spiffe", Host: "x"}} })},
		{name: "an email name beside", text: text, mutate: keep(func(tm *x509.Certificate) { tm.EmailAddresses = []string{"a@example.org"} })},
		{name: "an otherName only", text: text, mutate: keep(raw(false, otherName(t)))},
		{name: "an otherName beside", text: text, mutate: keep(raw(false, dnsName(san), otherName(t)))},
		{name: "a critical SAN extension", text: text, mutate: keep(raw(true, dnsName(san)))},
	}
}

func TestNodeSignRefusesVaultLies(t *testing.T) {
	ctx := context.Background()
	for _, r := range nodeRoles {
		san := r.cn
		if r.role == roleNodeNodeadm {
			san = nodeadmSAN
		}
		lies := append(nodeShapeLies(r.server), nodeSANLies(t, r.cn, san)...)
		for _, l := range vaultLies(t) {
			if l.generic {
				lies = append(lies, l)
			}
		}
		for _, l := range lies {
			fp, cfg := nodeFakePKI(t)
			fp.setLie(mountNode, l)
			_, err := cfg.signNodeCert(ctx, r.role, r.cn, makeNodeCSR(t, csrOpts{cn: r.cn}), r.nodeadm)
			refusedLie(t, "node "+r.role, l, mountNode, err)
		}
	}
}

// TestNodeSignShapes: what a node role takes — the role's usages in
// either order (compared as a set), CA:false spelled out, digital
// signature with key agreement — and that it still takes the role's own.
func TestNodeSignShapes(t *testing.T) {
	ctx := context.Background()
	for _, r := range nodeRoles {
		for _, l := range []vaultLie{
			{name: "Vault's shape"},
			{name: "client auth before server auth", mutate: func(_ *fakePKI, _ string, tm *x509.Certificate) *fakeCA {
				if r.server {
					tm.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}
				}
				return nil
			}},
			{name: "CA:false", mutate: func(_ *fakePKI, _ string, tm *x509.Certificate) *fakeCA {
				tm.BasicConstraintsValid = true
				return nil
			}},
			{name: "key agreement", mutate: func(_ *fakePKI, _ string, tm *x509.Certificate) *fakeCA {
				tm.KeyUsage |= x509.KeyUsageKeyAgreement
				return nil
			}},
		} {
			fp, cfg := nodeFakePKI(t)
			fp.setLie(mountNode, l)
			res, err := cfg.signNodeCert(ctx, r.role, r.cn, makeNodeCSR(t, csrOpts{cn: r.cn}), r.nodeadm)
			if err != nil {
				t.Errorf("%s, %s: %v", r.role, l.name, err)
				continue
			}
			leaf, err := parsePresented(res.PEM)
			if err != nil || leaf.IsCA || !exactEKU(leaf, nodeRoleEKU(r.role)) {
				t.Errorf("%s, %s: %v %+v", r.role, l.name, err, leaf)
			}
		}
	}
	// nodeRoleEKU is pki.sh's: no usages for any other role.
	for _, role := range []string{"node-link", "client-cert", "browser-cert", ""} {
		if nodeRoleEKU(role) != nil {
			t.Errorf("nodeRoleEKU(%q) = %v", role, nodeRoleEKU(role))
		}
	}
}

// The edges the checks allow: a NotBefore up to 5 min ahead (clock skew)
// and a NotAfter up to 5 min past the requested ttl.
func TestSignOnAllowsClockSkew(t *testing.T) {
	ctx := context.Background()
	for _, l := range []vaultLie{
		{name: "4 minutes ahead", mutate: func(_ *fakePKI, _ string, tm *x509.Certificate) *fakeCA {
			tm.NotBefore = time.Now().Add(4 * time.Minute)
			return nil
		}},
		{name: "4 minutes longer", mutate: func(_ *fakePKI, _ string, tm *x509.Certificate) *fakeCA {
			tm.NotAfter = tm.NotAfter.Add(4 * time.Minute)
			return nil
		}},
	} {
		fp, cfg := newFakePKI(t)
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		fp.setLie(mountYubiKey, l)
		if _, err := cfg.issueYubiKeyCert(ctx, "alice", csrPEMFor(t, "alice", k)); err != nil {
			t.Errorf("%s: %v", l.name, err)
		}
	}
}

// TestVaultCNSAN: exactly the client roles' SANs, as Vault 2.2.2 makes
// them (TestLiveCertVault): DNS:<cn> when cn is a hostname, else none.
func TestVaultCNSAN(t *testing.T) {
	ca := newFakeCA(t, "CA", nil)
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leaf := func(cn string, dns []string, extra ...pkix.Extension) *x509.Certificate {
		tm := &x509.Certificate{SerialNumber: nextSerial(), Subject: pkix.Name{CommonName: cn}, DNSNames: dns,
			NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour), ExtraExtensions: extra,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
		der, err := x509.CreateCertificate(rand.Reader, tm, ca.cert, &k.PublicKey, ca.key)
		if err != nil {
			t.Fatal(err)
		}
		c, _ := x509.ParseCertificate(der)
		return c
	}
	for _, c := range []struct {
		cn   string
		dns  []string
		want bool
	}{
		{"alice", []string{"alice"}, true},
		{"alice", nil, false},
		{"alice", []string{"alice", "alice"}, false},
		{"alice", []string{"Alice"}, false},
		{"a.b", []string{"a.b"}, true},
		{"a.b.", []string{"a.b."}, true},
		{"1", []string{"1"}, true},
		{"bob-1", []string{"bob-1"}, true},
		{"a_b", nil, true},
		{"a_b", []string{"a_b"}, false},
		{"a-", nil, true},
		{"a-", []string{"a-"}, false},
		{"-a", nil, true},
		{"a..b", nil, true},
	} {
		if got := vaultCNSAN(leaf(c.cn, c.dns), c.cn); got != c.want {
			t.Errorf("cn %q dns %q: %v, want %v", c.cn, c.dns, got, c.want)
		}
	}
	if vaultCNSAN(leaf("a_b", nil, sanExt(t, false, otherName(t))), "a_b") {
		t.Error("a_b with an otherName-only SAN accepted")
	}
}

// TestLookupIssuedRefusesOtherSerial: a cert/<s> answer holding another
// serial's certificate is an error on every path, and nothing is revoked
// or signed.
func TestLookupIssuedRefusesOtherSerial(t *testing.T) {
	ctx := context.Background()
	fp, cfg := newFakePKI(t)
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	a, sa := fp.issue(mountYubiKey, "alice", &k.PublicKey, time.Now().Add(24*time.Hour), false)
	b, sb := fp.issue(mountYubiKey, "alice", &k.PublicKey, time.Now().Add(24*time.Hour), false)
	fp.mu.Lock()
	fp.certs[mountYubiKey][sa].cert = b // cert/<sa> answers b
	fp.mu.Unlock()
	want := "pki_int/cert/" + sa + ": vault returned another certificate"

	err := cfg.revokeCert(ctx, "alice", sa)
	if err == nil || err.Error() != want || statusOf(err) != 0 {
		t.Errorf("revoke: %v (status %d), want %q (503)", err, statusOf(err), want)
	}
	_, err = cfg.renewYubiKeyCert(ctx, "alice", pemCert(a), csrPEMFor(t, "alice", k))
	if err == nil || err.Error() != "renewal lookup: "+want || statusOf(err) != 0 {
		t.Errorf("renew: %v (status %d), want %q (503)", err, statusOf(err), "renewal lookup: "+want)
	}
	if fp.count("PUT pki_int/revoke") != 0 || fp.count("PUT pki_int/sign/") != 0 ||
		fp.certs[mountYubiKey][sa].revoked || fp.certs[mountYubiKey][sb].revoked {
		t.Errorf("something was revoked or signed: %v", fp.callList())
	}
	// A cert/<s> that doesn't parse is the same error, never a guess.
	fp.mu.Lock()
	fp.certs[mountYubiKey][sb].cert = &x509.Certificate{Raw: []byte{0x30, 0x03, 0x02, 0x01, 0x01}}
	fp.mu.Unlock()
	err = cfg.revokeCert(ctx, "alice", sb)
	if err == nil || err.Error() != "pki_int/cert/"+sb+": vault returned another certificate" {
		t.Errorf("unparsable: %v", err)
	}

	// The node revoke reads the same way.
	nfp, ncfg := nodeFakePKI(t)
	nk, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_, n1 := nfp.issue(mountNode, "w1.node.portcullis.internal", &nk.PublicKey, nfp.cas[mountNode].cert.NotAfter, false)
	n2c, _ := nfp.issue(mountNode, "w2.node.portcullis.internal", &nk.PublicKey, nfp.cas[mountNode].cert.NotAfter, false)
	nfp.mu.Lock()
	nfp.certs[mountNode][n1].cert = n2c
	nfp.mu.Unlock()
	err = ncfg.revokeNodeCert(ctx, n1, false)
	if err == nil || err.Error() != "pki_node/cert/"+n1+": vault returned another certificate" || nfp.count("PUT pki_node/revoke") != 0 {
		t.Errorf("node revoke: %v, calls %v", err, nfp.callList())
	}
}

// TestRevokeNeedsVaultsConfirmation: a revoke counts only when Vault's
// answer confirms it (state revoked, a positive revocation_time); else
// 503 "revocation not confirmed by Vault; try again" and no "revoked"
// line. A rotate answer without success true is only the WARNING.
func TestRevokeNeedsVaultsConfirmation(t *testing.T) {
	ctx := context.Background()
	for _, body := range []string{
		`{"data":{"revocation_time":1767225600}}`,
		`{"data":{"revocation_time":1767225600,"state":"active"}}`,
		`{"data":{"revocation_time":0,"state":"revoked"}}`,
		`{"data":{"revocation_time":-5,"state":"revoked"}}`,
		`{"data":{"revocation_time":"1767225600","state":"revoked"}}`,
		`{"data":{"revocation_time":1.5,"state":"revoked"}}`,
		`{"data":{"state":"revoked"}}`,
		`{"data":null}`,
		`{}`,
	} {
		logs := captureLog(t)
		fp, cfg := newFakePKI(t)
		_, s := fp.issue(mountYubiKey, "alice", nil, time.Now().Add(24*time.Hour), false)
		fp.lieRevoke = body
		err := cfg.revokeCert(ctx, "alice", s)
		var oe *opError
		if !errors.As(err, &oe) || oe.status != 503 || oe.msg != "revocation not confirmed by Vault; try again" {
			t.Errorf("revoke answer %s: %v", body, err)
		}
		if strings.Contains(logs.String(), "revoked ") || fp.count("GET pki_int/crl/rotate") != 0 {
			t.Errorf("revoke answer %s: logged as revoked or rotated:\n%s", body, logs.String())
		}

		nfp, ncfg := nodeFakePKI(t)
		_, ns := nfp.issue(mountNode, "w1.node.portcullis.internal", nil, nfp.cas[mountNode].cert.NotAfter, false)
		nfp.lieRevoke = body
		err = ncfg.revokeNodeCert(ctx, ns, false)
		if !errors.As(err, &oe) || oe.status != 503 || oe.msg != "revocation not confirmed by Vault; try again" {
			t.Errorf("node revoke answer %s: %v", body, err)
		}
	}
	for _, body := range []string{`{"data":{"success":false}}`, `{"data":{"success":"true"}}`, `{"data":{}}`, `{"data":null}`} {
		logs := captureLog(t)
		fp, cfg := newFakePKI(t)
		_, s := fp.issue(mountYubiKey, "alice", nil, time.Now().Add(24*time.Hour), false)
		fp.lieRotate = body
		if err := cfg.revokeCert(ctx, "alice", s); err != nil {
			t.Errorf("rotate answer %s: %v", body, err)
		}
		want := "WARNING: pki_int/crl/rotate after revoking " + s + " failed (the delta CRL catches up within 2 min): vault did not confirm the rotation\n"
		lg := logs.String()
		i, j := strings.Index(lg, "revoked yubikey certificate "+s+" of alice\n"), strings.Index(lg, want)
		if i < 0 || j < i {
			t.Errorf("rotate answer %s: log\n%s", body, logs.String())
		}
	}
}

// TestRevokeExpiredIs409: a certificate that expired more than signSkew
// ago (by enroll's clock) is refused 409 before any revoke is asked —
// Vault 2.2.2 refuses to put it on the CRL, so a revoke would never be
// confirmed. Within the margin (a verifier's clock may be behind
// enroll's) Vault is always asked: a confirmed revoke is nil (rotated,
// logged), and only Vault's own exact "already expired" answer is the
// 409, and only when enroll's clock puts the certificate within signSkew
// of its end (a valid certificate is never answered "expired": 503); any
// other shape of it stays the 503. Already revoked still wins (204). The
// same for the node revoke.
func TestRevokeExpiredIs409(t *testing.T) {
	ctx := context.Background()
	const text = "the certificate has expired, and Vault doesn't revoke expired certificates"
	is409 := func(err error) bool {
		var oe *opError
		return errors.As(err, &oe) && oe.status == 409 && oe.msg == text
	}
	is503 := func(err error) bool {
		var oe *opError
		return errors.As(err, &oe) && oe.status == 503 && oe.msg == "revocation not confirmed by Vault; try again"
	}
	warn := func(serial string) string {
		return "certificate with serial " + serial + " already expired; refusing to add to CRL"
	}
	expiredAnswer := func(s string) string { return `{"data":null,"warnings":["` + warn(s) + `"]}` }

	// The clock edges, YubiKey (pki_int), browser (pki_file) and node
	// (pki_node): now − NotAfter, Vault's answer (raw body, "" = the
	// confirmed default), whether Vault is asked, the outcome.
	notAfter := time.Now().Add(time.Hour).Truncate(time.Second)
	edges := []struct {
		name   string
		offset time.Duration
		vault  bool
		body   func(string) string
		want   func(error) bool
		label  string
	}{
		{"NotAfter − 6 min, Vault says expired", -6 * time.Minute, true, expiredAnswer, is503, "503"},
		{"NotAfter − 5 min − 1 ns, Vault says expired", -signSkew - time.Nanosecond, true, expiredAnswer, is503, "503"},
		{"NotAfter − 5 min, Vault says expired", -signSkew, true, expiredAnswer, is409, "409"},
		{"NotAfter − 1 min", -time.Minute, true, nil, func(e error) bool { return e == nil }, "nil"},
		{"NotAfter − 1 min, Vault says expired", -time.Minute, true, expiredAnswer, is409, "409"},
		{"NotAfter", 0, true, nil, func(e error) bool { return e == nil }, "nil"},
		{"NotAfter + 1 min, confirmed", time.Minute, true, nil, func(e error) bool { return e == nil }, "nil"},
		{"NotAfter + 1 min, Vault says expired", time.Minute, true, expiredAnswer, is409, "409"},
		{"NotAfter + 5 min, Vault says expired", signSkew, true, expiredAnswer, is409, "409"},
		{"NotAfter + 5 min + 1 ns", signSkew + time.Nanosecond, false, nil, is409, "409"},
		{"NotAfter + 6 min", 6 * time.Minute, false, nil, is409, "409"},
	}
	for _, mount := range []string{mountYubiKey, mountBrowser, mountNode} {
		for _, e := range edges {
			logs := captureLog(t)
			fp, cfg := nodeFakePKI(t)
			cn := "alice"
			if mount == mountNode {
				cn = "w1.node.portcullis.internal"
			}
			_, s := fp.issue(mount, cn, nil, notAfter, false)
			cfg.now = func() time.Time { return notAfter.Add(e.offset) }
			if e.body != nil {
				fp.lieRevoke = e.body(s)
			}
			var err error
			if mount == mountNode {
				err = cfg.revokeNodeCert(ctx, s, false)
			} else {
				err = cfg.revokeCert(ctx, "alice", s)
			}
			if !e.want(err) {
				t.Errorf("%s %s: %v, want %s", mount, e.name, err, e.label)
			}
			asked := fp.count("PUT "+mount+"/revoke") == 1
			if asked != e.vault || fp.count("PUT ") > 1 {
				t.Errorf("%s %s: revoke asked %v, want %v (%v)", mount, e.name, asked, e.vault, fp.callList())
			}
			ok := err == nil
			if rotated := fp.count("GET "+mount+"/crl/rotate") == 1; rotated != ok {
				t.Errorf("%s %s: rotated %v (%v)", mount, e.name, rotated, fp.callList())
			}
			if logged := strings.Contains(logs.String(), "revoked "); logged != ok {
				t.Errorf("%s %s: \"revoked\" logged %v\n%s", mount, e.name, logged, logs.String())
			}
		}
	}

	// Expired long ago and already revoked: nil, nothing asked.
	fp, cfg := newFakePKI(t)
	_, gone := fp.issue(mountYubiKey, "alice", nil, time.Now().Add(-time.Hour), true)
	if err := cfg.revokeCert(ctx, "alice", gone); err != nil || fp.count("PUT ") != 0 {
		t.Errorf("expired and already revoked: %v (%v)", err, fp.callList())
	}

	// The race: Vault says it expired meanwhile.
	for _, c := range []struct {
		name  string
		body  func(s string) string
		want  func(error) bool
		label string
	}{
		{"a valid certificate", func(s string) string { return `{"data":null,"warnings":["` + warn(s) + `"]}` }, is503, "503"},
		{"data null and the warning", func(s string) string { return `{"data":null,"warnings":["` + warn(s) + `"]}` }, is409, "409"},
		{"no data and the warning", func(s string) string { return `{"warnings":["` + warn(s) + `"]}` }, is409, "409"},
		{"another serial in the warning", func(string) string { return `{"data":null,"warnings":["` + warn("de:ad") + `"]}` }, is503, "503"},
		{"two warnings", func(s string) string { return `{"data":null,"warnings":["` + warn(s) + `","x"]}` }, is503, "503"},
		{"another warning", func(s string) string { return `{"data":null,"warnings":["` + warn(s) + `."]}` }, is503, "503"},
		{"data beside the warning", func(s string) string {
			return `{"data":{"state":"active"},"warnings":["` + warn(s) + `"]}`
		}, is503, "503"},
	} {
		fp, cfg := newFakePKI(t)
		// One minute from its end (nearExpiry), but a valid certificate
		// a month from it.
		end := time.Now().Add(time.Minute)
		if c.name == "a valid certificate" {
			end = time.Now().Add(30 * 24 * time.Hour)
		}
		_, s := fp.issue(mountYubiKey, "alice", nil, end, false)
		fp.lieRevoke = c.body(s)
		if err := cfg.revokeCert(ctx, "alice", s); !c.want(err) {
			t.Errorf("%s: %v, want %s", c.name, err, c.label)
		}
		if fp.count("GET pki_int/crl/rotate") != 0 {
			t.Errorf("%s: rotated", c.name)
		}
	}

	// The node revoke's race shapes (the edges above cover the rest).
	nfp, ncfg := nodeFakePKI(t)
	_, nr := nfp.issue(mountNode, "w2.node.portcullis.internal", nil, time.Now().Add(time.Minute), false)
	nfp.lieRevoke = `{"data":null,"warnings":["` + warn(nr) + `","x"]}`
	if err := ncfg.revokeNodeCert(ctx, nr, false); !is503(err) {
		t.Errorf("node, two warnings: %v", err)
	}
	_, nv := nfp.issue(mountNode, "w3.node.portcullis.internal", nil, time.Now().Add(30*24*time.Hour), false)
	nfp.lieRevoke = expiredAnswer(nv)
	if err := ncfg.revokeNodeCert(ctx, nv, false); !is503(err) {
		t.Errorf("node, a valid certificate Vault calls expired: %v", err)
	}
}
