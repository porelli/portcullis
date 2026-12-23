package main

// TestLiveCertVault: enroll's certificate paths against a real Vault (the
// compose pin, dev mode is fine) with the real vault/policies/enroll.hcl
// and the real roles of scripts/lib/pki.sh, opt-in like TestLiveSSHVault:
//
//	PORTCULLIS_VAULT_LIVE_ADDR=http://127.0.0.1:8200 PORTCULLIS_VAULT_LIVE_TOKEN=<root> go test -run TestLiveCertVault -v
//
// It makes the CAs the way pki_setup does (root, pki_int and pki_file
// signed by it, pki_node its own root), writes the roles by running
// pki.sh's own _pki_write_role / _pki_write_node_roles with a `vault`
// shim that records each call (so the roles are pki.sh's, verbatim), and
// then works as enroll: YubiKey issue, renewal and revoke, a browser
// certificate and its revoke, node signs and a node revoke — every
// answer through signOn's and lookupIssued's checks, so a check that
// refuses what the real roles make fails here. It also measures the SANs
// the client roles make (vaultCNSAN). It changes the Vault it is pointed
// at: use a throwaway one.

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	vault "github.com/hashicorp/vault/api"
)

// pki.sh's PKI_TTL_ROOT / PKI_TTL_INTERMEDIATE.
const (
	liveRootTTL = "87600h"
	liveIntTTL  = "43800h"
)

// pkiShRoleWrites runs pki.sh's role writers with a recording `vault`
// and returns each `vault write <path> k=v...` as (path, params).
func pkiShRoleWrites(t *testing.T) []struct {
	path   string
	params map[string]any
} {
	t.Helper()
	rec := filepath.Join(t.TempDir(), "calls")
	script := `set -euo pipefail
info() { :; }; ok() { :; }; warn() { :; }; fail() { echo "fail: $*" >&2; exit 1; }
vault() { local a; for a in "$@"; do printf '%s\0' "$a"; done >> "$REC"; printf '\0' >> "$REC"; }
source ../scripts/lib/pki.sh
_pki_write_client_role example.org
_pki_write_browser_role example.org
_pki_write_node_roles
`
	cmd := exec.Command("bash", "-c", script)
	cmd.Env = append(os.Environ(), "REC="+rec, "CLIENT_CERT_TTL=720h")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("pki.sh role writers: %v\n%s", err, out)
	}
	raw, err := os.ReadFile(rec)
	if err != nil {
		t.Fatal(err)
	}
	var out []struct {
		path   string
		params map[string]any
	}
	for _, call := range bytes.Split(bytes.TrimSuffix(raw, []byte{0, 0}), []byte{0, 0}) {
		args := strings.Split(string(call), "\x00")
		if len(args) < 2 || args[0] != "write" {
			t.Fatalf("pki.sh called vault %q", args)
		}
		p := map[string]any{}
		for _, kv := range args[2:] {
			k, v, ok := strings.Cut(kv, "=")
			if !ok {
				t.Fatalf("pki.sh vault write %s: %q", args[1], kv)
			}
			p[k] = v
		}
		out = append(out, struct {
			path   string
			params map[string]any
		}{args[1], p})
	}
	return out
}

func TestLiveCertVault(t *testing.T) {
	addr, tok := os.Getenv("PORTCULLIS_VAULT_LIVE_ADDR"), os.Getenv("PORTCULLIS_VAULT_LIVE_TOKEN")
	if addr == "" || tok == "" {
		t.Skip("PORTCULLIS_VAULT_LIVE_ADDR / PORTCULLIS_VAULT_LIVE_TOKEN not set")
	}
	ctx := context.Background()
	rc, err := vault.NewClient(&vault.Config{Address: addr})
	if err != nil {
		t.Fatal(err)
	}
	rc.SetToken(tok)
	must := func(err error, what string) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
	}
	write := func(path string, body map[string]any) *vault.Secret {
		t.Helper()
		s, err := rc.Logical().Write(path, body)
		must(err, path)
		return s
	}
	sys := rc.Sys()

	// The CAs as pki_setup makes them (scripts/lib/pki.sh).
	mounts, err := sys.ListMounts()
	must(err, "list mounts")
	for _, m := range []struct{ path, ttl string }{{"pki", liveRootTTL}, {"pki_int", liveIntTTL}, {"pki_file", liveIntTTL}, {"pki_node", liveRootTTL}} {
		if _, ok := mounts[m.path+"/"]; ok {
			t.Fatalf("%s is already mounted: point the test at a fresh Vault", m.path)
		}
		must(sys.Mount(m.path, &vault.MountInput{Type: "pki"}), "mount "+m.path)
		must(sys.TuneMount(m.path, vault.MountConfigInput{MaxLeaseTTL: m.ttl}), "tune "+m.path)
	}
	write("pki/root/generate/internal", map[string]any{"common_name": "example.org Root CA", "ttl": liveRootTTL})
	for _, m := range []struct{ mount, cn string }{{"pki_int", "example.org Intermediate CA"}, {"pki_file", "example.org Browser Certificate CA"}} {
		csr := write(m.mount+"/intermediate/generate/internal", map[string]any{"common_name": m.cn}).Data["csr"]
		signed := write("pki/root/sign-intermediate", map[string]any{"csr": csr, "format": "pem_bundle", "ttl": liveIntTTL}).Data["certificate"]
		write(m.mount+"/intermediate/set-signed", map[string]any{"certificate": signed})
	}
	write("pki_node/root/generate/internal", map[string]any{"common_name": "example.org Node CA", "ttl": liveRootTTL, "key_type": "ec", "key_bits": 256})
	roles := pkiShRoleWrites(t)
	var names []string
	for _, r := range roles {
		write(r.path, r.params)
		names = append(names, r.path)
	}
	for _, want := range []string{"pki_int/roles/client-cert", "pki_file/roles/browser-cert", "pki_node/roles/node-worker", "pki_node/roles/node-control", "pki_node/roles/node-nodeadm"} {
		if !slices.Contains(names, want) {
			t.Fatalf("pki.sh wrote %v, no %s", names, want)
		}
	}

	// enroll's AppRole with the real policy.
	pol, err := os.ReadFile("../vault/policies/enroll.hcl")
	must(err, "policy file")
	must(sys.PutPolicy("portcullis-enroll-cert-live", string(pol)), "policy")
	if auths, _ := sys.ListAuth(); auths["approle/"] == nil {
		must(sys.EnableAuthWithOptions("approle", &vault.EnableAuthOptions{Type: "approle"}), "approle")
	}
	write("auth/approle/role/enroll-cert-live", map[string]any{"token_policies": "portcullis-enroll-cert-live", "token_ttl": "1h"})
	rid, err := rc.Logical().Read("auth/approle/role/enroll-cert-live/role-id")
	must(err, "role id")
	sid := write("auth/approle/role/enroll-cert-live/secret-id", nil)
	dir := t.TempDir()
	must(os.WriteFile(filepath.Join(dir, "role-id"), []byte(rid.Data["role_id"].(string)), 0o600), "role-id")
	must(os.WriteFile(filepath.Join(dir, "secret-id"), []byte(sid.Data["secret_id"].(string)), 0o600), "secret-id")
	users := []string{"alice", "a_b", "a.b", "bob-1", "x-"}
	// enroll talks to Vault through a proxy that counts its revoke writes
	// on pki_int.
	target, err := url.Parse(addr)
	must(err, "vault address")
	var revokes atomic.Int64
	fwd := httputil.NewSingleHostReverseProxy(target)
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/pki_int/revoke" && (r.Method == http.MethodPut || r.Method == http.MethodPost) {
			revokes.Add(1)
		}
		fwd.ServeHTTP(w, r)
	}))
	t.Cleanup(proxy.Close)
	cfg := &Config{
		VaultAddr: proxy.URL,
		vault:     newVaultAuth(proxy.URL, "approle", filepath.Join(dir, "role-id"), filepath.Join(dir, "secret-id")),
		CertTTL:   "720h",
		PKIRole:   "client-cert",
		lookupUser: func(u string) (*User, error) {
			if slices.Contains(users, u) {
				return &User{Username: u, Email: u + "@example.org"}, nil
			}
			return nil, errNoUser
		},
	}

	// YubiKey certificates: issue for every username shape (the SANs
	// Vault adds are what vaultCNSAN expects, or signOn would refuse).
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	for _, u := range users {
		res, err := cfg.issueYubiKeyCert(ctx, u, csrPEMFor(t, u, k))
		must(err, "issue for "+u)
		leaf, err := parsePresented(res.PEM)
		must(err, "issued PEM for "+u)
		wantDNS := []string(nil)
		if vaultHostnameRe.MatchString(u) {
			wantDNS = []string{u}
		}
		if !slices.Equal(leaf.DNSNames, wantDNS) || len(leaf.EmailAddresses)+len(leaf.IPAddresses)+len(leaf.URIs) != 0 {
			t.Errorf("%s: SANs dns %q email %q ip %v uri %v, want dns %q", u, leaf.DNSNames, leaf.EmailAddresses, leaf.IPAddresses, leaf.URIs, wantDNS)
		}
		if !clientRoleLeaf(leaf) || leaf.BasicConstraintsValid {
			t.Errorf("%s: basicConstraints %v CA %v, key usage %#x, EKU %v unknown %v", u, leaf.BasicConstraintsValid, leaf.IsCA, int(leaf.KeyUsage), leaf.ExtKeyUsage, leaf.UnknownExtKeyUsage)
		}
		t.Logf("issued %s for %s: DNS SANs %q, %s – %s; basicConstraints %v, key usage %#x, EKU %v", res.Serial, u, leaf.DNSNames,
			leaf.NotBefore.UTC().Format(time.RFC3339), leaf.NotAfter.UTC().Format(time.RFC3339), leaf.BasicConstraintsValid, int(leaf.KeyUsage), leaf.ExtKeyUsage)
	}
	cur, err := cfg.issueYubiKeyCert(ctx, "alice", csrPEMFor(t, "alice", k))
	must(err, "issue")
	renewed, err := cfg.renewYubiKeyCert(ctx, "alice", cur.PEM, csrPEMFor(t, "alice", k))
	must(err, "renew")
	if rl, err := parsePresented(renewed.PEM); err != nil || !clientRoleLeaf(rl) || !vaultCNSAN(rl, "alice") {
		t.Errorf("renewed leaf: %v %+v", err, rl)
	}
	ic, err := cfg.lookupIssued(ctx, mountYubiKey, cur.Serial)
	must(err, "lookup")
	if ic == nil || ic.Revoked {
		t.Fatalf("lookup %s: %+v", cur.Serial, ic)
	}
	must(cfg.revokeCert(ctx, "alice", cur.Serial), "revoke")
	must(cfg.revokeCert(ctx, "alice", cur.Serial), "revoke again (already revoked)")
	if ic, err := cfg.lookupIssued(ctx, mountYubiKey, cur.Serial); err != nil || ic == nil || !ic.Revoked {
		t.Errorf("after revoke: %+v %v", ic, err)
	}
	if _, err := cfg.renewYubiKeyCert(ctx, "alice", cur.PEM, csrPEMFor(t, "alice", k)); statusOf(err) != 403 {
		t.Errorf("renewal with a revoked certificate: %v", err)
	}
	if err := cfg.revokeCert(ctx, "bob-1", renewed.Serial); statusOf(err) != 404 {
		t.Errorf("bob-1 revoking alice's: %v", err)
	}

	// Vault's revoke answer (revokeConfirmed): a revoke, and a revoke of
	// a serial already revoked, both confirm with the original time.
	again, err := cfg.issueYubiKeyCert(ctx, "alice", csrPEMFor(t, "alice", k))
	must(err, "issue")
	first := write("pki_int/revoke", map[string]any{"serial_number": again.Serial})
	second := write("pki_int/revoke", map[string]any{"serial_number": again.Serial})
	if !revokeConfirmed(first) || !revokeConfirmed(second) || first.Data["revocation_time"] != second.Data["revocation_time"] {
		t.Errorf("revoke answers: %v then %v", first.Data, second.Data)
	}
	// An expired certificate within the clock-skew margin: Vault is
	// still asked, and its answer (it refuses to put an expired
	// certificate on the CRL) is the shape revokeRefusedExpired matches,
	// so the revoke is 409, not 503; the certificate stays unrevoked.
	cfg.CertTTL = "2s"
	short, err := cfg.issueYubiKeyCert(ctx, "alice", csrPEMFor(t, "alice", k))
	cfg.CertTTL = "720h"
	must(err, "issue for 2 s")
	time.Sleep(3 * time.Second)
	var oe *opError
	before := revokes.Load()
	if err := cfg.revokeCert(ctx, "alice", short.Serial); !errors.As(err, &oe) || oe.status != 409 {
		t.Errorf("revoking an expired certificate: %v", err)
	}
	if revokes.Load() != before+1 {
		t.Errorf("revoking an expired certificate within the margin didn't ask Vault")
	}
	if ic, err := cfg.lookupIssued(ctx, mountYubiKey, short.Serial); err != nil || ic == nil || ic.Revoked {
		t.Errorf("the expired certificate after the 409: %+v %v", ic, err)
	}
	late := write("pki_int/revoke", map[string]any{"serial_number": short.Serial})
	if !revokeRefusedExpired(late, short.Serial) || revokeConfirmed(late) {
		t.Errorf("Vault's answer to revoking an expired certificate: data %v warnings %q", late.Data, late.Warnings)
	}

	// enroll's own rotate is confirmed (success true) on both mounts.
	must(cfg.rotateCRL(ctx, mountYubiKey), "rotate pki_int")
	must(cfg.rotateCRL(ctx, mountBrowser), "rotate pki_file")

	// A browser certificate and its revoke.
	b, err := cfg.issueBrowserCert(ctx, "alice", 5, 30, 0)
	must(err, "browser certificate")
	if bic, err := cfg.lookupIssued(ctx, mountBrowser, b.Serial); err != nil || bic == nil {
		t.Errorf("browser lookup: %+v %v", bic, err)
	} else if bl, err := x509.ParseCertificate(bic.DER); err != nil || !clientRoleLeaf(bl) || !vaultCNSAN(bl, "alice") || bl.BasicConstraintsValid {
		t.Errorf("browser leaf: %v %+v", err, bl)
	} else {
		t.Logf("browser leaf: DNS SANs %q, basicConstraints %v, key usage %#x, EKU %v", bl.DNSNames, bl.BasicConstraintsValid, int(bl.KeyUsage), bl.ExtKeyUsage)
	}
	must(cfg.revokeCert(ctx, "alice", b.Serial), "browser revoke")
	if ic, err := cfg.lookupIssued(ctx, mountBrowser, b.Serial); err != nil || ic == nil || !ic.Revoked {
		t.Errorf("browser after revoke: %+v %v", ic, err)
	}

	// Node certificates (signOn's issuer, not-a-CA, exact-EKU, validity
	// and serial checks; the node roles' own SAN checks in signNodeCert),
	// every role enroll signs. Each leaf is measured: CA:false or no
	// basicConstraints, no keyCertSign, and the EKUs pki.sh's flags give
	// (client_flag=true; server_flag for worker, cluster and nodeadm) in
	// Vault's own order, server auth first.
	srvCli := []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
	cliOnly := []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	for _, n := range []struct {
		role, cn string
		nodeadm  bool
		eku      []x509.ExtKeyUsage
	}{
		{"node-worker", "w1.node.portcullis.internal", false, srvCli},
		{"node-control", "hub.control", false, cliOnly},
		{"node-cluster", "c1.cluster.portcullis.internal", true, srvCli},
		{"node-frontdoor", "frontdoor.control", true, cliOnly},
		{"node-nodeadm", "nodeadm.control", true, srvCli},
	} {
		res, err := cfg.signNodeCert(ctx, n.role, n.cn, makeNodeCSR(t, csrOpts{cn: n.cn}), n.nodeadm)
		must(err, "node sign "+n.role)
		leaf, err := parsePresented(res.PEM)
		must(err, "node PEM for "+n.role)
		if leaf.IsCA || leaf.KeyUsage&x509.KeyUsageCertSign != 0 || !slices.Equal(leaf.ExtKeyUsage, n.eku) ||
			len(leaf.UnknownExtKeyUsage) != 0 || !exactEKU(leaf, nodeRoleEKU(n.role)) {
			t.Errorf("node %s: CA %v (basicConstraints %v), key usage %#x, EKU %v unknown %v, want EKU %v",
				n.role, leaf.IsCA, leaf.BasicConstraintsValid, int(leaf.KeyUsage), leaf.ExtKeyUsage, leaf.UnknownExtKeyUsage, n.eku)
		}
		wantSAN := n.cn
		if n.role == "node-nodeadm" {
			wantSAN = nodeadmSAN
		}
		if !vaultDNSSAN(leaf, wantSAN) || !slices.Equal(leaf.DNSNames, []string{wantSAN}) ||
			len(leaf.IPAddresses)+len(leaf.URIs)+len(leaf.EmailAddresses) != 0 || leaf.BasicConstraintsValid {
			t.Errorf("node %s: SANs dns %q ip %v uri %v email %q, want only DNS:%s", n.role, leaf.DNSNames, leaf.IPAddresses, leaf.URIs, leaf.EmailAddresses, wantSAN)
		}
		t.Logf("node %s: DNS SANs %q, basicConstraints %v CA %v, key usage %#x, EKU %v", n.role, leaf.DNSNames, leaf.BasicConstraintsValid, leaf.IsCA, int(leaf.KeyUsage), leaf.ExtKeyUsage)
		if n.role == "node-worker" {
			must(cfg.revokeNodeCert(ctx, res.Serial, false), "node revoke")
		}
	}
	// node-link is the CLI's (root token), never enroll's: signNodeCert
	// refuses it before Vault, and enroll's policy has no path for it.
	if _, err := cfg.signNodeCert(ctx, "node-link", "link.control", makeNodeCSR(t, csrOpts{cn: "link.control"}), false); statusOf(err) != 403 {
		t.Errorf("node-link through signNodeCert: %v", err)
	}
	err = cfg.vault.do(func(vc *vault.Client) error {
		_, err := vc.Logical().WriteWithContext(ctx, "pki_node/sign/node-link",
			map[string]interface{}{"csr": makeNodeCSR(t, csrOpts{cn: "link.control"}), "common_name": "link.control"})
		return err
	})
	var re *vault.ResponseError
	if !errors.As(err, &re) || re.StatusCode != 403 {
		t.Errorf("enroll's token signing node-link: %v", err)
	}
}
