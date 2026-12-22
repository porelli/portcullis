package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"embed"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/go-ldap/ldap/v3"
	vault "github.com/hashicorp/vault/api"
)

//go:embed web/*
var webFS embed.FS

var templates *template.Template

type Config struct {
	VaultAddr string
	// vault holds the AppRole login state. It is a pointer so that copies of
	// Config (Server embeds one by value) share the same cached token.
	vault        *vaultAuth
	LDAPUrl      string
	LDAPBaseDN   string
	LDAPBindDN   string
	LDAPBindPass string
	Domain       string
	ListenAddr   string
	CertTTL      string
	PKIRole      string
	// lookupUser replaces the LLDAP lookup (getUser) when set (tests).
	lookupUser func(string) (*User, error)
	// now replaces time.Now when set (tests).
	now func() time.Time
}

// findUser is the LLDAP user (errNoUser when there is none).
func (cfg *Config) findUser(username string) (*User, error) {
	if cfg.lookupUser != nil {
		return cfg.lookupUser(username)
	}
	return cfg.getUser(username)
}

// clockNow is the default for every now hook (the diffharness build tag
// points it at a file clock; production leaves it time.Now).
var clockNow = time.Now

func (cfg *Config) clock() time.Time {
	if cfg.now != nil {
		return cfg.now()
	}
	return clockNow()
}

type User struct {
	Username  string `json:"username"`
	Email     string `json:"email"`
	FirstName string `json:"firstName"`
	LastName  string `json:"lastName"`
	DN        string `json:"dn"`
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

// startupURLProblem is the start-up refusal of a URL setting, "" when it
// is fine: it must parse (url.Parse) and carry no user information. The
// text never holds the value.
func startupURLProblem(name, raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return name + " is not a valid URL"
	}
	if u.User != nil {
		return name + " must not carry user information"
	}
	return ""
}

// ldapURLProblem is startupURLProblem for LLDAP_URL as go-ldap's DialURL
// reads it (parseLDAPURL): an ldapi:// address is not parsed as a URL
// authority — its host is path-unescaped into a socket path and the rest
// (the old ldapi:///<path> form's path too) can reach dial errors — so an
// '@' anywhere in the unescaped remainder (%40 included) is the user
// information there, and a remainder that doesn't unescape is invalid.
func ldapURLProblem(raw string) string {
	const ldapi = "ldapi://"
	if !strings.HasPrefix(raw, ldapi) {
		return startupURLProblem("LLDAP_URL", raw)
	}
	rest, err := url.PathUnescape(raw[len(ldapi):])
	if err != nil {
		return "LLDAP_URL is not a valid URL"
	}
	if strings.Contains(rest, "@") {
		return "LLDAP_URL must not carry user information"
	}
	return ""
}

func loadConfig() Config {
	vaultAddr := envOr("VAULT_ADDR", "http://vault:8200")
	return Config{
		VaultAddr: vaultAddr,
		vault: newVaultAuth(
			vaultAddr,
			envOr("VAULT_APPROLE_MOUNT", "approle"),
			envOr("VAULT_ROLE_ID_FILE", "/run/secrets/portcullis-enroll/role-id"),
			envOr("VAULT_SECRET_ID_FILE", "/run/secrets/portcullis-enroll/secret-id"),
		),
		LDAPUrl:      envOr("LLDAP_URL", "ldap://lldap:3890"),
		LDAPBaseDN:   envOr("LLDAP_BASE_DN", "dc=portcullis,dc=local"),
		LDAPBindDN:   envOr("LLDAP_BIND_DN", "uid=admin,ou=people,dc=portcullis,dc=local"),
		LDAPBindPass: envOr("LLDAP_BIND_PASSWORD", "changeme"),
		Domain:       envOr("PORTCULLIS_DOMAIN", "portcullis.local"),
		ListenAddr:   envOr("LISTEN_ADDR", ":8443"),
		CertTTL:      envOr("CERT_TTL", "720h"),
		PKIRole:      envOr("PKI_ROLE", "client-cert"),
	}
}

// LDAP operations

func (cfg *Config) ldapConn() (*ldap.Conn, error) {
	l, err := ldap.DialURL(cfg.LDAPUrl)
	if err != nil {
		return nil, fmt.Errorf("ldap dial: %w", err)
	}
	err = l.Bind(cfg.LDAPBindDN, cfg.LDAPBindPass)
	if err != nil {
		l.Close()
		return nil, fmt.Errorf("ldap bind: %w", err)
	}
	return l, nil
}

func (cfg *Config) getUser(username string) (*User, error) {
	l, err := cfg.ldapConn()
	if err != nil {
		return nil, err
	}
	defer l.Close()

	result, err := l.Search(ldap.NewSearchRequest(
		"ou=people,"+cfg.LDAPBaseDN,
		ldap.ScopeSingleLevel, ldap.NeverDerefAliases, 1, 0, false,
		fmt.Sprintf("(uid=%s)", ldap.EscapeFilter(username)),
		[]string{"uid", "mail", "givenName", "sn"},
		nil,
	))
	if err != nil {
		return nil, err
	}
	if len(result.Entries) == 0 {
		return nil, fmt.Errorf("%w: %s", errNoUser, username)
	}

	entry := result.Entries[0]
	return &User{
		Username:  entry.GetAttributeValue("uid"),
		Email:     entry.GetAttributeValue("mail"),
		FirstName: entry.GetAttributeValue("givenName"),
		LastName:  entry.GetAttributeValue("sn"),
		DN:        entry.DN,
	}, nil
}

// userGroups: the user's LLDAP groups from two sources, both read on one
// connection: the cn of each group whose member is the user's DN, and the
// memberOf values on the user's own entry (the exact-uid search getUser
// uses). LLDAP v0.6.4 answers the member search with no groups for a uid
// holding a DN-special character (=, comma, +, backslash, a leading #,
// a double quote, ;, <, >: checked against the pinned image), so the
// member search alone can't vouch for those names; memberOf lists every
// group (lldap_*, console and other groups), unescaped, as
// cn=<group>,ou=groups,<base>, and is present (maybe empty) on every
// entry. Fails closed: either search failing, more than one entry, an
// entry without memberOf, or a memberOf value of another shape is an
// error. No entry at all = no groups (the user doesn't exist).
func (cfg *Config) userGroups(username string) ([]string, error) {
	l, err := cfg.ldapConn()
	if err != nil {
		return nil, err
	}
	defer l.Close()
	dn := fmt.Sprintf("uid=%s,ou=people,%s", ldap.EscapeDN(username), cfg.LDAPBaseDN)
	result, err := l.Search(ldap.NewSearchRequest(
		"ou=groups,"+cfg.LDAPBaseDN,
		ldap.ScopeSingleLevel, ldap.NeverDerefAliases, 0, 0, false,
		fmt.Sprintf("(member=%s)", ldap.EscapeFilter(dn)),
		[]string{"cn"},
		nil,
	))
	if err != nil {
		return nil, err
	}
	groups := make([]string, 0, len(result.Entries))
	for _, e := range result.Entries {
		groups = append(groups, e.GetAttributeValue("cn"))
	}
	own, err := l.Search(ldap.NewSearchRequest(
		"ou=people,"+cfg.LDAPBaseDN,
		ldap.ScopeSingleLevel, ldap.NeverDerefAliases, 1, 0, false,
		fmt.Sprintf("(uid=%s)", ldap.EscapeFilter(username)),
		[]string{"memberOf"},
		nil,
	))
	if err != nil {
		return nil, err
	}
	switch len(own.Entries) {
	case 0:
		return groups, nil
	case 1:
	default:
		return nil, errMemberOfEntries
	}
	found := false
	for _, a := range own.Entries[0].Attributes {
		if !strings.EqualFold(a.Name, "memberOf") {
			continue
		}
		found = true
		for _, v := range a.Values {
			g, ok := memberOfGroup(v, cfg.LDAPBaseDN)
			if !ok {
				return nil, errMemberOfValue
			}
			if !slices.Contains(groups, g) {
				groups = append(groups, g)
			}
		}
	}
	if !found {
		return nil, errNoMemberOf
	}
	return groups, nil
}

var (
	errMemberOfEntries = errors.New("ldap: more than one entry for the user (memberOf)")
	errNoMemberOf      = errors.New("ldap: the user's entry has no memberOf attribute")
	errMemberOfValue   = errors.New("ldap: a memberOf value is not cn=<group>,ou=groups,<base>")
)

// memberOfGroup: the group name in an LLDAP memberOf value,
// cn=<name>,ou=groups,<base> (LLDAP writes the name unescaped; "cn=" and
// the suffix compared case-insensitively), or false.
func memberOfGroup(v, base string) (string, bool) {
	const prefix = "cn="
	suffix := ",ou=groups," + base
	if len(v) <= len(prefix)+len(suffix) ||
		!strings.EqualFold(v[:len(prefix)], prefix) ||
		!strings.EqualFold(v[len(v)-len(suffix):], suffix) {
		return "", false
	}
	return v[len(prefix) : len(v)-len(suffix)], true
}

// Vault authentication
//
// enroll authenticates with a least-privilege AppRole (policy
// vault/policies/enroll.hcl, created by ./portcullis vault init): it can only
// sign with the client-cert (pki_int) and browser-cert (pki_file) roles,
// read/list issued certs, revoke and rotate the CRLs. There is no
// static token and no fallback. Tokens are short-lived (1h); vaultAuth logs
// in again shortly before expiry, and immediately when Vault answers 403
// (token revoked, secret-id rotated, Vault re-initialised), so the token
// can never silently expire. The role-id / secret-id files are re-read on
// every login, so rotating them needs no restart.

const tokenRefreshMargin = 5 * time.Minute

type vaultAuth struct {
	addr         string
	mount        string
	roleIDFile   string
	secretIDFile string
	now          func() time.Time

	mu      sync.Mutex
	token   string
	expires time.Time
}

func newVaultAuth(addr, mount, roleIDFile, secretIDFile string) *vaultAuth {
	return &vaultAuth{addr: addr, mount: mount, roleIDFile: roleIDFile, secretIDFile: secretIDFile, now: clockNow}
}

func readSecretFile(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	v := strings.TrimSpace(string(b))
	if v == "" {
		return "", fmt.Errorf("%s is empty", path)
	}
	return v, nil
}

func (a *vaultAuth) newClient() (*vault.Client, error) {
	c, err := vault.NewClient(&vault.Config{Address: a.addr})
	if err != nil {
		return nil, err
	}
	// NewClient picks up VAULT_TOKEN from the environment; never use it.
	c.ClearToken()
	return c, nil
}

// login performs an AppRole login. Caller holds a.mu.
func (a *vaultAuth) login(c *vault.Client) error {
	roleID, err := readSecretFile(a.roleIDFile)
	if err != nil {
		return fmt.Errorf("vault approle role-id: %w (run ./portcullis vault init)", err)
	}
	secretID, err := readSecretFile(a.secretIDFile)
	if err != nil {
		return fmt.Errorf("vault approle secret-id: %w (run ./portcullis vault init)", err)
	}
	secret, err := c.Logical().Write("auth/"+a.mount+"/login", map[string]interface{}{
		"role_id":   roleID,
		"secret_id": secretID,
	})
	if err != nil {
		return fmt.Errorf("vault approle login: %w", err)
	}
	if secret == nil || secret.Auth == nil || secret.Auth.ClientToken == "" {
		return errors.New("vault approle login: response has no token")
	}
	ttl := time.Duration(secret.Auth.LeaseDuration) * time.Second
	if ttl <= 0 {
		ttl = time.Hour // non-expiring token (unexpected): still re-login hourly
	}
	a.token = secret.Auth.ClientToken
	a.expires = a.now().Add(ttl)
	return nil
}

// client returns a Vault client carrying a valid token, logging in first
// if there is none, it is about to expire, or force is set.
func (a *vaultAuth) client(force bool) (*vault.Client, error) {
	c, err := a.newClient()
	if err != nil {
		return nil, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if force || a.token == "" || !a.now().Before(a.expires.Add(-tokenRefreshMargin)) {
		if err := a.login(c); err != nil {
			a.token = ""
			return nil, err
		}
	}
	c.SetToken(a.token)
	return c, nil
}

// do runs fn with an authenticated client, retrying once with a fresh
// login if Vault rejects the cached token with 403.
func (a *vaultAuth) do(fn func(*vault.Client) error) error {
	c, err := a.client(false)
	if err != nil {
		return err
	}
	err = fn(c)
	var re *vault.ResponseError
	if errors.As(err, &re) && re.StatusCode == http.StatusForbidden {
		log.Printf("vault: 403 with cached token, logging in again")
		if c, err = a.client(true); err != nil {
			return err
		}
		err = fn(c)
	}
	return err
}

// Vault PKI operations

// certRecord is one entry of GET /internal/certificates (contract §9.4).
// Serial is Vault's form, the key LIST <mount>/certs returns, as
// `portcullis cert list` and certs/revocation/revoked-serials.txt print it:
// lowercase hex byte pairs joined by ":" (e.g. "1a:2b:…"). Kind is
// certKind(mount): "yubikey" (pki_int) or "browser" (pki_file).
type certRecord struct {
	User      string `json:"user"`
	Serial    string `json:"serial"`
	Kind      string `json:"kind"`
	NotBefore string `json:"not_before"`
	NotAfter  string `json:"not_after"`
	Revoked   bool   `json:"revoked"`
}

func (cfg *Config) issuedCerts(ctx context.Context) ([]certRecord, error) {
	var certs []certRecord
	err := cfg.vault.do(func(vc *vault.Client) error {
		var err error
		certs, err = issuedCertsWith(ctx, vc)
		return err
	})
	return certs, err
}

// issuedCertsWith lists the client certificates both mounts issued
// (pki_int: YubiKey certificates, pki_file: browser certificates; client
// auth only, not a CA, a CN), with Vault's per-certificate revocation
// state. It fails closed: a listed serial that can't be read, parsed or
// whose revocation_time is missing or unreadable fails the whole list, so
// no certificate is ever reported unrevoked by guess.
func issuedCertsWith(ctx context.Context, vc *vault.Client) ([]certRecord, error) {
	out := []certRecord{}
	for _, mount := range certMounts {
		recs, err := mountCertsWith(ctx, vc, mount)
		if err != nil {
			return nil, err
		}
		out = append(out, recs...)
	}
	return out, nil
}

// mountCertsWith lists one mount's client certificates (see issuedCertsWith).
func mountCertsWith(ctx context.Context, vc *vault.Client, mount string) ([]certRecord, error) {
	secret, err := vc.Logical().ListWithContext(ctx, mount+"/certs")
	if err != nil {
		return nil, fmt.Errorf("list %s/certs: %w", mount, err)
	}
	if secret == nil || secret.Data["keys"] == nil {
		return []certRecord{}, nil
	}
	keys, ok := secret.Data["keys"].([]interface{})
	if !ok {
		return nil, fmt.Errorf("list %s/certs: unexpected response shape", mount)
	}
	out := make([]certRecord, 0, len(keys))
	for _, k := range keys {
		serial, ok := k.(string)
		if !ok || serial == "" || strings.ContainsAny(serial, "/?#") {
			return nil, fmt.Errorf("list %s/certs: unexpected key %v", mount, k)
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		cs, err := vc.Logical().ReadWithContext(ctx, mount+"/cert/"+serial)
		if err != nil {
			return nil, fmt.Errorf("read %s/cert/%s: %w", mount, serial, err)
		}
		if cs == nil || cs.Data == nil {
			return nil, fmt.Errorf("read %s/cert/%s: no data", mount, serial)
		}
		certPEM, _ := cs.Data["certificate"].(string)
		block, _ := pem.Decode([]byte(certPEM))
		if block == nil {
			return nil, fmt.Errorf("%s/cert/%s: no certificate", mount, serial)
		}
		parsed, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%s/cert/%s: %w", mount, serial, err)
		}
		if !clientLeaf(parsed) {
			continue // the CA chain, Traefik's server certificate, …
		}
		revoked, err := revocationState(cs.Data["revocation_time"])
		if err != nil {
			return nil, fmt.Errorf("%s/cert/%s: %w", mount, serial, err)
		}
		out = append(out, certRecord{
			User:      strings.ToLower(parsed.Subject.CommonName),
			Serial:    strings.ToLower(serial),
			Kind:      certKind(mount),
			NotBefore: parsed.NotBefore.UTC().Format(time.RFC3339),
			NotAfter:  parsed.NotAfter.UTC().Format(time.RFC3339),
			Revoked:   revoked,
		})
	}
	return out, nil
}

// clientLeaf: what the client-cert and browser-cert roles issue
// (client_flag only, a CN, not a CA).
func clientLeaf(c *x509.Certificate) bool {
	if c.IsCA || c.Subject.CommonName == "" {
		return false
	}
	client := false
	for _, u := range c.ExtKeyUsage {
		switch u {
		case x509.ExtKeyUsageClientAuth:
			client = true
		case x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageAny:
			return false
		}
	}
	return client
}

// revocationState reads Vault's revocation_time (0 = not revoked). A
// missing or unexpected value is an error, never "not revoked".
func revocationState(v any) (bool, error) {
	switch rt := v.(type) {
	case json.Number:
		n, err := rt.Int64()
		if err != nil {
			return false, fmt.Errorf("revocation_time %q unreadable", rt)
		}
		return n != 0, nil
	case float64:
		return rt != 0, nil
	case int64:
		return rt != 0, nil
	case int:
		return rt != 0, nil
	default:
		return false, fmt.Errorf("revocation_time missing or unreadable (%T)", v)
	}
}

var oidEmailAddress = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 1}

// supportedCSRKey: the public keys enroll asks Vault to sign (RSA, ECDSA
// P-256 / P-384 / P-521, Ed25519). Go also parses and verifies P-224 and
// ML-DSA CSRs; those, DSA and keys of an unknown algorithm (no parsed key)
// are refused before the signature is checked.
func supportedCSRKey(pub any) bool {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		return true
	case *ecdsa.PublicKey:
		return k.Curve == elliptic.P256() || k.Curve == elliptic.P384() || k.Curve == elliptic.P521()
	case ed25519.PublicKey:
		return true
	}
	return false
}

// validateCSR parses and verifies a PEM CSR (its key one supportedCSRKey
// admits) and checks that its identity matches the enrolling user: Subject must be exactly CN=<username>,
// optionally with emailAddress=<user's directory email>. SANs are only
// allowed if they are that same email. Returns a client-safe error.
func validateCSR(csrPEM, username, email string) error {
	block, _ := pem.Decode([]byte(csrPEM))
	if block == nil || block.Type != "CERTIFICATE REQUEST" && block.Type != "NEW CERTIFICATE REQUEST" {
		return errors.New("csr is not a PEM certificate request")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return errors.New("csr could not be parsed")
	}
	if !supportedCSRKey(csr.PublicKey) {
		return errors.New("csr key type is not supported")
	}
	if err := csr.CheckSignature(); err != nil {
		return errors.New("csr signature is invalid")
	}
	if csr.Subject.CommonName != username {
		return errors.New("csr common name does not match username")
	}
	sawCN := false
	for _, n := range csr.Subject.Names {
		switch {
		case n.Type.Equal(asn1.ObjectIdentifier{2, 5, 4, 3}):
			if sawCN {
				return errors.New("csr has multiple common names")
			}
			sawCN = true
		case n.Type.Equal(oidEmailAddress):
			v, _ := n.Value.(string)
			if email == "" || !strings.EqualFold(v, email) {
				return errors.New("csr emailAddress does not match the user's email")
			}
		default:
			return fmt.Errorf("csr subject has unexpected attribute %s", n.Type)
		}
	}
	if len(csr.DNSNames) > 0 || len(csr.IPAddresses) > 0 || len(csr.URIs) > 0 {
		return errors.New("csr must not contain DNS/IP/URI subject alternative names")
	}
	for _, e := range csr.EmailAddresses {
		if email == "" || !strings.EqualFold(e, email) {
			return errors.New("csr email SAN does not match the user's email")
		}
	}
	return nil
}

func render(w http.ResponseWriter, name string, data any) {
	if err := templates.ExecuteTemplate(w, name, data); err != nil {
		log.Printf("template %s: %v", name, err)
	}
}

// Server is enroll's public listener: only the setup links (/invite/*)
// and /healthz (contract §9.4; enroll's old certificate site is gone).
type Server struct {
	cfg Config
}

func (s *Server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	w.Write([]byte("ok\n"))
}

// publicMux is the public listener's mux: /healthz and the invite pages,
// nothing else (Traefik routes only /invite/* there, enroll-invite).
func publicMux(srv *Server, inv *inviteService) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", srv.handleHealthz)
	inv.register(mux)
	return mux
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "invite" {
		os.Exit(runInviteCommand(os.Args[2:]))
	}
	cfg := loadConfig()
	// A URL setting that doesn't parse or carries user information is
	// refused before anything else: its raw value (a password) would reach
	// log lines and error texts (url.Parse's error quotes it, vault/api's
	// ResponseError prints the URL with its password). Never the value.
	for _, p := range []string{
		startupURLProblem("VAULT_ADDR", cfg.VaultAddr),
		ldapURLProblem(cfg.LDAPUrl),
		startupURLProblem("KEYCLOAK_URL", envOr("KEYCLOAK_URL", "http://keycloak:8080")),
	} {
		if p != "" {
			log.Fatal(p)
		}
	}
	srv := &Server{cfg: cfg}

	var err error
	templates, err = template.ParseFS(webFS, "web/*.html")
	if err != nil {
		log.Fatalf("Failed to parse templates: %v", err)
	}

	// One-time invites (invite.go): public /invite/* on this port, the
	// Keycloak-only OIDC endpoints and the invite / certificate API on
	// ports Traefik does not route.
	secretDir := envOr("ENROLL_SECRETS_DIR", "/run/secrets/portcullis-enroll")
	clientSecret, err := readInviteSecret(secretDir + "/invite-client-secret")
	if err != nil {
		log.Printf("WARNING: invite login disabled: %v", err)
	}
	apiSecret, err := readInviteSecret(secretDir + "/invite-api-secret")
	if err != nil {
		log.Printf("WARNING: Hub invite API disabled: %v", err)
	}
	kc := newKeycloakClient(envOr("KEYCLOAK_URL", "http://keycloak:8080"), "portcullis", "portcullis-enroll", secretDir+"/keycloak-client-secret")
	inv, err := newInviteService(cfg.Domain, clientSecret, apiSecret, cfg.getUser, kc.RequirePasskey, kc.RequireTotp)
	if err != nil {
		log.Fatalf("invite service: %v", err)
	}
	inv.userGroups = cfg.userGroups
	inv.protectedGroups = protectedGroupSet(os.Getenv("INVITE_PROTECTED_GROUPS"), envOr("GATE_MAP_FILE", "/etc/group-gate/map.conf"))
	// The certificate operations need Vault (contract §9.4): injected here,
	// a nil one answers 503.
	inv.listCertificates = cfg.issuedCerts
	inv.issueBrowser = cfg.issueBrowserCert
	inv.issueYubiKey = cfg.issueYubiKeyCert
	inv.renewYubiKey = cfg.renewYubiKeyCert
	inv.revoke = cfg.revokeCert
	inv.ssh = &cfg
	inv.sshUserExists = func(u string) error { _, err := cfg.existingUser(u); return err }
	// nodeadm's bearer (Kubernetes only; absent on Docker / Podman).
	if ns, err := readInviteSecret(secretDir + "/nodeadm-api-secret"); err == nil {
		inv.nodeadmSecret = ns
	} else if !os.IsNotExist(err) {
		log.Printf("WARNING: nodeadm's node signing disabled: %v", err)
	}
	inv.signNode = cfg.signNodeCert
	inv.revokeNode = cfg.revokeNodeCert
	mux := publicMux(srv, inv)
	for _, l := range []struct {
		addr string
		h    http.Handler
	}{
		{envOr("INVITE_OIDC_ADDR", ":8445"), inv.internalHandler()},
		{inviteAPIAddr, inv.apiHandler(false)},
		{inviteLocalAddr, inv.apiHandler(true)},
	} {
		go func(addr string, h http.Handler) {
			s := &http.Server{Addr: addr, Handler: h, ReadHeaderTimeout: 10 * time.Second}
			log.Fatal(s.ListenAndServe())
		}(l.addr, l.h)
	}

	// Surface Vault credential problems at start-up (non-fatal: the files
	// may be written by `portcullis vault init` after enroll starts; every request
	// retries the login).
	if _, err := cfg.vault.client(false); err != nil {
		log.Printf("WARNING: Vault AppRole login failed: %v", err)
	} else {
		log.Printf("Vault AppRole login OK (%s)", cfg.VaultAddr)
	}

	log.Printf("Portcullis enroll (setup links) listening on %s", cfg.ListenAddr)
	log.Printf("Domain: %s", cfg.Domain)
	// Reject cross-origin browser POSTs (Sec-Fetch-Site / Origin vs Host).
	handler := http.NewCrossOriginProtection().Handler(mux)
	httpSrv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
	}
	log.Fatal(httpSrv.ListenAndServe())
}
