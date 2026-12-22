// oracle_startup_test.go: the start-up and CLI generators (Task 7).
//
// startup: every env / secret-file case of loadConfig and main's own env
// reads, the values derived in-process with the real functions
// (loadConfig, readInviteSecret, readSecretFile, protectedGroupSet) and
// the log lines of the real main(), run as a subprocess of this test
// binary (TestOracleStartupMain) until its "Domain: " line.
//
// cli_invite: runInviteCommand on 200 argv shapes, in-process, against a
// recording server on its fixed loopback address (127.0.0.1:8446), plus
// the connection-refused case once the server is closed.
package main

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

// startupKeys: every env name loadConfig and main read (D13: nothing
// else; VAULT_* beyond these is vault/api's own and ignored by Rust).
var startupKeys = []string{
	"VAULT_ADDR", "VAULT_APPROLE_MOUNT", "VAULT_ROLE_ID_FILE", "VAULT_SECRET_ID_FILE",
	"LLDAP_URL", "LLDAP_BASE_DN", "LLDAP_BIND_DN", "LLDAP_BIND_PASSWORD",
	"PORTCULLIS_DOMAIN", "LISTEN_ADDR", "CERT_TTL", "PKI_ROLE",
	"ENROLL_SECRETS_DIR", "KEYCLOAK_URL", "INVITE_PROTECTED_GROUPS", "GATE_MAP_FILE",
	"INVITE_OIDC_ADDR",
}

// startupFile is one file or directory under the case's $DIR.
type startupFile struct {
	Path string `json:"path"`           // relative to $DIR
	Dir  bool   `json:"dir"`            // a directory (else a file)
	Data string `json:"data,omitempty"` // the file's bytes, hex
	Mode uint32 `json:"mode"`           // permission bits
}

type startupCase struct {
	Name  string            `json:"name"`
	Files []startupFile     `json:"files"`
	Env   map[string]string `json:"env"` // "$DIR" = the case's directory, "$HOSTPORT" = the fake Vault's
	// Vault: the fake Vault's answers (oracle_vault_test.go's recording
	// server) when the case logs in; the requests it saw.
	Vault []vtAnswer `json:"vault,omitempty"`
}

// secretRead is a readSecretFile / readInviteSecret outcome.
type secretRead struct {
	Value string `json:"value"` // hex; "" on an error
	Err   string `json:"err"`   // the error text ($DIR substituted)
}

type startupDerived struct {
	VaultAddr          string     `json:"vault_addr"`
	VaultMount         string     `json:"vault_approle_mount"`
	RoleIDFile         string     `json:"vault_role_id_file"`
	SecretIDFile       string     `json:"vault_secret_id_file"`
	LDAPURL            string     `json:"ldap_url"`
	LDAPBaseDN         string     `json:"ldap_base_dn"`
	LDAPBindDN         string     `json:"ldap_bind_dn"`
	LDAPBindPass       string     `json:"ldap_bind_password"` // a fixture, hex
	Domain             string     `json:"domain"`
	ListenAddr         string     `json:"listen_addr"`
	CertTTL            string     `json:"cert_ttl"`
	PKIRole            string     `json:"pki_role"`
	SecretsDir         string     `json:"secrets_dir"`
	KeycloakURL        string     `json:"keycloak_url"`
	KeycloakSecretFile string     `json:"keycloak_secret_file"`
	InviteOIDCAddr     string     `json:"invite_oidc_addr"`
	ClientSecret       secretRead `json:"invite_client_secret"`
	APISecret          secretRead `json:"invite_api_secret"`
	NodeadmSecret      secretRead `json:"nodeadm_api_secret"`
	ProtectedGroups    []string   `json:"protected_groups"` // hex, sorted
	RoleID             secretRead `json:"role_id"`
	SecretID           secretRead `json:"secret_id"`
}

// TestOracleStartupMain is the startup generator's subprocess: the real
// main() with the case's environment (skipped unless ENROLL_ORACLE_MAIN=1).
func TestOracleStartupMain(t *testing.T) {
	if os.Getenv("ENROLL_ORACLE_MAIN") != "1" {
		t.Skip("the startup oracle's subprocess (ENROLL_ORACLE_MAIN=1)")
	}
	main()
}

func hexs(s string) string { return hex.EncodeToString([]byte(s)) }

func startupCases() []startupCase {
	file := func(p, data string) startupFile { return startupFile{Path: p, Data: hexs(data), Mode: 0o600} }
	dir := func(p string) startupFile { return startupFile{Path: p, Dir: true, Mode: 0o700} }
	good := strings.Repeat("0123456789abcdef", 2) // 32 bytes
	short := good[:31]
	base := func(extra map[string]string) map[string]string {
		env := map[string]string{
			"VAULT_ADDR":           "http://127.0.0.1:1",
			"VAULT_ROLE_ID_FILE":   "$DIR/s/role-id",
			"VAULT_SECRET_ID_FILE": "$DIR/s/secret-id",
			"ENROLL_SECRETS_DIR":   "$DIR/s",
			"GATE_MAP_FILE":        "$DIR/map.conf",
			"LISTEN_ADDR":          "127.0.0.1:0",
			"INVITE_OIDC_ADDR":     "127.0.0.1:0",
		}
		for k, v := range extra {
			env[k] = v
		}
		return env
	}
	secrets := func(client, api, nodeadm string) []startupFile {
		return []startupFile{dir("s"), file("s/invite-client-secret", client), file("s/invite-api-secret", api), file("s/nodeadm-api-secret", nodeadm)}
	}
	with := func(fs []startupFile, more ...startupFile) []startupFile {
		return append(append([]startupFile{}, fs...), more...)
	}
	empty := map[string]string{}
	for _, k := range startupKeys {
		empty[k] = ""
	}
	all := base(map[string]string{
		"VAULT_ADDR": "http://127.0.0.1:2/", "VAULT_APPROLE_MOUNT": "approle-enroll",
		"LLDAP_URL": "ldaps://lldap.example:6360", "LLDAP_BASE_DN": "dc=example,dc=org",
		"LLDAP_BIND_DN": "uid=svc,ou=people,dc=example,dc=org", "LLDAP_BIND_PASSWORD": "fixture-bind-password",
		"PORTCULLIS_DOMAIN": "Example.ORG", "CERT_TTL": "48h", "PKI_ROLE": "client-cert-2",
		"KEYCLOAK_URL": "http://keycloak:8080//", "INVITE_PROTECTED_GROUPS": "ops, sec,,team b",
	})
	files := with(secrets(good, good, good), file("s/role-id", "role-1\n"), file("s/secret-id", "secret-1\n"))
	vaultAt := func(addr string) map[string]string { return base(map[string]string{"VAULT_ADDR": addr}) }
	return []startupCase{
		{Name: "vault_login_ok", Files: files, Env: vaultAt("http://$HOSTPORT"), Vault: []vtAnswer{vtJSON(200, `{"auth":{"client_token":"tok-1","lease_duration":3600}}`)}},
		{Name: "vault_login_ok_addr_as_given", Files: files, Env: base(map[string]string{"VAULT_ADDR": "http://$HOSTPORT//pre/", "VAULT_APPROLE_MOUNT": "approle-enroll"}), Vault: []vtAnswer{vtJSON(200, `{"auth":{"client_token":"tok-1","lease_duration":0}}`)}},
		{Name: "vault_login_refused_multiline", Files: files, Env: vaultAt("http://$HOSTPORT"), Vault: []vtAnswer{vtJSON(400, `{"errors":["invalid role or secret ID","second"]}`)}},
		{Name: "vault_login_raw_error", Files: files, Env: vaultAt("http://$HOSTPORT"), Vault: []vtAnswer{vtResp(503, nil, "sealed\nline two")}},
		{Name: "vault_login_no_token", Files: files, Env: vaultAt("http://$HOSTPORT"), Vault: []vtAnswer{vtJSON(200, `{"auth":{"client_token":""}}`)}},
		{Name: "vault_login_connection_refused", Files: files, Env: base(nil)},
		{Name: "vault_addr_unparsable", Env: vaultAt("http://[::1")},
		{Name: "vault_addr_no_host", Files: files, Env: vaultAt("http:///v1")},
		// Start-up refusals of a URL setting (security fix): the value — the
		// RDSECRET marker — never in the log.
		{Name: "vault_addr_userinfo_refused", Files: files, Env: vaultAt("http://user:RDSECRETVAULT@vault:8200")},
		{Name: "vault_addr_user_only_refused", Files: files, Env: vaultAt("http://RDSECRETVAULT@vault:8200")},
		{Name: "vault_addr_empty_user_refused", Files: files, Env: vaultAt("http://:RDSECRETVAULT@vault:8200")},
		{Name: "vault_addr_unparsable_userinfo", Files: files, Env: vaultAt("http://user:RDSECRETVAULT@[::1")},
		{Name: "ldap_url_userinfo_refused", Files: files, Env: base(map[string]string{"LLDAP_URL": "ldap://uid=svc:RDSECRETLDAP@lldap:3890"})},
		{Name: "ldap_url_unparsable", Files: files, Env: base(map[string]string{"LLDAP_URL": "ldap://u:RDSECRETLDAP@%zz"})},
		{Name: "ldapi_url_userinfo_refused", Files: files, Env: base(map[string]string{"LLDAP_URL": "ldapi://u:RDSECRETLDAP@%2Frun%2Fldapi"})},
		{Name: "ldapi_url_bad_escape", Files: files, Env: base(map[string]string{"LLDAP_URL": "ldapi://RDSECRETLDAP%zz"})},
		{Name: "ldapi_url_ok", Files: files, Env: base(map[string]string{"LLDAP_URL": "ldapi://%2Frun%2Fslapd%2Fldapi"})},
		{Name: "ldapi_url_escaped_at_refused", Files: files, Env: base(map[string]string{"LLDAP_URL": "ldapi://u%3ARDSECRETLDAP%40%2Frun%2Fldapi"})},
		{Name: "ldapi_url_path_at_refused", Files: files, Env: base(map[string]string{"LLDAP_URL": "ldapi:///run/u:RDSECRETLDAP@ldapi"})},
		{Name: "ldapi_url_path_escaped_at_refused", Files: files, Env: base(map[string]string{"LLDAP_URL": "ldapi:///run/RDSECRETLDAP%40ldapi"})},
		{Name: "ldapi_url_path_bad_escape", Files: files, Env: base(map[string]string{"LLDAP_URL": "ldapi:///run/RDSECRETLDAP%zz"})},
		{Name: "ldapi_url_path_ok", Files: files, Env: base(map[string]string{"LLDAP_URL": "ldapi:///run/slapd/ldapi"})},
		{Name: "keycloak_url_userinfo_refused", Files: files, Env: base(map[string]string{"KEYCLOAK_URL": "http://kc:RDSECRETKC@keycloak:8080"})},
		{Name: "keycloak_url_unparsable", Files: files, Env: base(map[string]string{"KEYCLOAK_URL": "http://u:RDSECRETKC@[::1"})},
		{Name: "url_refusals_in_order", Files: files, Env: base(map[string]string{"VAULT_ADDR": "http://RDSECRETVAULT@v", "LLDAP_URL": "ldap://RDSECRETLDAP@l", "KEYCLOAK_URL": "http://RDSECRETKC@k"})},
		{Name: "defaults", Env: map[string]string{}},
		{Name: "empty_values_are_defaults", Env: empty},
		{Name: "all_set", Files: with(secrets(good, good+"x", "\n "+good+" \n"), file("map.conf", "hub=hub_admins\n")), Env: all},
		{Name: "secrets_missing", Files: []startupFile{dir("s")}, Env: base(nil)},
		{Name: "secrets_dir_missing", Env: base(nil)},
		{Name: "secrets_short", Files: secrets(short, " "+short+"\n", short), Env: base(nil)},
		{Name: "secrets_exactly_32", Files: secrets(good, "\t"+good+"\r\n", good), Env: base(nil)},
		{Name: "secrets_empty", Files: secrets("", "  \n", ""), Env: base(nil)},
		{Name: "secrets_unicode_space_trimmed", Files: secrets(short+"\u00a0", "\u0085"+good+"\u3000", short+"\u2028"), Env: base(nil)},
		{Name: "secrets_multibyte_counted_in_bytes", Files: secrets(strings.Repeat("é", 16), strings.Repeat("é", 15)+"x", strings.Repeat("€", 11)), Env: base(nil)},
		{Name: "secrets_invalid_utf8", Files: secrets(strings.Repeat("\xff", 32), "\xff\xfe"+good, strings.Repeat("\x80", 31)), Env: base(nil)},
		{Name: "secrets_are_dirs", Files: []startupFile{dir("s"), dir("s/invite-client-secret"), dir("s/invite-api-secret"), dir("s/nodeadm-api-secret")}, Env: base(nil)},
		{Name: "secrets_unreadable", Files: []startupFile{dir("s"), {Path: "s/invite-client-secret", Data: hexs(good), Mode: 0}, {Path: "s/invite-api-secret", Data: hexs(good), Mode: 0o200}, {Path: "s/nodeadm-api-secret", Data: hexs(good), Mode: 0}}, Env: base(nil)},
		{Name: "secrets_dir_unreadable", Files: []startupFile{{Path: "s", Dir: true, Mode: 0o600}}, Env: base(nil)},
		{Name: "secrets_dir_is_a_file", Files: []startupFile{file("s", good)}, Env: base(nil)},
		{Name: "secrets_dir_trailing_slash", Files: secrets(good, short, good), Env: base(map[string]string{"ENROLL_SECRETS_DIR": "$DIR/s/"})},
		{Name: "secrets_dir_relative", Env: base(map[string]string{"ENROLL_SECRETS_DIR": "no/such/dir"})},
		{Name: "nodeadm_only_missing", Files: []startupFile{dir("s"), file("s/invite-client-secret", good), file("s/invite-api-secret", good)}, Env: base(nil)},
		{Name: "nodeadm_short", Files: secrets(good, good, "x"), Env: base(nil)},
		{Name: "role_id_empty", Files: with(secrets(good, good, good), file("s/role-id", " \n\t")), Env: base(nil)},
		{Name: "role_id_dir", Files: with(secrets(good, good, good), dir("s/role-id")), Env: base(nil)},
		{Name: "role_id_ok_secret_id_missing", Files: with(secrets(good, good, good), file("s/role-id", "\n role \n")), Env: base(nil)},
		{Name: "role_id_ok_secret_id_empty", Files: with(secrets(good, good, good), file("s/role-id", "r"), file("s/secret-id", "\u00a0")), Env: base(nil)},
		{Name: "role_id_unreadable", Files: with(secrets(good, good, good), startupFile{Path: "s/role-id", Data: hexs("r"), Mode: 0}), Env: base(nil)},
		{Name: "map_core_groups", Files: []startupFile{file("map.conf", "# comment\n  # indented comment\nhub=lldap_admin\nmetrics=grafana_admins\nwiki=users_wiki\nAUTH = auth_admins \r\nTraefik=traefik_admins\ndirectory=dir_admins\nenroll=enroll_admins\n\nmetrİcs=dotted_i\nhub\nauth=\nauth==eq\nhub=a b\n#hub=commented\nhub = \t\nhub=\xff\xfe\n")}, Env: base(nil)},
		{Name: "map_unicode_keys", Files: []startupFile{file("map.conf", "\u212Aub=x\nhUb=hub_mixed\nENROLL\u00a0=nbsp_key\nauth\u3000=ideo\ntraefik.x=no\n hub=lead\n")}, Env: base(nil)},
		{Name: "map_unreadable", Files: []startupFile{{Path: "map.conf", Data: hexs("hub=g\n"), Mode: 0}}, Env: base(nil)},
		{Name: "map_dir", Files: []startupFile{dir("map.conf")}, Env: base(nil)},
		{Name: "map_crlf_only", Files: []startupFile{file("map.conf", "hub=g1\r\nmetrics=g2\r")}, Env: base(nil)},
		{Name: "protected_groups_env", Env: base(map[string]string{"INVITE_PROTECTED_GROUPS": " a,b  c,,,d ,\te\u00a0f , lldap_admin"})},
		{Name: "protected_groups_separators_only", Env: base(map[string]string{"INVITE_PROTECTED_GROUPS": ", ,"})},
		{Name: "listen_addr_custom", Env: base(map[string]string{"LISTEN_ADDR": "127.0.0.1:0", "PORTCULLIS_DOMAIN": "ü.example", "INVITE_OIDC_ADDR": "localhost:0"})},
		{Name: "env_with_spaces_kept", Env: base(map[string]string{"PORTCULLIS_DOMAIN": " spaced.example ", "CERT_TTL": " 1h", "KEYCLOAK_URL": "http://kc/ ", "LLDAP_BIND_PASSWORD": " "})},
	}
}

// startupMain runs the real main() for c and returns its log lines (the
// timestamps cut) up to and including "Domain: …".
// startupMain runs main() under env and returns its log lines up to the
// Domain line, or every line when main exits first (fatal: a log.Fatal
// start-up refusal, exit 1).
func startupMain(t *testing.T, env []string) (out []string, fatal bool) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestOracleStartupMain$", "-test.count=1")
	cmd.Env = append(env, "ENROLL_ORACLE_MAIN=1")
	cmd.Stdout = io.Discard
	stderr, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()
	lines := make(chan string)
	go func() {
		sc := bufio.NewScanner(stderr)
		for sc.Scan() {
			lines <- sc.Text()
		}
		close(lines)
	}()
	stamp := regexp.MustCompile(`^\d{4}/\d\d/\d\d \d\d:\d\d:\d\d `)
	timeout := time.After(20 * time.Second)
	for {
		select {
		case l, ok := <-lines:
			if !ok {
				err := cmd.Wait()
				var ee *exec.ExitError
				if len(out) == 0 || !errors.As(err, &ee) || ee.ExitCode() != 1 {
					t.Fatalf("startup: main exited before its Domain line (%v): %q", err, out)
				}
				return out, true
			}
			if !stamp.MatchString(l) {
				// A message with newlines (a Vault ResponseError) goes on.
				if len(out) == 0 {
					t.Fatalf("startup: a first line without Go's log stamp: %q", l)
				}
				out[len(out)-1] += "\n" + l
				continue
			}
			msg := l[20:]
			if strings.HasPrefix(msg, "listen tcp ") {
				preconditionSkip(t, "startup: a fixed port is taken: %s", msg)
			}
			out = append(out, msg)
			if strings.HasPrefix(msg, "Domain: ") {
				return out, false
			}
		case <-timeout:
			t.Fatalf("startup: no Domain line within 20 s: %q", out)
		}
	}
}

func generateStartup(t *testing.T) {
	if os.Geteuid() == 0 {
		preconditionSkip(t, "startup: running as root (a mode-000 file is readable)")
	}
	for _, p := range []string{"/run/secrets/portcullis-enroll", "/etc/group-gate/map.conf"} {
		if _, err := os.Lstat(p); err == nil {
			preconditionSkip(t, "startup: %s exists on this host (the defaults case reads it)", p)
		}
	}
	type out struct {
		startupCase
		Derived       startupDerived `json:"derived"`
		Log           []string       `json:"log"`
		Fatal         bool           `json:"fatal,omitempty"` // main refused to start (log.Fatal, exit 1)
		VaultRequests []vtRequest    `json:"vault_requests,omitempty"`
	}
	var res []out
	for _, c := range startupCases() {
		d := t.TempDir()
		var srv *vtServer
		hostport := "$HOSTPORT"
		if c.Vault != nil {
			srv = newVTServer(t, c.Vault)
			hostport = srv.hostport
		}
		for _, f := range c.Files {
			p := filepath.Join(d, f.Path)
			if f.Dir {
				if err := os.Mkdir(p, 0o700); err != nil {
					t.Fatal(err)
				}
				continue
			}
			b, err := hex.DecodeString(f.Data)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, b, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		// Modes last (a directory's own mode would refuse its files).
		for i := len(c.Files) - 1; i >= 0; i-- {
			if err := os.Chmod(filepath.Join(d, c.Files[i].Path), os.FileMode(c.Files[i].Mode)); err != nil {
				t.Fatal(err)
			}
		}
		sub := func(s string) string {
			return strings.ReplaceAll(strings.ReplaceAll(s, d, "$DIR"), hostport, "$HOSTPORT")
		}
		var env []string
		for _, k := range startupKeys {
			v, ok := c.Env[k]
			v = strings.ReplaceAll(strings.ReplaceAll(v, "$DIR", d), "$HOSTPORT", hostport)
			t.Setenv(k, v)
			if !ok {
				os.Unsetenv(k)
				continue
			}
			env = append(env, k+"="+v)
		}
		read := func(f func(string) (string, error), path string) secretRead {
			v, err := f(path)
			if err != nil {
				return secretRead{Err: sub(err.Error())}
			}
			return secretRead{Value: hexs(v)}
		}
		cfg := loadConfig()
		secretDir := envOr("ENROLL_SECRETS_DIR", "/run/secrets/portcullis-enroll")
		dv := startupDerived{
			VaultAddr: sub(cfg.VaultAddr), VaultMount: cfg.vault.mount,
			RoleIDFile: sub(cfg.vault.roleIDFile), SecretIDFile: sub(cfg.vault.secretIDFile),
			LDAPURL: cfg.LDAPUrl, LDAPBaseDN: cfg.LDAPBaseDN, LDAPBindDN: cfg.LDAPBindDN,
			LDAPBindPass: hexs(cfg.LDAPBindPass), Domain: cfg.Domain, ListenAddr: cfg.ListenAddr,
			CertTTL: cfg.CertTTL, PKIRole: cfg.PKIRole,
			SecretsDir:         sub(secretDir),
			KeycloakURL:        envOr("KEYCLOAK_URL", "http://keycloak:8080"),
			KeycloakSecretFile: sub(secretDir + "/keycloak-client-secret"),
			InviteOIDCAddr:     envOr("INVITE_OIDC_ADDR", ":8445"),
			ClientSecret:       read(readInviteSecret, secretDir+"/invite-client-secret"),
			APISecret:          read(readInviteSecret, secretDir+"/invite-api-secret"),
			NodeadmSecret:      read(readInviteSecret, secretDir+"/nodeadm-api-secret"),
			RoleID:             read(readSecretFile, cfg.vault.roleIDFile),
			SecretID:           read(readSecretFile, cfg.vault.secretIDFile),
			ProtectedGroups:    []string{},
		}
		for g := range protectedGroupSet(os.Getenv("INVITE_PROTECTED_GROUPS"), envOr("GATE_MAP_FILE", "/etc/group-gate/map.conf")) {
			dv.ProtectedGroups = append(dv.ProtectedGroups, hexs(g))
		}
		sort.Strings(dv.ProtectedGroups)
		var log []string
		lines, fatal := startupMain(t, env)
		for _, l := range lines {
			log = append(log, sub(l))
		}
		for _, l := range log {
			if strings.Contains(l, "RDSECRET") {
				t.Fatalf("startup %s: a secret marker in the log: %q", c.Name, l)
			}
		}
		o := out{startupCase: c, Derived: dv, Log: log, Fatal: fatal}
		if srv != nil {
			srv.close()
			srv.mu.Lock()
			for _, p := range srv.problems {
				t.Errorf("startup %s: %s", c.Name, p)
			}
			if srv.next != len(c.Vault) {
				t.Errorf("startup %s: %d of %d Vault answers used", c.Name, srv.next, len(c.Vault))
			}
			o.VaultRequests = append([]vtRequest{}, srv.reqs...)
			srv.mu.Unlock()
		}
		res = append(res, o)
		// t.TempDir's cleanup needs the modes back.
		for _, f := range c.Files {
			_ = os.Chmod(filepath.Join(d, f.Path), 0o700)
		}
	}
	writeVectors(t, "startup", map[string]any{"cases": res})
}

// cliAnswer is one canned answer of the recording server.
type cliAnswer struct {
	Status      int    `json:"status"`
	ContentType string `json:"content_type"`
	Body        string `json:"body"` // hex
}

type cliRequest struct {
	Method string   `json:"method"`
	URI    string   `json:"uri"`
	Host   string   `json:"host"`
	Header []string `json:"header"` // "Key: value", sorted
	Body   string   `json:"body"`   // hex
}

type cliCase struct {
	Args    []string    `json:"args"` // hex each
	Answer  *cliAnswer  `json:"answer"`
	Request *cliRequest `json:"request"` // nil: nothing was sent
	Exit    int         `json:"exit"`
	Stdout  string      `json:"stdout"` // hex
	Stderr  string      `json:"stderr"` // hex
}

func cliAnswers() []cliAnswer {
	big := strings.Repeat(`{"link":"https://enroll.example.org/invite/x"}`, 110) + "\n"
	return []cliAnswer{
		{201, "application/json", hexs(`{"link":"https://enroll.example.org/invite/abc","expires":"2026-12-25T00:00:00Z"}` + "\n")},
		{400, "application/json", hexs(`{"error":"bad ttl"}` + "\n")},
		{409, "text/plain; charset=utf-8", hexs("protected account\n")},
		{500, "", ""},
		{201, "application/json", hexs(big)},
		{200, "text/plain", hexs("ok")},
		{201, "", ""},
	}
}

func cliArgvShapes(t *testing.T) [][]string {
	fixed := [][]string{
		{}, {"alice"}, {"alice", "-ttl", "1h"}, {"-ttl", "1h", "alice"},
		{"alice", "-ttl=1h", "-landing=https://hub.example.org/"}, {"alice", "--ttl", "1h"},
		{"alice", "--ttl=1h"}, {"alice", "-ttl"}, {"alice", "-ttl", "1h", "-ttl", "2h"},
		{"alice", "--"}, {"--", "alice"}, {"--", "-alice"}, {"alice", "--", "bob"},
		{"-", "alice"}, {"alice", "-"}, {"-h"}, {"alice", "-h"}, {"--help"}, {"-help"},
		{"-h=x"}, {"alice", "-help=false"}, {"alice", "-x"}, {"alice", "--x=1"},
		{"alice", "---ttl", "1h"}, {"alice", "-=1"}, {"alice", "--=1"}, {"alice", "-ttl="},
		{"alice", "-landing"}, {""}, {"", "alice"}, {"alice", ""}, {"admin"}, {"a<b>&c"},
		{"\xff\xfe"}, {"\xe2\x82"}, {"é\u2028x"}, {"-ttl", "1h"}, {"alice", "bob"},
		{"alice", "-ttl", "1h", "bob"}, {"-ttl=1h", "--", "alice"},
		{"alice", "-landing", "https://x/", "-ttl", "72h"}, {"-landing=", "alice"},
		{"alice", "-ttl", "-landing"}, {"alice", "-TTL", "1h"}, {"alice", "-ttl=a=b"},
		{"alice", "--landing", "https://x/\"q\"", "--ttl", "\x00x"}, {"-ttl", "1h", "--", "--"},
		{"-ttl", "1h", "-"}, {"alice", "-ttl", "1h", "--", "-x"}, {"bob", "-landing=https://a/<b>"},
		{"--", ""}, {"-landing", "x", "-ttl"}, {"alice\n"}, {"-x", "alice"},
	}
	pool := []string{"alice", "bob", "", "-", "--", "---", "-ttl", "--ttl", "-ttl=1h", "--ttl=2h", "-ttl=",
		"-landing", "--landing=https://y/", "-landing=", "https://x/", "1h", "-h", "--help", "-help=1",
		"-x", "--x=1", "-=", "--=", "admin", "\xff", "ü", "-ttl\xff", "a b", "-LANDING"}
	r := oracleRand("cli_invite")
	seen := map[string]bool{}
	var out [][]string
	add := func(a []string) {
		k := strings.Join(a, "\x00") + fmt.Sprint(len(a))
		if !seen[k] {
			seen[k] = true
			out = append(out, a)
		}
	}
	for _, a := range fixed {
		add(a)
	}
	for len(out) < 200 {
		n := r.IntN(6)
		a := make([]string, n)
		for i := range a {
			a[i] = pool[r.IntN(len(pool))]
		}
		add(a)
	}
	return out
}

// captureStd runs f with os.Stdout and os.Stderr on pipes.
func captureStd(t *testing.T, f func() int) (int, []byte, []byte) {
	t.Helper()
	ro, wo, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	re, we, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	var bo, be bytes.Buffer
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { _, _ = io.Copy(&bo, ro); wg.Done() }()
	go func() { _, _ = io.Copy(&be, re); wg.Done() }()
	oldO, oldE := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = wo, we
	code := f()
	os.Stdout, os.Stderr = oldO, oldE
	wo.Close()
	we.Close()
	wg.Wait()
	ro.Close()
	re.Close()
	return code, bo.Bytes(), be.Bytes()
}

func generateCLIInvite(t *testing.T) {
	ln, err := net.Listen("tcp", inviteLocalAddr)
	if err != nil {
		preconditionSkip(t, "cli_invite: listen %s: %v", inviteLocalAddr, err)
	}
	var mu sync.Mutex
	var got *cliRequest
	var answer cliAnswer
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var h []string
		for k, vs := range r.Header {
			for _, v := range vs {
				h = append(h, k+": "+v)
			}
		}
		sort.Strings(h)
		mu.Lock()
		got = &cliRequest{Method: r.Method, URI: r.RequestURI, Host: r.Host, Header: h, Body: hex.EncodeToString(body)}
		a := answer
		mu.Unlock()
		if a.ContentType != "" {
			w.Header().Set("Content-Type", a.ContentType)
		}
		b, _ := hex.DecodeString(a.Body)
		w.WriteHeader(a.Status)
		w.Write(b)
	})}
	go srv.Serve(ln)
	hexArgs := func(a []string) []string {
		out := []string{}
		for _, s := range a {
			out = append(out, hexs(s))
		}
		return out
	}
	answers := cliAnswers()
	var cases []cliCase
	for i, args := range cliArgvShapes(t) {
		a := answers[i%len(answers)]
		mu.Lock()
		got, answer = nil, a
		mu.Unlock()
		code, stdout, stderr := captureStd(t, func() int { return runInviteCommand(args) })
		mu.Lock()
		req := got
		mu.Unlock()
		c := cliCase{Args: hexArgs(args), Request: req, Exit: code, Stdout: hex.EncodeToString(stdout), Stderr: hex.EncodeToString(stderr)}
		if req != nil {
			c.Answer = &a
		}
		cases = append(cases, c)
	}
	srv.Close()
	// A pooled keep-alive connection of http.DefaultClient would answer the
	// refused case with EOF instead of "connection refused".
	http.DefaultTransport.(*http.Transport).CloseIdleConnections()
	code, stdout, stderr := captureStd(t, func() int { return runInviteCommand([]string{"alice"}) })
	refused := cliCase{Args: hexArgs([]string{"alice"}), Exit: code, Stdout: hex.EncodeToString(stdout), Stderr: hex.EncodeToString(stderr)}
	writeVectors(t, "cli_invite", map[string]any{"cases": cases, "refused": refused})
}
