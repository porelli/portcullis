package main

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
	"time"
)

// TestStartupRefusesURLCredentials runs main() as a subprocess (the
// startup oracle's TestOracleStartupMain) with a URL setting that doesn't
// parse or carries user information: exit 1 with the fixed text, and the
// value — the RDSECRET marker — nowhere in stdout or stderr.
func TestStartupRefusesURLCredentials(t *testing.T) {
	cases := []struct {
		key, value, want string
	}{
		{"VAULT_ADDR", "http://user:RDSECRETVAULT@vault:8200", "VAULT_ADDR must not carry user information"},
		{"VAULT_ADDR", "http://RDSECRETVAULT@vault:8200", "VAULT_ADDR must not carry user information"},
		{"VAULT_ADDR", "http://:RDSECRETVAULT@vault:8200", "VAULT_ADDR must not carry user information"},
		{"VAULT_ADDR", "http://user:RDSECRETVAULT@[::1", "VAULT_ADDR is not a valid URL"},
		{"VAULT_ADDR", "http://RDSECRET VAULT@vault:8200", "VAULT_ADDR is not a valid URL"},
		{"LLDAP_URL", "ldap://uid=svc:RDSECRETLDAP@lldap:3890", "LLDAP_URL must not carry user information"},
		{"LLDAP_URL", "ldaps://RDSECRETLDAP@lldap:6360", "LLDAP_URL must not carry user information"},
		{"LLDAP_URL", "ldap://u:RDSECRETLDAP@%zz", "LLDAP_URL is not a valid URL"},
		{"LLDAP_URL", "ldapi://u:RDSECRETLDAP@%2Frun%2Fldapi", "LLDAP_URL must not carry user information"},
		{"LLDAP_URL", "ldapi://RDSECRETLDAP%zz", "LLDAP_URL is not a valid URL"},
		{"LLDAP_URL", "ldapi://u%3ARDSECRETLDAP%40%2Frun%2Fldapi", "LLDAP_URL must not carry user information"},
		{"LLDAP_URL", "ldapi:///run/u:RDSECRETLDAP@ldapi", "LLDAP_URL must not carry user information"},
		{"LLDAP_URL", "ldapi:///run/RDSECRETLDAP%40ldapi", "LLDAP_URL must not carry user information"},
		{"LLDAP_URL", "ldapi:///run/RDSECRETLDAP%zz", "LLDAP_URL is not a valid URL"},
		{"KEYCLOAK_URL", "http://kc:RDSECRETKC@keycloak:8080", "KEYCLOAK_URL must not carry user information"},
		{"KEYCLOAK_URL", "http://RDSECRETKC@keycloak:8080", "KEYCLOAK_URL must not carry user information"},
		{"KEYCLOAK_URL", "http://u:RDSECRETKC@[::1", "KEYCLOAK_URL is not a valid URL"},
	}
	stamp := regexp.MustCompile(`^\d{4}/\d\d/\d\d \d\d:\d\d:\d\d `)
	for _, c := range cases {
		cmd := exec.Command(os.Args[0], "-test.run=^TestOracleStartupMain$", "-test.count=1")
		cmd.Env = []string{"ENROLL_ORACLE_MAIN=1", c.key + "=" + c.value}
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		var err error
		select {
		case err = <-done:
		case <-time.After(20 * time.Second):
			_ = cmd.Process.Kill()
			<-done
			t.Fatalf("%s=<case %q>: main still running after 20 s", c.key, c.want)
		}
		var ee *exec.ExitError
		if !errors.As(err, &ee) || ee.ExitCode() != 1 {
			t.Errorf("%s: exit %v, want 1", c.key, err)
		}
		lines := strings.Split(strings.TrimSuffix(stderr.String(), "\n"), "\n")
		if len(lines) != 1 || !stamp.MatchString(lines[0]) || lines[0][20:] != c.want {
			t.Errorf("%s: stderr %q, want the one line %q", c.key, lines, c.want)
		}
		if strings.Contains(stdout.String()+stderr.String(), "RDSECRET") {
			t.Errorf("%s: the value reached the output", c.key)
		}
	}
}

// TestStartupURLAccepted: the URL settings enroll ships with, and the
// shapes it must keep accepting, pass the start-up check.
func TestStartupURLAccepted(t *testing.T) {
	for _, v := range []string{"http://vault:8200", "http://127.0.0.1:8200/", "http:///v1", "vault:8200", "http://keycloak:8080//"} {
		if p := startupURLProblem("X", v); p != "" {
			t.Errorf("%q: %s", v, p)
		}
	}
	for _, v := range []string{"ldap://lldap:3890", "ldaps://lldap.example:6360", "ldapi://%2Frun%2Fslapd%2Fldapi", "ldapi:///", "ldapi:///run/slapd/ldapi", "cldap://dc:389"} {
		if p := ldapURLProblem(v); p != "" {
			t.Errorf("%q: %s", v, p)
		}
	}
}
