package main

// Task 9b (security, user ruling 2026-12-22 option A + B): the
// protected-group check failed open for usernames LLDAP v0.6.4's member
// search can't match (DN-special characters). A: a name outside
// usernameRe is refused at every step before any lookup. B: userGroups
// also reads memberOf from the user's own entry, failing closed.

import (
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
)

// The seven names the review found passing the check while in lldap_admin.
var failOpenNames = []string{"a=b", "a,b", "a+b", `a\b`, "#a", `a"b`, "a;b"}

func TestProtectedCheckRefusesNamesOutsideTheGrammar(t *testing.T) {
	s, _ := testInvites(t)
	called := 0
	// LLDAP's member search: no groups for these names.
	s.userGroups = func(string) ([]string, error) { called++; return []string{}, nil }
	logs := captureLog(t)
	refused := append(slices.Clone(failOpenNames), "a b", "Plain", "a<b", "a\xffb", "-a", "", strings.Repeat("a", 65))
	for _, u := range refused {
		for _, step := range []string{"create", "redeem", "authorize", "token"} {
			if err := s.checkNotProtected(u, step); !errors.Is(err, errGroupCheck) {
				t.Errorf("%q at %s: %v, want errGroupCheck", u, step, err)
			}
		}
	}
	if called != 0 {
		t.Errorf("the group lookup ran %d times for names outside the grammar", called)
	}
	for _, u := range failOpenNames {
		if strings.Contains(logs.String(), u) {
			t.Errorf("the log names %q:\n%s", u, logs.String())
		}
	}
	for _, u := range []string{"plain", "a.b", "a_b", "a-b", "0", strings.Repeat("a", 64)} {
		if err := s.checkNotProtected(u, "create"); err != nil {
			t.Errorf("%q: %v", u, err)
		}
	}
	if called != 6 {
		t.Errorf("group lookups for grammar names: %d, want 6", called)
	}
	// The Hub API: the same refusal (503, the fixed text, no name).
	auth := "Bearer " + testAPISecret
	for _, u := range failOpenNames {
		q, _ := json.Marshal(u) // apiCreate writes the name into the JSON body as is
		w, out := apiCreate(t, s, false, string(q[1:len(q)-1]), auth)
		if w.Code != http.StatusServiceUnavailable || out["error"] != errGroupCheck.Error() {
			t.Errorf("API create %q: %d %v", u, w.Code, out)
		}
	}
}

// userGroups against the oracle's LLDAP-like directory (support: the
// ldap_transcript server): the fail-open names show lldap_admin through
// memberOf, so checkNotProtected refuses them even if the grammar check
// were gone; bob keeps his groups.
func TestUserGroupsReadsMemberOf(t *testing.T) {
	run := func(c ldCase, user string) ([]string, error) {
		srv := newLDServer(t, "tcp", "127.0.0.1:0", c)
		defer srv.close()
		cfg := Config{LDAPUrl: "ldap://" + srv.addr, LDAPBaseDN: c.BaseDN, LDAPBindDN: c.BindDN, LDAPBindPass: ldBindPW}
		return cfg.userGroups(user)
	}
	for _, u := range failOpenNames {
		g, err := run(ldDirCase("x", "user_groups", u), u)
		if err != nil || !slices.Contains(g, "lldap_admin") {
			t.Errorf("%q: %v %v, want lldap_admin (memberOf)", u, g, err)
		}
	}
	if g, err := run(ldDirCase("x", "user_groups", "bob"), "bob"); err != nil || !slices.Equal(g, []string{"staff", "devs"}) {
		t.Errorf("bob: %v %v", g, err)
	}
	if g, err := run(ldDirCase("x", "user_groups", "nobody"), "nobody"); err != nil || len(g) != 0 {
		t.Errorf("no entry: %v %v", g, err)
	}

	of := func(attrs ...[]byte) [][]byte { return [][]byte{ldEntry(3, ldBobDN, attrs...), ldDone(3, 0, "", "")} }
	grp := func(cn string) string { return "cn=" + cn + ",ou=groups," + ldBase }
	// Protected only through memberOf: refused by checkNotProtected.
	only := ldGroupsCase("x", false, of(ldAttr("memberOf", grp("lldap_password_manager"))), ldDone0)
	s, _ := testInvites(t)
	s.protectedGroups = protectedGroupSet("", "/nonexistent")
	s.userGroups = func(u string) ([]string, error) { return run(only, u) }
	if err := s.checkNotProtected("bob", "create"); !errors.Is(err, errProtected) {
		t.Errorf("protected through memberOf only: %v, want errProtected", err)
	}
	// Fail closed: memberOf missing, the search failing, a value of
	// another shape, two entries.
	for name, c := range map[string]ldCase{
		"missing":   ldGroupsCase("x", false, of(ldAttr("uid", "bob")), ldDone0),
		"error":     ldGroupsCase("x", false, [][]byte{ldDone(3, 51, "", "busy")}, ldDone0),
		"shape":     ldGroupsCase("x", false, of(ldAttr("memberOf", "cn=lldap_admin,ou=groups,dc=other")), ldDone0),
		"two":       ldGroupsCase("x", false, [][]byte{ldEntry(3, ldBobDN, ldAttr("memberOf")), ldEntry(3, "uid=x", ldAttr("memberOf")), ldDone(3, 0, "", "")}, ldDone0),
		"truncated": ldGroupsCase("x", false, [][]byte{ldEntry(3, ldBobDN, ldAttr("memberOf"))}, ldDone0),
	} {
		if g, err := run(c, "bob"); err == nil {
			t.Errorf("%s: %v, want an error", name, g)
		}
		s.userGroups = func(u string) ([]string, error) { return run(c, u) }
		if err := s.checkNotProtected("bob", "redeem"); !errors.Is(err, errGroupCheck) {
			t.Errorf("%s: checkNotProtected %v, want errGroupCheck", name, err)
		}
	}
}
