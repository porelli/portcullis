//go:build diffharness

package main

// Run with the clock file named: the diffharness init() refuses to start
// without ENROLL_DIFF_CLOCK_FILE.
//
//	clk=$(mktemp) && date -u +%Y-%m-%dT%H:%M:%SZ >"$clk" &&
//	ENROLL_DIFF_CLOCK_FILE=$clk go test -tags diffharness -run TestDiffharnessClock ./...

import (
	"context"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func setDiffClock(t *testing.T, ts string) time.Time {
	t.Helper()
	if err := os.WriteFile(diffClockFile, []byte(ts+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	want, err := time.Parse(time.RFC3339Nano, ts)
	if err != nil {
		t.Fatal(err)
	}
	return want
}

// TestDiffharnessClock: under the tag every now hook (Config.clock's
// fallback, a fresh inviteService, a fresh vaultAuth, the Keycloak token
// cache) follows the file, re-read on every call.
func TestDiffharnessClock(t *testing.T) {
	if diffClockFile == "" || diffClockFile != os.Getenv("ENROLL_DIFF_CLOCK_FILE") {
		t.Fatalf("init did not take ENROLL_DIFF_CLOCK_FILE (%q)", diffClockFile)
	}
	orig, origErr := os.ReadFile(diffClockFile)
	t.Cleanup(func() {
		if origErr == nil {
			os.WriteFile(diffClockFile, orig, 0o600)
		}
	})

	inv, err := newInviteService("example.org", "cs", "as", nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	va := newVaultAuth("http://127.0.0.1:1", "approle", "r", "s")
	for _, ts := range []string{"2031-03-04T05:06:07.123456789Z", "2019-11-12T13:14:15.5+02:00"} {
		want := setDiffClock(t, ts)
		for name, got := range map[string]time.Time{
			"Config.clock":      (&Config{}).clock(),
			"inviteService.now": inv.now(),
			"vaultAuth.now":     va.now(),
			"clockNow":          clockNow(),
		} {
			if !got.Equal(want) {
				t.Errorf("%s at %s = %v, want %v", name, ts, got, want)
			}
		}
	}

	// The Keycloak token cache: a token of expires_in 300 is kept until
	// 15 s before it expires, by the file clock (both clockNow calls).
	f := &fakeKeycloak{}
	srv := httptest.NewServer(f.handler(t))
	defer srv.Close()
	secret := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(secret, []byte(testKCSecret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	k := newKeycloakClient(srv.URL, "portcullis", "portcullis-enroll", secret)
	tokens := func() int { f.mu.Lock(); defer f.mu.Unlock(); return f.tokens }
	step := func(ts string, wantTokens int, fetched bool) {
		t.Helper()
		want := setDiffClock(t, ts)
		if _, err := k.accessToken(context.Background()); err != nil {
			t.Fatal(err)
		}
		if got := tokens(); got != wantTokens {
			t.Fatalf("at %s: %d token requests, want %d", ts, got, wantTokens)
		}
		if wantExp := want.Add(285 * time.Second); fetched && !k.exp.Equal(wantExp) {
			t.Fatalf("exp = %v, want %v", k.exp, wantExp)
		}
	}
	step("2031-03-04T05:00:00Z", 1, true)  // fetched, exp = file time + 285 s
	step("2031-03-04T05:04:44Z", 1, false) // 284 s later: cached
	step("2031-03-04T05:04:45Z", 2, true)  // 285 s: expired by the file clock, fetched
	step("2031-03-04T05:00:00Z", 2, false) // the file moved back: cached
}

// TestDiffharnessClockFatal: a missing or malformed clock file ends the
// process (fail closed), never a fall-back to the real clock.
func TestDiffharnessClockFatal(t *testing.T) {
	if os.Getenv("ENROLL_DIFF_CLOCK_CHILD") == "1" {
		_ = clockNow()
		os.Exit(0) // reached only if the clock did not fail
	}
	dir := t.TempDir()
	bad := filepath.Join(dir, "bad")
	if err := os.WriteFile(bad, []byte("yesterday\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, path := range map[string]string{"missing": filepath.Join(dir, "missing"), "malformed": bad} {
		cmd := exec.Command(os.Args[0], "-test.run=^TestDiffharnessClockFatal$")
		cmd.Env = append(os.Environ(), "ENROLL_DIFF_CLOCK_CHILD=1", "ENROLL_DIFF_CLOCK_FILE="+path)
		out, err := cmd.CombinedOutput()
		if err == nil || !strings.Contains(string(out), "diffharness: clock file") {
			t.Errorf("%s: err = %v, out = %q (want a fatal exit)", name, err, out)
		}
	}
	// No variable at all: init refuses.
	cmd := exec.Command(os.Args[0], "-test.run=^TestDiffharnessClockFatal$")
	var env []string
	for _, e := range os.Environ() {
		if !strings.HasPrefix(e, "ENROLL_DIFF_CLOCK_FILE=") {
			env = append(env, e)
		}
	}
	cmd.Env = append(env, "ENROLL_DIFF_CLOCK_CHILD=1")
	out, err := cmd.CombinedOutput()
	if err == nil || !strings.Contains(string(out), "ENROLL_DIFF_CLOCK_FILE must be set") {
		t.Errorf("unset: err = %v, out = %q (want a fatal exit)", err, out)
	}
}
