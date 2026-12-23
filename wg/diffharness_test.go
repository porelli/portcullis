//go:build diffharness

package main

// Run with the clock file named: the diffharness init() refuses to start
// without WG_DIFF_CLOCK_FILE.
//
//	clk=$(mktemp) && date -u +%Y-%m-%dT%H:%M:%SZ >"$clk" &&
//	WG_DIFF_CLOCK_FILE=$clk go test -tags diffharness -run TestDiffharnessClock ./...

import (
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/portcullis/wg/internal/link"
	"github.com/portcullis/wg/internal/vpndoc"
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

// TestDiffharnessClock: under the tag every now hook (clockNow, link.Now,
// vpndoc.clock) follows the file, re-read on every call.
func TestDiffharnessClock(t *testing.T) {
	if diffClockFile == "" || diffClockFile != os.Getenv("WG_DIFF_CLOCK_FILE") {
		t.Fatalf("init did not take WG_DIFF_CLOCK_FILE (%q)", diffClockFile)
	}
	orig, origErr := os.ReadFile(diffClockFile)
	t.Cleanup(func() {
		if origErr == nil {
			os.WriteFile(diffClockFile, orig, 0o600)
		}
	})

	for _, ts := range []string{"2031-03-04T05:06:07.123456789Z", "2019-11-12T13:14:15.5+02:00"} {
		want := setDiffClock(t, ts)
		for name, got := range map[string]time.Time{
			"clockNow":     clockNow(),
			"link.Now":     link.Now(),
			"vpndoc.clock": vpndoc.Clock(),
		} {
			if !got.Equal(want) {
				t.Errorf("%s at %s = %v, want %v", name, ts, got, want)
			}
		}
	}
}

// TestDiffharnessClockFatal: a missing or malformed clock file ends the
// process (fail closed), never a fall-back to the real clock.
func TestDiffharnessClockFatal(t *testing.T) {
	if os.Getenv("WG_DIFF_CLOCK_CHILD") == "1" {
		_ = clockNow()
		os.Exit(0) // reached only if the clock did not fail
	}
	dir := t.TempDir()
	bad := dir + "/bad"
	if err := os.WriteFile(bad, []byte("yesterday\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, path := range map[string]string{"missing": dir + "/missing", "malformed": bad} {
		cmd := exec.Command(os.Args[0], "-test.run=^TestDiffharnessClockFatal$")
		cmd.Env = append(os.Environ(), "WG_DIFF_CLOCK_CHILD=1", "WG_DIFF_CLOCK_FILE="+path)
		out, err := cmd.CombinedOutput()
		if err == nil || !strings.Contains(string(out), "diffharness: clock file") {
			t.Errorf("%s: err = %v, out = %q (want a fatal exit)", name, err, out)
		}
	}
	// No variable at all: init refuses.
	cmd := exec.Command(os.Args[0], "-test.run=^TestDiffharnessClockFatal$")
	var env []string
	for _, e := range os.Environ() {
		if !strings.HasPrefix(e, "WG_DIFF_CLOCK_FILE=") {
			env = append(env, e)
		}
	}
	cmd.Env = append(env, "WG_DIFF_CLOCK_CHILD=1")
	out, err := cmd.CombinedOutput()
	if err == nil || !strings.Contains(string(out), "WG_DIFF_CLOCK_FILE must be set") {
		t.Errorf("unset: err = %v, out = %q (want a fatal exit)", err, out)
	}
}
