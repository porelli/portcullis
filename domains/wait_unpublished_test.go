package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The public-resolver wait is skipped only for a provider whose zone no
// public resolver serves (providerSpec.unpublished: the test build's
// "fake"), and only for --wait auto without --settle.

// An unpublished provider: one round of checks, no wait, the cap's
// outcome ("not yet stable", exit 1), told on stderr.
func TestToolWaitUnpublishedChecksOnce(t *testing.T) {
	f := newToolFixture(t)
	spec := providers["fake-tool"]
	spec.unpublished = true
	providers["fake-tool"] = spec
	pinAt(f.zone, oldAcct, time.Hour)
	useVirtualClock(t)
	f.resolvers = []string{neverVisible(t)}
	code, out, errs := f.run([]string{"apply", "--wait", "auto"}, toolJSON(caaOnly(newAcct)))
	if code != exitProblem {
		t.Fatalf("= %d %s %s", code, out, errs)
	}
	if w := decodeApply(t, out).Wait; w.Waited > 1 || w.Limit > 1 || w.Visible {
		t.Fatalf("wait report %+v: want one check (waited, limit ≤ 1 s), not visible", *w)
	}
	if !strings.Contains(errs, "is never served to the public DNS") || !strings.Contains(errs, "not yet stable") {
		t.Fatalf("stderr %q: want the no-wait note and the cap's not-yet-stable line", errs)
	}
	// --settle keeps its fail-safe wait, unpublished or not.
	code, out, errs = f.run([]string{"apply", "--wait", "auto", "--settle"}, toolJSON(caaOnly(oldAcct)))
	if w := decodeApply(t, out).Wait; w.Waited == 0 {
		t.Fatalf("--settle on an unpublished provider didn't wait: %d %+v %s", code, *w, errs)
	}
}

// The same fixture published (every real provider): the whole cap, as
// TestToolWaitAutoCap; and the decision itself for every registered real
// provider. A skipsPublicWait that skips for all fails here.
func TestToolWaitRealProvidersStillWait(t *testing.T) {
	f := newToolFixture(t)
	pinAt(f.zone, oldAcct, time.Hour)
	useVirtualClock(t)
	f.resolvers = []string{neverVisible(t)}
	_, out, _ := f.run([]string{"apply", "--wait", "auto"}, toolJSON(caaOnly(newAcct)))
	if w := decodeApply(t, out).Wait; w.Waited != 900 {
		t.Fatalf("a published provider waited %d s, want the 900 s cap", w.Waited)
	}
	auto := waitOpts{auto: true}
	real := 0
	for name := range providers {
		if name == "fake" || name == "fake-tool" {
			continue
		}
		real++
		if skipsPublicWait(name, auto) {
			t.Errorf("real provider %s skips the public-resolver wait", name)
		}
	}
	if real < 6 {
		t.Fatalf("only %d real providers registered", real)
	}
	if skipsPublicWait("no-such-provider", auto) {
		t.Fatal("an unknown provider skips the wait")
	}
}

// Only testprovider.go (build tag testprovider) may mark a provider
// unpublished, and only provider "fake" there.
func TestOnlyTheTestProviderSkipsTheWait(t *testing.T) {
	files, _ := filepath.Glob("*.go")
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		n := strings.Count(string(b), "unpublished: true")
		switch {
		case f == "testprovider.go":
			if n != 1 || !strings.HasPrefix(string(b), "//go:build testprovider\n") ||
				!strings.Contains(string(b), `providers["fake"] = providerSpec{required: []string{"api_token"}, unpublished: true,`) {
				t.Errorf("testprovider.go: want exactly provider fake unpublished, under the testprovider tag")
			}
		case n != 0:
			t.Errorf("%s marks a provider unpublished: only the test build's fake may", f)
		}
	}
}
