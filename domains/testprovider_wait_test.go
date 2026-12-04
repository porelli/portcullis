//go:build testprovider

package main

import (
	"io"
	"log"
	"testing"
)

// The test build: provider "fake" (and only it) skips apply's automatic
// public-resolver wait.
func TestTestProviderFakeSkipsTheWait(t *testing.T) {
	if err := startTestProvider(log.New(io.Discard, "", 0)); err != nil {
		t.Fatal(err)
	}
	auto := waitOpts{auto: true}
	if !skipsPublicWait("fake", auto) {
		t.Fatal(`provider "fake" waits for the public resolvers`)
	}
	if skipsPublicWait("fake", waitOpts{auto: true, settle: true}) || skipsPublicWait("fake", waitOpts{fixed: 60}) {
		t.Fatal(`provider "fake" skips --settle or a fixed --wait`)
	}
	for name := range providers {
		if name != "fake" && skipsPublicWait(name, auto) {
			t.Errorf("%s skips the wait", name)
		}
	}
}
