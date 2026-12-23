//go:build diffharness

package main

// diffharness.go (only under the diffharness build tag, Ruling W3)
// points clockNow and link.Now, the default of every now hook, at a clock
// read from the file named by WG_DIFF_CLOCK_FILE: one RFC 3339 nano
// time, re-read on every call. Fail closed: a missing variable, an
// unreadable file or a malformed time is fatal, never a fall-back to the
// real clock. The Rust side has the same hook behind test-hooks.

import (
	"log"
	"os"
	"strings"
	"time"

	"github.com/portcullis/wg/internal/link"
	"github.com/portcullis/wg/internal/vpndoc"
)

// diffClockFile is the clock file's path, from WG_DIFF_CLOCK_FILE.
var diffClockFile string

// diffClock reads the clock file and returns the time in it.
func diffClock() time.Time {
	b, err := os.ReadFile(diffClockFile)
	if err != nil {
		log.Fatalf("diffharness: clock file: %v", err)
	}
	t, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(string(b)))
	if err != nil {
		log.Fatalf("diffharness: clock file %s: %v", diffClockFile, err)
	}
	return t
}

func init() {
	diffClockFile = os.Getenv("WG_DIFF_CLOCK_FILE")
	if diffClockFile == "" {
		log.Fatal("diffharness: WG_DIFF_CLOCK_FILE must be set")
	}
	clockNow = diffClock
	link.Now = diffClock
	vpndoc.SetClock(diffClock)
}
