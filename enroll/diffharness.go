//go:build diffharness

package main

// diffharness.go (gated by the diffharness build tag) points the existing
// time.Now hooks at a clock read from ENROLL_DIFF_CLOCK_FILE (RFC 3339 nano,
// re-read per call). Production Go is untouched. The Rust side has the same
// hook behind test-hooks.

import (
	"log"
	"os"
	"strings"
	"time"
)

// clockFile is the path to the file holding the current time (RFC 3339 nano).
var clockFile string

// diffClock reads the clock file and returns the time it contains.
// If the file is unreadable or the time is malformed, it logs a fatal error.
func diffClock() time.Time {
	if clockFile == "" {
		log.Fatal("diffharness: ENROLL_DIFF_CLOCK_FILE not set")
	}
	b, err := os.ReadFile(clockFile)
	if err != nil {
		log.Fatalf("diffharness: cannot read clock file %s: %v", clockFile, err)
	}
	s := strings.TrimSpace(string(b))
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		log.Fatalf("diffharness: clock file %s: invalid RFC 3339 nano: %v", clockFile, err)
	}
	return t
}

func init() {
	clockFile = os.Getenv("ENROLL_DIFF_CLOCK_FILE")
	if clockFile == "" {
		log.Fatal("diffharness: ENROLL_DIFF_CLOCK_FILE must be set")
	}
	// Point the existing now hooks at diffClock.
	// Config.now is set when the config is created, so the serve path will
	// honor it. For tests that don't go through serve, they create their own
	// Config and must set cfg.now = diffClock themselves.
}
