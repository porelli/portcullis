//go:build diffharness

package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestDiffharnessClock(t *testing.T) {
	// Create a temporary clock file
	tmpDir := t.TempDir()
	clockPath := filepath.Join(tmpDir, "clock")

	// Write a test time
	testTime := "2026-12-22T10:30:45.123456789Z"
	if err := os.WriteFile(clockPath, []byte(testTime+"\n"), 0644); err != nil {
		t.Fatal(err)
	}

	// Set the clock file env var
	oldClockFile := clockFile
	clockFile = clockPath
	defer func() { clockFile = oldClockFile }()

	// Read the clock
	got := diffClock()

	// Parse the expected time
	want, err := time.Parse(time.RFC3339Nano, testTime)
	if err != nil {
		t.Fatal(err)
	}

	if !got.Equal(want) {
		t.Errorf("diffClock() = %v, want %v", got, want)
	}

	// Test that modifying the file changes the time
	testTime2 := "2026-12-23T11:31:46.234567890Z"
	if err := os.WriteFile(clockPath, []byte(testTime2+"\n"), 0644); err != nil {
		t.Fatal(err)
	}

	got2 := diffClock()
	want2, err := time.Parse(time.RFC3339Nano, testTime2)
	if err != nil {
		t.Fatal(err)
	}

	if !got2.Equal(want2) {
		t.Errorf("diffClock() after update = %v, want %v", got2, want2)
	}

	if got.Equal(got2) {
		t.Errorf("diffClock() returned the same time twice; expected it to re-read the file")
	}
}
