package main

// oracle_version_test.go: the frame's own vector (Task 2): which gate,
// Go minor and seed wrote the vectors. CHECK fails when CI's Go minor
// is no longer the one that wrote them.

import (
	"runtime"
	"strings"
	"testing"
)

func TestOracleVersion(t *testing.T) {
	seed := oracleSeed(t)
	v, ok := strings.CutPrefix(runtime.Version(), "go")
	parts := strings.Split(v, ".")
	if !ok || len(parts) < 2 {
		t.Fatalf("oracle: not a release toolchain: %s", runtime.Version())
	}
	writeVectors(t, "version", map[string]any{
		"component": "mcp-gate",
		"go":        parts[0] + "." + parts[1],
		"seed":      seed,
	})
}
