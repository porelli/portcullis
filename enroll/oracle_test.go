// oracle_test.go generates test vectors for the gocompat crate and enroll.
// These vectors pin Go stdlib behavior that the Rust port must match exactly.
//
// Usage:
//
//	ENROLL_ORACLE_OUT=$PWD go test -run TestOracle ./...   (from enroll/)
//	ENROLL_ORACLE_CHECK=1 go test -run TestOracle ./...
//
// ENROLL_ORACLE_REQUIRE=1 turns a generator's host-precondition skip into a failure.
//
// The test is skipped when neither env var is set.
// Committed vectors are seed 1, so CHECK mode always uses 1; OUT mode
// honours ENROLL_DIFF_SEED (default 1).
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestOracle(t *testing.T) {
	outDir := os.Getenv("ENROLL_ORACLE_OUT")
	checkMode := os.Getenv("ENROLL_ORACLE_CHECK") != ""

	if outDir == "" && !checkMode {
		t.Skip("oracle: set ENROLL_ORACLE_OUT or ENROLL_ORACLE_CHECK")
	}

	// Refuse OUT mode with seed != 1 into the committed vectors directory.
	// The committed vectors are seed 1, so a different seed would overwrite them
	// with different content, which is a mistake. Use a different directory for
	// experiments. The committed dir is "." or the enroll/ directory itself.
	if !checkMode {
		seed := seedFromEnv()
		wd, _ := os.Getwd()
		isCommittedDir := outDir == "." || outDir == "" || outDir == wd
		if seed != 1 && isCommittedDir {
			t.Fatalf("oracle: OUT mode with ENROLL_DIFF_SEED=%d into the committed vectors directory (. or empty or %s) is refused; use a different directory for experiments", seed, wd)
		}
		t.Logf("oracle: ENROLL_DIFF_SEED=%d", seed)
		fmt.Printf("oracle: ENROLL_DIFF_SEED=%d\n", seed)
	}

	// Seed for CHECK mode is always 1 (the committed vectors).
	seed := uint64(1)
	if !checkMode {
		seed = seedFromEnv()
	}
	_ = seed // Will be used by future generators

	t.Run("version", func(t *testing.T) {
		generateVersion(t, outDir, checkMode)
	})
}

type Vector struct {
	In  interface{} `json:"in"`
	Ok  bool        `json:"ok"`
	Out string      `json:"out,omitempty"`
	Err string      `json:"err,omitempty"`
}

// vectorPath resolves a vector name. "gocompat/<file>" names belong to the
// shared crate and always resolve, from this package's directory (go test's
// working directory), to <repo>/rust-shared/gocompat/tests/vectors/<file>,
// in both modes and whatever ENROLL_ORACLE_OUT says. Other names are enroll's
// own and resolve to <root>/tests/vectors/<name>, where root is
// ENROLL_ORACLE_OUT in OUT mode and "." in CHECK mode.
func vectorPath(root, name string) string {
	if rest, ok := strings.CutPrefix(name, "gocompat/"); ok {
		return filepath.Join("..", "rust-shared", "gocompat", "tests", "vectors", rest)
	}
	return filepath.Join(root, "tests", "vectors", name)
}

func writeVectors(t *testing.T, outDir string, name string, vectors []Vector, checkMode bool) {
	t.Helper()
	writeJSON(t, outDir, name, vectors, checkMode)
}

// writeJSON writes (OUT mode) or compares (CHECK mode) any vector file.
func writeJSON(t *testing.T, outDir string, name string, vectors interface{}, checkMode bool) {
	t.Helper()

	data, err := json.MarshalIndent(vectors, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	data = append(data, '\n')

	if checkMode {
		path := vectorPath(".", name)
		existing, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("check mode: cannot read %s: %v", path, err)
		}
		if !bytes.Equal(existing, data) {
			t.Errorf("check mode: %s differs from generated vectors", path)
		}
		return
	}
	fullPath := vectorPath(outDir, name)
	if err := os.MkdirAll(filepath.Dir(fullPath), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fullPath, data, 0644); err != nil {
		t.Fatal(err)
	}
	t.Logf("wrote %s", fullPath)
}

func seedFromEnv() uint64 {
	seedStr := os.Getenv("ENROLL_DIFF_SEED")
	if seedStr == "" {
		seedStr = "1"
	}
	seed, err := strconv.ParseUint(seedStr, 10, 64)
	if err != nil {
		panic(fmt.Sprintf("ENROLL_DIFF_SEED must be a uint64: %v", err))
	}
	return seed
}

// preconditionSkip skips a generator whose host can't produce its file;
// with ENROLL_ORACLE_REQUIRE=1 (CI) the same condition fails instead,
// so a CHECK can't pass with a generator silently left out.
func preconditionSkip(t *testing.T, format string, args ...interface{}) {
	t.Helper()
	if os.Getenv("ENROLL_ORACLE_REQUIRE") == "1" {
		t.Fatalf("ENROLL_ORACLE_REQUIRE=1: "+format, args...)
	}
	t.Skipf(format, args...)
}

// generateVersion writes a simple version vector as a proof that the oracle runs.
func generateVersion(t *testing.T, outDir string, checkMode bool) {
	vectors := []Vector{
		{In: "enroll", Ok: true, Out: "1.0.0"},
	}
	writeVectors(t, outDir, "version.json", vectors, checkMode)
}
