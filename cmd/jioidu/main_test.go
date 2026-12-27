package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLIDryRunsCreateLogsAndRespectFlagsInAnyOrder(t *testing.T) {
	logDir := t.TempDir()
	srcPath := filepath.Join("..", "..", "sources.json")
	profDir := filepath.Join("..", "..", "profiles")
	cacheDir := t.TempDir()

	cases := [][]string{
		{"flash", "6j01", "--dry-run", "--cache", cacheDir, "--sources", srcPath, "--log-dir", logDir},
		{"--log-dir", logDir, "--sources", srcPath, "stock", "unlock", "--dry-run"},
		{"stock", "breeze", "/tmp/nonexistent.tar.gz", "--dry-run", "--sources", srcPath, "--log-dir", logDir},
		{"backup", "--dry-run", "--sources", srcPath, "--log-dir", logDir},
		{"qa", "port", "lan1", "--dry-run", "--sources", srcPath, "--log-dir", logDir},
		{"openwrt", "validate", "--profiles-dir", profDir, "--sources", srcPath, "--log-dir", logDir},
		{"openwrt", "audit", "--dry-run", "--sources", srcPath, "--log-dir", logDir},
		{"openwrt", "export", "--dry-run", "--out", filepath.Join(t.TempDir(), "out.uci"), "--sources", srcPath, "--log-dir", logDir},
	}
	for _, argv := range cases {
		if rc := run(argv); rc != 0 {
			t.Fatalf("command %v exited with %d", argv, rc)
		}
	}

	entries, err := os.ReadDir(logDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != len(cases) {
		t.Fatalf("expected %d log files in %s, got %d", len(cases), logDir, len(entries))
	}
	firstRaw, err := os.ReadFile(filepath.Join(logDir, entries[0].Name()))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(firstRaw), "[STEP]") && !strings.Contains(string(firstRaw), "[INFO]") {
		t.Fatalf("unexpected log format: %s", string(firstRaw))
	}
}
