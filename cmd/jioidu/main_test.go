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
	breezeIn := filepath.Join(t.TempDir(), "stock_backup.tar.gz")
	if err := os.WriteFile(breezeIn, []byte("placeholder"), 0o600); err != nil {
		t.Fatal(err)
	}
	renderOut := filepath.Join(t.TempDir(), "applied.uci")

	cases := [][]string{
		{"flash", "JIDU6201", "--dry-run", "--cache", cacheDir, "--sources", srcPath, "--log-dir", logDir},
		{"--log-dir", logDir, "--sources=" + srcPath, "stock", "unlock", "--dry-run"},
		{"stock", "breeze", breezeIn, "--root-password", "DryRunPassword99", "--dry-run", "--sources", srcPath, "--log-dir", logDir},
		{"backup", "--dry-run", "--sources", srcPath, "--log-dir", logDir},
		{"qa", "port", "lan1", "--dry-run", "--sources", srcPath, "--log-dir", logDir},
		{"openwrt", "validate", "--profiles-dir", profDir, "--sources", srcPath, "--log-dir", logDir},
		{"openwrt", "render", "--allow-placeholders", "--out", renderOut, "--profiles-dir", profDir, "--sources", srcPath, "--log-dir", logDir},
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

	// Render overwrite protection without --force must fail cleanly.
	if rc := run([]string{"openwrt", "render", "--allow-placeholders", "--out", renderOut, "--profiles-dir", profDir, "--sources", srcPath, "--no-log-file"}); rc == 0 {
		t.Fatal("expected openwrt render without --force to fail overwriting existing file")
	}
	if rc := run([]string{"openwrt", "render", "--allow-placeholders", "--out", renderOut, "--force", "--profiles-dir", profDir, "--sources", srcPath, "--no-log-file"}); rc != 0 {
		t.Fatal("expected openwrt render with --force to succeed")
	}
	// Render without edited secrets or --allow-placeholders must fail cleanly.
	if rc := run([]string{"openwrt", "render", "--profiles-dir", profDir, "--sources", srcPath, "--no-log-file"}); rc == 0 {
		t.Fatal("expected strict openwrt render to reject unedited placeholders")
	}
}

func TestCLIHelpAndStrictFlagIsolation(t *testing.T) {
	helpCases := [][]string{
		{"--help"},
		{"-h"},
		{"flash", "--help"},
		{"openwrt", "--help"},
		{"openwrt", "render", "--help"},
		{"ubi", "build", "--help"},
		{"qa", "port", "--help"},
	}
	for _, argv := range helpCases {
		if rc := run(argv); rc != 0 {
			t.Fatalf("help invocation %v returned %d, want 0", argv, rc)
		}
	}

	badCases := [][]string{
		{},
		{"unknown-group"},
		{"--unknown-global", "flash", "6j01"},
		{"flash"},
		{"flash", "6j01", "--router", "192.168.31.1"}, // replaced by --host
		{"qa", "preflight", "--minutes", "5"},           // --minutes does not belong to preflight
		{"openwrt", "render", "--lan-psk", "secret"},    // CLI variable overrides removed
		{"ubi", "check-router"},                         // removed in favor of flash --check-only
	}
	for _, argv := range badCases {
		if rc := run(argv); rc != 2 {
			t.Fatalf("invalid invocation %v returned %d, want 2", argv, rc)
		}
	}
}
