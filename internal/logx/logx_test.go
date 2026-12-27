package logx

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoggerDualSinkAndSecretRedaction(t *testing.T) {
	dir := t.TempDir()
	l, err := New(Options{LogDir: dir, Command: "qa test", Verbose: true, NoColor: true})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	l.RegisterSecret("MySecretPass99!")
	l.Info("Connecting using MySecretPass99! on port %d", 443)
	l.Debug("Hidden trace detail with MySecretPass99!")
	if err := l.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}

	p := l.LogPath()
	if !strings.HasPrefix(p, dir+string(filepath.Separator)) || !strings.HasSuffix(p, ".log") {
		t.Fatalf("unexpected log path: %s", p)
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read log: %v", err)
	}
	text := string(raw)
	if strings.Contains(text, "MySecretPass99!") {
		t.Fatalf("secret leaked into log file: %s", text)
	}
	if !strings.Contains(text, "[REDACTED]") || !strings.Contains(text, "Hidden trace detail") {
		t.Fatalf("missing scrubbed entries: %s", text)
	}
}
