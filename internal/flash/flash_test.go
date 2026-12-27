package flash

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/git404x/JioIDU/internal/logx"
	"github.com/git404x/JioIDU/internal/sources"
)

func TestRenderOnRouterScriptsForAllStrategies(t *testing.T) {
	cfg, _, err := sources.Load(filepath.Join("..", "..", "sources.json"))
	if err != nil {
		t.Fatal(err)
	}
	s6j01, err := RenderOnRouterScript(cfg.Models["6j01"].Boot)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(s6j01, "ubiformat") || !strings.Contains(s6j01, "fdt rm /signature") || !strings.Contains(s6j01, "fw_printenv bootcmd") {
		t.Fatalf("unexpected 6j01 script:\n%s", s6j01)
	}

	s6j11, err := RenderOnRouterScript(cfg.Models["6j11"].Boot)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(s6j11, "IDLE=rootfs_1") || !strings.Contains(s6j11, "mtdparts=nand0:") {
		t.Fatalf("unexpected 6j11 script:\n%s", s6j11)
	}
}

func TestDryRunPrepareAndFlash(t *testing.T) {
	cfg, _, err := sources.Load(filepath.Join("..", "..", "sources.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, fam := range []string{"6j01", "6101", "6j11"} {
		err := Run(context.Background(), cfg, FlashOptions{
			Family:   fam,
			CacheDir: t.TempDir(),
			DryRun:   true,
		}, logx.Nop())
		if err != nil {
			t.Fatalf("dry-run failed for %s: %v", fam, err)
		}
	}
}
