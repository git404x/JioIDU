package backup

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"jioidu/internal/logx"
	"jioidu/internal/sources"
)

func TestDryRunDoesNotWriteDisk(t *testing.T) {
	cfg, _, err := sources.Load(filepath.Join("..", "..", "sources.json"))
	if err != nil {
		t.Fatal(err)
	}
	outDir := filepath.Join(t.TempDir(), "backups")
	path, err := Run(context.Background(), cfg, Options{OutBase: outDir, DryRun: true}, logx.Nop())
	if err != nil {
		t.Fatalf("dry-run error: %v", err)
	}
	if path != "" {
		t.Fatalf("expected empty output path on dry-run, got %q", path)
	}
	if _, err := os.Stat(outDir); !os.IsNotExist(err) {
		t.Fatal("dry-run created output directory unexpectedly")
	}
}

func TestVerifyBackupSanityAcceptsPopulatedPartitions(t *testing.T) {
	bdir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(bdir, "partitions"), 0o755)
	_ = os.MkdirAll(filepath.Join(bdir, "ubi_volumes"), 0o755)

	sample := make([]byte, 512)
	for i := range sample {
		sample[i] = byte(i % 251)
	}
	for _, name := range []string{"mtd1_BL2.bin", "mtd3_Factory.bin", "mtd4_FIP.bin", "mtd6_ubi2.bin", "mtd7_MFG.bin"} {
		_ = os.WriteFile(filepath.Join(bdir, "partitions", name), sample, 0o600)
	}
	peb := make([]byte, 131072)
	copy(peb[:4], "UBI#")
	_ = os.WriteFile(filepath.Join(bdir, "partitions", "mtd5_ubi.bin"), peb, 0o600)
	_ = os.WriteFile(filepath.Join(bdir, "ubi_volumes", "ubi0_1_kernel.bin"), []byte{0xd0, 0x0d, 0xfe, 0xed, 0, 0, 0, 8}, 0o600)

	notes, err := VerifyBackupSanity(bdir, 131072)
	if err != nil {
		t.Fatalf("VerifyBackupSanity failed: %v", err)
	}
	if len(notes) != 7 {
		t.Fatalf("expected 7 sanity notes, got %d (%v)", len(notes), notes)
	}

	_ = os.WriteFile(filepath.Join(bdir, "partitions", "mtd1_BL2.bin"), make([]byte, 256), 0o600)
	if _, err := VerifyBackupSanity(bdir, 131072); err == nil {
		t.Fatal("expected blank partition failure")
	}
}

func TestQualcommBackupSanityAndFileOutTargetError(t *testing.T) {
	cfg, _, err := sources.Load(filepath.Join("..", "..", "sources.json"))
	if err != nil {
		t.Fatal(err)
	}
	bdir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(bdir, "partitions"), 0o755)
	sample := make([]byte, 256)
	for i := range sample {
		sample[i] = byte(i)
	}
	for _, name := range []string{"mtd1_0:MIBIB.bin", "mtd10_0:APPSBL.bin", "mtd13_rootfs.bin"} {
		_ = os.WriteFile(filepath.Join(bdir, "partitions", name), sample, 0o600)
	}
	notes, err := VerifyBackupSanityForModel(bdir, "qualcomm", 131072)
	if err != nil || len(notes) != 3 {
		t.Fatalf("qualcomm VerifyBackupSanityForModel failed: notes=%v err=%v", notes, err)
	}

	regularFile := filepath.Join(t.TempDir(), "not-a-dir")
	_ = os.WriteFile(regularFile, []byte("x"), 0o600)
	if _, err := Run(context.Background(), cfg, Options{OutBase: regularFile, DryRun: true}, logx.Nop()); err == nil {
		t.Fatal("expected error when OutBase points to an existing regular file")
	}
}
