package ubi

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"jioidu/internal/logx"
	"jioidu/internal/sources"
)

func makeFakeFIT(totalLen int) []byte {
	if totalLen < 64 {
		totalLen = 64
	}
	b := make([]byte, totalLen)
	binary.BigEndian.PutUint32(b[0:4], fdtMagic)
	binary.BigEndian.PutUint32(b[4:8], uint32(totalLen))
	for i := 8; i < totalLen; i++ {
		b[i] = byte((i*31 + 7) & 0xff)
	}
	return b
}

func makeEC(geom sources.NANDGeom, ecVal uint64) []byte {
	hdr := make([]byte, ubiHeaderSize)
	copy(hdr[0:4], ubiECMagic)
	hdr[4] = ubiVersion
	binary.BigEndian.PutUint64(hdr[8:16], ecVal)
	binary.BigEndian.PutUint32(hdr[16:20], uint32(geom.VIDOffset))
	binary.BigEndian.PutUint32(hdr[20:24], uint32(geom.DataOffset))
	binary.BigEndian.PutUint32(hdr[24:28], 0x12345678)
	binary.BigEndian.PutUint32(hdr[60:64], HeaderCRC(hdr[:60]))
	return hdr
}

func makeVID(volType byte, volID, lnum, dataSize, dataCRC uint32) []byte {
	hdr := make([]byte, ubiHeaderSize)
	copy(hdr[0:4], ubiVIDMagic)
	hdr[4] = ubiVersion
	hdr[5] = volType
	binary.BigEndian.PutUint32(hdr[8:12], volID)
	binary.BigEndian.PutUint32(hdr[12:16], lnum)
	binary.BigEndian.PutUint32(hdr[20:24], dataSize)
	binary.BigEndian.PutUint32(hdr[32:36], dataCRC)
	binary.BigEndian.PutUint32(hdr[60:64], HeaderCRC(hdr[:60]))
	return hdr
}

func buildSyntheticUBI(geom sources.NANDGeom, fit []byte) []byte {
	lebSize := geom.PEBBytes - geom.DataOffset
	kernelPEBs := (len(fit) + lebSize - 1) / lebSize
	totalPEBs := 2 + kernelPEBs
	img := bytes.Repeat([]byte{0xff}, totalPEBs*geom.PEBBytes)

	writeHeaders := func(peb int, ec, vid []byte) {
		base := peb * geom.PEBBytes
		copy(img[base:base+ubiHeaderSize], ec)
		copy(img[base+geom.VIDOffset:base+geom.VIDOffset+ubiHeaderSize], vid)
	}

	for lnum := 0; lnum < 2; lnum++ {
		writeHeaders(lnum, makeEC(geom, 0), makeVID(ubiVolTypeDynamic, ubiLayoutVolID, uint32(lnum), 0, 0))
	}
	for lnum := 0; lnum < kernelPEBs; lnum++ {
		peb := 2 + lnum
		writeHeaders(peb, makeEC(geom, 0), makeVID(ubiVolTypeDynamic, ubiKernelVolID, uint32(lnum), 0, 0))
		start := lnum * lebSize
		end := min(start+lebSize, len(fit))
		copy(img[peb*geom.PEBBytes+geom.DataOffset:], fit[start:end])
	}
	return img
}

func TestHeaderCRC(t *testing.T) {
	hdr := make([]byte, 60)
	copy(hdr[0:4], ubiECMagic)
	hdr[4] = 1
	crc1 := HeaderCRC(hdr)
	if crc1 == 0 {
		t.Fatal("expected non-zero UBI header CRC")
	}
	hdr[10] ^= 0x01
	if crc2 := HeaderCRC(hdr); crc2 == crc1 {
		t.Fatal("HeaderCRC did not change after single-bit flip")
	}
}

func TestVerifyFIT(t *testing.T) {
	dir := t.TempDir()
	fit := makeFakeFIT(256)
	sum := sha256.Sum256(fit)
	hexSum := hex.EncodeToString(sum[:])

	fitPath := filepath.Join(dir, "initramfs.bin")
	if err := os.WriteFile(fitPath, fit, 0o644); err != nil {
		t.Fatal(err)
	}

	got, err := VerifyFIT(fitPath, int64(len(fit)), strings.ToUpper(hexSum))
	if err != nil {
		t.Fatalf("VerifyFIT valid failed: %v", err)
	}
	if !bytes.Equal(got, fit) {
		t.Fatal("VerifyFIT returned modified bytes")
	}

	if _, err := VerifyFIT(fitPath, int64(len(fit)+1), ""); err == nil {
		t.Fatal("expected size mismatch error")
	}
	if _, err := VerifyFIT(fitPath, 0, strings.Repeat("0", 64)); err == nil {
		t.Fatal("expected SHA-256 mismatch error")
	}

	badMagicPath := filepath.Join(dir, "badmagic.bin")
	badMagic := append([]byte(nil), fit...)
	badMagic[0] = 0x00
	_ = os.WriteFile(badMagicPath, badMagic, 0o644)
	if _, err := VerifyFIT(badMagicPath, 0, ""); err == nil {
		t.Fatal("expected bad magic error")
	}

	badSizePath := filepath.Join(dir, "badsize.bin")
	badSize := append([]byte(nil), fit...)
	binary.BigEndian.PutUint32(badSize[4:8], uint32(len(fit)-4))
	_ = os.WriteFile(badSizePath, badSize, 0o644)
	if _, err := VerifyFIT(badSizePath, 0, ""); err == nil {
		t.Fatal("expected totalsize mismatch error")
	}

	shortPath := filepath.Join(dir, "short.bin")
	_ = os.WriteFile(shortPath, []byte{0xd0, 0x0d, 0xfe, 0xed}, 0o644)
	if _, err := VerifyFIT(shortPath, 0, ""); err == nil {
		t.Fatal("expected short FIT error")
	}
}

func writeTestTar(t *testing.T, path string, entries map[string][]byte) (int64, string) {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for name, body := range entries {
		hdr := &tar.Header{
			Name: name,
			Mode: 0o644,
			Size: int64(len(body)),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(body); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(buf.Bytes())
	return int64(buf.Len()), hex.EncodeToString(sum[:])
}

func TestVerifySysupgrade(t *testing.T) {
	dir := t.TempDir()
	board := "jiorouter_ax6000-jidu6j01"

	validTar := filepath.Join(dir, "sysupgrade.bin")
	sz, sha := writeTestTar(t, validTar, map[string][]byte{
		"./sysupgrade-" + board + "/CONTROL": []byte("BOARD=" + board + "\n"),
		"sysupgrade-" + board + "/kernel":    []byte("kernel-data"),
		"sysupgrade-" + board + "/root":      []byte("squashfs-data"),
	})

	if err := VerifySysupgrade(validTar, board, sz, sha); err != nil {
		t.Fatalf("VerifySysupgrade valid failed: %v", err)
	}
	if err := VerifySysupgrade(validTar, "wrong-board", sz, sha); err == nil {
		t.Fatal("expected wrong boardID error")
	}
	if err := VerifySysupgrade(validTar, "", sz, sha); err == nil {
		t.Fatal("expected empty boardID error")
	}
	if err := VerifySysupgrade(validTar, board, sz+1, sha); err == nil {
		t.Fatal("expected size mismatch error")
	}
	if err := VerifySysupgrade(validTar, board, sz, strings.Repeat("f", 64)); err == nil {
		t.Fatal("expected SHA-256 mismatch error")
	}

	missingRoot := filepath.Join(dir, "missing_root.bin")
	msz, msha := writeTestTar(t, missingRoot, map[string][]byte{
		"sysupgrade-" + board + "/CONTROL": []byte("BOARD=" + board + "\n"),
		"sysupgrade-" + board + "/kernel":  []byte("kernel-data"),
	})
	if err := VerifySysupgrade(missingRoot, board, msz, msha); err == nil {
		t.Fatal("expected missing root error")
	}

	emptyMember := filepath.Join(dir, "empty_member.bin")
	esz, esha := writeTestTar(t, emptyMember, map[string][]byte{
		"sysupgrade-" + board + "/CONTROL": []byte("BOARD=" + board + "\n"),
		"sysupgrade-" + board + "/kernel":  []byte("kernel-data"),
		"sysupgrade-" + board + "/root":    {},
	})
	if err := VerifySysupgrade(emptyMember, board, esz, esha); err == nil {
		t.Fatal("expected empty member error")
	}
}

func TestVerifyUBISyntheticAndErrors(t *testing.T) {
	geom := sources.NANDGeom{
		PEBBytes:     131072,
		MinIOBytes:   2048,
		SubpageBytes: 2048,
		VIDOffset:    2048,
		DataOffset:   4096,
		MTD6MaxBytes: 1024 * 1024,
	}
	fit := makeFakeFIT(150000) // spans 2 LEBs
	fitSum := sha256.Sum256(fit)
	fitSHA := hex.EncodeToString(fitSum[:])

	baseImg := buildSyntheticUBI(geom, fit)
	dir := t.TempDir()
	goodPath := filepath.Join(dir, "good.ubi")
	if err := os.WriteFile(goodPath, baseImg, 0o644); err != nil {
		t.Fatal(err)
	}

	summary, err := VerifyUBI(goodPath, fit, geom)
	if err != nil {
		t.Fatalf("VerifyUBI valid failed: %v", err)
	}
	if summary.PEBs != 4 || summary.LayoutPEBs != 2 || summary.KernelLEBs != 2 || summary.FitSHA256 != fitSHA {
		t.Fatalf("unexpected Summary: %+v (want fitSHA=%s)", summary, fitSHA)
	}

	// Expected FIT mismatch fails.
	wrongFit := makeFakeFIT(150000)
	wrongFit[20] ^= 0xff
	if _, err := VerifyUBI(goodPath, wrongFit, geom); err == nil {
		t.Fatal("expected FIT mismatch error")
	}

	// Corrupt EC magic.
	badECMagic := append([]byte(nil), baseImg...)
	badECMagic[0] = 'X'
	p := filepath.Join(dir, "bad_ec_magic.ubi")
	_ = os.WriteFile(p, badECMagic, 0o644)
	if _, err := VerifyUBI(p, fit, geom); err == nil {
		t.Fatal("expected bad EC magic error")
	}

	// Corrupt EC CRC.
	badECCRC := append([]byte(nil), baseImg...)
	badECCRC[12] ^= 0x01
	p = filepath.Join(dir, "bad_ec_crc.ubi")
	_ = os.WriteFile(p, badECCRC, 0o644)
	if _, err := VerifyUBI(p, fit, geom); err == nil {
		t.Fatal("expected bad EC CRC error")
	}

	// Wrong vid_hdr_offset in EC.
	badVIDOff := append([]byte(nil), baseImg...)
	binary.BigEndian.PutUint32(badVIDOff[16:20], 512)
	binary.BigEndian.PutUint32(badVIDOff[60:64], HeaderCRC(badVIDOff[:60]))
	p = filepath.Join(dir, "bad_vid_off.ubi")
	_ = os.WriteFile(p, badVIDOff, 0o644)
	if _, err := VerifyUBI(p, fit, geom); err == nil {
		t.Fatal("expected vid_hdr_offset mismatch error")
	}

	// Corrupt VID CRC.
	badVIDCRC := append([]byte(nil), baseImg...)
	badVIDCRC[geom.VIDOffset+10] ^= 0x01
	p = filepath.Join(dir, "bad_vid_crc.ubi")
	_ = os.WriteFile(p, badVIDCRC, 0o644)
	if _, err := VerifyUBI(p, fit, geom); err == nil {
		t.Fatal("expected bad VID CRC error")
	}

	// Static kernel volume instead of dynamic fails.
	staticKern := append([]byte(nil), baseImg...)
	copy(staticKern[2*geom.PEBBytes+geom.VIDOffset:], makeVID(2, ubiKernelVolID, 0, 0, 0))
	p = filepath.Join(dir, "static_kern.ubi")
	_ = os.WriteFile(p, staticKern, 0o644)
	if _, err := VerifyUBI(p, fit, geom); err == nil {
		t.Fatal("expected non-dynamic kernel volume error")
	}

	// Non-contiguous kernel LEB (0, 2 instead of 0, 1).
	gapKern := append([]byte(nil), baseImg...)
	copy(gapKern[3*geom.PEBBytes+geom.VIDOffset:], makeVID(ubiVolTypeDynamic, ubiKernelVolID, 2, 0, 0))
	p = filepath.Join(dir, "gap_kern.ubi")
	_ = os.WriteFile(p, gapKern, 0o644)
	if _, err := VerifyUBI(p, fit, geom); err == nil {
		t.Fatal("expected non-contiguous LEB error")
	}

	// Missing layout volume fails.
	noLayout := append([]byte(nil), baseImg[2*geom.PEBBytes:]...)
	p = filepath.Join(dir, "no_layout.ubi")
	_ = os.WriteFile(p, noLayout, 0o644)
	if _, err := VerifyUBI(p, fit, geom); err == nil {
		t.Fatal("expected missing layout volume error")
	}

	// Exceeding MTD6MaxBytes fails.
	smallGeom := geom
	smallGeom.MTD6MaxBytes = int64(len(baseImg) - 1)
	if _, err := VerifyUBI(goodPath, fit, smallGeom); err == nil {
		t.Fatal("expected MTD6MaxBytes exceeded error")
	}
}

func TestBuildFactoryUBIWithRealUbinize(t *testing.T) {
	cfg, _, err := sources.Load(filepath.Join("..", "..", "sources.json"))
	if err != nil {
		t.Fatalf("load sources.json: %v", err)
	}
	geom, ok := cfg.NANDGeometry["mediatek_ubi2"]
	if !ok {
		t.Fatal("mediatek_ubi2 geometry missing from sources.json")
	}

	dir := t.TempDir()
	fit := makeFakeFIT(200000) // spans 2 kernel LEBs under mediatek_ubi2 geometry
	fitSum := sha256.Sum256(fit)
	fitSHA := hex.EncodeToString(fitSum[:])

	initramfsPath := filepath.Join(dir, "initramfs-kernel.bin")
	if err := os.WriteFile(initramfsPath, fit, 0o644); err != nil {
		t.Fatal(err)
	}

	outPath := filepath.Join(dir, "out", "factory.ubi")
	if err := BuildFactoryUBI(context.Background(), logx.Nop(), initramfsPath, outPath, geom); err != nil {
		t.Fatalf("BuildFactoryUBI failed: %v", err)
	}

	summary, err := VerifyUBI(outPath, fit, geom)
	if err != nil {
		t.Fatalf("VerifyUBI on ubinize output failed: %v", err)
	}
	if summary.LayoutPEBs != 2 || summary.KernelLEBs != 2 || summary.PEBs != 4 || summary.FitSHA256 != fitSHA {
		t.Fatalf("unexpected ubinize Summary: %+v (want fitSHA=%s)", summary, fitSHA)
	}

	ubiRaw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	ubiSum := sha256.Sum256(ubiRaw)
	wantUBISHA := hex.EncodeToString(ubiSum[:])

	shaRaw, err := os.ReadFile(outPath + ".sha256")
	if err != nil {
		t.Fatalf("read .sha256 sidecar: %v", err)
	}
	fields := strings.Fields(string(shaRaw))
	if len(fields) != 2 || fields[0] != wantUBISHA || fields[1] != "factory.ubi" {
		t.Fatalf("unexpected .sha256 contents %q (want %s  factory.ubi)", string(shaRaw), wantUBISHA)
	}

	// Non-FIT input must fail before invoking ubinize.
	badInit := filepath.Join(dir, "not-a-fit.bin")
	_ = os.WriteFile(badInit, []byte("not a FIT image"), 0o644)
	if err := BuildFactoryUBI(context.Background(), logx.Nop(), badInit, filepath.Join(dir, "out", "bad.ubi"), geom); err == nil {
		t.Fatal("expected BuildFactoryUBI to reject invalid FIT input")
	}

	// Non-divisible MinIOBytes must be rejected by validateGeom.
	badGeom := geom
	badGeom.MinIOBytes = 3000
	if err := validateGeom(badGeom, true); err == nil {
		t.Fatal("expected non-divisible min_io_bytes to fail")
	}

	// Path containing '=' must be rejected before creating INI config.
	eqPath := filepath.Join(dir, "fit=evil.bin")
	_ = os.WriteFile(eqPath, fit, 0o644)
	if err := BuildFactoryUBI(context.Background(), logx.Nop(), eqPath, filepath.Join(dir, "out", "eq.ubi"), geom); err == nil {
		t.Fatal("expected BuildFactoryUBI to reject '=' in path")
	}
}
