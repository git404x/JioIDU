// Package ubi verifies OpenWrt FIT/sysupgrade images and builds and verifies
// stock-compatible factory UBI images using ubinize.
package ubi

import (
	"archive/tar"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	stdpath "path"
	"path/filepath"
	"strconv"
	"strings"

	"jioidu/internal/logx"
	"jioidu/internal/sources"
	"jioidu/internal/sysx"
)

const (
	fdtMagic          uint32 = 0xd00dfeed
	ubiECMagic               = "UBI#"
	ubiVIDMagic              = "UBI!"
	ubiVersion        byte   = 1
	ubiVolTypeDynamic byte   = 1
	ubiLayoutVolID    uint32 = 0x7fffefff
	ubiKernelVolID    uint32 = 0
	ubiHeaderSize            = 64
	ubiHeaderCRCOff          = 60
)

// Summary describes the verified layout of a factory UBI image.
type Summary struct {
	PEBs       int
	LayoutPEBs int
	KernelLEBs int
	FitSHA256  string
}

// HeaderCRC computes the UBI EC/VID header CRC-32 over the preceding 60 bytes.
func HeaderCRC(header60 []byte) uint32 {
	return ^crc32.ChecksumIEEE(header60)
}

func validateGeom(geom sources.NANDGeom, requireMinIO bool) error {
	if geom.PEBBytes <= 0 {
		return fmt.Errorf("invalid NAND geometry: peb_bytes=%d", geom.PEBBytes)
	}
	if (requireMinIO || geom.MinIOBytes > 0) && (geom.MinIOBytes <= 0 || geom.PEBBytes%geom.MinIOBytes != 0) {
		return fmt.Errorf("invalid NAND geometry: min_io_bytes=%d must divide peb_bytes=%d", geom.MinIOBytes, geom.PEBBytes)
	}
	if geom.VIDOffset < ubiHeaderSize || geom.VIDOffset+ubiHeaderSize > geom.DataOffset || geom.DataOffset >= geom.PEBBytes {
		return fmt.Errorf("invalid NAND geometry offsets: vid_offset=%d data_offset=%d peb_bytes=%d",
			geom.VIDOffset, geom.DataOffset, geom.PEBBytes)
	}
	return nil
}

// VerifyFIT reads and validates a FIT/FDT image against its header magic,
// totalsize, and optional expected size and SHA-256 hex digest.
func VerifyFIT(path string, expectedSize int64, expectedSHA256 string) ([]byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read FIT %s: %w", path, err)
	}
	if expectedSize > 0 && int64(len(raw)) != expectedSize {
		return nil, fmt.Errorf("FIT %s size %d != expected %d", path, len(raw), expectedSize)
	}
	if want := strings.TrimSpace(expectedSHA256); want != "" {
		sum := sha256.Sum256(raw)
		got := hex.EncodeToString(sum[:])
		if !strings.EqualFold(got, want) {
			return nil, fmt.Errorf("FIT %s SHA-256 %s != expected %s", path, got, want)
		}
	}
	if len(raw) < 8 {
		return nil, fmt.Errorf("FIT %s too short (%d bytes)", path, len(raw))
	}
	if magic := binary.BigEndian.Uint32(raw[0:4]); magic != fdtMagic {
		return nil, fmt.Errorf("FIT %s bad magic 0x%08x (want 0x%08x)", path, magic, fdtMagic)
	}
	totalSize := binary.BigEndian.Uint32(raw[4:8])
	if int(totalSize) != len(raw) {
		return nil, fmt.Errorf("FIT %s totalsize %d != file size %d", path, totalSize, len(raw))
	}
	return raw, nil
}

// VerifySysupgrade checks a sysupgrade tar archive for size, optional SHA-256,
// and the three required members sysupgrade-<boardID>/{CONTROL,kernel,root}.
func VerifySysupgrade(path, boardID string, expectedSize int64, expectedSHA256 string) error {
	if strings.TrimSpace(boardID) == "" {
		return errors.New("sysupgrade boardID must not be empty")
	}
	fi, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("stat sysupgrade %s: %w", path, err)
	}
	if expectedSize > 0 && fi.Size() != expectedSize {
		return fmt.Errorf("sysupgrade %s size %d != expected %d", path, fi.Size(), expectedSize)
	}

	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open sysupgrade %s: %w", path, err)
	}
	defer f.Close()

	if want := strings.TrimSpace(expectedSHA256); want != "" {
		h := sha256.New()
		if _, err := io.Copy(h, f); err != nil {
			return fmt.Errorf("hash sysupgrade %s: %w", path, err)
		}
		got := hex.EncodeToString(h.Sum(nil))
		if !strings.EqualFold(got, want) {
			return fmt.Errorf("sysupgrade %s SHA-256 %s != expected %s", path, got, want)
		}
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return fmt.Errorf("rewind sysupgrade %s: %w", path, err)
		}
	}

	prefix := "sysupgrade-" + boardID + "/"
	required := []string{
		prefix + "CONTROL",
		prefix + "kernel",
		prefix + "root",
	}
	seen := make(map[string]bool, len(required))

	tr := tar.NewReader(f)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("read sysupgrade tar %s: %w", path, err)
		}
		clean := stdpath.Clean(hdr.Name)
		for _, req := range required {
			if clean == req {
				if hdr.Typeflag != tar.TypeReg {
					return fmt.Errorf("sysupgrade %s member %s is not a regular file", path, clean)
				}
				if hdr.Size <= 0 {
					return fmt.Errorf("sysupgrade %s member %s is empty", path, clean)
				}
				if _, err := io.Copy(io.Discard, tr); err != nil {
					return fmt.Errorf("read sysupgrade %s member %s: %w", path, clean, err)
				}
				seen[clean] = true
				break
			}
		}
	}

	var missing []string
	for _, req := range required {
		if !seen[req] {
			missing = append(missing, req)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("sysupgrade %s missing tar member(s): %s", path, strings.Join(missing, ", "))
	}
	return nil
}

// VerifyUBI validates every PEB EC and VID header, checks the layout volume
// and contiguous dynamic kernel LEBs 0..N-1, extracts the FIT payload, and
// optionally compares its SHA-256 against expectedFIT when non-nil.
func VerifyUBI(path string, expectedFIT []byte, geom sources.NANDGeom) (Summary, error) {
	if err := validateGeom(geom, false); err != nil {
		return Summary{}, err
	}
	st, err := os.Stat(path)
	if err != nil {
		return Summary{}, fmt.Errorf("stat UBI %s: %w", path, err)
	}
	if st.Size() == 0 || st.Size()%int64(geom.PEBBytes) != 0 {
		return Summary{}, fmt.Errorf("UBI %s size %d is not a non-zero multiple of PEB size %d", path, st.Size(), geom.PEBBytes)
	}
	if geom.MTD6MaxBytes > 0 && st.Size() > geom.MTD6MaxBytes {
		return Summary{}, fmt.Errorf("UBI %s size %d exceeds partition limit %d", path, st.Size(), geom.MTD6MaxBytes)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return Summary{}, fmt.Errorf("read UBI %s: %w", path, err)
	}

	pebs := len(raw) / geom.PEBBytes
	layoutPEBs := 0
	kernelLEBs := make(map[int][]byte)

	for peb := 0; peb < pebs; peb++ {
		base := peb * geom.PEBBytes
		pebSlice := raw[base : base+geom.PEBBytes]
		ec := pebSlice[:ubiHeaderSize]
		if string(ec[0:4]) != ubiECMagic {
			return Summary{}, fmt.Errorf("PEB %d: missing EC magic %q", peb, ubiECMagic)
		}
		if ec[4] != ubiVersion {
			return Summary{}, fmt.Errorf("PEB %d: unsupported EC version %d", peb, ec[4])
		}
		if vidOff := int(binary.BigEndian.Uint32(ec[16:20])); vidOff != geom.VIDOffset {
			return Summary{}, fmt.Errorf("PEB %d: vid_hdr_offset %d != expected %d", peb, vidOff, geom.VIDOffset)
		}
		if dataOff := int(binary.BigEndian.Uint32(ec[20:24])); dataOff != geom.DataOffset {
			return Summary{}, fmt.Errorf("PEB %d: data_offset %d != expected %d", peb, dataOff, geom.DataOffset)
		}
		gotECCRC := binary.BigEndian.Uint32(ec[ubiHeaderCRCOff:ubiHeaderSize])
		wantECCRC := HeaderCRC(ec[:ubiHeaderCRCOff])
		if gotECCRC != wantECCRC {
			return Summary{}, fmt.Errorf("PEB %d: EC CRC 0x%08x != expected 0x%08x", peb, gotECCRC, wantECCRC)
		}

		vid := pebSlice[geom.VIDOffset : geom.VIDOffset+ubiHeaderSize]
		if string(vid[0:4]) != ubiVIDMagic {
			return Summary{}, fmt.Errorf("PEB %d: missing VID magic %q", peb, ubiVIDMagic)
		}
		if vid[4] != ubiVersion {
			return Summary{}, fmt.Errorf("PEB %d: unsupported VID version %d", peb, vid[4])
		}
		gotVIDCRC := binary.BigEndian.Uint32(vid[ubiHeaderCRCOff:ubiHeaderSize])
		wantVIDCRC := HeaderCRC(vid[:ubiHeaderCRCOff])
		if gotVIDCRC != wantVIDCRC {
			return Summary{}, fmt.Errorf("PEB %d: VID CRC 0x%08x != expected 0x%08x", peb, gotVIDCRC, wantVIDCRC)
		}

		volType := vid[5]
		volID := binary.BigEndian.Uint32(vid[8:12])
		lnum := int(binary.BigEndian.Uint32(vid[12:16]))
		dataSize := binary.BigEndian.Uint32(vid[20:24])
		dataCRC := binary.BigEndian.Uint32(vid[32:36])

		switch volID {
		case ubiLayoutVolID:
			if volType != ubiVolTypeDynamic {
				return Summary{}, fmt.Errorf("PEB %d: layout volume vol_type=%d (want dynamic %d)", peb, volType, ubiVolTypeDynamic)
			}
			layoutPEBs++
		case ubiKernelVolID:
			if volType != ubiVolTypeDynamic || dataSize != 0 || dataCRC != 0 {
				return Summary{}, fmt.Errorf("PEB %d: kernel volume is not expected dynamic volume (vol_type=%d data_size=%d data_crc=0x%08x)",
					peb, volType, dataSize, dataCRC)
			}
			if _, dup := kernelLEBs[lnum]; dup {
				return Summary{}, fmt.Errorf("PEB %d: duplicate kernel LEB %d", peb, lnum)
			}
			kernelLEBs[lnum] = pebSlice[geom.DataOffset:]
		default:
			return Summary{}, fmt.Errorf("PEB %d: unexpected UBI vol_id 0x%x", peb, volID)
		}
	}

	if layoutPEBs == 0 {
		return Summary{}, errors.New("UBI image contains no layout volume PEBs")
	}
	if len(kernelLEBs) == 0 {
		return Summary{}, errors.New("UBI image contains no kernel volume PEBs")
	}

	lebSize := geom.PEBBytes - geom.DataOffset
	payload := make([]byte, 0, len(kernelLEBs)*lebSize)
	for i := 0; i < len(kernelLEBs); i++ {
		chunk, ok := kernelLEBs[i]
		if !ok {
			return Summary{}, fmt.Errorf("kernel LEBs are not contiguous 0..%d (missing LEB %d)", len(kernelLEBs)-1, i)
		}
		payload = append(payload, chunk...)
	}

	if len(payload) < 8 || binary.BigEndian.Uint32(payload[0:4]) != fdtMagic {
		return Summary{}, errors.New("UBI kernel payload does not begin with FIT/FDT magic")
	}
	fitSize := binary.BigEndian.Uint32(payload[4:8])
	if fitSize < 8 || int(fitSize) > len(payload) {
		return Summary{}, fmt.Errorf("UBI kernel FIT totalsize %d invalid for volume capacity %d", fitSize, len(payload))
	}
	fitBytes := payload[:fitSize]
	fitSum := sha256.Sum256(fitBytes)
	fitSHA := hex.EncodeToString(fitSum[:])

	if expectedFIT != nil {
		expSum := sha256.Sum256(expectedFIT)
		if len(fitBytes) != len(expectedFIT) || fitSum != expSum {
			return Summary{}, fmt.Errorf("extracted FIT SHA-256 %s (%d bytes) != expected %s (%d bytes)",
				fitSHA, len(fitBytes), hex.EncodeToString(expSum[:]), len(expectedFIT))
		}
	}

	return Summary{
		PEBs:       pebs,
		LayoutPEBs: layoutPEBs,
		KernelLEBs: len(kernelLEBs),
		FitSHA256:  fitSHA,
	}, nil
}

// BuildFactoryUBI wraps an OpenWrt initramfs FIT image into a stock-compatible
// factory UBI image via ubinize, verifies the result, and writes <outPath>.sha256.
func BuildFactoryUBI(ctx context.Context, log *logx.Logger, initramfsPath, outPath string, geom sources.NANDGeom) error {
	if log == nil {
		log = logx.Nop()
	}
	if err := validateGeom(geom, true); err != nil {
		return err
	}
	if err := sysx.RequireTools("ubinize"); err != nil {
		return err
	}

	fitBytes, err := VerifyFIT(initramfsPath, 0, "")
	if err != nil {
		return err
	}
	absInitramfs, err := filepath.Abs(initramfsPath)
	if err != nil {
		return fmt.Errorf("resolve initramfs path %s: %w", initramfsPath, err)
	}
	if strings.ContainsAny(absInitramfs, "\r\n=") {
		return fmt.Errorf("initramfs path %q contains invalid characters", absInitramfs)
	}

	outDir := filepath.Dir(outPath)
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return fmt.Errorf("create output directory %s: %w", outDir, err)
	}

	tmpDir, err := os.MkdirTemp("", "jioidu-ubi-*")
	if err != nil {
		return fmt.Errorf("create temp dir: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	iniPath := filepath.Join(tmpDir, "ubinize.ini")
	iniBody := fmt.Sprintf(
		"[kernel]\nmode=ubi\nimage=%s\nvol_id=0\nvol_type=dynamic\nvol_name=kernel\nvol_alignment=1\n",
		absInitramfs,
	)
	if err := os.WriteFile(iniPath, []byte(iniBody), 0o600); err != nil {
		return fmt.Errorf("write ubinize config %s: %w", iniPath, err)
	}

	tmpOutFile, err := os.CreateTemp(outDir, ".factory-ubi-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp UBI output in %s: %w", outDir, err)
	}
	tmpOut := tmpOutFile.Name()
	_ = tmpOutFile.Close()
	defer os.Remove(tmpOut)

	subpage := geom.SubpageBytes
	if subpage <= 0 {
		subpage = geom.MinIOBytes
	}

	log.Info("Building factory UBI from %s (PEB=%d MinIO=%d Subpage=%d VID=%d Data=%d)",
		initramfsPath, geom.PEBBytes, geom.MinIOBytes, subpage, geom.VIDOffset, geom.DataOffset)

	res, err := sysx.RunCmd(ctx, log, "ubinize",
		"-o", tmpOut,
		"-p", strconv.Itoa(geom.PEBBytes),
		"-m", strconv.Itoa(geom.MinIOBytes),
		"-s", strconv.Itoa(subpage),
		"-O", strconv.Itoa(geom.VIDOffset),
		iniPath,
	)
	if err != nil {
		return fmt.Errorf("ubinize failed: %w (%s)", err, strings.TrimSpace(res.Stderr))
	}

	summary, err := VerifyUBI(tmpOut, fitBytes, geom)
	if err != nil {
		return fmt.Errorf("verify generated UBI: %w", err)
	}
	if err := os.Chmod(tmpOut, 0o644); err != nil {
		return fmt.Errorf("chmod %s: %w", tmpOut, err)
	}
	if err := os.Rename(tmpOut, outPath); err != nil {
		return fmt.Errorf("install UBI %s: %w", outPath, err)
	}

	ubiBytes, err := os.ReadFile(outPath)
	if err != nil {
		return fmt.Errorf("read output UBI %s: %w", outPath, err)
	}
	ubiSum := sha256.Sum256(ubiBytes)
	ubiSHA := hex.EncodeToString(ubiSum[:])
	shaPath := outPath + ".sha256"
	shaLine := fmt.Sprintf("%s  %s\n", ubiSHA, filepath.Base(outPath))
	if err := os.WriteFile(shaPath, []byte(shaLine), 0o644); err != nil {
		return fmt.Errorf("write checksum %s: %w", shaPath, err)
	}

	log.OK("Built factory UBI %s (%d PEBs: %d layout, %d kernel LEBs, FIT=%s, UBI=%s)",
		outPath, summary.PEBs, summary.LayoutPEBs, summary.KernelLEBs, summary.FitSHA256[:12], ubiSHA[:12])
	return nil
}
