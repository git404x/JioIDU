// Package backup performs read-only concurrent SPI-NAND, UBI, OS, and report archival
// with live remote FIFO SHA-256 verification and dual-sink audit logging.
package backup

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/git404x/JioIDU/internal/logx"
	"github.com/git404x/JioIDU/internal/mfg"
	"github.com/git404x/JioIDU/internal/sources"
	"github.com/git404x/JioIDU/internal/sysx"
)

type Options struct {
	Host     string
	KeyPath  string
	OutBase  string
	FullChip bool
	DryRun   bool
}

type ArtifactEntry struct {
	Category        string `json:"category"`
	Source          string `json:"source"`
	Path            string `json:"path"`
	Bytes           int64  `json:"bytes"`
	SHA256          string `json:"sha256"`
	RouterLiveHash  string `json:"router_live_hash"`
	RouterLiveMatch string `json:"router_live_match"`
	Role            string `json:"role"`
}

type Manifest struct {
	Metadata map[string]string `json:"metadata"`
	Sanity   []string          `json:"sanity"`
	Files    []ArtifactEntry   `json:"files"`
}

func sha256File(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

func streamFIFOVerified(ctx context.Context, ssh *sysx.SSHClient, devPath, outFile string, expectedBytes int64, log *logx.Logger) (string, int64, error) {
	if err := os.MkdirAll(filepath.Dir(outFile), 0o700); err != nil {
		return "", 0, err
	}
	f, err := os.OpenFile(outFile, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()

	remoteCmd := fmt.Sprintf(
		`rm -f /tmp/.jb.p /tmp/.jb.s; mkfifo /tmp/.jb.p || exit 1; `+
			`{ sha256sum </tmp/.jb.p >/tmp/.jb.s & pid=$!; cat %s | tee /tmp/.jb.p; wait "$pid" >/dev/null 2>&1 || true; }`,
		devPath,
	)

	h := sha256.New()
	meter := log.NewMeter(filepath.Base(devPath), expectedBytes)
	var written int64

	err = ssh.StreamOut(ctx, remoteCmd, func(r io.Reader) error {
		mw := io.MultiWriter(f, h, meter)
		n, cpErr := io.Copy(mw, r)
		written = n
		return cpErr
	})
	meter.Done()
	if closeErr := f.Close(); closeErr != nil && err == nil {
		err = closeErr
	}
	if err != nil {
		return "", 0, fmt.Errorf("stream %s: %w", devPath, err)
	}

	remoteRaw, rerr := ssh.Run(ctx, "cat /tmp/.jb.s; rm -f /tmp/.jb.p /tmp/.jb.s")
	if rerr != nil {
		return "", 0, fmt.Errorf("read remote FIFO digest for %s: %w", devPath, rerr)
	}
	fields := strings.Fields(remoteRaw)
	if len(fields) == 0 {
		return "", 0, fmt.Errorf("empty remote FIFO digest on %s", devPath)
	}
	remoteHash := fields[0]
	streamHash := hex.EncodeToString(h.Sum(nil))
	diskHash, diskBytes, derr := sha256File(outFile)
	if derr != nil {
		return "", 0, derr
	}
	if streamHash != remoteHash || streamHash != diskHash || diskBytes != written {
		return "", 0, fmt.Errorf("bit-for-bit verification mismatch on %s: remote=%s stream=%s disk=%s",
			devPath, remoteHash, streamHash, diskHash)
	}
	log.OK("Verified %s (%s, sha256=%s)", filepath.Base(outFile), logx.HumanBytes(diskBytes), diskHash[:16])
	return diskHash, diskBytes, nil
}

func archiveRemoteTree(ctx context.Context, ssh *sysx.SSHClient, remoteDir, outZst string, log *logx.Logger) (int64, error) {
	if err := os.MkdirAll(filepath.Dir(outZst), 0o700); err != nil {
		return 0, err
	}
	log.Info("Archiving %s -> %s", remoteDir, filepath.Base(outZst))
	zcmd := exec.CommandContext(ctx, "zstd", "-T0", "-10", "-q", "-o", outZst)
	zin, err := zcmd.StdinPipe()
	if err != nil {
		return 0, err
	}
	var zerr bytes.Buffer
	zcmd.Stderr = &zerr
	if err := zcmd.Start(); err != nil {
		return 0, err
	}

	meter := log.NewMeter(filepath.Base(outZst), 0)
	streamErr := ssh.StreamOut(ctx, "tar -cf - -C "+remoteDir+" .", func(r io.Reader) error {
		_, cpErr := io.Copy(io.MultiWriter(zin, meter), r)
		_ = zin.Close()
		return cpErr
	})
	meter.Done()
	waitErr := zcmd.Wait()
	if streamErr != nil {
		return 0, streamErr
	}
	if waitErr != nil {
		return 0, fmt.Errorf("zstd failed for %s: %w (%s)", remoteDir, waitErr, strings.TrimSpace(zerr.String()))
	}
	_ = os.Chmod(outZst, 0o600)
	if res, terr := sysx.RunCmd(ctx, log, "zstd", "-t", outZst); terr != nil {
		return 0, fmt.Errorf("zstd test failed on %s: %s", outZst, strings.TrimSpace(res.Stderr))
	}
	fi, err := os.Stat(outZst)
	if err != nil {
		return 0, err
	}
	log.OK("Verified %s (%s)", filepath.Base(outZst), logx.HumanBytes(fi.Size()))
	return fi.Size(), nil
}

func VerifyBackupSanity(bdir string, pebBytes int) ([]string, error) {
	if pebBytes <= 0 {
		pebBytes = 131072
	}
	var notes []string
	required := []string{
		"partitions/mtd1_BL2.bin",
		"partitions/mtd3_Factory.bin",
		"partitions/mtd4_FIP.bin",
		"partitions/mtd6_ubi2.bin",
		"partitions/mtd7_MFG.bin",
	}
	for _, rel := range required {
		p := filepath.Join(bdir, filepath.FromSlash(rel))
		raw, err := os.ReadFile(p)
		if err != nil || len(raw) == 0 {
			return nil, fmt.Errorf("missing or empty critical partition %s", rel)
		}
		sample := raw
		if len(sample) > 8192 {
			sample = sample[:8192]
		}
		uniq := make(map[byte]struct{}, 256)
		for _, b := range sample {
			uniq[b] = struct{}{}
		}
		if len(uniq) <= 2 {
			return nil, fmt.Errorf("%s looks blank or erased (unique_bytes=%d)", rel, len(uniq))
		}
		notes = append(notes, fmt.Sprintf("%s: non-blank entropy (%d unique bytes in sample)", rel, len(uniq)))
	}

	if m5, err := os.ReadFile(filepath.Join(bdir, "partitions", "mtd5_ubi.bin")); err == nil && len(m5) >= pebBytes {
		total := len(m5) / pebBytes
		valid := 0
		for off := 0; off+4 <= len(m5); off += pebBytes {
			if string(m5[off:off+4]) == "UBI#" {
				valid++
			}
		}
		notes = append(notes, fmt.Sprintf("partitions/mtd5_ubi.bin: %d/%d PEBs contain UBI# headers", valid, total))
	}

	if k, err := os.ReadFile(filepath.Join(bdir, "ubi_volumes", "ubi0_1_kernel.bin")); err == nil {
		if len(k) < 4 || k[0] != 0xd0 || k[1] != 0x0d || k[2] != 0xfe || k[3] != 0xed {
			return nil, fmt.Errorf("ubi_volumes/ubi0_1_kernel.bin missing FIT magic 0xd00dfeed")
		}
		notes = append(notes, "ubi_volumes/ubi0_1_kernel.bin: valid FIT header (0xd00dfeed)")
	}
	return notes, nil
}

func Run(ctx context.Context, cfg *sources.Config, opts Options, log *logx.Logger) (string, error) {
	host := opts.Host
	if host == "" {
		host = cfg.Defaults.StockHost
	}
	outBase := opts.OutBase
	if outBase == "" {
		outBase = "backups"
	}

	if opts.DryRun {
		log.Info("[DRY-RUN] Read-only archival backup: host=%s key=%s out=%s full_chip=%t",
			host, opts.KeyPath, outBase, opts.FullChip)
		return "", nil
	}

	if err := sysx.RequireTools("ssh", "tar", "zstd"); err != nil {
		return "", err
	}

	empty := ""
	ssh := &sysx.SSHClient{Host: host, Log: log}
	if opts.KeyPath != "" {
		ssh.KeyPath = opts.KeyPath
	} else {
		ssh.Password = &empty
	}

	log.Step("1/5 Connecting & Auditing Router Identity")
	modelOut, err := ssh.Run(ctx, "cat /tmp/deviceModel 2>/dev/null || true")
	if err != nil {
		return "", fmt.Errorf("connect root@%s: %w", host, err)
	}
	model := strings.TrimSpace(modelOut)
	if model == "" {
		model = "JIDU"
	}
	serial := strings.TrimSpace(mustRun(ctx, ssh, "cat /tmp/deviceSerial 2>/dev/null || true"))
	kernel := strings.TrimSpace(mustRun(ctx, ssh, "uname -a"))
	uptime := strings.Fields(mustRun(ctx, ssh, "cat /proc/uptime"))[0]
	log.OK("Connected: %s (S/N: %s, uptime: %ss)", model, fallbackStr(serial, "unknown"), uptime)

	absOut, err := filepath.Abs(outBase)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(absOut, 0o700); err != nil {
		return "", err
	}
	ts := time.Now().Format("20060102-150405")
	bname := fmt.Sprintf("%s_FULL_%s", model, ts)
	bdir := filepath.Join(absOut, bname)
	for _, sub := range []string{"partitions", "ubi_volumes", "stock_os_files", "system"} {
		if err := os.MkdirAll(filepath.Join(bdir, sub), 0o700); err != nil {
			return "", err
		}
	}

	log.Step("2/5 Collecting Consolidated System & Bootloader Snapshots (Concurrent)")
	type reportTask struct {
		rel    string
		cmd    string
		role   string
		secret bool
	}
	tasks := []reportTask{
		{
			rel:  "system/hardware_and_kernel.txt",
			cmd:  "uname -a; cat /tmp/deviceModel /tmp/deviceSerial /proc/cmdline /proc/cpuinfo /proc/meminfo /etc/fstab /proc/mounts /proc/mtd 2>/dev/null; ubinfo -a 2>&1 || true; lsmod; dmesg",
			role: "Hardware, MTD/UBI topology, fstab, mounts, modules, dmesg",
		},
		{
			rel:    "system/network_and_wireless.txt",
			cmd:    "ip -d link; ip addr; ip route; iw list 2>&1 || true; uci show 2>&1 || true",
			role:   "Network interfaces, routes, wireless caps, full UCI export",
			secret: true,
		},
		{
			rel:    "system/bootloader_and_mfg.txt",
			cmd:    "cat /etc/fw_env.config 2>&1 || true; fw_printenv 2>&1 || true; fw_printenv -c /etc/jio.config 2>&1 || true; strings /dev/mtd7 2>/dev/null || true",
			role:   "fw_env.config, active U-Boot env, MFG strings",
			secret: true,
		},
		{
			rel:  "system/webui_api_and_packages.txt",
			cmd:  "opkg list-installed 2>&1 || apk info 2>&1 || true; ps w; ls -la /etc/init.d /etc/rc.d; find /www /usr/lib/lua -maxdepth 4 2>/dev/null | sort",
			role: "Packages, init scripts, WebUI/WCGI/Lua tree",
		},
	}

	reportEntries, err := sysx.Parallel(ctx, tasks, func(cctx context.Context, rt reportTask) (ArtifactEntry, error) {
		out, _ := ssh.Run(cctx, rt.cmd)
		dst := filepath.Join(bdir, filepath.FromSlash(rt.rel))
		mode := os.FileMode(0o644)
		if rt.secret {
			mode = 0o600
		}
		if err := os.WriteFile(dst, []byte(out), mode); err != nil {
			return ArtifactEntry{}, err
		}
		sum, n, err := sha256File(dst)
		if err != nil {
			return ArtifactEntry{}, err
		}
		return ArtifactEntry{
			Category:        "system",
			Source:          "ssh",
			Path:            rt.rel,
			Bytes:           n,
			SHA256:          sum,
			RouterLiveHash:  "-",
			RouterLiveMatch: "SNAPSHOT",
			Role:            rt.role,
		}, nil
	})
	if err != nil {
		return "", err
	}
	entries := append([]ArtifactEntry{}, reportEntries...)
	log.OK("Captured %d system snapshot reports", len(reportEntries))

	log.Step("3/5 Streaming Raw MTD Partitions (FIFO Live SHA-256 Verified)")
	mtdText, err := ssh.Run(ctx, "cat /proc/mtd")
	if err != nil {
		return "", err
	}
	for _, part := range mfg.ParseMTD(mtdText) {
		if part.Device == "mtd0" && !opts.FullChip {
			log.Warn("Skipping mtd0 (--full-chip not enabled)")
			continue
		}
		rel := "partitions/" + part.Filename()
		sum, n, err := streamFIFOVerified(ctx, ssh, "/dev/"+part.Device, filepath.Join(bdir, filepath.FromSlash(rel)), int64(part.Size), log)
		if err != nil {
			return "", err
		}
		entries = append(entries, ArtifactEntry{
			Category:        "partition",
			Source:          "/dev/" + part.Device,
			Path:            rel,
			Bytes:           n,
			SHA256:          sum,
			RouterLiveHash:  sum,
			RouterLiveMatch: "EXACT_FIFO",
			Role:            fmt.Sprintf("Raw SPI-NAND partition %q", part.Name),
		})
	}

	log.Step("4/5 Streaming UBI Volumes & Stock OS Archives")
	ubiList, _ := ssh.Run(ctx, `for d in /sys/class/ubi/ubi0_[0-9]*; do [ -d "$d" ] || continue; printf "%s\t%s\t%s\n" "$(basename "$d")" "$(cat "$d/name")" "$(cat "$d/data_bytes")"; done`)
	for _, line := range strings.Split(strings.TrimSpace(ubiList), "\n") {
		fields := strings.Split(line, "\t")
		if len(fields) != 3 {
			continue
		}
		udev, uname := fields[0], fields[1]
		var ubytes int64
		_, _ = fmt.Sscan(fields[2], &ubytes)
		ext := "bin"
		if uname == "rootfs" || uname == "rootfs2" {
			ext = "squashfs"
		} else if uname == "rootfs_data" {
			ext = "ubifs"
		}
		rel := fmt.Sprintf("ubi_volumes/%s_%s.%s", udev, uname, ext)
		sum, n, err := streamFIFOVerified(ctx, ssh, "/dev/"+udev, filepath.Join(bdir, filepath.FromSlash(rel)), ubytes, log)
		if err != nil {
			return "", err
		}
		entries = append(entries, ArtifactEntry{
			Category:        "ubi_volume",
			Source:          "/dev/" + udev,
			Path:            rel,
			Bytes:           n,
			SHA256:          sum,
			RouterLiveHash:  sum,
			RouterLiveMatch: "EXACT_FIFO",
			Role:            fmt.Sprintf("UBI volume %q", uname),
		})
	}

	for _, item := range [][3]string{
		{"/rom", "stock_os_files/stock_rom.tar.zst", "Read-only stock /rom filesystem"},
		{"/overlay", "stock_os_files/stock_overlay.tar.zst", "Writable /overlay delta layer"},
	} {
		dst := filepath.Join(bdir, filepath.FromSlash(item[1]))
		if _, err := archiveRemoteTree(ctx, ssh, item[0], dst, log); err != nil {
			return "", err
		}
		sum, n, err := sha256File(dst)
		if err != nil {
			return "", err
		}
		entries = append(entries, ArtifactEntry{
			Category:        "os_archive",
			Source:          item[0],
			Path:            item[1],
			Bytes:           n,
			SHA256:          sum,
			RouterLiveHash:  "-",
			RouterLiveMatch: "ARCHIVE",
			Role:            item[2],
		})
	}

	log.Step("5/5 Decoding MFG Credentials, Validating Entropy & Writing Archive")
	if mfgRaw, err := os.ReadFile(filepath.Join(bdir, "partitions", "mtd7_MFG.bin")); err == nil {
		parsed := mfg.ParseBlob(mfgRaw)
		if len(parsed) > 0 {
			credsPath := filepath.Join(bdir, "credentials.env")
			envBody := strings.Join(mfg.Info(parsed).ToEnvLines(), "\n") + "\n"
			if err := os.WriteFile(credsPath, []byte(envBody), 0o600); err != nil {
				return "", err
			}
			sum, n, _ := sha256File(credsPath)
			entries = append(entries, ArtifactEntry{
				Category:        "credentials",
				Source:          "partitions/mtd7_MFG.bin",
				Path:            "credentials.env",
				Bytes:           n,
				SHA256:          sum,
				RouterLiveHash:  "-",
				RouterLiveMatch: "DERIVED",
				Role:            "Decoded factory credentials (chmod 600)",
			})

			ubootEnv := fmt.Sprintf("UBOOT_USERNAME=%s\nUBOOT_PASSWORD=%s\n",
				parsed["uboot_user_name"], parsed["uboot_user_password"])
			_ = os.WriteFile(filepath.Join(bdir, "uboot_credentials.env"), []byte(ubootEnv), 0o600)
		}
	}

	geom := cfg.NANDGeometry["mediatek_ubi2"]
	sanity, err := VerifyBackupSanity(bdir, geom.PEBBytes)
	if err != nil {
		return "", err
	}

	man := Manifest{
		Metadata: map[string]string{
			"model":       model,
			"serial":      serial,
			"kernel":      kernel,
			"uptime_s":    uptime,
			"captured_at": ts,
		},
		Sanity: sanity,
		Files:  entries,
	}
	manBytes, _ := json.MarshalIndent(man, "", "  ")
	manBytes = append(manBytes, '\n')
	manPath := filepath.Join(bdir, "manifest.json")
	if err := os.WriteFile(manPath, manBytes, 0o644); err != nil {
		return "", err
	}

	var sums strings.Builder
	for _, e := range entries {
		fmt.Fprintf(&sums, "%s  %s\n", e.SHA256, e.Path)
	}
	manSum, _, _ := sha256File(manPath)
	fmt.Fprintf(&sums, "%s  manifest.json\n", manSum)
	if err := os.WriteFile(filepath.Join(bdir, "CHECKSUMS.sha256"), []byte(sums.String()), 0o644); err != nil {
		return "", err
	}

	archivePath := filepath.Join(absOut, bname+".tar.zst")
	tcmd := exec.CommandContext(ctx, "tar", "-cf", "-", "-C", absOut, bname)
	pipe, err := tcmd.StdoutPipe()
	if err != nil {
		return "", err
	}
	zcmd := exec.CommandContext(ctx, "zstd", "-T0", "-10", "-q", "-o", archivePath)
	zcmd.Stdin = pipe
	if err := tcmd.Start(); err != nil {
		return "", err
	}
	if err := zcmd.Start(); err != nil {
		return "", err
	}
	if err := tcmd.Wait(); err != nil {
		return "", err
	}
	if err := zcmd.Wait(); err != nil {
		return "", err
	}
	_ = os.Chmod(archivePath, 0o600)
	if res, err := sysx.RunCmd(ctx, log, "zstd", "-t", archivePath); err != nil {
		return "", fmt.Errorf("archive integrity check failed: %s", strings.TrimSpace(res.Stderr))
	}
	archSum, archSize, err := sha256File(archivePath)
	if err != nil {
		return "", err
	}
	shaOut := archivePath + ".sha256"
	if err := os.WriteFile(shaOut, []byte(fmt.Sprintf("%s  %s\n", archSum, filepath.Base(archivePath))), 0o600); err != nil {
		return "", err
	}

	log.OK("Full verified backup written: %s (%s)", archivePath, logx.HumanBytes(archSize))
	return archivePath, nil
}

func mustRun(ctx context.Context, ssh *sysx.SSHClient, cmd string) string {
	out, _ := ssh.Run(ctx, cmd)
	if strings.TrimSpace(out) == "" {
		return "0"
	}
	return out
}

func fallbackStr(s, def string) string {
	if s == "" {
		return def
	}
	return s
}
