// Package flash implements verified image download/caching, parameterized on-router
// flashing scripts, router pre-flash health checks, and Stage-1/Stage-2 OpenWrt flashing.
package flash

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"jioidu/internal/logx"
	"jioidu/internal/sources"
	"jioidu/internal/sysx"
	"jioidu/internal/ubi"
)

const mfgIDCmd = `d=$(grep -i mfg /proc/mtd | head -n1 | cut -d: -f1); [ -n "$d" ] || exit 2; h=$(sha256sum "/dev/$d") || exit 4; printf "%s\n" "${h%% *}"`

var shaHexRe = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)

type FlashOptions struct {
	Family       string
	StockHost    string
	OpenWrtHost  string
	KeyPath      string
	CacheDir     string
	CustomImage  string
	Smallbuffers bool
	DownloadOnly bool
	CheckOnly    bool
	AssumeYes    bool
	DryRun       bool
}

func resolveModel(cfg *sources.Config, family string) (string, *sources.ModelSpec, error) {
	if spec, err := cfg.ResolveModel(family); err == nil {
		return family, spec, nil
	}
	if canonical, spec, ok := cfg.FindByAlias(family); ok {
		return canonical, spec, nil
	}
	return "", nil, fmt.Errorf("unknown model or alias %q (valid: 6j01, 6101, 6j11)", family)
}

// RenderOnRouterScript dynamically generates the Stage-1 /bin/sh payload from sources.json
// BootSpec, replacing duplicated 6101.sh, 6j01.sh, and 6j11.sh templates.
func RenderOnRouterScript(boot sources.BootSpec) (string, error) {
	var b strings.Builder
	b.WriteString("#!/bin/sh\nset -e\nFACTORY=/tmp/jidu-factory.ubi\n[ -f \"$FACTORY\" ] || { echo \"[-] Missing $FACTORY\" >&2; exit 1; }\n\n")

	switch boot.Strategy {
	case "fixed_ubi2":
		part := boot.TargetPartition
		if part == "" {
			part = "ubi2"
		}
		fmt.Fprintf(&b, "DEV=$(sed -n 's/^\\(mtd[0-9]*\\):.*\"%s\"/\\1/p' /proc/mtd)\n", part)
		fmt.Fprintf(&b, "[ -n \"$DEV\" ] || { echo \"[-] No partition named %s\" >&2; cat /proc/mtd; exit 1; }\n", part)
		b.WriteString("NUM=${DEV#mtd}\n")
		b.WriteString("ubidetach -m \"$NUM\" 2>/dev/null || true\n")
		b.WriteString("ubiformat \"/dev/$DEV\" -y -f \"$FACTORY\"\n\n")

		keys := make([]string, 0, len(boot.Env))
		for k := range boot.Env {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			val := strings.ReplaceAll(boot.Env[k], "\n", " ")
			q := "'" + strings.ReplaceAll(val, "'", `'\''`) + "'"
			fmt.Fprintf(&b, "fw_setenv %s %s\n", k, q)
		}
		for _, uk := range boot.UnsetEnv {
			fmt.Fprintf(&b, "fw_setenv %s\n", uk)
		}
		b.WriteString("fw_printenv bootcmd | grep -q 'bootm' || { echo \"[-] bootcmd verification failed\" >&2; exit 1; }\n")

	case "ab_cmdline_rootfs":
		slotA, slotB := boot.SlotA, boot.SlotB
		if slotA == "" {
			slotA = "rootfs"
		}
		if slotB == "" {
			slotB = "rootfs_1"
		}
		b.WriteString("ACT=$(grep -oE 'ubi\\.mtd=[^ ]+' /proc/cmdline | cut -d= -f2) || ACT=\"\"\n")
		fmt.Fprintf(&b, "case \"$ACT\" in\n  %s) IDLE=%s ;;\n  %s) IDLE=%s ;;\n  *) echo \"[-] Unexpected ubi.mtd='$ACT'\" >&2; cat /proc/cmdline; exit 1 ;;\nesac\n", slotA, slotB, slotB, slotA)
		b.WriteString("DEV=$(grep \"\\\"$IDLE\\\"\" /proc/mtd | cut -d: -f1)\n")
		b.WriteString("[ -n \"$DEV\" ] || { echo \"[-] Missing partition $IDLE\" >&2; cat /proc/mtd; exit 1; }\n")
		b.WriteString("NUM=$(printf '%s' \"$DEV\" | tr -dc '0-9')\n")
		b.WriteString("OFF=$(printf \"0x%x\" \"$(cat \"/sys/class/mtd/$DEV/offset\")\")\n")
		b.WriteString("SIZ=$(printf \"0x%x\" \"$(cat \"/sys/class/mtd/$DEV/size\")\")\n")
		b.WriteString("ubidetach -m \"$NUM\" 2>/dev/null || true\n")
		b.WriteString("ubiformat \"/dev/$DEV\" -y -f \"$FACTORY\"\n")
		b.WriteString("fw_setenv mtdids 'nand0=nand0'\n")
		b.WriteString("fw_setenv mtdparts \"mtdparts=nand0:${SIZ}@${OFF}(${IDLE})\"\n")
		b.WriteString("fw_setenv bootcmd \"ubi detach; ubi part ${IDLE}; ubi read 0x46000000 kernel; bootm 0x46000000\"\n")
		b.WriteString("fw_printenv bootcmd | grep -q 'bootm' || { echo \"[-] bootcmd verification failed\" >&2; exit 1; }\n")

	default:
		return "", fmt.Errorf("unsupported boot strategy %q", boot.Strategy)
	}

	b.WriteString("\nsync\nsleep 3\nreboot\n")
	return b.String(), nil
}

func shaFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func downloadAsset(ctx context.Context, asset *sources.ImageAsset, destDir string, dryRun bool, log *logx.Logger) (string, error) {
	target := filepath.Join(destDir, asset.Name)
	if _, err := os.Stat(target); err == nil {
		got, hErr := shaFile(target)
		if hErr == nil && strings.EqualFold(got, asset.SHA256) {
			log.OK("%s (cached, SHA-256 verified)", asset.Name)
			return target, nil
		}
		log.Warn("%s checksum mismatch; re-downloading", asset.Name)
		if !dryRun {
			_ = os.Remove(target)
		}
	}
	if dryRun {
		log.Info("[DRY-RUN] Would download %s -> %s", asset.URL, target)
		return target, nil
	}
	if err := os.MkdirAll(destDir, 0o755); err != nil {
		return "", err
	}
	part := target + ".part"
	defer os.Remove(part)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, asset.URL, nil)
	if err != nil {
		return "", err
	}
	client := &http.Client{Timeout: 5 * time.Minute}
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("download %s: %w", asset.URL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("download %s: HTTP %d", asset.URL, resp.StatusCode)
	}

	out, err := os.OpenFile(part, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	meter := log.NewMeter(asset.Name, asset.Size)
	_, cpErr := io.Copy(io.MultiWriter(out, h, meter), resp.Body)
	meter.Done()
	closeErr := out.Close()
	if cpErr != nil {
		return "", cpErr
	}
	if closeErr != nil {
		return "", closeErr
	}
	gotSHA := hex.EncodeToString(h.Sum(nil))
	if !strings.EqualFold(gotSHA, asset.SHA256) {
		return "", fmt.Errorf("%s SHA-256 mismatch: got %s want %s", asset.Name, gotSHA, asset.SHA256)
	}
	if err := os.Rename(part, target); err != nil {
		return "", err
	}
	log.OK("%s downloaded and SHA-256 verified", asset.Name)
	return target, nil
}

func PrepareImages(ctx context.Context, cfg *sources.Config, family, cacheDir string, smallbuffers, dryRun bool, log *logx.Logger) (*sources.ModelSpec, string, string, error) {
	canonical, spec, err := resolveModel(cfg, family)
	if err != nil {
		return nil, "", "", err
	}
	family = canonical
	if cacheDir == "" {
		cacheDir = "downloads"
	}
	destDir := filepath.Join(cacheDir, spec.OpenWrt.Version, family)

	sysKey := "sysupgrade"
	if family == "6j11" && smallbuffers && spec.OpenWrt.Images["smallbuffers"] != nil {
		sysKey = "smallbuffers"
	}
	sysAsset := spec.OpenWrt.Images[sysKey]
	if sysAsset == nil {
		return nil, "", "", fmt.Errorf("sources.json missing %q sysupgrade image for %s", sysKey, family)
	}

	type fetchReq struct {
		role  string
		asset *sources.ImageAsset
	}
	reqs := []fetchReq{{role: sysKey, asset: sysAsset}}
	if facAsset := spec.OpenWrt.Images["factory"]; facAsset != nil {
		reqs = append(reqs, fetchReq{role: "factory", asset: facAsset})
	} else if spec.OpenWrt.FactoryBuilder == "ubinize" {
		initAsset := spec.OpenWrt.Images["initramfs"]
		if initAsset == nil {
			return nil, "", "", fmt.Errorf("sources.json missing initramfs image for ubinize builder (%s)", family)
		}
		reqs = append(reqs, fetchReq{role: "initramfs", asset: initAsset})
	} else {
		return nil, "", "", fmt.Errorf("sources.json missing factory image or builder for %s", family)
	}

	paths, err := sysx.Parallel(ctx, reqs, func(cctx context.Context, r fetchReq) (string, error) {
		return downloadAsset(cctx, r.asset, destDir, dryRun, log)
	})
	if err != nil {
		return nil, "", "", err
	}
	sysPath := paths[0]
	stage1Path := paths[1]

	if !dryRun && spec.OpenWrt.Profile != "" && family != "6j11" {
		if err := ubi.VerifySysupgrade(sysPath, spec.OpenWrt.Profile, sysAsset.Size, sysAsset.SHA256); err != nil {
			return nil, "", "", err
		}
	}

	if spec.OpenWrt.FactoryBuilder == "ubinize" {
		geom, ok := cfg.GeomForModel(family)
		if !ok {
			return nil, "", "", fmt.Errorf("sources.json missing nand_geometry for %s", family)
		}
		outUBI := filepath.Join(destDir, fmt.Sprintf("openwrt-%s-%s-factory.ubi", spec.OpenWrt.Version, spec.OpenWrt.Profile))
		if dryRun {
			log.Info("[DRY-RUN] Would build %s declaratively via ubinize", filepath.Base(outUBI))
			return spec, outUBI, sysPath, nil
		}
		fit, err := ubi.VerifyFIT(stage1Path, reqs[1].asset.Size, reqs[1].asset.SHA256)
		if err != nil {
			return nil, "", "", err
		}
		if _, err := ubi.VerifyUBI(outUBI, fit, geom); err != nil {
			if bErr := ubi.BuildFactoryUBI(ctx, log, stage1Path, outUBI, geom); bErr != nil {
				return nil, "", "", bErr
			}
		} else {
			log.OK("%s (cached, PEB CRC-32 + FIT verified)", filepath.Base(outUBI))
		}
		return spec, outUBI, sysPath, nil
	}

	if !dryRun && spec.ArchFamily == "mediatek" {
		geom, ok := cfg.GeomForModel(family)
		if !ok {
			return nil, "", "", fmt.Errorf("sources.json missing nand_geometry for %s", family)
		}
		if _, err := ubi.VerifyUBI(stage1Path, nil, geom); err != nil {
			return nil, "", "", err
		}
	}
	return spec, stage1Path, sysPath, nil
}

func CheckRouter(ctx context.Context, cfg *sources.Config, host, keyPath string, log *logx.Logger) error {
	return checkRouterWithSpec(ctx, cfg, nil, host, keyPath, 0, log)
}

func checkRouterWithSpec(ctx context.Context, cfg *sources.Config, spec *sources.ModelSpec, host, keyPath string, facBytes int64, log *logx.Logger) error {
	if host == "" {
		host = cfg.Defaults.StockHost
	}
	targetPart := "ubi2"
	isAB := false
	slotA, slotB := "rootfs", "rootfs_1"
	if spec != nil {
		if spec.Boot.Strategy == "ab_cmdline_rootfs" {
			isAB = true
			if spec.Boot.SlotA != "" {
				slotA = spec.Boot.SlotA
			}
			if spec.Boot.SlotB != "" {
				slotB = spec.Boot.SlotB
			}
		} else if spec.Boot.TargetPartition != "" {
			targetPart = spec.Boot.TargetPartition
		}
	}
	needKB := 30720
	if facBytes > 0 {
		needKB = int(facBytes/1024) + 16384
	}

	ssh := &sysx.SSHClient{Host: host, KeyPath: keyPath, Log: log}
	log.Step("Pre-Flash Read-Only Router Audit (%s)", host)
	remote := fmt.Sprintf(`set -e
MODEL=$(cat /tmp/deviceModel 2>/dev/null || true)
echo "MODEL=$MODEL"
TARGET="%s"
if [ "%s" = "ab" ]; then
  ACT=$(grep -oE 'ubi\.mtd=[^ ]+' /proc/cmdline | cut -d= -f2) || ACT=""
  case "$ACT" in
    %s) TARGET=%s ;;
    %s) TARGET=%s ;;
    *) TARGET="" ;;
  esac
  echo "ACTIVE_SLOT=$ACT"
fi
echo "TARGET_PART=$TARGET"
DEV=$(sed -n "s/^\(mtd[0-9]*\):.*\"$TARGET\"/\1/p" /proc/mtd | head -n1)
echo "TARGET_DEV=$DEV"
if [ -n "$DEV" ]; then
  echo "TARGET_SIZE=$(cat /sys/class/mtd/$DEV/size 2>/dev/null || echo 0)"
  echo "TARGET_BAD=$(cat /sys/class/mtd/$DEV/bad_blocks 2>/dev/null || echo n/a)"
else
  echo "TARGET_SIZE=0"
  echo "TARGET_BAD=missing"
fi
echo "TMP_AVAIL_KB=$(df -k /tmp | awk 'NR==2{print $4}')"
echo "FW_ENV=$(cat /etc/fw_env.config 2>/dev/null | tr '\n' ' ')"
for b in ubidetach ubiformat ubinfo fw_setenv fw_printenv sha256sum; do
  command -v "$b" >/dev/null 2>&1 || [ -x "/usr/sbin/$b" ] || echo "MISSING_BIN=$b"
done`, targetPart, map[bool]string{true: "ab", false: "fixed"}[isAB], slotA, slotB, slotB, slotA)

	out, err := ssh.Run(ctx, remote)
	if err != nil {
		return err
	}
	log.Info("Router report:\n%s", strings.TrimSpace(out))
	if strings.Contains(out, "MISSING_BIN=") {
		return errors.New("required UBI/fw_setenv/sha256sum binary missing on router")
	}
	kv := make(map[string]string)
	for _, line := range strings.Split(out, "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
			kv[k] = v
		}
	}
	if kv["TARGET_DEV"] == "" {
		return fmt.Errorf("target NAND partition %q not found in /proc/mtd", kv["TARGET_PART"])
	}
	if kv["TARGET_BAD"] != "0" {
		return fmt.Errorf("target partition %s (%s) reported bad_blocks=%q (expected 0)",
			kv["TARGET_PART"], kv["TARGET_DEV"], kv["TARGET_BAD"])
	}
	if facBytes > 0 {
		if partBytes, perr := strconv.ParseInt(kv["TARGET_SIZE"], 10, 64); perr == nil && partBytes > 0 && facBytes > partBytes {
			return fmt.Errorf("factory UBI (%d bytes) exceeds target partition %s (%d bytes)",
				facBytes, kv["TARGET_DEV"], partBytes)
		}
	}
	if kb, kerr := strconv.Atoi(kv["TMP_AVAIL_KB"]); kerr == nil && kb < needKB {
		return fmt.Errorf("insufficient /tmp free RAM: %d KiB (< %d KiB needed)", kb, needKB)
	}
	log.OK("Pre-flash router audit passed (target=%s dev=%s bad_blocks=0)", kv["TARGET_PART"], kv["TARGET_DEV"])
	return nil
}

func Run(ctx context.Context, cfg *sources.Config, opts FlashOptions, log *logx.Logger) error {
	stockHost := fallback(opts.StockHost, cfg.Defaults.StockHost)
	owrtHost := fallback(opts.OpenWrtHost, cfg.Defaults.OpenWrtInitHost)
	owrtPrefix := sysx.SubnetPrefix(owrtHost)
	if owrtPrefix == "" {
		return fmt.Errorf("invalid OpenWrt IPv4 host %q", owrtHost)
	}
	canonical, _, err := resolveModel(cfg, opts.Family)
	if err != nil {
		return err
	}
	opts.Family = canonical

	log.Step("1/4 Preparing & Verifying Images (%s)", opts.Family)
	spec, facPath, sysPath, err := PrepareImages(ctx, cfg, opts.Family, opts.CacheDir, opts.Smallbuffers, opts.DryRun, log)
	if err != nil {
		return err
	}
	if opts.CustomImage != "" {
		sysPath = opts.CustomImage
		if !opts.DryRun {
			if _, err := os.Stat(sysPath); err != nil {
				return fmt.Errorf("custom sysupgrade image missing: %s", sysPath)
			}
			if spec.OpenWrt.Profile != "" && opts.Family != "6j11" {
				if err := ubi.VerifySysupgrade(sysPath, spec.OpenWrt.Profile, 0, ""); err != nil {
					return err
				}
			}
		}
	}
	if opts.DownloadOnly {
		log.OK("Images cached cleanly for %s (%s)", opts.Family, spec.OpenWrt.Version)
		return nil
	}

	onrouterScript, err := RenderOnRouterScript(spec.Boot)
	if err != nil {
		return err
	}
	log.Info("Target : root@%s -> root@%s", stockHost, owrtHost)
	log.Info("Model  : %s (%s)", spec.Title, spec.OpenWrt.Version)
	log.Info("Stage1 : %s", filepath.Base(facPath))
	log.Info("Stage2 : %s", filepath.Base(sysPath))

	if opts.DryRun {
		log.Info("[DRY-RUN] Would verify router partition health (bad_blocks=0), match aliases %v, and pin MFG SHA-256", spec.Aliases)
		log.Info("[DRY-RUN] Generated parameterized Stage-1 script (%d bytes)", len(onrouterScript))
		return nil
	}

	if err := sysx.RequireTools("ssh", "scp", "ip"); err != nil {
		return err
	}

	linkIface := sysx.RouteInterface(ctx, log, stockHost)
	if linkIface == "" {
		return fmt.Errorf("no network interface routes to %s; connect Ethernet to LAN1-LAN4", stockHost)
	}
	if sysx.IsWireless(linkIface) {
		return fmt.Errorf("refusing to flash over wireless interface %q; connect Ethernet cable", linkIface)
	}
	if tsOn, _ := sysx.TailscaleStatus(ctx, log); tsOn {
		log.Warn("Tailscale is active; ensure LAN subnets (%s / %s) are not shadowed", stockHost, owrtHost)
	}

	empty := ""
	stockSSH := &sysx.SSHClient{Host: stockHost, Log: log}
	if opts.KeyPath != "" {
		stockSSH.KeyPath = opts.KeyPath
	} else {
		stockSSH.Password = &empty
	}
	if !stockSSH.Alive(ctx) {
		return fmt.Errorf("root SSH unreachable at %s; run `jioidu stock unlock` first", stockHost)
	}

	modelRaw, err := stockSSH.Run(ctx, "cat /tmp/deviceModel 2>/dev/null || true")
	if err != nil {
		return err
	}
	connected := strings.TrimSpace(modelRaw)
	if !slices.Contains(spec.Aliases, connected) {
		return fmt.Errorf("connected hardware %q does not match aliases %v", connected, spec.Aliases)
	}

	facStat, err := os.Stat(facPath)
	if err != nil {
		return err
	}
	if err := checkRouterWithSpec(ctx, cfg, spec, stockHost, opts.KeyPath, facStat.Size(), log); err != nil {
		return err
	}
	if opts.CheckOnly {
		log.OK("Check-only preflight passed for %s (%s)", connected, spec.OpenWrt.Version)
		return nil
	}

	if !opts.AssumeYes {
		fmt.Printf("Flashing overwrites router partitions permanently. Type %q to proceed: ", opts.Family)
		line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		if strings.TrimSpace(line) != opts.Family {
			return errors.New("aborted by user confirmation")
		}
	}

	mfgHash, err := stockSSH.Run(ctx, mfgIDCmd)
	if err != nil {
		return fmt.Errorf("fingerprint MFG: %w", err)
	}
	mfgHash = strings.TrimSpace(mfgHash)
	if !shaHexRe.MatchString(mfgHash) {
		return fmt.Errorf("unexpected MFG digest %q", mfgHash)
	}
	log.OK("Verified hardware %s (MFG=%s...)", connected, mfgHash[:12])

	facLocalSHA, err := shaFile(facPath)
	if err != nil {
		return err
	}
	sysLocalSHA, err := shaFile(sysPath)
	if err != nil {
		return err
	}

	tmpScript, err := os.CreateTemp("", "jioidu-onrouter-*.sh")
	if err != nil {
		return err
	}
	scriptPath := tmpScript.Name()
	_, _ = tmpScript.WriteString(onrouterScript)
	_ = tmpScript.Close()
	defer os.Remove(scriptPath)

	log.Step("2/4 Uploading & Verifying Stage-1 Factory Slot")
	if err := stockSSH.SendFile(ctx, facPath, "/tmp/jidu-factory.ubi"); err != nil {
		return err
	}
	remoteFacSum, err := stockSSH.Run(ctx, "sha256sum /tmp/jidu-factory.ubi")
	if err != nil {
		return fmt.Errorf("verify remote Stage-1 checksum: %w", err)
	}
	if fields := strings.Fields(remoteFacSum); len(fields) == 0 || !strings.EqualFold(fields[0], facLocalSHA) {
		return fmt.Errorf("remote /tmp/jidu-factory.ubi checksum mismatch (%q != %s)", strings.TrimSpace(remoteFacSum), facLocalSHA)
	}
	if err := stockSSH.SendFile(ctx, scriptPath, "/tmp/jidu-flash.sh"); err != nil {
		return err
	}
	if err := stockSSH.RunAllowReboot(ctx, "sh /tmp/jidu-flash.sh"); err != nil {
		return err
	}

	log.Step("3/4 Waiting for OpenWrt Initramfs (%s)", owrtHost)
	initSSH := &sysx.SSHClient{Host: owrtHost, Password: &empty, Log: log}
	if err := waitSubnetAndSSH(ctx, initSSH, linkIface, owrtPrefix, 200*time.Second); err != nil {
		return err
	}
	initMFG, err := initSSH.Run(ctx, mfgIDCmd)
	if err != nil || strings.TrimSpace(initMFG) != mfgHash {
		return fmt.Errorf("initramfs MFG mismatch (%q != %q); refusing sysupgrade", strings.TrimSpace(initMFG), mfgHash)
	}
	log.OK("Initramfs online on validated router")

	log.Step("4/4 Uploading, Verifying & Writing Permanent OpenWrt Sysupgrade")
	if err := initSSH.SendFile(ctx, sysPath, "/tmp/sysupgrade.bin"); err != nil {
		return err
	}
	remoteSysSum, err := initSSH.Run(ctx, "sha256sum /tmp/sysupgrade.bin")
	if err != nil {
		return fmt.Errorf("verify remote sysupgrade checksum: %w", err)
	}
	if fields := strings.Fields(remoteSysSum); len(fields) == 0 || !strings.EqualFold(fields[0], sysLocalSHA) {
		return fmt.Errorf("remote /tmp/sysupgrade.bin checksum mismatch (%q != %s)", strings.TrimSpace(remoteSysSum), sysLocalSHA)
	}
	if _, err := initSSH.Run(ctx, "sysupgrade -T /tmp/sysupgrade.bin"); err != nil {
		return fmt.Errorf("on-router sysupgrade -T validation failed: %w", err)
	}
	if err := initSSH.RunAllowReboot(ctx, "sysupgrade -n /tmp/sysupgrade.bin"); err != nil {
		return err
	}

	deadline := time.Now().Add(200 * time.Second)
	for time.Now().Before(deadline) {
		if sysx.HasSubnetIP(ctx, log, linkIface, owrtPrefix) {
			if fhash, ferr := initSSH.Run(ctx, mfgIDCmd); ferr == nil && strings.TrimSpace(fhash) == mfgHash {
				if mnt, merr := initSSH.Run(ctx, "grep -E '^overlayfs:/overlay / overlay ' /proc/mounts"); merr == nil && strings.TrimSpace(mnt) != "" {
					log.OK("Permanent OpenWrt %s active with persistent overlay at http://%s", spec.OpenWrt.Version, owrtHost)
					return nil
				}
			}
		}
		time.Sleep(5 * time.Second)
	}
	return errors.New("timed out verifying permanent overlayfs after sysupgrade")
}

func waitSubnetAndSSH(ctx context.Context, ssh *sysx.SSHClient, linkIface, prefix string, maxWait time.Duration) error {
	deadline := time.Now().Add(maxWait)
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if sysx.HasSubnetIP(ctx, ssh.Log, linkIface, prefix) && ssh.Alive(ctx) {
			return nil
		}
		time.Sleep(5 * time.Second)
	}
	return fmt.Errorf("timed out waiting for %s after %s", ssh.Host, maxWait)
}

func fallback(s, def string) string {
	if s == "" {
		return def
	}
	return s
}
