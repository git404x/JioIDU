// Command jioidu provides a self-contained CLI for JIDU6xxx hardware QA,
// stock /WCGI unlock and breeze patching, FIFO-verified NAND backups, UBI builds,
// parameterized OpenWrt flashing, sources.json updates, and live router auditing.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/git404x/JioIDU/internal/backup"
	"github.com/git404x/JioIDU/internal/flash"
	"github.com/git404x/JioIDU/internal/logx"
	"github.com/git404x/JioIDU/internal/openwrt"
	"github.com/git404x/JioIDU/internal/qa"
	"github.com/git404x/JioIDU/internal/sources"
	"github.com/git404x/JioIDU/internal/sysx"
	"github.com/git404x/JioIDU/internal/ubi"
	"github.com/git404x/JioIDU/internal/wcgi"
)

type globalOpts struct {
	SourcesPath string
	ProfilesDir string
	LogDir      string
	Verbose     bool
	NoColor     bool
	NoLogFile   bool
}

type boolFlagger interface {
	IsBoolFlag() bool
}

func bindGlobals(fs *flag.FlagSet, g *globalOpts) {
	fs.StringVar(&g.SourcesPath, "sources", g.SourcesPath, "path to sources.json")
	fs.StringVar(&g.ProfilesDir, "profiles-dir", g.ProfilesDir, "path to profiles directory")
	fs.StringVar(&g.LogDir, "log-dir", g.LogDir, "directory for structured run logs (default ./logs)")
	fs.BoolVar(&g.Verbose, "verbose", g.Verbose, "print verbose debug commands to terminal")
	fs.BoolVar(&g.Verbose, "v", g.Verbose, "shorthand for --verbose")
	fs.BoolVar(&g.NoColor, "no-color", g.NoColor, "disable ANSI colors")
	fs.BoolVar(&g.NoLogFile, "no-log-file", g.NoLogFile, "disable writing ./logs/*.log")
}

// parseFlexible reorders flag arguments ahead of positional arguments so users can
// pass flags before or after positional arguments (e.g. `jioidu flash 6j01 --dry-run`).
func parseFlexible(fs *flag.FlagSet, args []string) error {
	isBool := make(map[string]bool)
	fs.VisitAll(func(f *flag.Flag) {
		if bf, ok := f.Value.(boolFlagger); ok && bf.IsBoolFlag() {
			isBool[f.Name] = true
		}
	})

	var flagsOut, posOut []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			posOut = append(posOut, args[i:]...)
			break
		}
		if strings.HasPrefix(a, "-") && len(a) > 1 {
			name := strings.TrimLeft(a, "-")
			hasEq := strings.Contains(name, "=")
			if eq := strings.IndexByte(name, '='); eq >= 0 {
				name = name[:eq]
			}
			flagsOut = append(flagsOut, a)
			if !hasEq && !isBool[name] && i+1 < len(args) {
				i++
				flagsOut = append(flagsOut, args[i])
			}
			continue
		}
		posOut = append(posOut, a)
	}
	return fs.Parse(append(flagsOut, posOut...))
}

func makeLogger(g globalOpts, cmdSlug string) (*logx.Logger, error) {
	return logx.New(logx.Options{
		LogDir:    g.LogDir,
		Command:   cmdSlug,
		Verbose:   g.Verbose,
		NoColor:   g.NoColor,
		DisableFS: g.NoLogFile,
	})
}

func promptPassword(flagVal, label string) (string, error) {
	if flagVal != "" {
		return flagVal, nil
	}
	if env := os.Getenv("JIDU_ADMIN_PASS"); env != "" {
		return env, nil
	}
	fmt.Printf("%s: ", label)
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && line == "" {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

func usageText() string {
	return `jioidu - modular JIDU6xxx hardware QA, unlock, backup, UBI, OpenWrt flash & audit CLI

Usage:
  jioidu [global flags] <group> <command> [options]

Groups:
  qa        Pre-unlock hardware QA (preflight, port, wifi, burnin, record, report)
  stock     Stock /WCGI operations (detect, check, unlock, breeze)
  backup    Read-only concurrent FIFO SHA-256 verified MTD/UBI & OS backup
  ubi       Build and CRC-32 verify MediaTek OpenWrt factory UBI images
  flash     Download, verify, and Stage-1/Stage-2 flash OpenWrt over SSH
  openwrt   Validate/render Dual-WAN CAKE profiles, live audit & redacted export
  sources   Inspect or update upstream discovery metadata in sources.json

Global flags (accepted in any subcommand):
  --sources PATH       Override path to sources.json
  --profiles-dir PATH  Override path to profiles/
  --log-dir DIR        Directory for run logs (default ./logs)
  -v, --verbose        Stream debug commands and stderr to terminal
  --no-color           Disable ANSI terminal colors
  --no-log-file        Do not write a log file to --log-dir
`
}

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	var g globalOpts
	// Consume leading global flags if specified before the subcommand.
	i := 0
	for i < len(args) && strings.HasPrefix(args[i], "-") {
		switch args[i] {
		case "-h", "--help":
			fmt.Print(usageText())
			return 0
		case "-v", "--verbose":
			g.Verbose = true
			i++
		case "--no-color":
			g.NoColor = true
			i++
		case "--no-log-file":
			g.NoLogFile = true
			i++
		case "--sources":
			if i+1 < len(args) {
				g.SourcesPath = args[i+1]
				i += 2
				continue
			}
			i++
		case "--profiles-dir":
			if i+1 < len(args) {
				g.ProfilesDir = args[i+1]
				i += 2
				continue
			}
			i++
		case "--log-dir":
			if i+1 < len(args) {
				g.LogDir = args[i+1]
				i += 2
				continue
			}
			i++
		default:
			fmt.Fprintf(os.Stderr, "Unknown global flag: %s\n\n%s", args[i], usageText())
			return 2
		}
	}

	if i >= len(args) {
		fmt.Print(usageText())
		return 2
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	group := args[i]
	rest := args[i+1:]

	var exitCode int
	var logPath string
	runWithLog := func(slug string, fn func(cfg *sources.Config, log *logx.Logger) (int, error)) int {
		cfg, _, err := sources.Load(g.SourcesPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[-] %v\n", err)
			return 1
		}
		log, lerr := makeLogger(g, slug)
		if lerr != nil {
			fmt.Fprintf(os.Stderr, "[-] %v\n", lerr)
			return 1
		}
		defer log.Close()
		logPath = log.LogPath()
		code, err := fn(cfg, log)
		if err != nil {
			log.Error("%v", err)
			if code == 0 {
				code = 1
			}
		}
		if logPath != "" {
			log.Debug("Run log saved: %s", logPath)
		}
		return code
	}

	switch group {
	case "sources":
		exitCode = handleSources(ctx, &g, rest, runWithLog)
	case "qa":
		exitCode = handleQA(ctx, &g, rest, runWithLog)
	case "stock":
		exitCode = handleStock(ctx, &g, rest, runWithLog)
	case "backup":
		exitCode = handleBackup(ctx, &g, rest, runWithLog)
	case "ubi":
		exitCode = handleUBI(ctx, &g, rest, runWithLog)
	case "flash":
		exitCode = handleFlash(ctx, &g, rest, runWithLog)
	case "openwrt":
		exitCode = handleOpenWrt(ctx, &g, rest, runWithLog)
	default:
		fmt.Fprintf(os.Stderr, "Unknown command group: %q\n\n%s", group, usageText())
		return 2
	}

	if exitCode != 0 && logPath != "" {
		fmt.Fprintf(os.Stderr, "[-] Details logged to %s\n", logPath)
	}
	return exitCode
}

type logRunner func(slug string, fn func(cfg *sources.Config, log *logx.Logger) (int, error)) int

func handleSources(ctx context.Context, g *globalOpts, args []string, runFn logRunner) int {
	if len(args) == 0 || slices.Contains([]string{"-h", "--help"}, args[0]) {
		fmt.Println("Usage: jioidu sources <show|update> [--check-only]")
		return 0
	}
	sub := args[0]
	fs := flag.NewFlagSet("sources "+sub, flag.ContinueOnError)
	checkOnly := false
	fs.BoolVar(&checkOnly, "check-only", false, "check upstream releases without modifying sources.json")
	bindGlobals(fs, g)
	if err := parseFlexible(fs, args[1:]); err != nil {
		return 2
	}

	return runFn("sources_"+sub, func(cfg *sources.Config, log *logx.Logger) (int, error) {
		switch sub {
		case "show":
			b, _ := json.MarshalIndent(cfg, "", "  ")
			fmt.Println(string(b))
			return 0, nil
		case "update":
			changed, err := sources.Update(ctx, log, sources.ResolvePath(g.SourcesPath), checkOnly)
			if err != nil {
				return 1, err
			}
			if checkOnly && changed {
				log.Warn("Upstream updates available; re-run without --check-only to write sources.json")
			}
			return 0, nil
		default:
			return 2, fmt.Errorf("unknown sources action %q", sub)
		}
	})
}

func handleQA(ctx context.Context, g *globalOpts, args []string, runFn logRunner) int {
	if len(args) == 0 || slices.Contains([]string{"-h", "--help"}, args[0]) {
		fmt.Println("Usage: jioidu qa <preflight|port|wifi|burnin|record|report> [options]")
		return 0
	}
	sub := args[0]
	fs := flag.NewFlagSet("qa "+sub, flag.ContinueOnError)
	var (
		iface, profile, routerIP, stateDir, filter, logFile, field, value string
		waitSec                                                           int
		minutes                                                           float64
		doPing, analyze, dryRun                                           bool
	)
	fs.StringVar(&iface, "iface", "", "network interface (e.g. enp2s0 or wlan0)")
	fs.StringVar(&profile, "profile", "jidu-qa", "NetworkManager isolation profile name")
	fs.StringVar(&routerIP, "router", "", "router IPv4 address")
	fs.StringVar(&stateDir, "state-dir", "", "QA state directory (default ./state)")
	fs.StringVar(&filter, "filter", "", "Wi-Fi SSID substring filter")
	fs.StringVar(&logFile, "log", "", "burn-in log path")
	fs.StringVar(&field, "field", "", "manual field name")
	fs.StringVar(&value, "value", "", "manual field value")
	fs.IntVar(&waitSec, "wait", 25, "link detection wait seconds")
	fs.Float64Var(&minutes, "minutes", 30.0, "burn-in duration in minutes")
	fs.BoolVar(&doPing, "ping", false, "ping router after Wi-Fi scan")
	fs.BoolVar(&analyze, "analyze", false, "analyze existing burn-in log without running ping")
	fs.BoolVar(&dryRun, "dry-run", false, "print planned QA action without executing")
	bindGlobals(fs, g)
	if err := parseFlexible(fs, args[1:]); err != nil {
		return 2
	}

	return runFn("qa_"+sub, func(cfg *sources.Config, log *logx.Logger) (int, error) {
		rIP := routerIP
		if rIP == "" {
			rIP = cfg.Defaults.StockHost
		}
		switch sub {
		case "preflight":
			if iface == "" {
				iface = "enp2s0"
			}
			rep, err := qa.Preflight(ctx, log, iface, profile)
			if err != nil {
				return 1, err
			}
			b, _ := json.MarshalIndent(rep, "", "  ")
			fmt.Println(string(b))
			return 0, nil
		case "port":
			if fs.NArg() < 1 {
				return 2, errors.New("usage: jioidu qa port <lan1|lan2|lan3|lan4|wan>")
			}
			if iface == "" {
				iface = "enp2s0"
			}
			return 0, qa.TestPort(ctx, log, fs.Arg(0), iface, rIP, time.Duration(waitSec)*time.Second, stateDir, dryRun)
		case "wifi":
			if iface == "" {
				iface = "wlan0"
			}
			return 0, qa.ScanWiFi(ctx, log, iface, rIP, filter, doPing, stateDir, dryRun)
		case "burnin":
			return 0, qa.RunBurnIn(ctx, log, rIP, minutes, logFile, analyze, stateDir, dryRun)
		case "record":
			return 0, qa.Record(log, stateDir, field, value)
		case "report":
			yamlTxt, err := qa.RenderReport(stateDir)
			if err != nil {
				return 1, err
			}
			fmt.Print(yamlTxt)
			return 0, nil
		default:
			return 2, fmt.Errorf("unknown qa action %q", sub)
		}
	})
}

func handleStock(ctx context.Context, g *globalOpts, args []string, runFn logRunner) int {
	if len(args) == 0 || slices.Contains([]string{"-h", "--help"}, args[0]) {
		fmt.Println("Usage: jioidu stock <detect|check|unlock|breeze> [options]")
		return 0
	}
	sub := args[0]
	fs := flag.NewFlagSet("stock "+sub, flag.ContinueOnError)
	var (
		routerURL, pw, keyPath, addr, outFile, rootPW, salt string
		port, patienceSec                                   int
		jsonOut, force, dryRun                              bool
	)
	fs.StringVar(&routerURL, "router", "", "stock Web UI URL (default from sources.json)")
	fs.StringVar(&pw, "password", "", "stock admin password")
	fs.StringVar(&keyPath, "key", "", "SSH RSA key path")
	fs.StringVar(&addr, "address", "", "LAN callback IPv4 override")
	fs.StringVar(&outFile, "out", "", "output file for breeze")
	fs.StringVar(&rootPW, "root-password", "", "root password for breeze")
	fs.StringVar(&salt, "salt", "", "MD5 crypt salt for breeze")
	fs.IntVar(&port, "port", 80, "callback HTTP listen port")
	fs.IntVar(&patienceSec, "patience", 900, "duplicate admin session wait seconds")
	fs.BoolVar(&jsonOut, "json", false, "output JSON verdict")
	fs.BoolVar(&force, "force", false, "force unlock payloads or overwrite breeze output")
	fs.BoolVar(&dryRun, "dry-run", false, "preview operation without mutating router or files")
	bindGlobals(fs, g)
	if err := parseFlexible(fs, args[1:]); err != nil {
		return 2
	}

	return runFn("stock_"+sub, func(cfg *sources.Config, log *logx.Logger) (int, error) {
		if sub == "breeze" {
			if fs.NArg() < 1 {
				return 2, errors.New("usage: jioidu stock breeze <backup.tar.gz>")
			}
			_, err := wcgi.Breeze(ctx, cfg, wcgi.BreezeOptions{
				Source:       fs.Arg(0),
				Out:          outFile,
				RootPassword: rootPW,
				KeyPath:      keyPath,
				Salt:         salt,
				Force:        force,
				DryRun:       dryRun,
			}, log)
			return 0, err
		}

		api, err := wcgi.NewApi(routerURL, cfg, log)
		if err != nil {
			return 1, err
		}
		if sub == "unlock" {
			if dryRun {
				return 0, wcgi.Unlock(ctx, cfg, api, wcgi.UnlockOptions{
					KeyPath: keyPath, Port: port, AddressOverride: addr, Force: force, DryRun: true,
				}, log)
			}
			pass, pErr := promptPassword(pw, "Router admin password")
			if pErr != nil {
				return 1, pErr
			}
			return 0, wcgi.Unlock(ctx, cfg, api, wcgi.UnlockOptions{
				KeyPath: keyPath, Password: pass, Port: port,
				Patience: time.Duration(patienceSec) * time.Second,
				AddressOverride: addr, Force: force,
			}, log)
		}

		if pw == "" {
			pw = cfg.Defaults.FactoryAdminPassword
		}
		dev, err := api.Connect(ctx, "admin", pw, time.Duration(patienceSec)*time.Second)
		if err != nil {
			return 1, err
		}
		defer api.Logout(ctx)

		switch sub {
		case "detect":
			fmt.Printf("MODEL=%s\nFAMILY=%s\nBOARD=%s\nVENDOR=%s\n", dev.Model, dev.Family, dev.Board, dev.Vendor)
			return 0, nil
		case "check":
			v := wcgi.Check(ctx, cfg, api)
			if jsonOut {
				b, _ := json.MarshalIndent(v, "", "  ")
				fmt.Println(string(b))
			} else {
				fmt.Printf("unlockable=%t vectors=%v\n", v.Unlockable(), v.Vectors)
				for _, line := range v.Evidence {
					fmt.Printf("  - %s\n", line)
				}
			}
			if v.Unlockable() || v.TestRequired || v.DosUnknown {
				return 0, nil
			}
			return 2, nil
		default:
			return 2, fmt.Errorf("unknown stock action %q", sub)
		}
	})
}

func handleBackup(ctx context.Context, g *globalOpts, args []string, runFn logRunner) int {
	fs := flag.NewFlagSet("backup", flag.ContinueOnError)
	var (
		host, keyPath, outDir string
		fullChip, dryRun      bool
	)
	fs.StringVar(&host, "host", "", "stock router host")
	fs.StringVar(&keyPath, "key", "", "SSH key path")
	fs.StringVar(&outDir, "out", "./backups", "backup output root")
	fs.BoolVar(&fullChip, "full-chip", true, "include mtd0 full SPI-NAND chip")
	fs.BoolVar(&dryRun, "dry-run", false, "preview backup without touching router")
	bindGlobals(fs, g)
	if err := parseFlexible(fs, args); err != nil {
		return 2
	}

	return runFn("backup", func(cfg *sources.Config, log *logx.Logger) (int, error) {
		_, err := backup.Run(ctx, cfg, backup.Options{
			Host: host, KeyPath: keyPath, OutBase: outDir, FullChip: fullChip, DryRun: dryRun,
		}, log)
		return 0, err
	})
}

func handleUBI(ctx context.Context, g *globalOpts, args []string, runFn logRunner) int {
	if len(args) == 0 || slices.Contains([]string{"-h", "--help"}, args[0]) {
		fmt.Println("Usage: jioidu ubi <build|verify|check-router> [options]")
		return 0
	}
	sub := args[0]
	fs := flag.NewFlagSet("ubi "+sub, flag.ContinueOnError)
	var outPath, fitPath, host, keyPath string
	fs.StringVar(&outPath, "out", "", "output UBI path")
	fs.StringVar(&fitPath, "fit", "", "optional initramfs FIT file to verify against")
	fs.StringVar(&host, "host", "", "stock router host")
	fs.StringVar(&keyPath, "key", "", "SSH key path")
	bindGlobals(fs, g)
	if err := parseFlexible(fs, args[1:]); err != nil {
		return 2
	}

	return runFn("ubi_"+sub, func(cfg *sources.Config, log *logx.Logger) (int, error) {
		geom := cfg.NANDGeometry["mediatek_ubi2"]
		switch sub {
		case "build":
			if fs.NArg() < 1 || outPath == "" {
				return 2, errors.New("usage: jioidu ubi build <initramfs-kernel.bin> --out <factory.ubi>")
			}
			return 0, ubi.BuildFactoryUBI(ctx, log, fs.Arg(0), outPath, geom)
		case "verify":
			if fs.NArg() < 1 {
				return 2, errors.New("usage: jioidu ubi verify <factory.ubi> [--fit <initramfs.bin>]")
			}
			var fitBytes []byte
			if fitPath != "" {
				var ferr error
				fitBytes, ferr = ubi.VerifyFIT(fitPath, 0, "")
				if ferr != nil {
					return 1, ferr
				}
			}
			sum, err := ubi.VerifyUBI(fs.Arg(0), fitBytes, geom)
			if err != nil {
				return 1, err
			}
			b, _ := json.MarshalIndent(sum, "", "  ")
			fmt.Println(string(b))
			return 0, nil
		case "check-router":
			return 0, flash.CheckRouter(ctx, cfg, host, keyPath, log)
		default:
			return 2, fmt.Errorf("unknown ubi action %q", sub)
		}
	})
}

func handleFlash(ctx context.Context, g *globalOpts, args []string, runFn logRunner) int {
	fs := flag.NewFlagSet("flash", flag.ContinueOnError)
	var opts flash.FlashOptions
	fs.StringVar(&opts.StockHost, "router", "", "stock router host")
	fs.StringVar(&opts.OpenWrtHost, "openwrt-host", "", "OpenWrt initramfs host")
	fs.StringVar(&opts.KeyPath, "key", "", "SSH key path")
	fs.StringVar(&opts.CacheDir, "cache", "./downloads", "firmware image cache directory")
	fs.StringVar(&opts.CustomImage, "image", "", "custom sysupgrade image override")
	fs.BoolVar(&opts.Smallbuffers, "smallbuffers", false, "6j11 reduced-buffers sysupgrade build")
	fs.BoolVar(&opts.DownloadOnly, "download-only", false, "download and verify images without flashing")
	fs.BoolVar(&opts.AssumeYes, "yes", false, "skip interactive model confirmation prompt")
	fs.BoolVar(&opts.DryRun, "dry-run", false, "preview flash plan without touching disk or router")
	bindGlobals(fs, g)
	if err := parseFlexible(fs, args); err != nil {
		return 2
	}
	if fs.NArg() < 1 {
		fmt.Println("Usage: jioidu flash <6j01|6101|6j11> [options]")
		return 2
	}
	opts.Family = fs.Arg(0)

	return runFn("flash_"+opts.Family, func(cfg *sources.Config, log *logx.Logger) (int, error) {
		return 0, flash.Run(ctx, cfg, opts, log)
	})
}

func handleOpenWrt(ctx context.Context, g *globalOpts, args []string, runFn logRunner) int {
	if len(args) == 0 || slices.Contains([]string{"-h", "--help"}, args[0]) {
		fmt.Println("Usage: jioidu openwrt <validate|render|audit|export> [options]")
		return 0
	}
	sub := args[0]
	fs := flag.NewFlagSet("openwrt "+sub, flag.ContinueOnError)
	var (
		profilePath, outFile, host, keyPath                string
		hostname, lanPSK, fiberSSID, fiberPSK, sshPubkey   string
		noRedact, dryRun                                   bool
	)
	fs.StringVar(&profilePath, "profile", "", "path to openwrt profile JSON")
	fs.StringVar(&outFile, "out", "", "output .uci file for render or export")
	fs.StringVar(&host, "host", "", "OpenWrt router host (default 10.10.10.1)")
	fs.StringVar(&keyPath, "key", "", "SSH key path")
	fs.StringVar(&hostname, "hostname", "", "hostname variable override")
	fs.StringVar(&lanPSK, "lan-psk", "", "LAN Wi-Fi PSK override")
	fs.StringVar(&fiberSSID, "fiber-ssid", "", "upstream fiber STA SSID override")
	fs.StringVar(&fiberPSK, "fiber-psk", "", "upstream fiber STA PSK override")
	fs.StringVar(&sshPubkey, "ssh-pubkey", "", "SSH public key override")
	fs.BoolVar(&noRedact, "no-redact", false, "export without secret/MAC redaction")
	fs.BoolVar(&dryRun, "dry-run", false, "preview live audit or export cleanly")
	bindGlobals(fs, g)
	if err := parseFlexible(fs, args[1:]); err != nil {
		return 2
	}

	return runFn("openwrt_"+sub, func(cfg *sources.Config, log *logx.Logger) (int, error) {
		pPath := profilePath
		if pPath == "" {
			pPath = filepath.Join(cfg.ProfilesDir(g.ProfilesDir), "openwrt-dualwan.json")
		}
		targetHost := host
		if targetHost == "" {
			targetHost = cfg.Defaults.OpenWrtLanHost
		}
		ssh := &sysx.SSHClient{Host: targetHost, KeyPath: keyPath, Log: log}
		if keyPath == "" {
			empty := ""
			ssh.Password = &empty
		}

		switch sub {
		case "validate":
			if err := openwrt.ValidateProfile(pPath); err != nil {
				return 1, err
			}
			log.OK("Validated profile %s cleanly", pPath)
			return 0, nil
		case "render":
			vars := map[string]string{
				"HOSTNAME":            hostname,
				"LAN_WIFI_PSK":        lanPSK,
				"UPSTREAM_FIBER_SSID": fiberSSID,
				"UPSTREAM_FIBER_PSK":  fiberPSK,
				"SSH_PUBLIC_KEY":      sshPubkey,
			}
			for _, s := range []string{lanPSK, fiberPSK} {
				log.RegisterSecret(s)
			}
			rendered, err := openwrt.RenderUCI(pPath, vars)
			if err != nil {
				return 1, err
			}
			if outFile != "" {
				if err := os.WriteFile(outFile, []byte(rendered), 0o600); err != nil {
					return 1, err
				}
				log.OK("Rendered UCI batch script to %s", outFile)
			} else {
				fmt.Print(rendered)
			}
			return 0, nil
		case "audit":
			return 0, openwrt.Audit(ctx, log, ssh, dryRun)
		case "export":
			dst := outFile
			if dst == "" {
				dst = filepath.Join(cfg.ProfilesDir(g.ProfilesDir), "exported.uci")
			}
			return 0, openwrt.ExportUCI(ctx, log, ssh, dst, !noRedact, dryRun)
		default:
			return 2, fmt.Errorf("unknown openwrt action %q", sub)
		}
	})
}
