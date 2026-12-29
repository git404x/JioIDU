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
	"strconv"
	"strings"
	"syscall"
	"time"

	"jioidu/internal/backup"
	"jioidu/internal/flash"
	"jioidu/internal/logx"
	"jioidu/internal/openwrt"
	"jioidu/internal/qa"
	"jioidu/internal/sources"
	"jioidu/internal/sysx"
	"jioidu/internal/ubi"
	"jioidu/internal/wcgi"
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

func newLeafFS(name, usage string, g *globalOpts) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), usage)
		fs.PrintDefaults()
	}
	bindGlobals(fs, g)
	return fs
}

func hasHelpArg(args []string) bool {
	for _, a := range args {
		if a == "--" {
			return false
		}
		if a == "-h" || a == "--help" {
			return true
		}
	}
	return false
}

// parseFlexible reorders flags ahead of positional arguments so users can pass flags
// before or after positional arguments (e.g. `jioidu flash 6j01 --dry-run`).
// It returns handled=true with exit code 0 for --help, or non-zero on flag errors.
func parseFlexible(fs *flag.FlagSet, args []string) (handled bool, exitCode int) {
	if hasHelpArg(args) {
		fs.SetOutput(os.Stdout)
		fs.Usage()
		return true, 0
	}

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
			name, _, hasEq := strings.Cut(strings.TrimLeft(a, "-"), "=")
			flagsOut = append(flagsOut, a)
			if !hasEq && !isBool[name] && i+1 < len(args) {
				i++
				flagsOut = append(flagsOut, args[i])
			}
			continue
		}
		posOut = append(posOut, a)
	}
	if err := fs.Parse(append(flagsOut, posOut...)); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return true, 0
		}
		return true, 2
	}
	return false, 0
}

func parseLeadingGlobals(args []string, g *globalOpts) (int, bool, error) {
	i := 0
	for i < len(args) && strings.HasPrefix(args[i], "-") {
		a := args[i]
		if a == "--" {
			i++
			break
		}
		if a == "-h" || a == "--help" {
			return i, true, nil
		}
		name, eqVal, hasEq := strings.Cut(strings.TrimLeft(a, "-"), "=")
		nextVal := func() (string, error) {
			if hasEq {
				i++
				return eqVal, nil
			}
			if i+1 >= len(args) {
				return "", fmt.Errorf("flag --%s requires a value", name)
			}
			v := args[i+1]
			i += 2
			return v, nil
		}
		parseBool := func() (bool, error) {
			if !hasEq {
				i++
				return true, nil
			}
			i++
			return strconv.ParseBool(eqVal)
		}

		var err error
		switch name {
		case "v", "verbose":
			g.Verbose, err = parseBool()
		case "no-color":
			g.NoColor, err = parseBool()
		case "no-log-file":
			g.NoLogFile, err = parseBool()
		case "sources":
			g.SourcesPath, err = nextVal()
		case "profiles-dir":
			g.ProfilesDir, err = nextVal()
		case "log-dir":
			g.LogDir, err = nextVal()
		default:
			return i, false, fmt.Errorf("unknown global flag %q", a)
		}
		if err != nil {
			return i, false, err
		}
	}
	return i, false, nil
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

func atomicWriteFile(path string, data []byte, perm os.FileMode, force bool) error {
	if _, err := os.Stat(path); err == nil && !force {
		return fmt.Errorf("output file %s already exists (pass --force to overwrite)", path)
	}
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("create output directory %s: %w", dir, err)
		}
	}
	tmp, err := os.CreateTemp(dir, ".jioidu-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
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
  flash     Download, check, verify, and Stage-1/Stage-2 flash OpenWrt over SSH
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
	idx, wantHelp, gErr := parseLeadingGlobals(args, &g)
	if gErr != nil {
		fmt.Fprintf(os.Stderr, "%v\n\n%s", gErr, usageText())
		return 2
	}
	if wantHelp {
		fmt.Print(usageText())
		return 0
	}
	if idx >= len(args) {
		fmt.Print(usageText())
		return 2
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	group := args[idx]
	rest := args[idx+1:]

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
	const groupUsage = "Usage: jioidu sources <show|update> [options]\n"
	if len(args) == 0 {
		fmt.Print(groupUsage)
		return 2
	}
	if slices.Contains([]string{"-h", "--help"}, args[0]) {
		fmt.Print(groupUsage)
		return 0
	}
	sub := args[0]
	switch sub {
	case "show":
		fs := newLeafFS("sources show", "Usage: jioidu sources show [global options]", g)
		if handled, rc := parseFlexible(fs, args[1:]); handled {
			return rc
		}
		return runFn("sources_show", func(cfg *sources.Config, _ *logx.Logger) (int, error) {
			b, _ := json.MarshalIndent(cfg, "", "  ")
			fmt.Println(string(b))
			return 0, nil
		})
	case "update":
		fs := newLeafFS("sources update", "Usage: jioidu sources update [--check-only]", g)
		checkOnly := false
		fs.BoolVar(&checkOnly, "check-only", false, "check upstream releases without modifying sources.json")
		if handled, rc := parseFlexible(fs, args[1:]); handled {
			return rc
		}
		return runFn("sources_update", func(_ *sources.Config, log *logx.Logger) (int, error) {
			changed, err := sources.Update(ctx, log, sources.ResolvePath(g.SourcesPath), checkOnly)
			if err != nil {
				return 1, err
			}
			if checkOnly && changed {
				log.Warn("Upstream updates available; re-run without --check-only to write sources.json")
			}
			return 0, nil
		})
	default:
		fmt.Fprintf(os.Stderr, "Unknown sources action %q\n%s", sub, groupUsage)
		return 2
	}
}

func handleQA(ctx context.Context, g *globalOpts, args []string, runFn logRunner) int {
	const groupUsage = "Usage: jioidu qa <preflight|port|wifi|burnin|record|report> [options]\n"
	if len(args) == 0 {
		fmt.Print(groupUsage)
		return 2
	}
	if slices.Contains([]string{"-h", "--help"}, args[0]) {
		fmt.Print(groupUsage)
		return 0
	}
	sub := args[0]
	switch sub {
	case "preflight":
		fs := newLeafFS("qa preflight", "Usage: jioidu qa preflight [--iface NIC] [--profile NM_CON]", g)
		var iface, profile string
		fs.StringVar(&iface, "iface", "", "wired Ethernet interface (auto-detected if omitted)")
		fs.StringVar(&profile, "profile", "jidu-qa", "NetworkManager isolation profile name")
		if handled, rc := parseFlexible(fs, args[1:]); handled {
			return rc
		}
		return runFn("qa_preflight", func(_ *sources.Config, log *logx.Logger) (int, error) {
			rep, err := qa.Preflight(ctx, log, iface, profile)
			if err != nil {
				return 1, err
			}
			b, _ := json.MarshalIndent(rep, "", "  ")
			fmt.Println(string(b))
			return 0, nil
		})

	case "port":
		fs := newLeafFS("qa port", "Usage: jioidu qa port <lan1|lan2|lan3|lan4|wan> [options]", g)
		var (
			iface, host, stateDir string
			waitSec               int
			dryRun                bool
		)
		fs.StringVar(&iface, "iface", "", "wired Ethernet interface (auto-detected if omitted)")
		fs.StringVar(&host, "host", "", "router IPv4 address (default from sources.json)")
		fs.IntVar(&waitSec, "wait", 25, "link detection wait seconds")
		fs.StringVar(&stateDir, "state-dir", "", "QA state directory (default ./state)")
		fs.BoolVar(&dryRun, "dry-run", false, "preview test without executing")
		if handled, rc := parseFlexible(fs, args[1:]); handled {
			return rc
		}
		if fs.NArg() < 1 {
			fmt.Fprintln(os.Stderr, "Usage: jioidu qa port <lan1|lan2|lan3|lan4|wan> [options]")
			return 2
		}
		return runFn("qa_port", func(cfg *sources.Config, log *logx.Logger) (int, error) {
			rIP := host
			if rIP == "" {
				rIP = cfg.Defaults.StockHost
			}
			return 0, qa.TestPort(ctx, log, fs.Arg(0), iface, rIP, time.Duration(waitSec)*time.Second, stateDir, dryRun)
		})

	case "wifi":
		fs := newLeafFS("qa wifi", "Usage: jioidu qa wifi [options]", g)
		var (
			iface, host, filter, stateDir string
			doPing, dryRun                bool
		)
		fs.StringVar(&iface, "iface", "", "wireless interface (auto-detected if omitted)")
		fs.StringVar(&host, "host", "", "router IPv4 address for --ping test (default from sources.json)")
		fs.StringVar(&filter, "filter", "", "Wi-Fi SSID substring filter")
		fs.BoolVar(&doPing, "ping", false, "ping router over --iface after Wi-Fi scan")
		fs.StringVar(&stateDir, "state-dir", "", "QA state directory (default ./state)")
		fs.BoolVar(&dryRun, "dry-run", false, "preview scan without executing")
		if handled, rc := parseFlexible(fs, args[1:]); handled {
			return rc
		}
		return runFn("qa_wifi", func(cfg *sources.Config, log *logx.Logger) (int, error) {
			rIP := host
			if rIP == "" {
				rIP = cfg.Defaults.StockHost
			}
			return 0, qa.ScanWiFi(ctx, log, iface, rIP, filter, doPing, stateDir, dryRun)
		})

	case "burnin":
		fs := newLeafFS("qa burnin", "Usage: jioidu qa burnin [options]", g)
		var (
			host, logFile, stateDir string
			minutes                 float64
			analyze, force, dryRun  bool
		)
		fs.StringVar(&host, "host", "", "router IPv4 address (default from sources.json)")
		fs.Float64Var(&minutes, "minutes", 30.0, "burn-in duration in minutes")
		fs.StringVar(&logFile, "log", "", "burn-in log path (default <state-dir>/burnin.log)")
		fs.BoolVar(&analyze, "analyze", false, "analyze existing burn-in log without running ping")
		fs.BoolVar(&force, "force", false, "overwrite existing burn-in log file")
		fs.StringVar(&stateDir, "state-dir", "", "QA state directory (default ./state)")
		fs.BoolVar(&dryRun, "dry-run", false, "preview burn-in without executing")
		if handled, rc := parseFlexible(fs, args[1:]); handled {
			return rc
		}
		return runFn("qa_burnin", func(cfg *sources.Config, log *logx.Logger) (int, error) {
			rIP := host
			if rIP == "" {
				rIP = cfg.Defaults.StockHost
			}
			resolvedLog := logFile
			if strings.TrimSpace(resolvedLog) == "" {
				resolvedLog = filepath.Join(qa.DefaultStateDir(stateDir), "burnin.log")
			}
			if !analyze && !dryRun && !force {
				if _, err := os.Stat(resolvedLog); err == nil {
					return 1, fmt.Errorf("burn-in log %s already exists (pass --force to overwrite)", resolvedLog)
				}
			}
			return 0, qa.RunBurnIn(ctx, log, rIP, minutes, logFile, analyze, stateDir, dryRun)
		})

	case "record":
		fs := newLeafFS("qa record", "Usage: jioidu qa record --field KEY --value VALUE [--state-dir DIR]", g)
		var field, value, stateDir string
		fs.StringVar(&field, "field", "", "device field name ([A-Za-z0-9_.-]+)")
		fs.StringVar(&value, "value", "", "device field value")
		fs.StringVar(&stateDir, "state-dir", "", "QA state directory (default ./state)")
		if handled, rc := parseFlexible(fs, args[1:]); handled {
			return rc
		}
		return runFn("qa_record", func(_ *sources.Config, log *logx.Logger) (int, error) {
			return 0, qa.Record(log, stateDir, field, value)
		})

	case "report":
		fs := newLeafFS("qa report", "Usage: jioidu qa report [--state-dir DIR]", g)
		var stateDir string
		fs.StringVar(&stateDir, "state-dir", "", "QA state directory (default ./state)")
		if handled, rc := parseFlexible(fs, args[1:]); handled {
			return rc
		}
		return runFn("qa_report", func(_ *sources.Config, _ *logx.Logger) (int, error) {
			yamlTxt, err := qa.RenderReport(stateDir)
			if err != nil {
				return 1, err
			}
			fmt.Print(yamlTxt)
			return 0, nil
		})

	default:
		fmt.Fprintf(os.Stderr, "Unknown qa action %q\n%s", sub, groupUsage)
		return 2
	}
}

func handleStock(ctx context.Context, g *globalOpts, args []string, runFn logRunner) int {
	const groupUsage = "Usage: jioidu stock <detect|check|unlock|breeze> [options]\n"
	if len(args) == 0 {
		fmt.Print(groupUsage)
		return 2
	}
	if slices.Contains([]string{"-h", "--help"}, args[0]) {
		fmt.Print(groupUsage)
		return 0
	}
	sub := args[0]
	switch sub {
	case "breeze":
		fs := newLeafFS("stock breeze", "Usage: jioidu stock breeze <backup.tar.gz> [options]", g)
		var (
			outFile, keyPath, rootPW, salt string
			force, dryRun                  bool
		)
		fs.StringVar(&outFile, "out", "", "output file (default from sources.json)")
		fs.StringVar(&keyPath, "key", "", "SSH public/private key path")
		fs.StringVar(&rootPW, "root-password", "", "root password for modified stock backup")
		fs.StringVar(&salt, "salt", "", "MD5 crypt salt ([./0-9A-Za-z]{1,8})")
		fs.BoolVar(&force, "force", false, "overwrite existing output file")
		fs.BoolVar(&dryRun, "dry-run", false, "preview operation without mutating files")
		if handled, rc := parseFlexible(fs, args[1:]); handled {
			return rc
		}
		if fs.NArg() < 1 {
			fmt.Fprintln(os.Stderr, "Usage: jioidu stock breeze <backup.tar.gz> [options]")
			return 2
		}
		return runFn("stock_breeze", func(cfg *sources.Config, log *logx.Logger) (int, error) {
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
		})

	case "detect":
		fs := newLeafFS("stock detect", "Usage: jioidu stock detect [--url URL] [--password PASS] [--patience SEC]", g)
		var (
			routerURL, pw string
			patienceSec   int
		)
		fs.StringVar(&routerURL, "url", "", "stock Web UI URL (default from sources.json)")
		fs.StringVar(&pw, "password", "", "stock admin password")
		fs.IntVar(&patienceSec, "patience", 900, "duplicate admin session wait seconds")
		if handled, rc := parseFlexible(fs, args[1:]); handled {
			return rc
		}
		return runFn("stock_detect", func(cfg *sources.Config, log *logx.Logger) (int, error) {
			api, err := wcgi.NewApi(routerURL, cfg, log)
			if err != nil {
				return 1, err
			}
			pass := pw
			if pass == "" {
				pass = cfg.Defaults.FactoryAdminPassword
			}
			dev, err := api.Connect(ctx, "admin", pass, time.Duration(patienceSec)*time.Second)
			if err != nil {
				return 1, err
			}
			defer api.Logout(ctx)
			fmt.Printf("MODEL=%s\nFAMILY=%s\nBOARD=%s\nVENDOR=%s\n", dev.Model, dev.Family, dev.Board, dev.Vendor)
			return 0, nil
		})

	case "check":
		fs := newLeafFS("stock check", "Usage: jioidu stock check [--url URL] [--password PASS] [--patience SEC] [--json]", g)
		var (
			routerURL, pw string
			patienceSec   int
			jsonOut       bool
		)
		fs.StringVar(&routerURL, "url", "", "stock Web UI URL (default from sources.json)")
		fs.StringVar(&pw, "password", "", "stock admin password")
		fs.IntVar(&patienceSec, "patience", 900, "duplicate admin session wait seconds")
		fs.BoolVar(&jsonOut, "json", false, "output JSON verdict")
		if handled, rc := parseFlexible(fs, args[1:]); handled {
			return rc
		}
		return runFn("stock_check", func(cfg *sources.Config, log *logx.Logger) (int, error) {
			api, err := wcgi.NewApi(routerURL, cfg, log)
			if err != nil {
				return 1, err
			}
			pass := pw
			if pass == "" {
				pass = cfg.Defaults.FactoryAdminPassword
			}
			if _, err := api.Connect(ctx, "admin", pass, time.Duration(patienceSec)*time.Second); err != nil {
				return 1, err
			}
			defer api.Logout(ctx)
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
		})

	case "unlock":
		fs := newLeafFS("stock unlock", "Usage: jioidu stock unlock [options]", g)
		var (
			routerURL, pw, keyPath, addr string
			port, patienceSec            int
			force, dryRun                bool
		)
		fs.StringVar(&routerURL, "url", "", "stock Web UI URL (default from sources.json)")
		fs.StringVar(&pw, "password", "", "stock admin password")
		fs.StringVar(&keyPath, "key", "", "SSH RSA key path")
		fs.StringVar(&addr, "address", "", "LAN callback IPv4 override")
		fs.IntVar(&port, "port", 80, "callback HTTP listen port")
		fs.IntVar(&patienceSec, "patience", 900, "duplicate admin session wait seconds")
		fs.BoolVar(&force, "force", false, "force password vector even on patched builds")
		fs.BoolVar(&dryRun, "dry-run", false, "preview unlock plan without mutating router")
		if handled, rc := parseFlexible(fs, args[1:]); handled {
			return rc
		}
		return runFn("stock_unlock", func(cfg *sources.Config, log *logx.Logger) (int, error) {
			api, err := wcgi.NewApi(routerURL, cfg, log)
			if err != nil {
				return 1, err
			}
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
				Patience:        time.Duration(patienceSec) * time.Second,
				AddressOverride: addr, Force: force,
			}, log)
		})

	default:
		fmt.Fprintf(os.Stderr, "Unknown stock action %q\n%s", sub, groupUsage)
		return 2
	}
}

func handleBackup(ctx context.Context, g *globalOpts, args []string, runFn logRunner) int {
	fs := newLeafFS("backup", "Usage: jioidu backup [options]", g)
	var (
		host, keyPath, outDir string
		fullChip, dryRun      bool
	)
	fs.StringVar(&host, "host", "", "stock router host (default from sources.json)")
	fs.StringVar(&keyPath, "key", "", "SSH key path")
	fs.StringVar(&outDir, "out", "./backups", "backup output directory")
	fs.BoolVar(&fullChip, "full-chip", true, "include mtd0 full SPI-NAND chip")
	fs.BoolVar(&dryRun, "dry-run", false, "preview backup without touching router")
	if handled, rc := parseFlexible(fs, args); handled {
		return rc
	}

	return runFn("backup", func(cfg *sources.Config, log *logx.Logger) (int, error) {
		_, err := backup.Run(ctx, cfg, backup.Options{
			Host: host, KeyPath: keyPath, OutBase: outDir, FullChip: fullChip, DryRun: dryRun,
		}, log)
		return 0, err
	})
}

func handleUBI(ctx context.Context, g *globalOpts, args []string, runFn logRunner) int {
	const groupUsage = "Usage: jioidu ubi <build|verify> [options]\n"
	if len(args) == 0 {
		fmt.Print(groupUsage)
		return 2
	}
	if slices.Contains([]string{"-h", "--help"}, args[0]) {
		fmt.Print(groupUsage)
		return 0
	}
	sub := args[0]
	switch sub {
	case "build":
		fs := newLeafFS("ubi build", "Usage: jioidu ubi build <initramfs-kernel.bin> --out <factory.ubi> [--model 6j01|6101] [--force] [--dry-run]", g)
		var (
			outPath, model string
			force, dryRun  bool
		)
		fs.StringVar(&outPath, "out", "", "output UBI path")
		fs.StringVar(&model, "model", "6j01", "model family or alias for NAND geometry")
		fs.BoolVar(&force, "force", false, "overwrite existing output UBI")
		fs.BoolVar(&dryRun, "dry-run", false, "verify input FIT image without running ubinize")
		if handled, rc := parseFlexible(fs, args[1:]); handled {
			return rc
		}
		if fs.NArg() < 1 || outPath == "" {
			fmt.Fprintln(os.Stderr, "Usage: jioidu ubi build <initramfs-kernel.bin> --out <factory.ubi>")
			return 2
		}
		return runFn("ubi_build", func(cfg *sources.Config, log *logx.Logger) (int, error) {
			geom, ok := cfg.GeomForModel(model)
			if !ok {
				return 1, fmt.Errorf("model %q has no ubinize NAND geometry in sources.json", model)
			}
			if _, err := os.Stat(outPath); err == nil && !force {
				return 1, fmt.Errorf("output file %s already exists (pass --force to overwrite)", outPath)
			}
			if dryRun {
				if _, err := ubi.VerifyFIT(fs.Arg(0), 0, ""); err != nil {
					return 1, err
				}
				log.Info("[DRY-RUN] Verified FIT %s; would build factory UBI at %s (PEB=%d MinIO=%d)",
					fs.Arg(0), outPath, geom.PEBBytes, geom.MinIOBytes)
				return 0, nil
			}
			return 0, ubi.BuildFactoryUBI(ctx, log, fs.Arg(0), outPath, geom)
		})

	case "verify":
		fs := newLeafFS("ubi verify", "Usage: jioidu ubi verify <factory.ubi> [--fit <initramfs.bin>] [--model 6j01|6101]", g)
		var fitPath, model string
		fs.StringVar(&fitPath, "fit", "", "optional initramfs FIT file to verify against")
		fs.StringVar(&model, "model", "6j01", "model family or alias for NAND geometry")
		if handled, rc := parseFlexible(fs, args[1:]); handled {
			return rc
		}
		if fs.NArg() < 1 {
			fmt.Fprintln(os.Stderr, "Usage: jioidu ubi verify <factory.ubi> [--fit <initramfs.bin>]")
			return 2
		}
		return runFn("ubi_verify", func(cfg *sources.Config, _ *logx.Logger) (int, error) {
			geom, ok := cfg.GeomForModel(model)
			if !ok {
				return 1, fmt.Errorf("model %q has no ubinize NAND geometry in sources.json", model)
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
		})

	default:
		fmt.Fprintf(os.Stderr, "Unknown ubi action %q\n%s", sub, groupUsage)
		return 2
	}
}

func handleFlash(ctx context.Context, g *globalOpts, args []string, runFn logRunner) int {
	fs := newLeafFS("flash", "Usage: jioidu flash <6j01|6101|6j11|alias> [options]", g)
	var opts flash.FlashOptions
	fs.StringVar(&opts.StockHost, "host", "", "stock router host (default from sources.json)")
	fs.StringVar(&opts.OpenWrtHost, "openwrt-host", "", "OpenWrt initramfs host (default from sources.json)")
	fs.StringVar(&opts.KeyPath, "key", "", "SSH key path")
	fs.StringVar(&opts.CacheDir, "cache", "./downloads", "firmware image cache directory")
	fs.StringVar(&opts.CustomImage, "image", "", "custom sysupgrade image override")
	fs.BoolVar(&opts.Smallbuffers, "smallbuffers", false, "6j11 reduced-buffers sysupgrade build")
	fs.BoolVar(&opts.DownloadOnly, "download-only", false, "download and verify images without flashing")
	fs.BoolVar(&opts.CheckOnly, "check-only", false, "run read-only router NAND/space/tool pre-flash audit without flashing")
	fs.BoolVar(&opts.AssumeYes, "yes", false, "skip interactive model confirmation prompt")
	fs.BoolVar(&opts.DryRun, "dry-run", false, "preview flash plan without touching disk or router")
	if handled, rc := parseFlexible(fs, args); handled {
		return rc
	}
	if fs.NArg() < 1 {
		fmt.Fprintln(os.Stderr, "Usage: jioidu flash <6j01|6101|6j11|alias> [options]")
		return 2
	}
	opts.Family = fs.Arg(0)

	return runFn("flash_"+opts.Family, func(cfg *sources.Config, log *logx.Logger) (int, error) {
		return 0, flash.Run(ctx, cfg, opts, log)
	})
}

func handleOpenWrt(ctx context.Context, g *globalOpts, args []string, runFn logRunner) int {
	const groupUsage = "Usage: jioidu openwrt <validate|render|audit|export> [options]\n"
	if len(args) == 0 {
		fmt.Print(groupUsage)
		return 2
	}
	if slices.Contains([]string{"-h", "--help"}, args[0]) {
		fmt.Print(groupUsage)
		return 0
	}
	sub := args[0]

	resolveProfile := func(cfg *sources.Config, override string) string {
		if override != "" {
			return override
		}
		return filepath.Join(cfg.ProfilesDir(g.ProfilesDir), "openwrt-dualwan.json")
	}
	makeOpenWrtSSH := func(cfg *sources.Config, log *logx.Logger, host, keyPath string) *sysx.SSHClient {
		targetHost := host
		if targetHost == "" {
			targetHost = cfg.Defaults.OpenWrtLanHost
		}
		ssh := &sysx.SSHClient{Host: targetHost, KeyPath: keyPath, Log: log}
		if keyPath == "" {
			empty := ""
			ssh.Password = &empty
		}
		return ssh
	}

	switch sub {
	case "validate":
		fs := newLeafFS("openwrt validate", "Usage: jioidu openwrt validate [--profile FILE]", g)
		var profilePath string
		fs.StringVar(&profilePath, "profile", "", "path to openwrt profile JSON")
		if handled, rc := parseFlexible(fs, args[1:]); handled {
			return rc
		}
		return runFn("openwrt_validate", func(cfg *sources.Config, log *logx.Logger) (int, error) {
			pPath := resolveProfile(cfg, profilePath)
			if err := openwrt.ValidateProfile(pPath); err != nil {
				return 1, err
			}
			log.OK("Validated profile %s cleanly", pPath)
			return 0, nil
		})

	case "render":
		fs := newLeafFS("openwrt render", "Usage: jioidu openwrt render [--profile FILE] [--out FILE] [--force] [--allow-placeholders]", g)
		var (
			profilePath, outFile      string
			force, allowPlaceholders  bool
		)
		fs.StringVar(&profilePath, "profile", "", "path to openwrt profile JSON")
		fs.StringVar(&outFile, "out", "", "output .uci file path (stdout if omitted)")
		fs.BoolVar(&force, "force", false, "overwrite existing --out file")
		fs.BoolVar(&allowPlaceholders, "allow-placeholders", false, "emit unedited <VAR> placeholders cleanly")
		if handled, rc := parseFlexible(fs, args[1:]); handled {
			return rc
		}
		return runFn("openwrt_render", func(cfg *sources.Config, log *logx.Logger) (int, error) {
			pPath := resolveProfile(cfg, profilePath)
			rendered, err := openwrt.RenderUCIWithOptions(pPath, nil, allowPlaceholders)
			if err != nil {
				return 1, err
			}
			if outFile != "" {
				if err := atomicWriteFile(outFile, []byte(rendered), 0o600, force); err != nil {
					return 1, err
				}
				log.OK("Rendered UCI batch script to %s (chmod 600)", outFile)
			} else {
				fmt.Print(rendered)
			}
			return 0, nil
		})

	case "audit":
		fs := newLeafFS("openwrt audit", "Usage: jioidu openwrt audit [--host IP] [--key PATH] [--dry-run]", g)
		var (
			host, keyPath string
			dryRun        bool
		)
		fs.StringVar(&host, "host", "", "OpenWrt router host (default from sources.json)")
		fs.StringVar(&keyPath, "key", "", "SSH key path")
		fs.BoolVar(&dryRun, "dry-run", false, "preview live audit cleanly")
		if handled, rc := parseFlexible(fs, args[1:]); handled {
			return rc
		}
		return runFn("openwrt_audit", func(cfg *sources.Config, log *logx.Logger) (int, error) {
			return 0, openwrt.Audit(ctx, log, makeOpenWrtSSH(cfg, log, host, keyPath), dryRun)
		})

	case "export":
		fs := newLeafFS("openwrt export", "Usage: jioidu openwrt export [--host IP] [--key PATH] [--out FILE] [--no-redact] [--force] [--dry-run]", g)
		var (
			outFile, host, keyPath string
			noRedact, force, dry   bool
		)
		fs.StringVar(&host, "host", "", "OpenWrt router host (default from sources.json)")
		fs.StringVar(&keyPath, "key", "", "SSH key path")
		fs.StringVar(&outFile, "out", "./exported.uci", "output .uci snapshot file")
		fs.BoolVar(&noRedact, "no-redact", false, "export without secret/MAC redaction")
		fs.BoolVar(&force, "force", false, "overwrite existing output file")
		fs.BoolVar(&dry, "dry-run", false, "preview live export cleanly")
		if handled, rc := parseFlexible(fs, args[1:]); handled {
			return rc
		}
		return runFn("openwrt_export", func(cfg *sources.Config, log *logx.Logger) (int, error) {
			return 0, openwrt.ExportUCI(ctx, log, makeOpenWrtSSH(cfg, log, host, keyPath), outFile, !noRedact, force, dry)
		})

	default:
		fmt.Fprintf(os.Stderr, "Unknown openwrt action %q\n%s", sub, groupUsage)
		return 2
	}
}
