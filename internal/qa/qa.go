// Package qa implements pre-flash and seller-acceptance QA checks for JioIDU
// routers: host preflight checks, ethtool/ping/iwctl parsers, LAN/WAN port tests,
// Wi-Fi RSSI scans, continuous burn-in analysis, state recording, and YAML reports.
package qa

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"jioidu/internal/logx"
	"jioidu/internal/sysx"
)

const (
	VerdictGo   = "GO_PAY_SELLER"
	VerdictHold = "HOLD_CONTACT_SELLER"

	maxLANAvgRTTMs  = 2.0
	lanPingCount    = 20
	wifiPingCount   = 10
	maxBurnInGapSec = 5.0
)

// DefaultStateDir resolves the QA state directory (override -> ./state if present ->
// $XDG_STATE_HOME/jioidu -> ./state).
func DefaultStateDir(override string) string {
	if strings.TrimSpace(override) != "" {
		return override
	}
	if st, err := os.Stat("state"); err == nil && st.IsDir() {
		return "state"
	}
	if xdg := strings.TrimSpace(os.Getenv("XDG_STATE_HOME")); xdg != "" {
		return filepath.Join(xdg, "jioidu")
	}
	return "state"
}

type PreflightReport struct {
	Interface       string   `json:"interface"`
	OperState       string   `json:"oper_state"`
	IPv4Addrs       []string `json:"ipv4_addrs"`
	ToolsOK         bool     `json:"tools_ok"`
	MissingToolsErr string   `json:"missing_tools_err,omitempty"`
	NMCLIProfile    string   `json:"nmcli_profile,omitempty"`
	NMCLIActive     bool     `json:"nmcli_active"`
	NMCLIState      string   `json:"nmcli_state,omitempty"`
	TailscaleUp     bool     `json:"tailscale_up"`
	TailscaleState  string   `json:"tailscale_state"`
	Warnings        []string `json:"warnings,omitempty"`
	OK              bool     `json:"ok"`
}

type preflightTaskResult struct {
	name      string
	toolsOK   bool
	err       error
	operState string
	ipv4Addrs []string
	nmActive  bool
	nmState   string
	tsUp      bool
	tsState   string
	warnings  []string
}

type ipAddrEntry struct {
	IfName    string `json:"ifname"`
	OperState string `json:"operstate"`
	AddrInfo  []struct {
		Family    string `json:"family"`
		Local     string `json:"local"`
		PrefixLen int    `json:"prefixlen"`
	} `json:"addr_info"`
}

// Preflight runs sysx.RequireTools, nmcli isolation profile check, sysx.TailscaleStatus,
// and `ip -4 -j addr show dev <iface>` concurrently using sysx.Parallel.
func Preflight(ctx context.Context, log *logx.Logger, iface, profile string) (PreflightReport, error) {
	if strings.TrimSpace(iface) == "" {
		iface = sysx.DefaultWiredIface()
	}
	rep := PreflightReport{
		Interface:    iface,
		NMCLIProfile: profile,
	}

	tasks := []string{"tools", "nmcli", "tailscale", "ip_addr"}
	results, err := sysx.Parallel(ctx, tasks, func(cctx context.Context, task string) (preflightTaskResult, error) {
		switch task {
		case "tools":
			tErr := sysx.RequireTools("ethtool", "ip", "ping")
			return preflightTaskResult{name: task, toolsOK: tErr == nil, err: tErr}, nil

		case "nmcli":
			if tErr := sysx.RequireTools("nmcli"); tErr != nil {
				return preflightTaskResult{
					name:     task,
					nmState:  "unavailable",
					warnings: []string{"nmcli unavailable in PATH; NetworkManager isolation check skipped"},
				}, nil
			}
			res, rErr := sysx.RunCmd(cctx, log, "nmcli", "-t", "-f", "NAME,DEVICE,STATE", "connection", "show", "--active")
			if rErr != nil {
				return preflightTaskResult{
					name:     task,
					nmState:  "error",
					warnings: []string{fmt.Sprintf("nmcli query failed: %v", rErr)},
				}, nil
			}
			active := false
			state := "inactive"
			var warnings []string
			for _, line := range strings.Split(res.Stdout, "\n") {
				line = strings.TrimSpace(line)
				if line == "" {
					continue
				}
				parts := strings.Split(line, ":")
				if len(parts) < 3 {
					continue
				}
				connName, connDev, connState := parts[0], parts[1], parts[2]
				if profile != "" && connName == profile && (iface == "" || connDev == iface) && connState == "activated" {
					active = true
					state = connState
					break
				}
				if profile == "" && iface != "" && connDev == iface && connState == "activated" {
					active = true
					state = connName + ":" + connState
				}
			}
			if profile != "" && !active {
				warnings = append(warnings, fmt.Sprintf("nmcli isolation profile %q is not active on %s", profile, fallbackStr(iface, "any")))
			}
			return preflightTaskResult{name: task, nmActive: active, nmState: state, warnings: warnings}, nil

		case "tailscale":
			up, st := sysx.TailscaleStatus(cctx, log)
			var warnings []string
			if up {
				warnings = append(warnings, "Tailscale backend is Running; disable exit-node/routes if flashing or isolating local subnet")
			}
			return preflightTaskResult{name: task, tsUp: up, tsState: st, warnings: warnings}, nil

		case "ip_addr":
			if strings.TrimSpace(iface) == "" {
				return preflightTaskResult{name: task, operState: "unspecified"}, nil
			}
			res, rErr := sysx.RunCmd(cctx, log, "ip", "-4", "-j", "addr", "show", "dev", iface)
			if rErr != nil {
				return preflightTaskResult{
					name: task,
					err:  fmt.Errorf("ip addr show dev %s failed: %s", iface, strings.TrimSpace(res.Stderr)),
				}, nil
			}
			var links []ipAddrEntry
			if jErr := json.Unmarshal([]byte(res.Stdout), &links); jErr != nil {
				return preflightTaskResult{
					name: task,
					err:  fmt.Errorf("parse ip -4 -j addr output for %s: %w", iface, jErr),
				}, nil
			}
			if len(links) == 0 {
				return preflightTaskResult{
					name: task,
					err:  fmt.Errorf("interface %s not returned by ip addr", iface),
				}, nil
			}
			var addrs []string
			for _, a := range links[0].AddrInfo {
				if a.Family == "inet" && a.Local != "" {
					addrs = append(addrs, fmt.Sprintf("%s/%d", a.Local, a.PrefixLen))
				}
			}
			var warnings []string
			if len(addrs) == 0 {
				warnings = append(warnings, fmt.Sprintf("interface %s has no IPv4 address assigned", iface))
			}
			return preflightTaskResult{
				name:      task,
				operState: links[0].OperState,
				ipv4Addrs: addrs,
				warnings:  warnings,
			}, nil
		}
		return preflightTaskResult{name: task}, nil
	})
	if err != nil {
		return rep, err
	}

	var errs []string
	for _, r := range results {
		rep.Warnings = append(rep.Warnings, r.warnings...)
		switch r.name {
		case "tools":
			rep.ToolsOK = r.toolsOK
			if r.err != nil {
				rep.MissingToolsErr = r.err.Error()
				errs = append(errs, r.err.Error())
			}
		case "nmcli":
			rep.NMCLIActive = r.nmActive
			rep.NMCLIState = r.nmState
		case "tailscale":
			rep.TailscaleUp = r.tsUp
			rep.TailscaleState = r.tsState
		case "ip_addr":
			rep.OperState = r.operState
			rep.IPv4Addrs = r.ipv4Addrs
			if r.err != nil {
				errs = append(errs, r.err.Error())
			}
		}
	}

	rep.OK = rep.ToolsOK && len(errs) == 0 && !rep.TailscaleUp && (profile == "" || rep.NMCLIActive)
	if log != nil {
		for _, w := range rep.Warnings {
			log.Warn("%s", w)
		}
		if len(errs) == 0 {
			log.OK("Preflight checks complete: iface=%s oper=%s ipv4=%v tailscale=%s nmcli=%s",
				fallbackStr(iface, "none"), rep.OperState, rep.IPv4Addrs, rep.TailscaleState, rep.NMCLIState)
		}
	}
	if len(errs) > 0 {
		return rep, errors.New(strings.Join(errs, "; "))
	}
	return rep, nil
}

// ParseEthtool parses `ethtool <iface>` key-value output cleanly.
func ParseEthtool(text string) map[string]string {
	out := make(map[string]string)
	var lastKey string
	for _, rawLine := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		if strings.TrimSpace(rawLine) == "" {
			lastKey = ""
			continue
		}
		trimmed := strings.TrimSpace(rawLine)
		if strings.HasPrefix(trimmed, "Settings for ") {
			lastKey = ""
			continue
		}
		if idx := strings.IndexByte(trimmed, ':'); idx > 0 {
			key := strings.TrimSpace(trimmed[:idx])
			val := strings.TrimSpace(trimmed[idx+1:])
			out[key] = val
			lastKey = key
			continue
		}
		if lastKey != "" && (strings.HasPrefix(rawLine, "\t ") || strings.HasPrefix(rawLine, "\t\t") || strings.HasPrefix(rawLine, "        ")) {
			if out[lastKey] == "" {
				out[lastKey] = trimmed
			} else {
				out[lastKey] += " " + trimmed
			}
		}
	}
	return out
}

type PingSummary struct {
	Transmitted int     `json:"transmitted"`
	Received    int     `json:"received"`
	LossPct     float64 `json:"loss_pct"`
	MinMs       float64 `json:"min_ms"`
	AvgMs       float64 `json:"avg_ms"`
	MaxMs       float64 `json:"max_ms"`
	MdevMs      float64 `json:"mdev_ms"`
}

var (
	pingStatsRe = regexp.MustCompile(`(\d+)\s+packets transmitted,\s+(\d+)\s+(?:packets\s+)?received,.*?(\d+(?:\.\d+)?)%\s+packet loss`)
	pingRTTRe   = regexp.MustCompile(`(?:rtt|round-trip)\s+min/avg/max(?:/mdev)?\s*=\s*([\d.]+)/([\d.]+)/([\d.]+)(?:/([\d.]+))?\s*ms`)
)

// ParsePingSummary extracts packet counts, loss percentage, and RTT statistics from ping output.
func ParsePingSummary(output string) PingSummary {
	var sum PingSummary
	if m := pingStatsRe.FindStringSubmatch(output); len(m) == 4 {
		sum.Transmitted, _ = strconv.Atoi(m[1])
		sum.Received, _ = strconv.Atoi(m[2])
		sum.LossPct, _ = strconv.ParseFloat(m[3], 64)
	}
	if m := pingRTTRe.FindStringSubmatch(output); len(m) == 5 {
		sum.MinMs, _ = strconv.ParseFloat(m[1], 64)
		sum.AvgMs, _ = strconv.ParseFloat(m[2], 64)
		sum.MaxMs, _ = strconv.ParseFloat(m[3], 64)
		if m[4] != "" {
			sum.MdevMs, _ = strconv.ParseFloat(m[4], 64)
		}
	}
	return sum
}

var (
	ansiEscapeRe = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[@-Z\\-_]`)
	iwctlRowRe   = regexp.MustCompile(`^(?:>\s*)?(.+?)\s+(\S+)\s+(-?\d+)\s*$`)
)

// ParseIwctlRSSI strips ANSI escapes from `iwctl station <iface> get-networks rssi-dbms`
// output and converts centi-dBm values into dBm keyed by SSID.
func ParseIwctlRSSI(text string) map[string]float64 {
	clean := ansiEscapeRe.ReplaceAllString(strings.ReplaceAll(text, "\r\n", "\n"), "")
	out := make(map[string]float64)
	for _, rawLine := range strings.Split(clean, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "---") || strings.HasPrefix(line, "Available networks") || strings.HasPrefix(line, "Network name") {
			continue
		}
		m := iwctlRowRe.FindStringSubmatch(line)
		if len(m) != 4 {
			continue
		}
		ssid := strings.TrimSpace(m[1])
		centi, err := strconv.Atoi(m[3])
		if err != nil || ssid == "" {
			continue
		}
		dbm := float64(centi) / 100.0
		if prev, exists := out[ssid]; !exists || dbm > prev {
			out[ssid] = dbm
		}
	}
	return out
}

type BurnInSummary struct {
	Samples       int     `json:"samples"`
	MinSeq        int     `json:"min_seq"`
	MaxSeq        int     `json:"max_seq"`
	MissingSeqs   []int   `json:"missing_seqs,omitempty"`
	MaxGapS       float64 `json:"max_gap_s"`
	HasTimestamps bool    `json:"has_timestamps"`
	MinMs         float64 `json:"min_ms"`
	AvgMs         float64 `json:"avg_ms"`
	MaxMs         float64 `json:"max_ms"`
	P95Ms         float64 `json:"p95_ms"`
	LossPct       float64 `json:"loss_pct"`
}

var (
	epochBracketRe = regexp.MustCompile(`^\s*\[(\d+(?:\.\d+)?)\]`)
	isoPrefixRe    = regexp.MustCompile(`^\s*(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2}))`)
	icmpReplyRe    = regexp.MustCompile(`icmp_seq=(\d+)\b.*?time=([\d.]+)\s*ms`)
)

func parseLineTimestamp(line string) (float64, bool) {
	if m := epochBracketRe.FindStringSubmatch(line); len(m) == 2 {
		v, err := strconv.ParseFloat(m[1], 64)
		return v, err == nil
	}
	if m := isoPrefixRe.FindStringSubmatch(line); len(m) == 2 {
		if t, err := time.Parse(time.RFC3339Nano, m[1]); err == nil {
			return float64(t.UnixNano()) / 1e9, true
		}
	}
	return 0, false
}

// AnalyzeBurnIn parses a timestamped ping burn-in log, computing max timestamp gap,
// missing icmp_seq values, loss percentage, and RTT percentiles.
func AnalyzeBurnIn(text string) BurnInSummary {
	var sum BurnInSummary
	var rtts []float64
	seenSeqs := make(map[int]bool)

	var hasPrevTS bool
	var prevTS float64

	for _, line := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		if ts, ok := parseLineTimestamp(line); ok {
			sum.HasTimestamps = true
			if hasPrevTS {
				gap := ts - prevTS
				if gap > sum.MaxGapS {
					sum.MaxGapS = gap
				}
			}
			prevTS = ts
			hasPrevTS = true
		}

		m := icmpReplyRe.FindStringSubmatch(line)
		if len(m) != 3 {
			continue
		}
		seq, err1 := strconv.Atoi(m[1])
		rtt, err2 := strconv.ParseFloat(m[2], 64)
		if err1 != nil || err2 != nil {
			continue
		}

		if sum.Samples == 0 || seq < sum.MinSeq {
			sum.MinSeq = seq
		}
		if sum.Samples == 0 || seq > sum.MaxSeq {
			sum.MaxSeq = seq
		}
		seenSeqs[seq] = true
		rtts = append(rtts, rtt)
		sum.Samples++
	}

	if sum.Samples > 0 {
		for s := sum.MinSeq; s <= sum.MaxSeq; s++ {
			if !seenSeqs[s] {
				sum.MissingSeqs = append(sum.MissingSeqs, s)
			}
		}

		sorted := append([]float64(nil), rtts...)
		sort.Float64s(sorted)
		sum.MinMs = sorted[0]
		sum.MaxMs = sorted[len(sorted)-1]
		var total float64
		for _, v := range sorted {
			total += v
		}
		sum.AvgMs = total / float64(len(sorted))
		p95Idx := int(math.Ceil(0.95*float64(len(sorted)))) - 1
		if p95Idx < 0 {
			p95Idx = 0
		}
		sum.P95Ms = sorted[p95Idx]

		expected := sum.MaxSeq - sum.MinSeq + 1
		if expected > 0 {
			sum.LossPct = float64(len(sum.MissingSeqs)) * 100.0 / float64(expected)
		}
	}

	// Reconcile explicit ping statistics summary if present (captures trailing drops).
	ps := ParsePingSummary(text)
	if ps.Transmitted > 0 {
		sum.LossPct = ps.LossPct
	}
	return sum
}

type PortResult struct {
	Port      string       `json:"port"`
	Interface string       `json:"interface"`
	LinkUp    bool         `json:"link_up"`
	Speed     string       `json:"speed,omitempty"`
	Duplex    string       `json:"duplex,omitempty"`
	IPv4      string       `json:"ipv4,omitempty"`
	Ping      *PingSummary `json:"ping,omitempty"`
	Passed    bool         `json:"passed"`
	Detail    string       `json:"detail,omitempty"`
	CheckedAt string       `json:"checked_at"`
}

type WiFiScanResult struct {
	Interface  string             `json:"interface"`
	Filter     string             `json:"filter,omitempty"`
	Networks   map[string]float64 `json:"networks"`
	RouterPing *PingSummary       `json:"router_ping,omitempty"`
	Passed     bool               `json:"passed"`
	Detail     string             `json:"detail,omitempty"`
	CheckedAt  string             `json:"checked_at"`
}

type BurnInResult struct {
	RouterIP  string        `json:"router_ip"`
	Minutes   float64       `json:"minutes"`
	LogFile   string        `json:"log_file"`
	Summary   BurnInSummary `json:"summary"`
	Passed    bool          `json:"passed"`
	Detail    string        `json:"detail,omitempty"`
	CheckedAt string        `json:"checked_at"`
}

type QAState struct {
	SchemaVersion int                   `json:"schema_version"`
	UpdatedAt     string                `json:"updated_at"`
	Device        map[string]string     `json:"device,omitempty"`
	Ports         map[string]PortResult `json:"ports,omitempty"`
	WiFi          *WiFiScanResult       `json:"wifi,omitempty"`
	BurnIn        *BurnInResult         `json:"burn_in,omitempty"`
}

var qaFieldKeyRe = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)

// ResolveInterface returns override or auto-detects a wired/wireless NIC via sysfs.
func ResolveInterface(override string, wantWireless bool) (string, error) {
	if s := strings.TrimSpace(override); s != "" {
		return s, nil
	}
	if wantWireless {
		if d := sysx.DefaultWirelessIface(); d != "" {
			return d, nil
		}
		return "", errors.New("no active wireless network interface found; pass --iface")
	}
	if d := sysx.DefaultWiredIface(); d != "" {
		return d, nil
	}
	return "", errors.New("no active wired network interface found; pass --iface")
}

func stateFilePath(stateDir string) string {
	return filepath.Join(DefaultStateDir(stateDir), "qa_state.json")
}

func loadState(stateDir string) (*QAState, error) {
	path := stateFilePath(stateDir)
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return &QAState{
			SchemaVersion: 1,
			Device:        make(map[string]string),
			Ports:         make(map[string]PortResult),
		}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read QA state %s: %w", path, err)
	}
	var st QAState
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, fmt.Errorf("parse QA state %s: %w", path, err)
	}
	if st.SchemaVersion == 0 {
		st.SchemaVersion = 1
	}
	if st.Device == nil {
		st.Device = make(map[string]string)
	}
	if st.Ports == nil {
		st.Ports = make(map[string]PortResult)
	}
	return &st, nil
}

func saveState(stateDir string, st *QAState) error {
	dir := DefaultStateDir(stateDir)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return fmt.Errorf("create state dir %s: %w", dir, err)
	}
	st.SchemaVersion = 1
	st.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	encoded, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	encoded = append(encoded, '\n')

	tmp, err := os.CreateTemp(dir, ".qa_state-*.json")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	if _, err := tmp.Write(encoded); err != nil {
		tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	_ = tmp.Chmod(0o640)
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return os.Rename(tmpPath, stateFilePath(dir))
}

func pollEthtoolLink(ctx context.Context, log *logx.Logger, iface string, wait time.Duration) (map[string]string, error) {
	deadline := time.Now().Add(wait)
	for {
		res, err := sysx.RunCmd(ctx, log, "ethtool", iface)
		parsed := ParseEthtool(res.Stdout)
		if err == nil && strings.EqualFold(parsed["Link detected"], "yes") {
			return parsed, nil
		}
		if wait <= 0 || !time.Now().Before(deadline) {
			if err != nil {
				return parsed, fmt.Errorf("ethtool %s failed: %s", iface, strings.TrimSpace(res.Stderr))
			}
			return parsed, fmt.Errorf("link not detected on %s", iface)
		}
		select {
		case <-ctx.Done():
			return parsed, ctx.Err()
		case <-time.After(1 * time.Second):
		}
	}
}

func firstInterfaceIPv4(ctx context.Context, log *logx.Logger, iface string) (string, error) {
	res, err := sysx.RunCmd(ctx, log, "ip", "-4", "-j", "addr", "show", "dev", iface)
	if err != nil {
		return "", fmt.Errorf("ip addr show dev %s failed: %s", iface, strings.TrimSpace(res.Stderr))
	}
	var links []ipAddrEntry
	if err := json.Unmarshal([]byte(res.Stdout), &links); err != nil {
		return "", fmt.Errorf("parse ip addr output for %s: %w", iface, err)
	}
	for _, l := range links {
		for _, a := range l.AddrInfo {
			if a.Family == "inet" && a.Local != "" {
				return fmt.Sprintf("%s/%d", a.Local, a.PrefixLen), nil
			}
		}
	}
	return "", fmt.Errorf("no IPv4 address assigned to %s", iface)
}

// TestPort validates Ethernet ports (`lan1..4` require 1000Mb/s Full + IPv4 + 20-ping <2.0ms 0% loss;
// `wan` requires L1 link only) and persists the result into <stateDir>/qa_state.json.
func TestPort(ctx context.Context, log *logx.Logger, portName, iface, routerIP string, wait time.Duration, stateDir string, dryRun bool) error {
	port := strings.ToLower(strings.TrimSpace(portName))
	switch port {
	case "lan1", "lan2", "lan3", "lan4", "wan":
	default:
		return fmt.Errorf("unsupported port %q (expected lan1..4 or wan)", portName)
	}
	resolvedIface, err := ResolveInterface(iface, false)
	if err != nil {
		if !dryRun {
			return err
		}
		resolvedIface = fallbackStr(iface, "<auto-wired>")
	}
	if sysx.IsWireless(resolvedIface) {
		return fmt.Errorf("interface %q is wireless; pass a wired Ethernet NIC for port %s", resolvedIface, port)
	}
	iface = resolvedIface
	if dryRun {
		if log != nil {
			log.Info("[DRY-RUN] Would test port=%s iface=%s routerIP=%s wait=%s stateDir=%s",
				port, iface, routerIP, wait, DefaultStateDir(stateDir))
		}
		return nil
	}
	if port != "wan" && strings.TrimSpace(routerIP) == "" {
		return fmt.Errorf("router IP is required for %s ping test", port)
	}
	if port == "wan" {
		if err := sysx.RequireTools("ethtool"); err != nil {
			return err
		}
	} else {
		if err := sysx.RequireTools("ethtool", "ip", "ping"); err != nil {
			return err
		}
	}

	if log != nil {
		log.Step("Testing port %s on %s", port, iface)
	}

	now := time.Now().UTC().Format(time.RFC3339)
	pr := PortResult{
		Port:      port,
		Interface: iface,
		CheckedAt: now,
	}

	et, linkErr := pollEthtoolLink(ctx, log, iface, wait)
	pr.Speed = et["Speed"]
	pr.Duplex = et["Duplex"]
	pr.LinkUp = strings.EqualFold(et["Link detected"], "yes")

	var failErr error
	if linkErr != nil {
		pr.Detail = linkErr.Error()
		failErr = linkErr
	} else if port == "wan" {
		pr.Passed = true
		pr.Detail = "L1 link detected"
	} else {
		switch {
		case pr.Speed != "1000Mb/s" || !strings.EqualFold(pr.Duplex, "Full"):
			failErr = fmt.Errorf("%s negotiated %s %s (expected 1000Mb/s Full)", port, fallbackStr(pr.Speed, "unknown"), fallbackStr(pr.Duplex, "unknown"))
			pr.Detail = failErr.Error()
		default:
			ipAddr, ipErr := firstInterfaceIPv4(ctx, log, iface)
			if ipErr != nil {
				failErr = ipErr
				pr.Detail = ipErr.Error()
			} else {
				pr.IPv4 = ipAddr
				res, pErr := sysx.RunCmd(ctx, log, "ping", "-c", strconv.Itoa(lanPingCount), "-i", "0.2", "-W", "2", "-I", iface, routerIP)
				sum := ParsePingSummary(res.Stdout)
				pr.Ping = &sum
				switch {
				case pErr != nil && sum.Transmitted == 0:
					failErr = fmt.Errorf("ping %s failed: %s", routerIP, strings.TrimSpace(res.Stderr))
					pr.Detail = failErr.Error()
				case sum.Transmitted < lanPingCount || sum.LossPct > 0:
					failErr = fmt.Errorf("%s ping had %.1f%% loss (%d/%d received)", port, sum.LossPct, sum.Received, sum.Transmitted)
					pr.Detail = failErr.Error()
				case sum.AvgMs >= maxLANAvgRTTMs:
					failErr = fmt.Errorf("%s avg RTT %.3fms >= %.1fms threshold", port, sum.AvgMs, maxLANAvgRTTMs)
					pr.Detail = failErr.Error()
				default:
					pr.Passed = true
					pr.Detail = fmt.Sprintf("1000Mb/s Full, %s, avg=%.3fms loss=0%%", ipAddr, sum.AvgMs)
				}
			}
		}
	}

	st, err := loadState(stateDir)
	if err != nil {
		return err
	}
	st.Ports[port] = pr
	if err := saveState(stateDir, st); err != nil {
		return err
	}

	if failErr != nil {
		if log != nil {
			log.Error("Port %s FAILED: %s", port, failErr)
		}
		return failErr
	}
	if log != nil {
		log.OK("Port %s PASSED (%s)", port, pr.Detail)
	}
	return nil
}

// ScanWiFi scans Wi-Fi via `iwctl`, parses centi-dBm RSSI, optionally filters by SSID
// and runs a 10-packet ping test, and persists results into <stateDir>/qa_state.json.
func ScanWiFi(ctx context.Context, log *logx.Logger, iface, routerIP, filter string, doPing bool, stateDir string, dryRun bool) error {
	resolvedIface, err := ResolveInterface(iface, true)
	if err != nil {
		if !dryRun {
			return err
		}
		resolvedIface = fallbackStr(iface, "<auto-wifi>")
	}
	iface = resolvedIface
	if doPing && strings.TrimSpace(routerIP) == "" {
		return errors.New("router IP is required when doPing is enabled")
	}
	if dryRun {
		if log != nil {
			log.Info("[DRY-RUN] Would scan Wi-Fi on iface=%s filter=%q doPing=%t routerIP=%s stateDir=%s",
				iface, filter, doPing, routerIP, DefaultStateDir(stateDir))
		}
		return nil
	}
	tools := []string{"iwctl"}
	if doPing {
		tools = append(tools, "ping")
	}
	if err := sysx.RequireTools(tools...); err != nil {
		return err
	}

	if log != nil {
		log.Step("Scanning Wi-Fi on %s", iface)
	}
	if _, sErr := sysx.RunCmd(ctx, log, "iwctl", "station", iface, "scan"); sErr != nil && log != nil {
		log.Debug("iwctl scan note: %v", sErr)
	}

	res, err := sysx.RunCmd(ctx, log, "iwctl", "station", iface, "get-networks", "rssi-dbms")
	if err != nil {
		return fmt.Errorf("iwctl get-networks failed: %s", strings.TrimSpace(res.Stderr))
	}

	parsed := ParseIwctlRSSI(res.Stdout)
	matched := make(map[string]float64)
	lowFilter := strings.ToLower(strings.TrimSpace(filter))
	for ssid, rssi := range parsed {
		if lowFilter == "" || strings.Contains(strings.ToLower(ssid), lowFilter) {
			matched[ssid] = rssi
		}
	}

	ws := &WiFiScanResult{
		Interface: iface,
		Filter:    filter,
		Networks:  matched,
		CheckedAt: time.Now().UTC().Format(time.RFC3339),
	}

	var failErr error
	if len(matched) == 0 {
		if filter != "" {
			failErr = fmt.Errorf("no Wi-Fi networks matched filter %q on %s", filter, iface)
		} else {
			failErr = fmt.Errorf("no Wi-Fi networks observed on %s", iface)
		}
		ws.Detail = failErr.Error()
	} else if doPing {
		pRes, pErr := sysx.RunCmd(ctx, log, "ping", "-c", strconv.Itoa(wifiPingCount), "-i", "0.2", "-W", "2", "-I", iface, routerIP)
		sum := ParsePingSummary(pRes.Stdout)
		ws.RouterPing = &sum
		if pErr != nil && sum.Transmitted == 0 {
			failErr = fmt.Errorf("Wi-Fi ping to %s failed: %s", routerIP, strings.TrimSpace(pRes.Stderr))
			ws.Detail = failErr.Error()
		} else if sum.LossPct > 0 || sum.Received == 0 {
			failErr = fmt.Errorf("Wi-Fi ping loss %.1f%% (%d/%d received)", sum.LossPct, sum.Received, sum.Transmitted)
			ws.Detail = failErr.Error()
		} else {
			ws.Passed = true
			ws.Detail = fmt.Sprintf("%d network(s), avg=%.2fms loss=0%%", len(matched), sum.AvgMs)
		}
	} else {
		ws.Passed = true
		ws.Detail = fmt.Sprintf("%d network(s) matched", len(matched))
	}

	st, sErr := loadState(stateDir)
	if sErr != nil {
		return sErr
	}
	st.WiFi = ws
	if sErr := saveState(stateDir, st); sErr != nil {
		return sErr
	}

	if failErr != nil {
		if log != nil {
			log.Error("Wi-Fi scan FAILED: %s", failErr)
		}
		return failErr
	}
	if log != nil {
		log.OK("Wi-Fi scan PASSED (%s)", ws.Detail)
	}
	return nil
}

// RunBurnIn runs (unless analyzeOnly is true) a timestamped ping burn-in against routerIP,
// analyzes gaps/missing sequences/RTT stats, and persists results into <stateDir>/qa_state.json.
func RunBurnIn(ctx context.Context, log *logx.Logger, routerIP string, minutes float64, logFile string, analyzeOnly bool, stateDir string, dryRun bool) error {
	resolvedStateDir := DefaultStateDir(stateDir)
	if strings.TrimSpace(logFile) == "" {
		logFile = filepath.Join(resolvedStateDir, "burnin.log")
	}
	if !analyzeOnly {
		if strings.TrimSpace(routerIP) == "" {
			return errors.New("router IP is required for burn-in")
		}
		if minutes <= 0 {
			return errors.New("burn-in duration minutes must be > 0")
		}
	}
	if dryRun {
		if log != nil {
			log.Info("[DRY-RUN] Would run burn-in routerIP=%s minutes=%.2f logFile=%s analyzeOnly=%t stateDir=%s",
				routerIP, minutes, logFile, analyzeOnly, resolvedStateDir)
		}
		return nil
	}

	if !analyzeOnly {
		if err := sysx.RequireTools("ping"); err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(logFile), 0o750); err != nil {
			return fmt.Errorf("create burn-in log directory: %w", err)
		}
		count := max(1, int(math.Round(minutes*60.0/0.5)))
		if log != nil {
			log.Step("Running ping burn-in against %s (%.2f min, %d probes -> %s)", routerIP, minutes, count, logFile)
		}
		res, pErr := sysx.RunCmd(ctx, log, "ping", "-D", "-i", "0.5", "-W", "2", "-c", strconv.Itoa(count), routerIP)
		content := res.Stdout
		if res.Stderr != "" && content == "" {
			content = res.Stderr
		}
		if wErr := os.WriteFile(logFile, []byte(content), 0o600); wErr != nil {
			return fmt.Errorf("write burn-in log %s: %w", logFile, wErr)
		}
		if pErr != nil && !strings.Contains(content, "icmp_seq=") {
			return fmt.Errorf("burn-in ping failed: %s", strings.TrimSpace(res.Stderr))
		}
	}

	raw, err := os.ReadFile(logFile)
	if err != nil {
		return fmt.Errorf("read burn-in log %s: %w", logFile, err)
	}

	summary := AnalyzeBurnIn(string(raw))
	br := &BurnInResult{
		RouterIP:  routerIP,
		Minutes:   minutes,
		LogFile:   logFile,
		Summary:   summary,
		CheckedAt: time.Now().UTC().Format(time.RFC3339),
	}

	var failErr error
	switch {
	case summary.Samples == 0:
		failErr = fmt.Errorf("burn-in log %s contained 0 ping samples", logFile)
		br.Detail = failErr.Error()
	case !summary.HasTimestamps:
		failErr = fmt.Errorf("burn-in log %s has no timestamps (run ping with -D)", logFile)
		br.Detail = failErr.Error()
	case len(summary.MissingSeqs) > 0 || summary.LossPct > 0:
		failErr = fmt.Errorf("burn-in detected packet loss %.2f%% (missing_seqs=%v)", summary.LossPct, summary.MissingSeqs)
		br.Detail = failErr.Error()
	case summary.MaxGapS > maxBurnInGapSec:
		failErr = fmt.Errorf("burn-in max timestamp gap %.2fs exceeds %.1fs threshold", summary.MaxGapS, maxBurnInGapSec)
		br.Detail = failErr.Error()
	default:
		br.Passed = true
		br.Detail = fmt.Sprintf("samples=%d max_gap=%.2fs avg=%.2fms p95=%.2fms loss=0%%",
			summary.Samples, summary.MaxGapS, summary.AvgMs, summary.P95Ms)
	}

	st, err := loadState(resolvedStateDir)
	if err != nil {
		return err
	}
	st.BurnIn = br
	if err := saveState(resolvedStateDir, st); err != nil {
		return err
	}

	if failErr != nil {
		if log != nil {
			log.Error("Burn-in FAILED: %s", failErr)
		}
		return failErr
	}
	if log != nil {
		log.OK("Burn-in PASSED (%s)", br.Detail)
	}
	return nil
}

// Record persists a device/seller metadata key-value entry in <stateDir>/qa_state.json.
func Record(log *logx.Logger, stateDir, field, value string) error {
	key := strings.TrimSpace(field)
	if key == "" {
		return errors.New("field name is required")
	}
	if !qaFieldKeyRe.MatchString(key) {
		return fmt.Errorf("invalid field name %q (allowed: [A-Za-z0-9_.-]+)", key)
	}
	st, err := loadState(stateDir)
	if err != nil {
		return err
	}
	st.Device[key] = value
	if err := saveState(stateDir, st); err != nil {
		return err
	}
	if log != nil {
		log.OK("Recorded QA field %s=%q", key, value)
	}
	return nil
}

func yamlQuote(s string) string {
	esc := strings.ReplaceAll(s, `\`, `\\`)
	esc = strings.ReplaceAll(esc, `"`, `\"`)
	return `"` + esc + `"`
}

// RenderReport reads <stateDir>/qa_state.json and renders a deterministic YAML
// summary with verdict GO_PAY_SELLER or HOLD_CONTACT_SELLER.
func RenderReport(stateDir string) (string, error) {
	path := stateFilePath(stateDir)
	if _, err := os.Stat(path); err != nil {
		return "", fmt.Errorf("read QA state %s: %w", path, err)
	}
	st, err := loadState(stateDir)
	if err != nil {
		return "", err
	}

	var reasons []string
	for _, p := range []string{"lan1", "lan2", "lan3", "lan4", "wan"} {
		res, ok := st.Ports[p]
		if !ok {
			reasons = append(reasons, fmt.Sprintf("port %s not tested", p))
			continue
		}
		if !res.Passed {
			reasons = append(reasons, fmt.Sprintf("port %s failed: %s", p, fallbackStr(res.Detail, "did not pass")))
		}
	}
	if st.WiFi == nil {
		reasons = append(reasons, "wifi scan not run")
	} else if !st.WiFi.Passed {
		reasons = append(reasons, fmt.Sprintf("wifi scan failed: %s", fallbackStr(st.WiFi.Detail, "did not pass")))
	}
	if st.BurnIn == nil {
		reasons = append(reasons, "burn-in test not run")
	} else if !st.BurnIn.Passed {
		reasons = append(reasons, fmt.Sprintf("burn-in failed: %s", fallbackStr(st.BurnIn.Detail, "did not pass")))
	}

	verdict := VerdictGo
	if len(reasons) > 0 {
		verdict = VerdictHold
	}

	var b strings.Builder
	fmt.Fprintf(&b, "schema_version: %d\n", st.SchemaVersion)
	fmt.Fprintf(&b, "updated_at: %s\n", yamlQuote(st.UpdatedAt))
	fmt.Fprintf(&b, "verdict: %s\n", verdict)

	b.WriteString("device:\n")
	if len(st.Device) == 0 {
		b.WriteString("  {}\n")
	} else {
		devKeys := make([]string, 0, len(st.Device))
		for k := range st.Device {
			devKeys = append(devKeys, k)
		}
		sort.Strings(devKeys)
		for _, k := range devKeys {
			fmt.Fprintf(&b, "  %s: %s\n", k, yamlQuote(st.Device[k]))
		}
	}

	b.WriteString("ports:\n")
	portKeys := make([]string, 0, len(st.Ports))
	for k := range st.Ports {
		portKeys = append(portKeys, k)
	}
	sort.Strings(portKeys)
	if len(portKeys) == 0 {
		b.WriteString("  {}\n")
	} else {
		for _, k := range portKeys {
			pr := st.Ports[k]
			fmt.Fprintf(&b, "  %s:\n", k)
			fmt.Fprintf(&b, "    interface: %s\n", yamlQuote(pr.Interface))
			fmt.Fprintf(&b, "    passed: %t\n", pr.Passed)
			fmt.Fprintf(&b, "    link_up: %t\n", pr.LinkUp)
			if pr.Speed != "" {
				fmt.Fprintf(&b, "    speed: %s\n", yamlQuote(pr.Speed))
			}
			if pr.Duplex != "" {
				fmt.Fprintf(&b, "    duplex: %s\n", yamlQuote(pr.Duplex))
			}
			if pr.IPv4 != "" {
				fmt.Fprintf(&b, "    ipv4: %s\n", yamlQuote(pr.IPv4))
			}
			if pr.Ping != nil {
				fmt.Fprintf(&b, "    ping_avg_ms: %.3f\n", pr.Ping.AvgMs)
				fmt.Fprintf(&b, "    ping_loss_pct: %.2f\n", pr.Ping.LossPct)
			}
			if pr.Detail != "" {
				fmt.Fprintf(&b, "    detail: %s\n", yamlQuote(pr.Detail))
			}
		}
	}

	if st.WiFi != nil {
		b.WriteString("wifi:\n")
		fmt.Fprintf(&b, "  interface: %s\n", yamlQuote(st.WiFi.Interface))
		fmt.Fprintf(&b, "  passed: %t\n", st.WiFi.Passed)
		fmt.Fprintf(&b, "  networks_count: %d\n", len(st.WiFi.Networks))
		if len(st.WiFi.Networks) > 0 {
			b.WriteString("  networks:\n")
			ssids := make([]string, 0, len(st.WiFi.Networks))
			for s := range st.WiFi.Networks {
				ssids = append(ssids, s)
			}
			sort.Strings(ssids)
			for _, s := range ssids {
				fmt.Fprintf(&b, "    %s: %.2f\n", yamlQuote(s), st.WiFi.Networks[s])
			}
		}
		if st.WiFi.RouterPing != nil {
			fmt.Fprintf(&b, "  ping_avg_ms: %.3f\n", st.WiFi.RouterPing.AvgMs)
			fmt.Fprintf(&b, "  ping_loss_pct: %.2f\n", st.WiFi.RouterPing.LossPct)
		}
	}

	if st.BurnIn != nil {
		b.WriteString("burn_in:\n")
		fmt.Fprintf(&b, "  passed: %t\n", st.BurnIn.Passed)
		fmt.Fprintf(&b, "  samples: %d\n", st.BurnIn.Summary.Samples)
		fmt.Fprintf(&b, "  loss_pct: %.2f\n", st.BurnIn.Summary.LossPct)
		fmt.Fprintf(&b, "  max_gap_s: %.3f\n", st.BurnIn.Summary.MaxGapS)
		fmt.Fprintf(&b, "  avg_ms: %.3f\n", st.BurnIn.Summary.AvgMs)
		fmt.Fprintf(&b, "  p95_ms: %.3f\n", st.BurnIn.Summary.P95Ms)
	}

	if len(reasons) > 0 {
		b.WriteString("reasons:\n")
		for _, r := range reasons {
			fmt.Fprintf(&b, "  - %s\n", yamlQuote(r))
		}
	}
	return b.String(), nil
}

func fallbackStr(s, def string) string {
	if strings.TrimSpace(s) == "" {
		return def
	}
	return s
}
