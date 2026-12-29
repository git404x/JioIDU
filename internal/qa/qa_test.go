package qa

import (
	"context"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"jioidu/internal/logx"
)

func TestDefaultStateDir(t *testing.T) {
	if got := DefaultStateDir("/custom/qa/state"); got != "/custom/qa/state" {
		t.Fatalf("override failed: got %q", got)
	}

	tmp := t.TempDir()
	t.Chdir(tmp)
	xdg := filepath.Join(tmp, "xdg")
	t.Setenv("XDG_STATE_HOME", xdg)

	if got := DefaultStateDir(""); got != filepath.Join(xdg, "jioidu") {
		t.Fatalf("expected XDG_STATE_HOME fallback, got %q", got)
	}

	if err := os.Mkdir(filepath.Join(tmp, "state"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got := DefaultStateDir(""); got != "state" {
		t.Fatalf("expected local ./state when present, got %q", got)
	}

	t.Setenv("XDG_STATE_HOME", "")
	tmp2 := t.TempDir()
	t.Chdir(tmp2)
	if got := DefaultStateDir(""); got != "state" {
		t.Fatalf("expected default state, got %q", got)
	}
}

func TestParseEthtool(t *testing.T) {
	sample := `Settings for enp3s0:
	Supported ports: [ TP ]
	Supported link modes:   10baseT/Half 10baseT/Full
	                        1000baseT/Full
	Speed: 1000Mb/s
	Duplex: Full
	Auto-negotiation: on
	Link detected: yes
`
	got := ParseEthtool(sample)
	if got["Speed"] != "1000Mb/s" || got["Duplex"] != "Full" || got["Link detected"] != "yes" || got["Auto-negotiation"] != "on" {
		t.Fatalf("unexpected ethtool parse: %+v", got)
	}
	if !strings.Contains(got["Supported link modes"], "1000baseT/Full") {
		t.Fatalf("expected multiline continuation preserved, got %q", got["Supported link modes"])
	}
}

func TestParsePingSummary(t *testing.T) {
	iputils := `PING 192.168.31.1 (192.168.31.1) 56(84) bytes of data.
--- 192.168.31.1 ping statistics ---
20 packets transmitted, 20 received, 0% packet loss, time 3802ms
rtt min/avg/max/mdev = 0.295/0.412/0.701/0.088 ms
`
	sum := ParsePingSummary(iputils)
	if sum.Transmitted != 20 || sum.Received != 20 || sum.LossPct != 0 || math.Abs(sum.AvgMs-0.412) > 1e-6 || math.Abs(sum.MdevMs-0.088) > 1e-6 {
		t.Fatalf("unexpected iputils ping summary: %+v", sum)
	}

	busybox := `--- 10.10.10.1 ping statistics ---
10 packets transmitted, 9 packets received, 10% packet loss
round-trip min/avg/max = 0.500/0.850/1.400 ms
`
	bb := ParsePingSummary(busybox)
	if bb.Transmitted != 10 || bb.Received != 9 || bb.LossPct != 10 || math.Abs(bb.MaxMs-1.4) > 1e-6 {
		t.Fatalf("unexpected busybox ping summary: %+v", bb)
	}
}

func TestParseIwctlRSSI(t *testing.T) {
	sample := "\x1b[1;34m                              Available networks\x1b[0m\n" +
		"----------------------------------------------------------------------\n" +
		"  Network name                      Security            RSSI\n" +
		"----------------------------------------------------------------------\n" +
		"  \x1b[1;32m>\x1b[0m JIDU                            psk                 \x1b[32m-4200\x1b[0m\n" +
		"    JIDU-5G                         psk                 -4850\n" +
		"    JIDU                            psk                 -5900\n" +
		"    Guest Net 2.4                   open                -7125\n"

	got := ParseIwctlRSSI(sample)
	if len(got) != 3 {
		t.Fatalf("expected 3 unique SSIDs, got %+v", got)
	}
	if got["JIDU"] != -42.0 {
		t.Fatalf("expected strongest RSSI -42.0 for JIDU, got %v", got["JIDU"])
	}
	if got["JIDU-5G"] != -48.5 || got["Guest Net 2.4"] != -71.25 {
		t.Fatalf("unexpected centi-dBm conversion: %+v", got)
	}
}

func TestAnalyzeBurnIn(t *testing.T) {
	sample := `[1700000000.000000] 64 bytes from 10.10.10.1: icmp_seq=1 ttl=64 time=0.400 ms
[1700000000.500000] 64 bytes from 10.10.10.1: icmp_seq=2 ttl=64 time=0.600 ms
[1700000003.750000] 64 bytes from 10.10.10.1: icmp_seq=5 ttl=64 time=1.200 ms
[1700000004.250000] 64 bytes from 10.10.10.1: icmp_seq=6 ttl=64 time=0.800 ms
`
	sum := AnalyzeBurnIn(sample)
	if sum.Samples != 4 || sum.MinSeq != 1 || sum.MaxSeq != 6 {
		t.Fatalf("unexpected sample/seq bounds: %+v", sum)
	}
	if !slices.Equal(sum.MissingSeqs, []int{3, 4}) {
		t.Fatalf("expected missing seqs [3 4], got %v", sum.MissingSeqs)
	}
	if math.Abs(sum.MaxGapS-3.25) > 1e-6 {
		t.Fatalf("expected max_gap_s=3.25, got %v", sum.MaxGapS)
	}
	if math.Abs(sum.MinMs-0.4) > 1e-6 || math.Abs(sum.MaxMs-1.2) > 1e-6 || math.Abs(sum.AvgMs-0.75) > 1e-6 {
		t.Fatalf("unexpected RTT stats: %+v", sum)
	}
	if math.Abs(sum.LossPct-(200.0/6.0)) > 1e-3 {
		t.Fatalf("unexpected loss_pct: %v", sum.LossPct)
	}
}

func installMockQATools(t *testing.T, ethtoolOut, ipOut, pingOut, nmcliOut, tsOut, iwctlOut string) string {
	t.Helper()
	binDir := t.TempDir()
	writeBin := func(name, body string) {
		p := filepath.Join(binDir, name)
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	writeBin("ethtool", "cat <<'EOF'\n"+ethtoolOut+"\nEOF")
	writeBin("ip", "cat <<'EOF'\n"+ipOut+"\nEOF")
	writeBin("ping", "cat <<'EOF'\n"+pingOut+"\nEOF")
	writeBin("nmcli", "cat <<'EOF'\n"+nmcliOut+"\nEOF")
	writeBin("tailscale", "cat <<'EOF'\n"+tsOut+"\nEOF")
	writeBin("iwctl", "cat <<'EOF'\n"+iwctlOut+"\nEOF")
	return binDir
}

func TestPreflightConcurrent(t *testing.T) {
	binDir := installMockQATools(
		t,
		"Speed: 1000Mb/s\nDuplex: Full\nLink detected: yes",
		`[{"ifname":"eth0","operstate":"UP","addr_info":[{"family":"inet","local":"192.168.31.10","prefixlen":24}]}]`,
		"20 packets transmitted, 20 received, 0% packet loss",
		"jioidu-isolation:eth0:activated",
		`{"BackendState":"Stopped"}`,
		"",
	)
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	rep, err := Preflight(context.Background(), logx.Nop(), "eth0", "jioidu-isolation")
	if err != nil {
		t.Fatalf("Preflight failed: %v", err)
	}
	if !rep.OK || !rep.ToolsOK || !rep.NMCLIActive || rep.TailscaleUp || rep.OperState != "UP" || !slices.Equal(rep.IPv4Addrs, []string{"192.168.31.10/24"}) {
		t.Fatalf("unexpected preflight report: %+v", rep)
	}

	// Verify Tailscale Running emits warning and clears OK.
	binWarn := installMockQATools(
		t,
		"Link detected: yes",
		`[{"ifname":"eth0","operstate":"UP","addr_info":[]}]`,
		"0 packets transmitted",
		"other-conn:eth0:activated",
		`{"BackendState":"Running"}`,
		"",
	)
	t.Setenv("PATH", binWarn+string(os.PathListSeparator)+os.Getenv("PATH"))
	repWarn, err := Preflight(context.Background(), logx.Nop(), "eth0", "jioidu-isolation")
	if err != nil {
		t.Fatalf("unexpected error on warning case: %v", err)
	}
	if repWarn.OK || !repWarn.TailscaleUp || repWarn.NMCLIActive || len(repWarn.Warnings) < 2 {
		t.Fatalf("expected warnings & OK=false, got %+v", repWarn)
	}

	// Verify missing tools fails cleanly.
	t.Setenv("PATH", t.TempDir())
	if _, err := Preflight(context.Background(), logx.Nop(), "eth0", "jioidu-isolation"); err == nil {
		t.Fatal("expected error when required tools are missing from PATH")
	}
}

func TestPortScanBurnInRecordAndRenderReport(t *testing.T) {
	pingOK := `PING 192.168.31.1 (192.168.31.1) 56(84) bytes of data.
[1700000000.000000] 64 bytes from 192.168.31.1: icmp_seq=1 ttl=64 time=0.350 ms
[1700000000.500000] 64 bytes from 192.168.31.1: icmp_seq=2 ttl=64 time=0.410 ms
--- 192.168.31.1 ping statistics ---
20 packets transmitted, 20 received, 0% packet loss, time 3800ms
rtt min/avg/max/mdev = 0.300/0.410/0.620/0.070 ms`

	iwctlOK := "  > JIDU    psk  -4100\n    JIDU-5G psk  -4400\n"

	binDir := installMockQATools(
		t,
		"Speed: 1000Mb/s\nDuplex: Full\nLink detected: yes",
		`[{"ifname":"eth0","operstate":"UP","addr_info":[{"family":"inet","local":"192.168.31.50","prefixlen":24}]}]`,
		pingOK,
		"jioidu-isolation:eth0:activated",
		`{"BackendState":"Stopped"}`,
		iwctlOK,
	)
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	stateDir := t.TempDir()
	log := logx.Nop()

	// Dry-run checks must not touch stateDir.
	if err := TestPort(context.Background(), log, "lan1", "eth0", "192.168.31.1", 0, stateDir, true); err != nil {
		t.Fatal(err)
	}
	if err := ScanWiFi(context.Background(), log, "wlan0", "192.168.31.1", "JIDU", true, stateDir, true); err != nil {
		t.Fatal(err)
	}
	if err := RunBurnIn(context.Background(), log, "192.168.31.1", 0.05, "", false, stateDir, true); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(stateDir, "qa_state.json")); !os.IsNotExist(err) {
		t.Fatal("dry-run must not write qa_state.json")
	}

	if err := Record(log, stateDir, "model", "JIDU6201"); err != nil {
		t.Fatal(err)
	}
	if err := Record(log, stateDir, "seller_unit", "unit-01"); err != nil {
		t.Fatal(err)
	}

	for _, p := range []string{"lan1", "lan2", "lan3", "lan4"} {
		if err := TestPort(context.Background(), log, p, "eth0", "192.168.31.1", 10*time.Millisecond, stateDir, false); err != nil {
			t.Fatalf("TestPort(%s) failed: %v", p, err)
		}
	}

	// Partial QA before wan/wifi/burn_in must yield HOLD_CONTACT_SELLER.
	partialYAML, err := RenderReport(stateDir)
	if err != nil {
		t.Fatalf("RenderReport partial failed: %v", err)
	}
	if !strings.Contains(partialYAML, "verdict: HOLD_CONTACT_SELLER") || !strings.Contains(partialYAML, "port wan not tested") {
		t.Fatalf("expected HOLD_CONTACT_SELLER for partial QA:\n%s", partialYAML)
	}

	if err := TestPort(context.Background(), log, "wan", "eth0", "", 0, stateDir, false); err != nil {
		t.Fatalf("TestPort(wan) failed: %v", err)
	}
	if err := ScanWiFi(context.Background(), log, "wlan0", "192.168.31.1", "JIDU", true, stateDir, false); err != nil {
		t.Fatalf("ScanWiFi failed: %v", err)
	}

	// Test RunBurnIn live mode with clean mock output (override ping so transmitted=2 matches samples=2).
	burnInBin := installMockQATools(
		t,
		"Speed: 1000Mb/s\nDuplex: Full\nLink detected: yes",
		`[{"ifname":"eth0","operstate":"UP","addr_info":[{"family":"inet","local":"192.168.31.50","prefixlen":24}]}]`,
		"[1700000000.000000] 64 bytes from 192.168.31.1: icmp_seq=1 ttl=64 time=0.350 ms\n[1700000000.500000] 64 bytes from 192.168.31.1: icmp_seq=2 ttl=64 time=0.410 ms\n2 packets transmitted, 2 received, 0% packet loss\nrtt min/avg/max/mdev = 0.350/0.380/0.410/0.030 ms",
		"", "", "",
	)
	t.Setenv("PATH", burnInBin+string(os.PathListSeparator)+os.Getenv("PATH"))
	burnLog := filepath.Join(stateDir, "burnin.log")
	if err := RunBurnIn(context.Background(), log, "192.168.31.1", 0.02, burnLog, false, stateDir, false); err != nil {
		t.Fatalf("RunBurnIn failed: %v", err)
	}

	fullYAML, err := RenderReport(stateDir)
	if err != nil {
		t.Fatalf("RenderReport full failed: %v", err)
	}
	for _, want := range []string{
		"verdict: GO_PAY_SELLER",
		`model: "JIDU6201"`,
		"lan4:",
		"wan:",
		"wifi:",
		"burn_in:",
	} {
		if !strings.Contains(fullYAML, want) {
			t.Fatalf("full report missing %q:\n%s", want, fullYAML)
		}
	}

	// Verify failure cases: high RTT fails lan1 and flips verdict back to HOLD_CONTACT_SELLER.
	slowBin := installMockQATools(
		t,
		"Speed: 1000Mb/s\nDuplex: Full\nLink detected: yes",
		`[{"ifname":"eth0","operstate":"UP","addr_info":[{"family":"inet","local":"192.168.31.50","prefixlen":24}]}]`,
		"20 packets transmitted, 20 received, 0% packet loss\nrtt min/avg/max/mdev = 1.900/2.450/3.100/0.200 ms",
		"", "", "",
	)
	t.Setenv("PATH", slowBin+string(os.PathListSeparator)+os.Getenv("PATH"))
	if err := TestPort(context.Background(), log, "lan1", "eth0", "192.168.31.1", 0, stateDir, false); err == nil {
		t.Fatal("expected TestPort to fail when avg RTT >= 2.0ms")
	}
	holdYAML, err := RenderReport(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(holdYAML, "verdict: HOLD_CONTACT_SELLER") {
		t.Fatalf("expected HOLD_CONTACT_SELLER after lan1 RTT failure:\n%s", holdYAML)
	}

	// Verify analyzeOnly catches missing sequences in an existing log.
	badBurn := filepath.Join(stateDir, "bad-burn.log")
	if err := os.WriteFile(badBurn, []byte("[1700000000.0] 64 bytes from 10.10.10.1: icmp_seq=1 ttl=64 time=0.4 ms\n[1700000008.0] 64 bytes from 10.10.10.1: icmp_seq=3 ttl=64 time=0.4 ms\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := RunBurnIn(context.Background(), log, "", 0, badBurn, true, stateDir, false); err == nil {
		t.Fatal("expected analyzeOnly RunBurnIn to fail on missing sequence / gap")
	}

	// Verify untimestamped ping log is rejected during analyzeOnly.
	noTSBurn := filepath.Join(stateDir, "no-ts.log")
	if err := os.WriteFile(noTSBurn, []byte("64 bytes from 10.10.10.1: icmp_seq=1 ttl=64 time=0.4 ms\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := RunBurnIn(context.Background(), log, "", 0, noTSBurn, true, stateDir, false); err == nil {
		t.Fatal("expected analyzeOnly RunBurnIn to reject untimestamped ping logs")
	}

	if err := RunBurnIn(context.Background(), log, "192.168.31.1", 0, "", false, stateDir, true); err == nil {
		t.Fatal("expected zero duration RunBurnIn error even on dry-run")
	}
	if err := Record(log, stateDir, "bad key:", "val"); err == nil {
		t.Fatal("expected Record to reject invalid YAML field name")
	}
}
