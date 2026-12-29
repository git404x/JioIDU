package openwrt

import (
	"context"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"jioidu/internal/logx"
	"jioidu/internal/sysx"
)

func TestValidateRepositoryProfile(t *testing.T) {
	profPath := filepath.Join("..", "..", "profiles", "openwrt-dualwan.json")
	if err := ValidateProfile(profPath); err != nil {
		t.Fatalf("ValidateProfile(%s) failed: %v", profPath, err)
	}
}

func TestValidateProfileRejectsLongMWAN3Names(t *testing.T) {
	dir := t.TempDir()
	rawProf, err := os.ReadFile(filepath.Join("..", "..", "profiles", "openwrt-dualwan.json"))
	if err != nil {
		t.Fatal(err)
	}
	rawUCI, err := os.ReadFile(filepath.Join("..", "..", "profiles", "openwrt-dualwan.uci"))
	if err != nil {
		t.Fatal(err)
	}

	var prof Profile
	if err := json.Unmarshal(rawProf, &prof); err != nil {
		t.Fatal(err)
	}
	longPolicy := "policy_name_exceeding_24_chars"
	prof.MWAN3.Policies[longPolicy] = MWAN3PolicySpec{
		UseMember:  []string{"fiber_m1"},
		LastResort: "default",
	}

	profBytes, err := json.MarshalIndent(prof, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	profPath := filepath.Join(dir, "bad-mwan3.json")
	if err := os.WriteFile(profPath, profBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "openwrt-dualwan.uci"), rawUCI, 0o644); err != nil {
		t.Fatal(err)
	}

	err = ValidateProfile(profPath)
	if err == nil || !strings.Contains(err.Error(), "exceeds 24 chars") {
		t.Fatalf("expected >24 char mwan3 validation error, got: %v", err)
	}

	// Also verify template-level mwan3 section name enforcement.
	delete(prof.MWAN3.Policies, longPolicy)
	profBytes2, _ := json.MarshalIndent(prof, "", "  ")
	if err := os.WriteFile(profPath, profBytes2, 0o644); err != nil {
		t.Fatal(err)
	}
	badUCI := string(rawUCI) + "\nconfig rule 'rule_with_very_long_section_name'\n\toption use_policy 'fiber_first'\n"
	if err := os.WriteFile(filepath.Join(dir, "openwrt-dualwan.uci"), []byte(badUCI), 0o644); err != nil {
		t.Fatal(err)
	}
	err = ValidateProfile(profPath)
	if err == nil || !strings.Contains(err.Error(), "exceeds 24 chars") {
		t.Fatalf("expected template mwan3 >24 char error, got: %v", err)
	}
}

func TestRenderUCIDeterministicEndToEnd(t *testing.T) {
	profPath := filepath.Join("..", "..", "profiles", "openwrt-dualwan.json")
	vars := map[string]string{
		"HOSTNAME":            "jioidu-lab",
		"LAN_WIFI_PSK":        "SyntheticLanPass99!",
		"UPSTREAM_FIBER_SSID": "SyntheticFiberAP",
		"UPSTREAM_FIBER_PSK":  "SyntheticFiberPass88!",
	}

	first, err := RenderUCI(profPath, vars)
	if err != nil {
		t.Fatalf("RenderUCI failed: %v", err)
	}
	second, err := RenderUCI(profPath, vars)
	if err != nil {
		t.Fatalf("RenderUCI second run failed: %v", err)
	}
	if first != second {
		t.Fatalf("RenderUCI output is not deterministic across identical calls")
	}

	expectedSubstrings := []string{
		"set system.@system[0].hostname='jioidu-lab'",
		"set system.@system[0].zonename='UTC'",
		"set system.led_blue.trigger='phy1assoc'",
		"set dropbear.main.Interface='lan'",
		"set dropbear.main.Port='22'",
		"add_list network.lan.ipaddr='10.10.10.1/24'",
		"add_list network.lan5.ipaddr='10.10.20.1/24'",
		"set network.br_5g.name='br-5g'",
		"set network.wwan.metric='15'",
		"set network.wwan5g.device='usb0'",
		"set network.wwan5g.metric='25'",
		"set wireless.radio0.country='00'",
		"set wireless.default_radio0.ssid='JIDU'",
		"set wireless.alt_radio1.ssid='JIDU-5G'",
		"set wireless.default_radio0.key='SyntheticLanPass99!'",
		"set wireless.wwan.ssid='SyntheticFiberAP'",
		"set wireless.wwan.key='SyntheticFiberPass88!'",
		"set dhcp.@dnsmasq[0].noresolv='1'",
		"add_list dhcp.@dnsmasq[0].server='127.0.0.1#5053'",
		"set https-dns-proxy.config.force_dns='1'",
		"add_list https-dns-proxy.config.force_dns_port='53'",
		"set https-dns-proxy.@https-dns-proxy[0].bootstrap_dns='94.140.14.14,94.140.15.15'",
		"set sqm.wwan.interface='phy1-sta0'",
		"set sqm.wwan5g.interface='usb0'",
		"set sqm.wwan.script='layer_cake.qos'",
		"set mwan3.dns_fiber=rule",
		"set mwan3.lan5_rule=rule",
		"set mwan3.default_fiber=rule",
		"commit mwan3",
	}
	for _, want := range expectedSubstrings {
		if !strings.Contains(first, want) {
			t.Fatalf("rendered UCI missing %q\nOutput:\n%s", want, first)
		}
	}
	if strings.Contains(first, "force_dns_port='853'") {
		t.Fatalf("rendered UCI must not force/reject Android Private DNS port 853")
	}

	// Missing required placeholder variable must fail unless allowPlaceholders is true.
	if _, err := RenderUCI(profPath, nil); err == nil || !strings.Contains(err.Error(), "unresolved variable") {
		t.Fatalf("expected unresolved variable error when rendering profile without values, got %v", err)
	}
	if withPH, err := RenderUCIWithOptions(profPath, nil, true); err != nil || !strings.Contains(withPH, "<LAN_WIFI_PSK>") {
		t.Fatalf("expected allowPlaceholders=true to succeed cleanly: err=%v", err)
	}

	// Unprovided optional device-generated IDs must not be written as literal placeholders.
	for _, forbidden := range []string{"<GENERATED_DUID>", "<GENERATED_ULA_PREFIX>", "<LAN_WIFI_PSK>", "<UPSTREAM_FIBER_SSID>", "<UPSTREAM_FIBER_PSK>"} {
		if strings.Contains(first, forbidden) {
			t.Fatalf("rendered UCI still contains placeholder %s", forbidden)
		}
	}

	// Control characters in variables must be rejected.
	if _, err := RenderUCI(profPath, map[string]string{"LAN_WIFI_PSK": "bad\npass"}); err == nil {
		t.Fatal("expected error for newline in template variable")
	}
}

func TestSanitizeUCIText(t *testing.T) {
	if got := SanitizeUCIText("etc/dropbear/authorized_keys", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeKeyMaterialNotReal user@example\n"); got != "" {
		t.Fatalf("expected authorized_keys stripped to empty string, got %q", got)
	}

	raw := `package network

config globals 'globals'
	option dhcp_default_duid '00030001020000000001'
	option ula_prefix 'fd00:0000:0001::/48'

config device
	option name 'lan1'
	option macaddr '02:00:00:00:00:01'

config device
	option name 'wan'
	option macaddr '02:00:00:00:00:02'

package wireless

config wifi-iface 'default_radio0'
	option device 'radio0'
	option network 'lan'
	option mode 'ap'
	option ssid 'JIDU'
	option key 'FakeLanSecretKey123'

config wifi-iface 'wwan'
	option device 'radio1'
	option ssid 'FakeUpstreamFiberSSID'
	option mode 'sta'
	option key 'FakeFiberSecretKey456'

package dropbear

config dropbear 'main'
	option PasswordAuth 'on'
	option Port '22'
	option Interface 'lan'

package uhttpd

config uhttpd 'main'
	option key '/etc/uhttpd.key'

package rpcd

config login
	option username 'root'
	option password '$p$root'
`

	clean := SanitizeUCIText("snapshot.uci", raw)
	for _, secret := range []string{
		"00030001020000000001",
		"fd00:0000:0001::/48",
		"02:00:00:00:00:01",
		"02:00:00:00:00:02",
		"option macaddr",
		"dhcp_default_duid",
		"ula_prefix",
		"FakeLanSecretKey123",
		"FakeUpstreamFiberSSID",
		"FakeFiberSecretKey456",
		"$p$root",
	} {
		if strings.Contains(clean, secret) {
			t.Fatalf("sanitized UCI leaked %q:\n%s", secret, clean)
		}
	}

	for _, preserve := range []string{
		"option ssid 'JIDU'",
		"option key '<LAN_WIFI_PSK>'",
		"option ssid '<UPSTREAM_FIBER_SSID>'",
		"option key '<UPSTREAM_FIBER_PSK>'",
		"option PasswordAuth 'on'",
		"option key '/etc/uhttpd.key'",
	} {
		if !strings.Contains(clean, preserve) {
			t.Fatalf("sanitized UCI missing expected line %q:\n%s", preserve, clean)
		}
	}
}

func TestProfilesLeakScan(t *testing.T) {
	profilesDir := filepath.Join("..", "..", "profiles")

	macRe := regexp.MustCompile(`(?i)\b([0-9a-f]{2}:){5}[0-9a-f]{2}\b`)
	sshKeyRe := regexp.MustCompile(`(?i)(ssh-(?:rsa|ed25519|dss)\s+AAAA|BEGIN\s+[A-Z ]*PRIVATE\s+KEY)`)
	homePathRe := regexp.MustCompile(`(?i)(?:/home/|/Users/)[a-z0-9._-]+`)
	ulaHexRe := regexp.MustCompile(`(?i)\bfd[0-9a-f]{2}:[0-9a-f]{1,4}:[0-9a-f]{1,4}`)
	duidHexRe := regexp.MustCompile(`(?i)\b00030001[0-9a-f]{12}\b`)

	var fileCount int
	err := filepath.WalkDir(profilesDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			if path != profilesDir {
				t.Errorf("profiles/ must be flat (no nested directories like %s)", path)
			}
			return nil
		}
		fileCount++
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		text := string(raw)
		if macRe.MatchString(text) {
			for _, m := range macRe.FindAllString(text, -1) {
				if m != "02:00:00:00:00:01" && m != "02:00:00:00:00:02" {
					t.Errorf("%s contains non-placeholder MAC %s", path, m)
				}
			}
		}
		if sshKeyRe.MatchString(text) {
			t.Errorf("%s contains SSH key material", path)
		}
		if homePathRe.MatchString(text) {
			t.Errorf("%s contains local home directory path", path)
		}
		if ulaHexRe.MatchString(text) {
			t.Errorf("%s contains concrete ULA prefix", path)
		}
		if duidHexRe.MatchString(text) {
			t.Errorf("%s contains concrete DUID", path)
		}

		if strings.HasSuffix(path, ".uci") {
			pkgs, pErr := parseUCIDocument(text)
			if pErr != nil {
				t.Errorf("%s parse error: %v", path, pErr)
			}
			for _, pkg := range pkgs {
				if pkg.Name != "wireless" {
					continue
				}
				for _, sec := range pkg.Sections {
					for _, e := range sec.Entries {
						if e.Key == "key" && e.Value != "<LAN_WIFI_PSK>" && e.Value != "<UPSTREAM_FIBER_PSK>" {
							t.Errorf("%s wireless.%s.key is not a placeholder: %q", path, sec.Name, e.Value)
						}
						if sec.Name == "wwan" && e.Key == "ssid" && e.Value != "<UPSTREAM_FIBER_SSID>" {
							t.Errorf("%s wireless.wwan.ssid is not a placeholder: %q", path, e.Value)
						}
					}
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if fileCount < 2 {
		t.Fatalf("expected at least 2 files in profiles/, got %d", fileCount)
	}
}

func TestEvaluateAuditChecksAndFailures(t *testing.T) {
	healthy := `===BOARD===
{"model":"JioRouter AX6000 (JIDU6J01)","release":{"version":"25.12.7"}}
===OVERLAY===
overlayfs:/overlay      120.0M     14.2M    100.8M  12% /
===PS===
  101 root      1200 S    /usr/sbin/dropbear -F -P /var/run/dropbear.1.pid -p 10.10.10.1:22
  201 nobody    3200 S    /usr/sbin/https-dns-proxy -a 127.0.0.1 -p 5053
  301 dnsmasq   2400 S    /usr/sbin/dnsmasq -C /var/etc/dnsmasq.conf.cfg01411c
  401 root      1900 S    /bin/sh /usr/sbin/mwan3track -i wwan
===DNSMASQ===
dhcp.@dnsmasq[0]=dnsmasq
dhcp.@dnsmasq[0].noresolv='1'
dhcp.@dnsmasq[0].server='/mask.icloud.com/' '/mask-h2.icloud.com/' '/use-application-dns.net/' '127.0.0.1#5053'
dhcp.@dnsmasq[0].doh_server='127.0.0.1#5053'
===TC_WWAN===
qdisc cake 8005: root refcnt 2 bandwidth 26500Kbit diffserv4 dual-dsthost nat nowash ingress
===TC_USB0===
qdisc cake 8009: root refcnt 2 bandwidth 19500Kbit diffserv4 dual-dsthost nat nowash ingress
===MWAN3_NFT===
Chain mwan3_rules (1 references)
    0     0 mwan3_policy_fiber_f  all  --  *      *       0.0.0.0/0            94.140.14.0/23
===MWAN3_STATUS===
Interface status:
 interface wwan is online 01h:10m:05s, uptime 01h:10m:05s and tracking is active
 interface wwan5g is online 00h:45m:10s, uptime 00h:45m:10s and tracking is active
===IW_DEV===
phy#1
	Interface phy1-ap0
	Interface phy1-sta0
===PKG_MGR===
/usr/bin/apk
`
	rep := EvaluateAudit(healthy)
	if len(rep.Failures) != 0 {
		t.Fatalf("expected 0 audit failures, got %v", rep.Failures)
	}
	if rep.PackageManager != "apk" || !rep.CakeWWAN || !rep.CakeUSB0 || !rep.MWAN3RulesOK {
		t.Fatalf("unexpected healthy audit report: %+v", rep)
	}

	// Absent usb0 should warn, not fail.
	noUSB := strings.Replace(healthy, "qdisc cake 8009: root refcnt 2 bandwidth 19500Kbit diffserv4 dual-dsthost nat nowash ingress", `Cannot find device "usb0"`, 1)
	repNoUSB := EvaluateAudit(noUSB)
	if len(repNoUSB.Failures) != 0 || len(repNoUSB.Warnings) == 0 {
		t.Fatalf("expected warning and 0 failures for absent usb0, got failures=%v warnings=%v", repNoUSB.Failures, repNoUSB.Warnings)
	}

	// Broken config: stale 5054, duplicate 5053, missing overlay, missing mwan3track, missing cake on usb0.
	broken := strings.NewReplacer(
		"overlayfs:/overlay", "/dev/root",
		"mwan3track", "otherproc",
		"dhcp.@dnsmasq[0].server='/mask.icloud.com/' '/mask-h2.icloud.com/' '/use-application-dns.net/' '127.0.0.1#5053'",
		"dhcp.@dnsmasq[0].server='127.0.0.1#5053' '127.0.0.1#5053' '127.0.0.1#5054'",
		"qdisc cake 8009: root refcnt 2 bandwidth 19500Kbit diffserv4 dual-dsthost nat nowash ingress",
		"qdisc fq_codel 0: root refcnt 2",
	).Replace(healthy)
	repBroken := EvaluateAudit(broken)
	if !repBroken.Stale5054 || !repBroken.DuplicateDoH || repBroken.OverlayMounted || repBroken.Daemons["mwan3track"] || repBroken.CakeUSB0 {
		t.Fatalf("expected all broken flags detected, got %+v", repBroken)
	}
	if len(repBroken.Failures) < 5 {
		t.Fatalf("expected >=5 failures, got %v", repBroken.Failures)
	}
}

func TestAuditAndExportUCIWithMockSSH(t *testing.T) {
	binDir := t.TempDir()
	sshMock := filepath.Join(binDir, "ssh")
	script := `#!/bin/sh
cmd="$*"
case "$cmd" in
  *"uci export"*)
    cat <<'UCI'
package network
config device
	option name 'lan1'
	option macaddr '02:00:00:00:00:01'
package wireless
config wifi-iface 'default_radio0'
	option ssid 'JIDU'
	option key 'MockSecretLanKey'
config wifi-iface 'wwan'
	option mode 'sta'
	option ssid 'MockUpstreamFiber'
	option key 'MockSecretFiberKey'
UCI
    ;;
  *"ubus call system board"*)
    cat <<'AUD'
===BOARD===
{"model":"JioRouter AX6000 (JIDU6J01)","release":{"version":"25.12.7"}}
===OVERLAY===
overlayfs:/overlay 120M 12M 108M 10% /
===PS===
  1 root 100 S /usr/sbin/dropbear
  2 nobody 100 S /usr/sbin/https-dns-proxy
  3 dnsmasq 100 S /usr/sbin/dnsmasq
  4 root 100 S /usr/sbin/mwan3track
===DNSMASQ===
dhcp.@dnsmasq[0].noresolv='1'
dhcp.@dnsmasq[0].server='127.0.0.1#5053'
===SQM_TC===
---SQM:wwan:phy1-sta0---
qdisc cake 8001: root
---SQM:wwan5g:usb0---
Cannot find device "usb0"
===MWAN3_NFT===
Chain mwan3_rules (1 references)
===MWAN3_STATUS===
 interface wwan is online
===IW_DEV===
	Interface phy1-ap0
===PKG_MGR===
/usr/bin/apk
AUD
    ;;
  *)
    exit 1
    ;;
esac
`
	if err := os.WriteFile(sshMock, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	empty := ""
	ssh := &sysx.SSHClient{Host: "10.10.10.1", Password: &empty, Log: logx.Nop()}

	if err := Audit(context.Background(), logx.Nop(), ssh, true); err != nil {
		t.Fatalf("dryRun Audit failed: %v", err)
	}
	if err := Audit(context.Background(), logx.Nop(), ssh, false); err != nil {
		t.Fatalf("mock SSH Audit failed: %v", err)
	}

	outFile := filepath.Join(t.TempDir(), "snapshot.uci")
	if err := ExportUCI(context.Background(), logx.Nop(), ssh, outFile, true, false, true); err != nil {
		t.Fatalf("dryRun ExportUCI failed: %v", err)
	}
	if _, err := os.Stat(outFile); !os.IsNotExist(err) {
		t.Fatalf("dryRun ExportUCI must not create %s", outFile)
	}

	if err := ExportUCI(context.Background(), logx.Nop(), ssh, outFile, true, false, false); err != nil {
		t.Fatalf("ExportUCI failed: %v", err)
	}
	if err := ExportUCI(context.Background(), logx.Nop(), ssh, outFile, true, false, false); err == nil {
		t.Fatal("expected ExportUCI without force to refuse overwriting existing file")
	}
	if err := ExportUCI(context.Background(), logx.Nop(), ssh, outFile, true, true, false); err != nil {
		t.Fatalf("ExportUCI with force failed: %v", err)
	}
	exportedRaw, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatal(err)
	}
	exported := string(exportedRaw)
	for _, secret := range []string{"02:00:00:00:00:01", "MockSecretLanKey", "MockUpstreamFiber", "MockSecretFiberKey"} {
		if strings.Contains(exported, secret) {
			t.Fatalf("ExportUCI leaked %q:\n%s", secret, exported)
		}
	}
	if !strings.Contains(exported, "option ssid 'JIDU'") || !strings.Contains(exported, "<UPSTREAM_FIBER_SSID>") {
		t.Fatalf("ExportUCI did not preserve expected structure:\n%s", exported)
	}
}
