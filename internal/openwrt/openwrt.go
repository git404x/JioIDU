// Package openwrt manages declarative OpenWrt Dual-WAN profiles, deterministic
// UCI batch rendering, snapshot sanitization/export, and live router auditing.
package openwrt

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"jioidu/internal/logx"
	"jioidu/internal/sysx"
)

// MaxMWAN3SectionLen guards against iptables-nft chain truncation (28-31 char kernel limit).
const MaxMWAN3SectionLen = 24

type Profile struct {
	SchemaVersion int               `json:"schema_version"`
	Name          string            `json:"name"`
	Title         string            `json:"title"`
	OpenWrtVer    string            `json:"openwrt_version"`
	Template      string            `json:"template"`
	Packages      []string          `json:"packages"`
	Variables     map[string]VarDef `json:"variables,omitempty"`
	System        SystemSpec        `json:"system"`
	Dropbear      DropbearSpec      `json:"dropbear"`
	Network       NetworkSpec       `json:"network"`
	Wireless      WirelessSpec      `json:"wireless"`
	DHCP          DHCPSpec          `json:"dhcp"`
	HTTPSDNSProxy HTTPSDNSSpec      `json:"https_dns_proxy"`
	SQM           SQMSpec           `json:"sqm"`
	MWAN3         MWAN3Spec         `json:"mwan3"`
}

type VarDef struct {
	Default     string `json:"default,omitempty"`
	Placeholder string `json:"placeholder,omitempty"`
	Required    bool   `json:"required,omitempty"`
	Description string `json:"description,omitempty"`
}

type SystemSpec struct {
	Hostname string             `json:"hostname"`
	Timezone string             `json:"timezone"`
	Zonename string             `json:"zonename"`
	LEDs     map[string]LEDSpec `json:"leds"`
}

type LEDSpec struct {
	Sysfs   string `json:"sysfs"`
	Trigger string `json:"trigger"`
	Default string `json:"default,omitempty"`
}

type DropbearSpec struct {
	Interface        string `json:"interface"`
	Port             int    `json:"port"`
	PasswordAuth     string `json:"password_auth"`
	RootPasswordAuth string `json:"root_password_auth"`
}

type NetworkSpec struct {
	LAN    LANSpec    `json:"lan"`
	LAN5   LAN5Spec   `json:"lan5"`
	WAN    UplinkSpec `json:"wan"`
	WAN6   UplinkSpec `json:"wan6"`
	WWAN   UplinkSpec `json:"wwan"`
	WWAN5G UplinkSpec `json:"wwan5g"`
}

type LANSpec struct {
	Bridge    string   `json:"bridge"`
	Ports     []string `json:"ports"`
	IPv4CIDR  string   `json:"ipv4_cidr"`
	IP6Assign int      `json:"ip6assign"`
}

type LAN5Spec struct {
	Bridge      string `json:"bridge"`
	BridgeEmpty bool   `json:"bridge_empty"`
	IPv4CIDR    string `json:"ipv4_cidr"`
}

type UplinkSpec struct {
	Device  string `json:"device,omitempty"`
	Proto   string `json:"proto"`
	Metric  int    `json:"metric,omitempty"`
	PeerDNS bool   `json:"peerdns"`
}

type WirelessSpec struct {
	Country string                   `json:"country"`
	Radios  map[string]RadioSpec     `json:"radios"`
	Ifaces  map[string]WifiIfaceSpec `json:"ifaces"`
}

type RadioSpec struct {
	Band    string `json:"band"`
	Channel string `json:"channel"`
	HTMode  string `json:"htmode"`
	Path    string `json:"path"`
}

type WifiIfaceSpec struct {
	Device     string `json:"device"`
	Network    string `json:"network"`
	Mode       string `json:"mode"`
	SSID       string `json:"ssid"`
	Encryption string `json:"encryption"`
	Key        string `json:"key"`
}

type DHCPSpec struct {
	NoResolv         bool                    `json:"noresolv"`
	Servers          []string                `json:"servers"`
	DoHServers       []string                `json:"doh_servers"`
	DoHBackupServers []string                `json:"doh_backup_servers"`
	Pools            map[string]DHCPPoolSpec `json:"pools"`
}

type DHCPPoolSpec struct {
	Interface string `json:"interface"`
	Start     int    `json:"start"`
	Limit     int    `json:"limit"`
	LeaseTime string `json:"leasetime"`
	DHCPv4    string `json:"dhcpv4"`
	DHCPv6    string `json:"dhcpv6,omitempty"`
	RA        string `json:"ra,omitempty"`
}

type HTTPSDNSSpec struct {
	ResolverURL           string   `json:"resolver_url"`
	BootstrapDNS          []string `json:"bootstrap_dns"`
	ListenAddr            string   `json:"listen_addr"`
	ListenPort            int      `json:"listen_port"`
	ForceDNS              bool     `json:"force_dns"`
	ForceDNSPorts         []int    `json:"force_dns_ports"`
	ForceDNSSrcInterfaces []string `json:"force_dns_src_interfaces"`
	CanaryICloud          bool     `json:"canary_icloud"`
	CanaryMozilla         bool     `json:"canary_mozilla"`
}

type SQMSpec struct {
	Queues map[string]SQMQueueSpec `json:"queues"`
}

type SQMQueueSpec struct {
	Enabled    bool   `json:"enabled"`
	Interface  string `json:"interface"`
	Download   int    `json:"download"`
	Upload     int    `json:"upload"`
	Qdisc      string `json:"qdisc"`
	Script     string `json:"script"`
	IQdiscOpts string `json:"iqdisc_opts"`
	EQdiscOpts string `json:"eqdisc_opts"`
}

type MWAN3Spec struct {
	Globals    MWAN3GlobalsSpec           `json:"globals"`
	Interfaces map[string]MWAN3IfaceSpec  `json:"interfaces"`
	Members    map[string]MWAN3MemberSpec `json:"members"`
	Policies   map[string]MWAN3PolicySpec `json:"policies"`
	Rules      map[string]MWAN3RuleSpec   `json:"rules"`
}

type MWAN3GlobalsSpec struct {
	SectionName string `json:"section_name"`
	MMXMask     string `json:"mmx_mask"`
	Logging     bool   `json:"logging"`
}

type MWAN3IfaceSpec struct {
	Enabled     bool     `json:"enabled"`
	Family      string   `json:"family"`
	TrackMethod string   `json:"track_method"`
	TrackIP     []string `json:"track_ip"`
	Interval    int      `json:"interval"`
	Down        int      `json:"down"`
	Up          int      `json:"up"`
}

type MWAN3MemberSpec struct {
	Interface string `json:"interface"`
	Metric    int    `json:"metric"`
	Weight    int    `json:"weight"`
}

type MWAN3PolicySpec struct {
	UseMember  []string `json:"use_member"`
	LastResort string   `json:"last_resort"`
}

type MWAN3RuleSpec struct {
	Family    string `json:"family"`
	Proto     string `json:"proto"`
	SrcIP     string `json:"src_ip,omitempty"`
	DestIP    string `json:"dest_ip,omitempty"`
	UsePolicy string `json:"use_policy"`
}

var (
	validUCINameRe           = regexp.MustCompile(`^[A-Za-z0-9_]+$`)
	unresolvedPlaceholderRe  = regexp.MustCompile(`<[A-Za-z][A-Za-z0-9_]+>|\{\{[A-Za-z][A-Za-z0-9_]+\}\}`)
	configLineRe             = regexp.MustCompile(`^\s*config\s+([A-Za-z0-9_-]+)(?:\s+['"]?([^'"\s]+)['"]?)?\s*$`)
	packageLineRe  = regexp.MustCompile(`^\s*package\s+['"]?([A-Za-z0-9_-]+)['"]?\s*$`)
	entryLineRe    = regexp.MustCompile(`^(\s*)(option|list)\s+([A-Za-z0-9_]+)\s+(.*)$`)
	batchSetRe     = regexp.MustCompile(`^(\s*(?:set|add_list)\s+)([A-Za-z0-9_-]+)\.([^.=\s]+)\.([A-Za-z0-9_]+)=(.+)$`)
	sshPubKeyRe    = regexp.MustCompile(`^\s*(?:ssh-(?:rsa|ed25519|dss)|ecdsa-sha2-\S+|sk-(?:ssh|ecdsa)-\S+)\s+[A-Za-z0-9+/=]+`)
)

type uciEntry struct {
	IsList bool
	Key    string
	Value  string
}

type uciSection struct {
	Type    string
	Name    string
	Entries []uciEntry
}

type uciPackage struct {
	Name     string
	Sections []*uciSection
}

func parseUCIValue(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if len(s) >= 2 && s[0] == '\'' && s[len(s)-1] == '\'' {
		inner := s[1 : len(s)-1]
		return strings.ReplaceAll(inner, `'\''`, `'`), nil
	}
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		return s[1 : len(s)-1], nil
	}
	if s == "" {
		return "", errors.New("empty UCI option value")
	}
	return s, nil
}

func parseUCIDocument(content string) ([]*uciPackage, error) {
	normalized := strings.ReplaceAll(content, "\r\n", "\n")
	lines := strings.Split(normalized, "\n")

	var pkgs []*uciPackage
	var curPkg *uciPackage
	var curSec *uciSection

	for idx, rawLine := range lines {
		trimmed := strings.TrimSpace(rawLine)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if m := packageLineRe.FindStringSubmatch(trimmed); len(m) == 2 {
			curPkg = &uciPackage{Name: m[1]}
			pkgs = append(pkgs, curPkg)
			curSec = nil
			continue
		}
		if m := configLineRe.FindStringSubmatch(trimmed); len(m) == 3 {
			if curPkg == nil {
				return nil, fmt.Errorf("line %d: config %q appears before package header", idx+1, m[1])
			}
			curSec = &uciSection{Type: m[1], Name: m[2]}
			curPkg.Sections = append(curPkg.Sections, curSec)
			continue
		}
		if m := entryLineRe.FindStringSubmatch(rawLine); len(m) == 5 {
			if curSec == nil {
				return nil, fmt.Errorf("line %d: %s %s appears outside config section", idx+1, m[2], m[3])
			}
			val, err := parseUCIValue(m[4])
			if err != nil {
				return nil, fmt.Errorf("line %d: %w", idx+1, err)
			}
			curSec.Entries = append(curSec.Entries, uciEntry{
				IsList: m[2] == "list",
				Key:    m[3],
				Value:  val,
			})
			continue
		}
		return nil, fmt.Errorf("line %d: unrecognized UCI syntax %q", idx+1, trimmed)
	}
	return pkgs, nil
}

func loadAndValidateProfile(path string) (*Profile, []*uciPackage, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, fmt.Errorf("read profile %s: %w", path, err)
	}
	var prof Profile
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&prof); err != nil {
		return nil, nil, fmt.Errorf("parse profile %s: %w", path, err)
	}
	if prof.SchemaVersion != 1 {
		return nil, nil, fmt.Errorf("%s: unsupported schema_version %d (want 1)", path, prof.SchemaVersion)
	}
	if strings.TrimSpace(prof.Name) == "" {
		return nil, nil, fmt.Errorf("%s: name is required", path)
	}
	if strings.TrimSpace(prof.OpenWrtVer) == "" {
		return nil, nil, fmt.Errorf("%s: openwrt_version is required", path)
	}
	if strings.TrimSpace(prof.Template) == "" {
		return nil, nil, fmt.Errorf("%s: template is required", path)
	}

	tmplPath := prof.Template
	if !filepath.IsAbs(tmplPath) {
		tmplPath = filepath.Join(filepath.Dir(path), tmplPath)
	}
	tmplRaw, err := os.ReadFile(tmplPath)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: read template %s: %w", path, tmplPath, err)
	}
	pkgs, err := parseUCIDocument(string(tmplRaw))
	if err != nil {
		return nil, nil, fmt.Errorf("%s: parse template %s: %w", path, tmplPath, err)
	}

	if prof.System.Timezone == "" || prof.System.Zonename == "" {
		return nil, nil, fmt.Errorf("%s: system timezone and zonename are required", path)
	}
	if prof.Dropbear.Interface == "" || prof.Dropbear.Port <= 0 || prof.Dropbear.Port > 65535 {
		return nil, nil, fmt.Errorf("%s: valid dropbear interface and port are required", path)
	}
	if _, _, err := net.ParseCIDR(prof.Network.LAN.IPv4CIDR); err != nil {
		return nil, nil, fmt.Errorf("%s: invalid network.lan.ipv4_cidr %q: %w", path, prof.Network.LAN.IPv4CIDR, err)
	}
	if _, _, err := net.ParseCIDR(prof.Network.LAN5.IPv4CIDR); err != nil {
		return nil, nil, fmt.Errorf("%s: invalid network.lan5.ipv4_cidr %q: %w", path, prof.Network.LAN5.IPv4CIDR, err)
	}
	if prof.Network.WWAN.Metric <= 0 || prof.Network.WWAN5G.Metric <= 0 || prof.Network.WWAN5G.Device == "" {
		return nil, nil, fmt.Errorf("%s: wwan metric and wwan5g device/metric are required", path)
	}
	if len(prof.Wireless.Ifaces) == 0 {
		return nil, nil, fmt.Errorf("%s: wireless.ifaces must not be empty", path)
	}
	for name, iface := range prof.Wireless.Ifaces {
		if iface.Device == "" || iface.Network == "" || iface.Mode == "" || iface.SSID == "" {
			return nil, nil, fmt.Errorf("%s: wireless.ifaces.%s missing required fields", path, name)
		}
	}
	if !prof.DHCP.NoResolv || len(prof.DHCP.Servers) == 0 || len(prof.DHCP.Pools) == 0 {
		return nil, nil, fmt.Errorf("%s: dhcp requires noresolv=true, servers, and pools", path)
	}
	for name, pool := range prof.DHCP.Pools {
		if pool.Interface == "" || pool.Start <= 0 || pool.Limit <= 0 {
			return nil, nil, fmt.Errorf("%s: dhcp.pools.%s requires interface, start>0, limit>0", path, name)
		}
	}
	if prof.HTTPSDNSProxy.ResolverURL == "" || len(prof.HTTPSDNSProxy.BootstrapDNS) == 0 || prof.HTTPSDNSProxy.ListenPort <= 0 {
		return nil, nil, fmt.Errorf("%s: https_dns_proxy requires resolver_url, bootstrap_dns, and listen_port", path)
	}
	if len(prof.SQM.Queues) == 0 {
		return nil, nil, fmt.Errorf("%s: sqm.queues must not be empty", path)
	}
	for name, q := range prof.SQM.Queues {
		if q.Interface == "" || q.Qdisc == "" || q.Script == "" || q.Download <= 0 || q.Upload <= 0 {
			return nil, nil, fmt.Errorf("%s: sqm.queues.%s missing required fields", path, name)
		}
	}

	if len(prof.MWAN3.Interfaces) == 0 || len(prof.MWAN3.Members) == 0 || len(prof.MWAN3.Policies) == 0 || len(prof.MWAN3.Rules) == 0 {
		return nil, nil, fmt.Errorf("%s: mwan3 requires interfaces, members, policies, and rules", path)
	}

	checkMWAN3Name := func(kind, name string) error {
		if name == "" {
			return fmt.Errorf("%s: empty mwan3 %s section name", path, kind)
		}
		if !validUCINameRe.MatchString(name) {
			return fmt.Errorf("%s: mwan3 %s section name %q contains invalid characters", path, kind, name)
		}
		if len(name) > MaxMWAN3SectionLen {
			return fmt.Errorf("%s: mwan3 %s section name %q exceeds %d chars (%d chars; risks iptables-nft truncation)", path, kind, name, MaxMWAN3SectionLen, len(name))
		}
		return nil
	}

	if prof.MWAN3.Globals.SectionName != "" {
		if err := checkMWAN3Name("globals", prof.MWAN3.Globals.SectionName); err != nil {
			return nil, nil, err
		}
	}
	for name := range prof.MWAN3.Interfaces {
		if err := checkMWAN3Name("interface", name); err != nil {
			return nil, nil, err
		}
	}
	for name, m := range prof.MWAN3.Members {
		if err := checkMWAN3Name("member", name); err != nil {
			return nil, nil, err
		}
		if _, ok := prof.MWAN3.Interfaces[m.Interface]; !ok {
			return nil, nil, fmt.Errorf("%s: mwan3 member %q references unknown interface %q", path, name, m.Interface)
		}
	}
	for name, p := range prof.MWAN3.Policies {
		if err := checkMWAN3Name("policy", name); err != nil {
			return nil, nil, err
		}
		for _, mem := range p.UseMember {
			if _, ok := prof.MWAN3.Members[mem]; !ok {
				return nil, nil, fmt.Errorf("%s: mwan3 policy %q references unknown member %q", path, name, mem)
			}
		}
	}
	for name, r := range prof.MWAN3.Rules {
		if err := checkMWAN3Name("rule", name); err != nil {
			return nil, nil, err
		}
		if _, ok := prof.MWAN3.Policies[r.UsePolicy]; !ok {
			return nil, nil, fmt.Errorf("%s: mwan3 rule %q references unknown policy %q", path, name, r.UsePolicy)
		}
	}

	for _, pkg := range pkgs {
		if pkg.Name != "mwan3" {
			continue
		}
		for _, sec := range pkg.Sections {
			if sec.Name != "" {
				if err := checkMWAN3Name("template-"+sec.Type, sec.Name); err != nil {
					return nil, nil, err
				}
			}
		}
	}

	return &prof, pkgs, nil
}

// ValidateProfile validates the JSON schema of a profile and ensures every mwan3
// section name is <= 24 chars to guard against iptables-nft chain truncation.
func ValidateProfile(path string) error {
	_, _, err := loadAndValidateProfile(path)
	return err
}

func uciQuote(s string) string {
	return "'" + strings.ReplaceAll(s, `'`, `'\''`) + "'"
}

func findSection(pkgs []*uciPackage, pkgName, secType, secName string) *uciSection {
	for _, pkg := range pkgs {
		if pkg.Name != pkgName {
			continue
		}
		for _, sec := range pkg.Sections {
			if secType != "" && sec.Type != secType {
				continue
			}
			if secName == "" || sec.Name == secName {
				return sec
			}
		}
	}
	return nil
}

func setOption(sec *uciSection, key, val string) {
	if sec == nil {
		return
	}
	for i := range sec.Entries {
		if !sec.Entries[i].IsList && sec.Entries[i].Key == key {
			sec.Entries[i].Value = val
			return
		}
	}
	sec.Entries = append(sec.Entries, uciEntry{IsList: false, Key: key, Value: val})
}

func replaceList(sec *uciSection, key string, vals []string) {
	if sec == nil {
		return
	}
	filtered := make([]uciEntry, 0, len(sec.Entries)+len(vals))
	for _, e := range sec.Entries {
		if !(e.IsList && e.Key == key) {
			filtered = append(filtered, e)
		}
	}
	for _, v := range vals {
		filtered = append(filtered, uciEntry{IsList: true, Key: key, Value: v})
	}
	sec.Entries = filtered
}

func reconcileProfileSpec(prof *Profile, pkgs []*uciPackage, vars map[string]string) {
	if sysSec := findSection(pkgs, "system", "system", ""); sysSec != nil {
		if h := vars["HOSTNAME"]; h != "" {
			setOption(sysSec, "hostname", h)
		} else if prof.System.Hostname != "" {
			setOption(sysSec, "hostname", prof.System.Hostname)
		}
		setOption(sysSec, "timezone", prof.System.Timezone)
		setOption(sysSec, "zonename", prof.System.Zonename)
	}
	if dbSec := findSection(pkgs, "dropbear", "dropbear", "main"); dbSec != nil {
		setOption(dbSec, "Interface", prof.Dropbear.Interface)
		setOption(dbSec, "Port", strconv.Itoa(prof.Dropbear.Port))
	}
	if lanSec := findSection(pkgs, "network", "interface", "lan"); lanSec != nil {
		replaceList(lanSec, "ipaddr", []string{prof.Network.LAN.IPv4CIDR})
	}
	if lan5Sec := findSection(pkgs, "network", "interface", "lan5"); lan5Sec != nil {
		replaceList(lan5Sec, "ipaddr", []string{prof.Network.LAN5.IPv4CIDR})
	}
	if wwanSec := findSection(pkgs, "network", "interface", "wwan"); wwanSec != nil {
		setOption(wwanSec, "metric", strconv.Itoa(prof.Network.WWAN.Metric))
	}
	if wwan5gSec := findSection(pkgs, "network", "interface", "wwan5g"); wwan5gSec != nil {
		setOption(wwan5gSec, "device", prof.Network.WWAN5G.Device)
		setOption(wwan5gSec, "metric", strconv.Itoa(prof.Network.WWAN5G.Metric))
	}
	rNames := make([]string, 0, len(prof.Wireless.Radios))
	for k := range prof.Wireless.Radios {
		rNames = append(rNames, k)
	}
	sort.Strings(rNames)
	for _, rName := range rNames {
		r := prof.Wireless.Radios[rName]
		if rSec := findSection(pkgs, "wireless", "wifi-device", rName); rSec != nil {
			if prof.Wireless.Country != "" {
				setOption(rSec, "country", prof.Wireless.Country)
			}
			if r.Channel != "" {
				setOption(rSec, "channel", r.Channel)
			}
			if r.HTMode != "" {
				setOption(rSec, "htmode", r.HTMode)
			}
		}
	}
	wNames := make([]string, 0, len(prof.Wireless.Ifaces))
	for k := range prof.Wireless.Ifaces {
		wNames = append(wNames, k)
	}
	sort.Strings(wNames)
	for _, wName := range wNames {
		wi := prof.Wireless.Ifaces[wName]
		if wSec := findSection(pkgs, "wireless", "wifi-iface", wName); wSec != nil {
			setOption(wSec, "device", wi.Device)
			setOption(wSec, "network", wi.Network)
			setOption(wSec, "mode", wi.Mode)
			setOption(wSec, "ssid", wi.SSID)
			if wi.Encryption != "" {
				setOption(wSec, "encryption", wi.Encryption)
			}
			if wi.Key != "" {
				setOption(wSec, "key", wi.Key)
			}
		}
	}
	if dohMain := findSection(pkgs, "https-dns-proxy", "main", "config"); dohMain != nil {
		if prof.HTTPSDNSProxy.ForceDNS {
			setOption(dohMain, "force_dns", "1")
		} else {
			setOption(dohMain, "force_dns", "0")
		}
		if len(prof.HTTPSDNSProxy.ForceDNSPorts) > 0 {
			ports := make([]string, len(prof.HTTPSDNSProxy.ForceDNSPorts))
			for i, p := range prof.HTTPSDNSProxy.ForceDNSPorts {
				ports[i] = strconv.Itoa(p)
			}
			replaceList(dohMain, "force_dns_port", ports)
		}
		if len(prof.HTTPSDNSProxy.ForceDNSSrcInterfaces) > 0 {
			replaceList(dohMain, "force_dns_src_interface", prof.HTTPSDNSProxy.ForceDNSSrcInterfaces)
		}
	}
	if dohSec := findSection(pkgs, "https-dns-proxy", "https-dns-proxy", ""); dohSec != nil {
		setOption(dohSec, "bootstrap_dns", strings.Join(prof.HTTPSDNSProxy.BootstrapDNS, ","))
		setOption(dohSec, "resolver_url", prof.HTTPSDNSProxy.ResolverURL)
		setOption(dohSec, "listen_port", strconv.Itoa(prof.HTTPSDNSProxy.ListenPort))
	}

	qNames := make([]string, 0, len(prof.SQM.Queues))
	for k := range prof.SQM.Queues {
		qNames = append(qNames, k)
	}
	sort.Strings(qNames)
	for _, qName := range qNames {
		q := prof.SQM.Queues[qName]
		if qSec := findSection(pkgs, "sqm", "queue", qName); qSec != nil {
			setOption(qSec, "interface", q.Interface)
			setOption(qSec, "download", strconv.Itoa(q.Download))
			setOption(qSec, "upload", strconv.Itoa(q.Upload))
			setOption(qSec, "qdisc", q.Qdisc)
			setOption(qSec, "script", q.Script)
			if q.IQdiscOpts != "" {
				setOption(qSec, "iqdisc_opts", q.IQdiscOpts)
			}
			if q.EQdiscOpts != "" {
				setOption(qSec, "eqdisc_opts", q.EQdiscOpts)
			}
		}
	}
}

// RenderUCI validates profilePath and renders deterministic `uci batch` commands,
// rejecting any unresolved placeholders unless explicitly allowed via RenderUCIWithOptions.
func RenderUCI(profilePath string, vars map[string]string) (string, error) {
	return RenderUCIWithOptions(profilePath, vars, false)
}

// RenderUCIWithOptions renders deterministic `uci batch` commands with optional placeholder allowance.
func RenderUCIWithOptions(profilePath string, vars map[string]string, allowPlaceholders bool) (string, error) {
	prof, pkgs, err := loadAndValidateProfile(profilePath)
	if err != nil {
		return "", err
	}

	resolved := make(map[string]string)
	for k, def := range prof.Variables {
		if def.Default != "" {
			resolved[k] = def.Default
		}
	}
	if prof.System.Hostname != "" && resolved["HOSTNAME"] == "" {
		resolved["HOSTNAME"] = prof.System.Hostname
	}
	for k, v := range vars {
		if strings.ContainsAny(v, "\r\n\x00") {
			return "", fmt.Errorf("variable %q contains forbidden control characters", k)
		}
		if v != "" {
			resolved[k] = v
		}
	}

	reconcileProfileSpec(prof, pkgs, resolved)

	var keys []string
	for k := range resolved {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	replaceVars := func(s string) string {
		for _, k := range keys {
			v := resolved[k]
			s = strings.ReplaceAll(s, "<"+k+">", v)
			s = strings.ReplaceAll(s, "{{"+k+"}}", v)
		}
		return s
	}

	var out strings.Builder
	fmt.Fprintf(&out, "# JioIDU deterministic uci batch for %s (OpenWrt %s)\n", prof.Name, prof.OpenWrtVer)
	for _, pkg := range pkgs {
		anonIdx := make(map[string]int)
		for _, sec := range pkg.Sections {
			var ref string
			if sec.Name != "" {
				ref = pkg.Name + "." + sec.Name
				fmt.Fprintf(&out, "set %s=%s\n", ref, sec.Type)
			} else {
				idx := anonIdx[sec.Type]
				anonIdx[sec.Type] = idx + 1
				ref = fmt.Sprintf("%s.@%s[%d]", pkg.Name, sec.Type, idx)
			}
			for _, e := range sec.Entries {
				val := replaceVars(e.Value)
				// Do not emit unreplaced optional generated identity placeholders.
				if (e.Key == "dhcp_default_duid" && val == "<GENERATED_DUID>") ||
					(e.Key == "ula_prefix" && val == "<GENERATED_ULA_PREFIX>") {
					continue
				}
				if !allowPlaceholders {
					if m := unresolvedPlaceholderRe.FindString(val); m != "" {
						return "", fmt.Errorf("unresolved variable %s at %s.%s (set default in %s before rendering or pass --allow-placeholders)", m, ref, e.Key, profilePath)
					}
				}
				if e.IsList {
					fmt.Fprintf(&out, "add_list %s.%s=%s\n", ref, e.Key, uciQuote(val))
				} else {
					fmt.Fprintf(&out, "set %s.%s=%s\n", ref, e.Key, uciQuote(val))
				}
			}
		}
		fmt.Fprintf(&out, "commit %s\n", pkg.Name)
	}
	return out.String(), nil
}

func inferPackageFromPath(relPath string) string {
	base := strings.ToLower(filepath.Base(relPath))
	switch base {
	case "wireless", "network", "dhcp", "dropbear", "rpcd", "uhttpd", "system", "firewall", "sqm", "mwan3", "https-dns-proxy":
		return base
	}
	return ""
}

func isSensitiveWirelessKeyOpt(opt string) bool {
	switch strings.ToLower(opt) {
	case "key", "sae_password", "psk", "auth_secret", "acct_secret", "wps_pin":
		return true
	default:
		return false
	}
}

func sanitizeBatchLine(line string) (string, bool) {
	m := batchSetRe.FindStringSubmatch(line)
	if len(m) != 6 {
		return line, true
	}
	prefix, pkg, sec, opt, _ := m[1], strings.ToLower(m[2]), strings.ToLower(m[3]), strings.ToLower(m[4]), m[5]
	switch opt {
	case "macaddr", "bssid", "dhcp_default_duid", "ula_prefix":
		return "", false
	}
	if pkg == "wireless" {
		if isSensitiveWirelessKeyOpt(opt) {
			if sec == "wwan" {
				return prefix + m[2] + "." + m[3] + "." + m[4] + "='<UPSTREAM_FIBER_PSK>'", true
			}
			return prefix + m[2] + "." + m[3] + "." + m[4] + "='<LAN_WIFI_PSK>'", true
		}
		if opt == "ssid" && sec == "wwan" {
			return prefix + m[2] + "." + m[3] + "." + m[4] + "='<UPSTREAM_FIBER_SSID>'", true
		}
	}
	if pkg == "rpcd" && opt == "password" {
		return prefix + m[2] + "." + m[3] + "." + m[4] + "='<REDACTED>'", true
	}
	return line, true
}

func sanitizeSectionLines(pkg string, secType, secName string, lines []string) []string {
	isWireless := pkg == "wireless" || secType == "wifi-iface" || secType == "wifi-device"
	isSTA := false
	if isWireless && strings.EqualFold(secName, "wwan") {
		isSTA = true
	}
	if isWireless {
		for _, l := range lines {
			if m := entryLineRe.FindStringSubmatch(l); len(m) == 5 {
				opt := strings.ToLower(m[3])
				val, err := parseUCIValue(m[4])
				if err != nil {
					val = strings.Trim(strings.TrimSpace(m[4]), `"'`)
				}
				if (opt == "mode" && strings.EqualFold(val, "sta")) ||
					(opt == "network" && strings.EqualFold(val, "wwan")) {
					isSTA = true
					break
				}
			}
		}
	}

	out := make([]string, 0, len(lines))
	for _, l := range lines {
		if sshPubKeyRe.MatchString(l) {
			continue
		}
		if sanitized, keep := sanitizeBatchLine(l); sanitized != l || !keep {
			if keep {
				out = append(out, sanitized)
			}
			continue
		}
		if m := entryLineRe.FindStringSubmatch(l); len(m) == 5 {
			indent, kind, opt := m[1], m[2], m[3]
			lowOpt := strings.ToLower(opt)
			switch lowOpt {
			case "macaddr", "bssid", "dhcp_default_duid", "ula_prefix":
				continue
			}
			if isWireless && isSensitiveWirelessKeyOpt(lowOpt) {
				ph := "'<LAN_WIFI_PSK>'"
				if isSTA {
					ph = "'<UPSTREAM_FIBER_PSK>'"
				}
				out = append(out, fmt.Sprintf("%s%s %s %s", indent, kind, opt, ph))
				continue
			}
			if isWireless && isSTA && lowOpt == "ssid" {
				out = append(out, fmt.Sprintf("%s%s %s '<UPSTREAM_FIBER_SSID>'", indent, kind, opt))
				continue
			}
			if pkg == "rpcd" && lowOpt == "password" {
				out = append(out, fmt.Sprintf("%s%s %s '<REDACTED>'", indent, kind, opt))
				continue
			}
		}
		out = append(out, l)
	}
	return out
}

// SanitizeUCIText strips authorized_keys, option macaddr, dhcp_default_duid,
// ula_prefix, wireless keys, and wwan STA SSID cleanly.
func SanitizeUCIText(relPath, content string) string {
	if strings.Contains(strings.ToLower(relPath), "authorized_keys") {
		return ""
	}
	normalized := strings.ReplaceAll(content, "\r\n", "\n")
	lines := strings.Split(normalized, "\n")

	curPkg := inferPackageFromPath(relPath)
	var curSecType, curSecName string
	var secBuf []string
	var result []string

	flushSection := func() {
		if len(secBuf) == 0 {
			return
		}
		result = append(result, sanitizeSectionLines(curPkg, curSecType, curSecName, secBuf)...)
		secBuf = nil
	}

	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if m := packageLineRe.FindStringSubmatch(trimmed); len(m) == 2 {
			flushSection()
			curPkg = m[1]
			curSecType, curSecName = "", ""
			result = append(result, line)
			continue
		}
		if m := configLineRe.FindStringSubmatch(trimmed); len(m) == 3 {
			flushSection()
			curSecType = m[1]
			curSecName = m[2]
			secBuf = append(secBuf, line)
			continue
		}
		if len(secBuf) > 0 {
			secBuf = append(secBuf, line)
			continue
		}
		if sshPubKeyRe.MatchString(line) {
			continue
		}
		if sanitized, keep := sanitizeBatchLine(line); sanitized != line || !keep {
			if keep {
				result = append(result, sanitized)
			}
			continue
		}
		result = append(result, line)
	}
	flushSection()

	out := strings.Join(result, "\n")
	if strings.HasSuffix(normalized, "\n") && !strings.HasSuffix(out, "\n") && out != "" {
		out += "\n"
	}
	return out
}

type AuditReport struct {
	BoardModel     string            `json:"board_model"`
	OpenWrtVersion string            `json:"openwrt_version"`
	OverlayMounted bool              `json:"overlay_mounted"`
	Daemons        map[string]bool   `json:"daemons"`
	NoResolv       bool              `json:"noresolv"`
	DoHPort5053    bool              `json:"doh_port_5053"`
	Stale5054      bool              `json:"stale_5054"`
	DuplicateDoH   bool              `json:"duplicate_doh"`
	CakeWWAN       bool              `json:"cake_wwan"`
	CakeUSB0       bool              `json:"cake_usb0"`
	USB0Present    bool              `json:"usb0_present"`
	MWAN3RulesOK   bool              `json:"mwan3_rules_ok"`
	MWAN3Status    map[string]string `json:"mwan3_status"`
	WirelessIfaces []string          `json:"wireless_ifaces"`
	PackageManager string            `json:"package_manager"`
	Warnings       []string          `json:"warnings,omitempty"`
	Failures       []string          `json:"failures,omitempty"`
}

func splitSections(raw string) map[string]string {
	out := make(map[string]string)
	var curKey string
	var buf strings.Builder
	for _, line := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		if strings.HasPrefix(line, "===") && strings.HasSuffix(line, "===") && len(line) > 6 {
			if curKey != "" {
				out[curKey] = buf.String()
			}
			curKey = strings.Trim(line, "=")
			buf.Reset()
			continue
		}
		if curKey != "" {
			buf.WriteString(line)
			buf.WriteByte('\n')
		}
	}
	if curKey != "" {
		out[curKey] = buf.String()
	}
	return out
}

var (
	uciQuotedValRe = regexp.MustCompile(`'([^']*)'`)
	iwIfaceRe      = regexp.MustCompile(`(?m)^\s*Interface\s+(\S+)`)
	mwan3IfaceRe   = regexp.MustCompile(`(?i)\binterface\s+(wwan5g|wwan)\s+is\s+(\S+)`)
)

// EvaluateAudit parses batched router diagnostic probe output into a structured AuditReport.
func EvaluateAudit(raw string) AuditReport {
	sec := splitSections(raw)
	rep := AuditReport{
		Daemons:     make(map[string]bool),
		MWAN3Status: make(map[string]string),
	}

	// 1. ubus call system board
	var board struct {
		Model   string `json:"model"`
		Release struct {
			Version string `json:"version"`
		} `json:"release"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(sec["BOARD"])), &board); err != nil || board.Model == "" {
		rep.Failures = append(rep.Failures, "ubus call system board failed or returned invalid JSON")
	} else {
		rep.BoardModel = board.Model
		rep.OpenWrtVersion = board.Release.Version
	}

	// 2. overlayfs:/overlay
	overlayText := sec["OVERLAY"]
	if strings.Contains(overlayText, "overlayfs:/overlay") {
		rep.OverlayMounted = true
	} else {
		rep.Failures = append(rep.Failures, "overlayfs:/overlay is not mounted")
	}

	// 3. Running daemons
	psLines := strings.Split(sec["PS"], "\n")
	for _, daemon := range []string{"dropbear", "https-dns-proxy", "dnsmasq", "mwan3track"} {
		found := false
		for _, l := range psLines {
			if strings.Contains(l, daemon) && !strings.Contains(l, "grep ") {
				found = true
				break
			}
		}
		rep.Daemons[daemon] = found
		if !found {
			rep.Failures = append(rep.Failures, fmt.Sprintf("required daemon %q is not running", daemon))
		}
	}

	// 4. dhcp.@dnsmasq[0]
	dnsText := sec["DNSMASQ"]
	if strings.Contains(dnsText, "5054") {
		rep.Stale5054 = true
		rep.Failures = append(rep.Failures, "stale 5054 DoH entry detected in dhcp.@dnsmasq[0]")
	}
	serverCounts := make(map[string]int)
	dohCounts := make(map[string]int)
	for _, line := range strings.Split(dnsText, "\n") {
		t := strings.TrimSpace(line)
		switch {
		case strings.Contains(t, ".noresolv='1'") || strings.HasSuffix(t, ".noresolv=1"):
			rep.NoResolv = true
		case strings.Contains(t, ".server="):
			for _, m := range uciQuotedValRe.FindAllStringSubmatch(t, -1) {
				serverCounts[m[1]]++
			}
		case strings.Contains(t, ".doh_server="):
			for _, m := range uciQuotedValRe.FindAllStringSubmatch(t, -1) {
				dohCounts[m[1]]++
			}
		}
	}
	if serverCounts["127.0.0.1#5053"] > 0 || dohCounts["127.0.0.1#5053"] > 0 {
		rep.DoHPort5053 = true
	}
	for k, c := range serverCounts {
		if strings.HasPrefix(k, "127.0.0.1#") && c > 1 {
			rep.DuplicateDoH = true
		}
	}
	for k, c := range dohCounts {
		if strings.HasPrefix(k, "127.0.0.1#") && c > 1 {
			rep.DuplicateDoH = true
		}
	}
	if rep.DuplicateDoH {
		rep.Failures = append(rep.Failures, "duplicate DoH upstream server entry detected in dhcp.@dnsmasq[0]")
	}
	if !rep.NoResolv {
		rep.Failures = append(rep.Failures, "dhcp.@dnsmasq[0].noresolv is not set to 1")
	}
	if !rep.DoHPort5053 {
		rep.Failures = append(rep.Failures, "dhcp.@dnsmasq[0] missing 127.0.0.1#5053 DoH resolver")
	}

	// 5. tc -s qdisc CAKE checks (dynamic SQM queue discovery via uci show sqm, with legacy TC_* fallback)
	if sqmTC := strings.TrimSpace(sec["SQM_TC"]); sqmTC != "" {
		chunks := strings.Split(sqmTC, "---SQM:")
		checkedPrimary := false
		for _, ch := range chunks {
			ch = strings.TrimSpace(ch)
			if ch == "" {
				continue
			}
			firstNL := strings.IndexByte(ch, '\n')
			hdr := ch
			body := ""
			if firstNL >= 0 {
				hdr = ch[:firstNL]
				body = ch[firstNL+1:]
			}
			hdr = strings.TrimSuffix(strings.TrimSpace(hdr), "---")
			parts := strings.SplitN(hdr, ":", 2)
			if len(parts) != 2 {
				continue
			}
			qName, devName := parts[0], parts[1]
			isUSB := strings.HasPrefix(devName, "usb") || strings.Contains(strings.ToLower(qName), "usb") || strings.Contains(strings.ToLower(qName), "5g")
			if isUSB {
				if strings.Contains(body, "Cannot find device") || strings.TrimSpace(body) == "" {
					rep.USB0Present = false
					rep.Warnings = append(rep.Warnings, fmt.Sprintf("%s (%s) absent (USB tether disconnected); skipped CAKE check", devName, qName))
				} else {
					rep.USB0Present = true
					if strings.Contains(body, "qdisc cake") {
						rep.CakeUSB0 = true
					} else {
						rep.Failures = append(rep.Failures, fmt.Sprintf("%s (%s) present without active CAKE qdisc", devName, qName))
					}
				}
				continue
			}
			checkedPrimary = true
			if strings.Contains(body, "qdisc cake") {
				rep.CakeWWAN = true
			} else {
				rep.Failures = append(rep.Failures, fmt.Sprintf("CAKE qdisc not active on %s (%s)", devName, qName))
			}
		}
		if !checkedPrimary && len(rep.Warnings) == 0 && len(rep.Failures) == 0 {
			rep.Failures = append(rep.Failures, "no primary SQM queue configured in uci show sqm")
		}
	} else {
		tcWWAN := sec["TC_WWAN"]
		if strings.Contains(tcWWAN, "qdisc cake") {
			rep.CakeWWAN = true
		} else {
			rep.Failures = append(rep.Failures, "CAKE qdisc not active on primary WAN SQM interface")
		}
		tcUSB := sec["TC_USB0"]
		if strings.Contains(tcUSB, "Cannot find device") || strings.TrimSpace(tcUSB) == "" {
			rep.USB0Present = false
			rep.Warnings = append(rep.Warnings, "USB tether interface absent (disconnected); skipped USB CAKE check")
		} else {
			rep.USB0Present = true
			if strings.Contains(tcUSB, "qdisc cake") {
				rep.CakeUSB0 = true
			} else {
				rep.Failures = append(rep.Failures, "USB tether interface present without active CAKE qdisc")
			}
		}
	}

	// 6. iptables-nft -t mangle -L mwan3_rules
	nftText := sec["MWAN3_NFT"]
	if strings.Contains(nftText, "Chain mwan3_rules") && !strings.Contains(nftText, "No chain/target/match") {
		rep.MWAN3RulesOK = true
	} else {
		rep.Failures = append(rep.Failures, "iptables-nft mangle chain mwan3_rules missing")
	}

	// 7. mwan3 status
	for _, m := range mwan3IfaceRe.FindAllStringSubmatch(sec["MWAN3_STATUS"], -1) {
		rep.MWAN3Status[strings.ToLower(m[1])] = strings.ToLower(m[2])
	}
	if len(rep.MWAN3Status) == 0 {
		rep.Failures = append(rep.Failures, "mwan3 status reported no tracked interfaces")
	}

	// 8. iw dev
	for _, m := range iwIfaceRe.FindAllStringSubmatch(sec["IW_DEV"], -1) {
		rep.WirelessIfaces = append(rep.WirelessIfaces, m[1])
	}
	if len(rep.WirelessIfaces) == 0 {
		rep.Failures = append(rep.Failures, "iw dev reported no active wireless interfaces")
	}

	// 9. apk / opkg availability
	pkgOut := sec["PKG_MGR"]
	switch {
	case strings.Contains(pkgOut, "apk"):
		rep.PackageManager = "apk"
	case strings.Contains(pkgOut, "opkg"):
		rep.PackageManager = "opkg"
	default:
		rep.Failures = append(rep.Failures, "neither apk nor opkg package manager available")
	}

	return rep
}

const auditRemoteCmd = `echo "===BOARD==="
ubus call system board 2>&1 || true
echo "===OVERLAY==="
df -h /overlay 2>&1 || true
grep 'overlayfs:/overlay' /proc/mounts 2>&1 || true
echo "===PS==="
ps w 2>&1 || ps 2>&1 || true
echo "===DNSMASQ==="
uci show dhcp.@dnsmasq[0] 2>&1 || true
echo "===SQM_TC==="
SQM_LIST=$(uci show sqm 2>/dev/null | sed -n "s/^sqm\.\([^.]*\)\.interface=['\"]\?\([^'\"]*\)['\"]\?/\1=\2/p")
if [ -n "$SQM_LIST" ]; then
  for pair in $SQM_LIST; do
    q=${pair%%=*}
    dev=${pair#*=}
    echo "---SQM:${q}:${dev}---"
    tc -s qdisc show dev "$dev" 2>&1 || true
  done
else
  echo "---SQM:wwan:wan---"
  tc -s qdisc show dev wan 2>&1 || true
fi
echo "===MWAN3_NFT==="
iptables-nft -t mangle -L mwan3_rules -n -v 2>&1 || true
echo "===MWAN3_STATUS==="
mwan3 status 2>&1 || true
echo "===IW_DEV==="
iw dev 2>&1 || true
echo "===PKG_MGR==="
command -v apk 2>/dev/null || true
command -v opkg 2>/dev/null || true`

// Audit inspects a live OpenWrt router over SSH for board identity, overlay mount,
// running daemons, DoH dnsmasq hygiene, CAKE SQM queues, mwan3 rules/status, Wi-Fi, and apk/opkg.
func Audit(ctx context.Context, log *logx.Logger, ssh *sysx.SSHClient, dryRun bool) error {
	if dryRun {
		host := "<target>"
		if ssh != nil && ssh.Host != "" {
			host = ssh.Host
		}
		if log != nil {
			log.Info("[DRY-RUN] Would audit OpenWrt router %s (board, overlayfs, daemons, dnsmasq DoH, CAKE SQM, mwan3, iw dev, apk/opkg)", host)
		}
		return nil
	}
	if ssh == nil {
		return errors.New("ssh client is required")
	}
	if log != nil {
		log.Step("Auditing OpenWrt router %s", ssh.Host)
	}
	raw, err := ssh.Run(ctx, auditRemoteCmd)
	if err != nil {
		return fmt.Errorf("remote audit probe failed: %w", err)
	}

	rep := EvaluateAudit(raw)
	if log != nil {
		if rep.BoardModel != "" {
			log.OK("Board: %s (OpenWrt %s)", rep.BoardModel, rep.OpenWrtVersion)
		}
		if rep.OverlayMounted {
			log.OK("Overlay: overlayfs:/overlay mounted")
		}
		for _, d := range []string{"dropbear", "https-dns-proxy", "dnsmasq", "mwan3track"} {
			if rep.Daemons[d] {
				log.OK("Daemon running: %s", d)
			} else {
				log.Error("Daemon missing: %s", d)
			}
		}
		if rep.NoResolv && rep.DoHPort5053 && !rep.Stale5054 && !rep.DuplicateDoH {
			log.OK("DNS/DoH: noresolv=1, 127.0.0.1#5053 active, no stale 5054 or duplicates")
		}
		if rep.CakeWWAN {
			log.OK("SQM CAKE active on phy1-sta0")
		}
		if rep.USB0Present && rep.CakeUSB0 {
			log.OK("SQM CAKE active on usb0")
		}
		if rep.MWAN3RulesOK {
			log.OK("mwan3_rules present in iptables-nft mangle table (interfaces: %v)", rep.MWAN3Status)
		}
		if len(rep.WirelessIfaces) > 0 {
			log.OK("Wireless interfaces: %s", strings.Join(rep.WirelessIfaces, ", "))
		}
		if rep.PackageManager != "" {
			log.OK("Package manager: %s", rep.PackageManager)
		}
		for _, w := range rep.Warnings {
			log.Warn("%s", w)
		}
		for _, f := range rep.Failures {
			log.Error("Audit failure: %s", f)
		}
	}

	if len(rep.Failures) > 0 {
		return fmt.Errorf("openwrt audit failed (%d issue(s)): %s", len(rep.Failures), strings.Join(rep.Failures, "; "))
	}
	return nil
}

// ExportUCI pulls live UCI configs from the router and writes a single flattened .uci
// snapshot atomically (redacting secrets/identities when redact is true).
func ExportUCI(ctx context.Context, log *logx.Logger, ssh *sysx.SSHClient, outFile string, redact bool, force bool, dryRun bool) error {
	if strings.TrimSpace(outFile) == "" {
		return errors.New("output file path is required")
	}
	if _, err := os.Stat(outFile); err == nil && !force {
		return fmt.Errorf("output file %s already exists (pass --force to overwrite)", outFile)
	}
	if dryRun {
		host := "<target>"
		if ssh != nil && ssh.Host != "" {
			host = ssh.Host
		}
		if log != nil {
			log.Info("[DRY-RUN] Would export live UCI from %s to %s (redact=%t force=%t)", host, outFile, redact, force)
		}
		return nil
	}
	if ssh == nil {
		return errors.New("ssh client is required")
	}

	if log != nil {
		log.Step("Exporting UCI configuration from %s", ssh.Host)
	}
	raw, err := ssh.Run(ctx, "uci export")
	if err != nil {
		return fmt.Errorf("uci export over SSH failed: %w", err)
	}
	if !strings.Contains(raw, "package ") {
		return errors.New("uci export returned empty or invalid UCI snapshot")
	}

	output := raw
	mode := os.FileMode(0o600)
	if redact {
		output = SanitizeUCIText(outFile, raw)
		mode = 0o644
	}

	dir := filepath.Dir(outFile)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("create output directory %s: %w", dir, err)
		}
	}

	tmp, err := os.CreateTemp(dir, ".export-*.uci")
	if err != nil {
		return fmt.Errorf("create temp export file: %w", err)
	}
	tmpPath := tmp.Name()
	if _, err := tmp.WriteString(output); err != nil {
		tmp.Close()
		_ = os.Remove(tmpPath)
		return fmt.Errorf("write export file: %w", err)
	}
	_ = tmp.Chmod(mode)
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, outFile); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("commit export file %s: %w", outFile, err)
	}
	if log != nil {
		log.OK("Exported flattened UCI snapshot to %s (redacted=%t)", outFile, redact)
	}
	return nil
}
