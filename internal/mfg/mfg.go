// Package mfg parses /proc/mtd partition tables and vendor-specific MFG
// factory partitions across all five JIDU6xxx layouts.
package mfg

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"
)

const (
	alphaMinLen    = 0xc4
	sercommSlots   = 128
	sercommSlotLen = 32
	sercommTblOff  = 0x40
	telpaSSIDBytes = 15
	telpaKeyBytes  = 16
)

var (
	skyworthKVRe  = regexp.MustCompile(`([A-Za-z0-9_.-]{2,40})=([^\x00\r\n\xff]{0,200})`)
	slotModelRe   = regexp.MustCompile(`^JIDU\d{4}$`)
	slotSerialRe  = regexp.MustCompile(`^RS[A-Z0-9]{10,}$`)
	slotSSIDRe    = regexp.MustCompile(`^(AirFiber|Jio)[\w.-]*$`)
	telpaSerialRe = regexp.MustCompile(`R[ST][A-Z0-9]{13}`)
	modelASCIIRe  = regexp.MustCompile(`JIDU\d{4}`)
	modelWideRe   = regexp.MustCompile("J\x00I\x00D\x00U\x00(?:\\d\x00){4}")
	macTokenRe    = regexp.MustCompile(`[0-9a-fA-F:.-]{12,}`)
	macSepRe      = regexp.MustCompile(`^([0-9a-fA-F]{2}[:.-]){5}[0-9a-fA-F]{2}$`)
	macHex12Re    = regexp.MustCompile(`^[0-9a-fA-F]{12}$`)

	canonicalKeys = []string{
		"odm",
		"device_model",
		"WiFi-SSID",
		"WiFi-Password",
		"WiFi5-Password",
		"WiFi5-SSID",
		"uboot_user_name",
		"uboot_user_password",
		"web_user_name",
		"web_user_password",
		"acs_pre_password",
		"sn",
		"mac",
		"ascii_mac",
		"OUI",
		"hardware_version",
		"hw_id",
		"wanmode",
		"secure_boot",
		"factory_mode",
	}
)

// Partition represents one entry from /proc/mtd.
type Partition struct {
	Device string
	Size   uint64
	Name   string
}

// Filename returns the canonical backup filename <Device>_<SafeName>.bin.
func (p Partition) Filename() string {
	var b strings.Builder
	b.Grow(len(p.Name))
	for _, r := range p.Name {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '-' || r == '_' || r == '.' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	return p.Device + "_" + b.String() + ".bin"
}

// ParseMTD parses /proc/mtd lines such as `mtd7: 00200000 00020000 "MFG"`.
func ParseMTD(text string) []Partition {
	var found []Partition
	normalized := strings.ReplaceAll(text, "\r\n", "\n")
	for _, line := range strings.Split(normalized, "\n") {
		dev, rest, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		dev = strings.TrimSpace(dev)
		if !strings.HasPrefix(dev, "mtd") {
			continue
		}
		fields := strings.Fields(rest)
		if len(fields) < 2 {
			continue
		}
		sizeStr := strings.TrimPrefix(strings.TrimPrefix(fields[0], "0x"), "0X")
		size, err := strconv.ParseUint(sizeStr, 16, 64)
		if err != nil {
			continue
		}
		name := fields[1]
		if q1 := strings.IndexByte(rest, '"'); q1 >= 0 {
			if q2 := strings.LastIndexByte(rest, '"'); q2 > q1 {
				name = rest[q1+1 : q2]
			}
		} else if len(fields) >= 3 {
			name = strings.Trim(fields[len(fields)-1], `"`)
		}
		found = append(found, Partition{
			Device: dev,
			Size:   size,
			Name:   name,
		})
	}
	return found
}

// Info holds extracted MFG fields with deterministic env formatting.
type Info map[string]string

// ToEnvLines formats fields as KEY=VALUE lines in canonical order followed by
// any extra keys sorted lexicographically.
func (info Info) ToEnvLines() []string {
	seen := make(map[string]struct{}, len(canonicalKeys))
	var lines []string
	for _, k := range canonicalKeys {
		seen[k] = struct{}{}
		if v, ok := info[k]; ok && v != "" {
			lines = append(lines, k+"="+sanitizeEnvVal(v))
		}
	}
	var extra []string
	for k, v := range info {
		if _, isCanonical := seen[k]; isCanonical || v == "" {
			continue
		}
		extra = append(extra, k)
	}
	slices.Sort(extra)
	for _, k := range extra {
		lines = append(lines, k+"="+sanitizeEnvVal(info[k]))
	}
	return lines
}

func sanitizeEnvVal(v string) string {
	return strings.NewReplacer("\r", "", "\n", "").Replace(v)
}

// ParseBlob decodes an MFG partition dump across Alpha, Skyworth, Sercomm,
// Telpa, and fallback JIDU model scan layouts.
func ParseBlob(blob []byte) map[string]string {
	data := parseStructured(blob)
	if data["device_model"] == "" {
		if model := scanForModel(blob); model != "" {
			data["device_model"] = model
		}
	}
	applyFallbackMAC(blob, data)
	return data
}

func applyFallbackMAC(blob []byte, data map[string]string) {
	if data["mac"] != "" {
		return
	}
	switch data["device_model"] {
	case "JIDU6401":
		if (data["odm"] == "Sercomm" || data["odm"] == "") && len(blob) >= 0x26 {
			if mac := formatAlphaMAC(blob[0x20:0x26]); mac != "" {
				data["mac"] = mac
			}
		}
	case "JIDU6601":
		if len(blob) >= 0x1d0+17 {
			window := blob[0x1d0:min(0x1d0+32, len(blob))]
			if mac := scanASCIIMAC(window); mac != "" {
				data["mac"] = mac
			}
		}
	}
}

func scanASCIIMAC(window []byte) string {
	for _, rawTok := range macTokenRe.FindAll(window, -1) {
		tok := string(bytes.Trim(rawTok, ":.-"))
		if len(tok) < 12 || len(tok) > 17 {
			continue
		}
		if mac := normalizeASCIIMAC(tok); mac != "" {
			return mac
		}
	}
	return ""
}

func normalizeASCIIMAC(tok string) string {
	var cleaned string
	switch {
	case macSepRe.MatchString(tok):
		cleaned = strings.NewReplacer(":", "", ".", "", "-", "").Replace(tok)
	case macHex12Re.MatchString(tok):
		cleaned = tok
	default:
		return ""
	}
	raw, err := hex.DecodeString(cleaned)
	if err != nil {
		return ""
	}
	return formatAlphaMAC(raw)
}

func parseStructured(blob []byte) map[string]string {
	if data, ok := parseAlpha(blob); ok {
		return data
	}
	if data, ok := parseSkyworth(blob); ok {
		return data
	}
	if data, ok := parseSercomm(blob); ok {
		return data
	}
	if data, ok := parseTelpa(blob); ok {
		return data
	}
	return make(map[string]string)
}

func parseAlpha(blob []byte) (map[string]string, bool) {
	if len(blob) < alphaMinLen || string(blob[6:11]) != "Alpha" {
		return nil, false
	}
	data := map[string]string{"odm": "Alpha"}
	if mac := formatAlphaMAC(blob[0:6]); mac != "" {
		data["mac"] = mac
	}
	setNonEmpty(data, "sn", alphaField(blob, 0x10, 15))
	setNonEmpty(data, "WiFi-SSID", alphaField(blob, 0x1F, 32))
	setNonEmpty(data, "WiFi-Password", alphaField(blob, 0x37, 32))
	setNonEmpty(data, "hardware_version", alphaField(blob, 0x6E, 12))
	setNonEmpty(data, "device_model", alphaField(blob, 0x85, 16))
	setNonEmpty(data, "ascii_mac", alphaField(blob, 0x91, 16))
	setNonEmpty(data, "wanmode", alphaField(blob, 0xA2, 8))
	setNonEmpty(data, "hw_id", alphaField(blob, 0xB4, 16))
	return data, true
}

func formatAlphaMAC(b []byte) string {
	if len(b) < 6 {
		return ""
	}
	allZero := true
	allFF := true
	for _, x := range b[:6] {
		if x != 0x00 {
			allZero = false
		}
		if x != 0xff {
			allFF = false
		}
	}
	if allZero || allFF {
		return ""
	}
	return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", b[0], b[1], b[2], b[3], b[4], b[5])
}

func alphaField(blob []byte, off, length int) string {
	if off < 0 || off >= len(blob) || length <= 0 {
		return ""
	}
	end := min(off+length, len(blob))
	chunk := blob[off:end]
	if i := bytes.IndexByte(chunk, 0); i >= 0 {
		chunk = chunk[:i]
	}
	if i := bytes.IndexByte(chunk, 0xff); i >= 0 {
		chunk = chunk[:i]
	}
	s := strings.TrimSpace(string(chunk))
	if !isPrintableASCII(s) {
		return ""
	}
	return s
}

func parseSkyworth(blob []byte) (map[string]string, bool) {
	raw := make(map[string]string)
	for _, m := range skyworthKVRe.FindAllSubmatch(blob, -1) {
		k := string(m[1])
		v := string(m[2])
		if v == "" || !isPrintableASCII(v) {
			continue
		}
		if _, exists := raw[k]; !exists {
			raw[k] = v
		}
	}
	if raw["WiFi-SSID"] == "" && raw["device_model"] == "" {
		return nil, false
	}
	raw["odm"] = "Skyworth"
	return raw, true
}

func parseSercomm(blob []byte) (map[string]string, bool) {
	wide := false
	base := 0
	scale := 1
	var magic []byte

	switch {
	case bytes.HasPrefix(blob, []byte{0xff, 0xfe}):
		wide = true
		base = 2
		scale = 2
		magic = encodeUTF16LE("mfg.data")
	case bytes.HasPrefix(blob, []byte("mfg.data")):
		magic = []byte("mfg.data")
	default:
		return nil, false
	}

	countOff := base + 8*scale
	if len(blob) < countOff+4 || !bytes.Equal(blob[base:base+len(magic)], magic) {
		return nil, false
	}

	count := int(min(binary.LittleEndian.Uint32(blob[countOff:countOff+4]), sercommSlots))
	table := base + sercommTblOff*scale
	stride := sercommSlotLen * scale

	slots := make([]string, 0, count)
	for idx := 0; idx < count; idx++ {
		start := table + idx*stride
		if start >= len(blob) {
			break
		}
		end := min(start+stride, len(blob))
		slots = append(slots, decodeSercommSlot(blob[start:end], wide))
	}

	data := map[string]string{"odm": "Sercomm"}
	ssidIdx := -1
	for idx, val := range slots {
		if val == "" {
			continue
		}
		switch {
		case slotModelRe.MatchString(val):
			data["device_model"] = val
		case slotSerialRe.MatchString(val):
			if _, exists := data["sn"]; !exists {
				data["sn"] = val
			}
		case slotSSIDRe.MatchString(val) && data["WiFi-SSID"] == "":
			data["WiFi-SSID"] = val
			ssidIdx = idx
		default:
			data[fmt.Sprintf("mfg_slot_%d", idx)] = val
		}
	}

	if ssidIdx >= 0 && ssidIdx+1 < len(slots) {
		key := slots[ssidIdx+1]
		if len(key) >= 8 && len(key) <= 63 {
			data["WiFi-Password"] = key
			delete(data, fmt.Sprintf("mfg_slot_%d", ssidIdx+1))
		}
	}
	return data, true
}

func decodeSercommSlot(raw []byte, wide bool) string {
	if wide {
		u16s := make([]uint16, 0, len(raw)/2)
		for i := 0; i+1 < len(raw); i += 2 {
			u := binary.LittleEndian.Uint16(raw[i : i+2])
			if u == 0 {
				break
			}
			u16s = append(u16s, u)
		}
		s := strings.ReplaceAll(string(utf16.Decode(u16s)), "\uffff", "")
		s = strings.TrimSpace(s)
		if !isPrintableASCII(s) {
			return ""
		}
		return s
	}

	if i := bytes.IndexByte(raw, 0); i >= 0 {
		raw = raw[:i]
	}
	if len(raw) == 0 || len(bytes.Trim(raw, "\xff")) == 0 {
		return ""
	}
	s := strings.TrimSpace(string(raw))
	if !isPrintableASCII(s) {
		return ""
	}
	return s
}

func parseTelpa(blob []byte) (map[string]string, bool) {
	loc := telpaSerialRe.FindIndex(blob)
	if loc == nil {
		return nil, false
	}
	data := map[string]string{
		"odm": "Telpa",
		"sn":  string(blob[loc[0]:loc[1]]),
	}
	if ssid := telpaText(blob, loc[1], telpaSSIDBytes); ssid != "" {
		data["WiFi-SSID"] = ssid
		key := telpaText(blob, loc[1]+telpaSSIDBytes, telpaKeyBytes)
		if len(key) >= 8 && len(key) <= 63 {
			data["WiFi-Password"] = key
		}
	}
	if m := modelASCIIRe.Find(blob); m != nil {
		data["device_model"] = string(m)
	}
	return data, true
}

func telpaText(blob []byte, start, length int) string {
	if start < 0 || start >= len(blob) || length <= 0 {
		return ""
	}
	end := min(start+length, len(blob))
	s := strings.TrimSpace(string(blob[start:end]))
	if !isPrintableASCII(s) {
		return ""
	}
	return s
}

func scanForModel(blob []byte) string {
	if m := modelASCIIRe.Find(blob); m != nil {
		return string(m)
	}
	if m := modelWideRe.Find(blob); m != nil {
		u16s := make([]uint16, 0, len(m)/2)
		for i := 0; i+1 < len(m); i += 2 {
			u16s = append(u16s, binary.LittleEndian.Uint16(m[i:i+2]))
		}
		return string(utf16.Decode(u16s))
	}
	return ""
}

func encodeUTF16LE(s string) []byte {
	u16s := utf16.Encode([]rune(s))
	out := make([]byte, len(u16s)*2)
	for i, u := range u16s {
		binary.LittleEndian.PutUint16(out[i*2:i*2+2], u)
	}
	return out
}

func isPrintableASCII(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 32 || s[i] >= 127 {
			return false
		}
	}
	return true
}

func setNonEmpty(dst map[string]string, key, val string) {
	if val != "" {
		dst[key] = val
	}
}
