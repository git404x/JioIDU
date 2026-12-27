package mfg

import (
	"bytes"
	"encoding/binary"
	"reflect"
	"slices"
	"testing"
)

func TestPartitionFilename(t *testing.T) {
	cases := []struct {
		part Partition
		want string
	}{
		{Partition{Device: "mtd7", Size: 0x200000, Name: "MFG"}, "mtd7_MFG.bin"},
		{Partition{Device: "mtd8", Size: 0x100000, Name: "Jio-Reserved"}, "mtd8_Jio-Reserved.bin"},
		{Partition{Device: "mtd2", Size: 0x80000, Name: "u-boot-env"}, "mtd2_u-boot-env.bin"},
		{Partition{Device: "mtd9", Size: 0x1000, Name: "foo/bar baz:1.0"}, "mtd9_foo_bar_baz_1.0.bin"},
	}
	for _, tc := range cases {
		if got := tc.part.Filename(); got != tc.want {
			t.Errorf("Partition(%+v).Filename() = %q, want %q", tc.part, got, tc.want)
		}
	}
}

func TestParseMTD(t *testing.T) {
	procMTD := "dev:    size   erasesize  name\r\n" +
		"mtd0: 08000000 00020000 \"spi0.0\"\r\n" +
		"mtd1: 00100000 00020000 \"BL2\"\n" +
		"mtd5: 08c00000 00020000 \"ubi\"\n" +
		"mtd6: 05a00000 00020000 \"ubi2\"\n" +
		"mtd7: 00200000 00020000 \"MFG\"\n" +
		"mtd8: 00100000 00020000 \"Jio Reserved\"\n" +
		"badline without colon\n" +
		"mtdX: nothex 00020000 \"bad\"\n"

	got := ParseMTD(procMTD)
	want := []Partition{
		{Device: "mtd0", Size: 0x08000000, Name: "spi0.0"},
		{Device: "mtd1", Size: 0x00100000, Name: "BL2"},
		{Device: "mtd5", Size: 0x08c00000, Name: "ubi"},
		{Device: "mtd6", Size: 0x05a00000, Name: "ubi2"},
		{Device: "mtd7", Size: 0x00200000, Name: "MFG"},
		{Device: "mtd8", Size: 0x00100000, Name: "Jio Reserved"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ParseMTD mismatch:\n got: %+v\nwant: %+v", got, want)
	}
	if got[4].Filename() != "mtd7_MFG.bin" {
		t.Fatalf("unexpected filename for mtd7: %s", got[4].Filename())
	}
}

func TestInfoToEnvLines(t *testing.T) {
	info := Info{
		"factory_mode":        "0",
		"zzz_extra":           "last",
		"mfg_slot_0":          "010",
		"odm":                 "Alpha",
		"device_model":        "JIDU6101",
		"WiFi-SSID":           "AirFiber-1234",
		"WiFi-Password":       "Pass12345",
		"WiFi5-Password":      "Pass5G123",
		"WiFi5-SSID":          "AirFiber-1234_5G",
		"uboot_user_name":     "admin",
		"uboot_user_password": "ubootpw",
		"web_user_name":       "admin",
		"web_user_password":   "webpw",
		"acs_pre_password":    "acspw",
		"sn":                  "RS1234567890123",
		"mac":                 "aa:bb:cc:dd:ee:ff",
		"ascii_mac":           "AABBCCDDEEFF",
		"OUI":                 "AABBCC",
		"hardware_version":    "V1.0",
		"hw_id":               "HW6101",
		"wanmode":             "dhcp",
		"secure_boot":         "1",
		"empty_ignored":       "",
	}
	want := []string{
		"odm=Alpha",
		"device_model=JIDU6101",
		"WiFi-SSID=AirFiber-1234",
		"WiFi-Password=Pass12345",
		"WiFi5-Password=Pass5G123",
		"WiFi5-SSID=AirFiber-1234_5G",
		"uboot_user_name=admin",
		"uboot_user_password=ubootpw",
		"web_user_name=admin",
		"web_user_password=webpw",
		"acs_pre_password=acspw",
		"sn=RS1234567890123",
		"mac=aa:bb:cc:dd:ee:ff",
		"ascii_mac=AABBCCDDEEFF",
		"OUI=AABBCC",
		"hardware_version=V1.0",
		"hw_id=HW6101",
		"wanmode=dhcp",
		"secure_boot=1",
		"factory_mode=0",
		"mfg_slot_0=010",
		"zzz_extra=last",
	}
	got := info.ToEnvLines()
	if !slices.Equal(got, want) {
		t.Fatalf("ToEnvLines mismatch:\n got: %v\nwant: %v", got, want)
	}
}

func TestParseBlobAlpha(t *testing.T) {
	blob := make([]byte, 0x100)
	copy(blob[0:6], []byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55})
	copy(blob[6:11], "Alpha")
	copy(blob[0x10:], "RS9988776655443")
	copy(blob[0x1F:], "AirFiber-Alpha1\x00")
	copy(blob[0x37:], "AlphaSecretPass!\x00")
	copy(blob[0x6E:], "REV_A1\x00")
	copy(blob[0x85:], "JIDU6101\x00")
	copy(blob[0x91:], "001122334455\x00")
	copy(blob[0xA2:], "PPPOE\x00")
	copy(blob[0xB4:], "ALPHA_HW_01\x00")

	got := ParseBlob(blob)
	want := map[string]string{
		"odm":              "Alpha",
		"mac":              "00:11:22:33:44:55",
		"sn":               "RS9988776655443",
		"WiFi-SSID":        "AirFiber-Alpha1",
		"WiFi-Password":    "AlphaSecretPass!",
		"hardware_version": "REV_A1",
		"device_model":     "JIDU6101",
		"ascii_mac":        "001122334455",
		"wanmode":          "PPPOE",
		"hw_id":            "ALPHA_HW_01",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Alpha ParseBlob mismatch:\n got: %+v\nwant: %+v", got, want)
	}

	// Short blob < 0xc4 must not panic or match Alpha.
	short := append([]byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}, []byte("Alpha")...)
	if gotShort := ParseBlob(short); gotShort["odm"] == "Alpha" {
		t.Fatalf("short blob matched Alpha unexpectedly: %+v", gotShort)
	}

	// Erased MAC (0xff*6) and erased field (0xff) are ignored cleanly.
	erased := make([]byte, 0xc4)
	for i := range erased {
		erased[i] = 0xff
	}
	copy(erased[6:11], "Alpha")
	copy(erased[0x85:], "JIDU6201\x00")
	gotErased := ParseBlob(erased)
	if _, hasMAC := gotErased["mac"]; hasMAC {
		t.Fatalf("expected erased MAC to be omitted, got %q", gotErased["mac"])
	}
	if gotErased["odm"] != "Alpha" || gotErased["device_model"] != "JIDU6201" {
		t.Fatalf("unexpected erased Alpha parse: %+v", gotErased)
	}
}

func TestParseBlobSkyworth(t *testing.T) {
	var buf bytes.Buffer
	buf.WriteString("\x00\x01\x02")
	buf.WriteString("device_model=JIDU6701\n")
	buf.WriteString("WiFi-SSID=AirFiber-Sky99\r\n")
	buf.WriteString("WiFi-Password=SkyworthKey123\x00")
	buf.WriteString("uboot_user_name=ubootadmin\n")
	buf.WriteString("uboot_user_password=UbootSecret!\n")
	buf.WriteString("mac=aa:bb:cc:11:22:33\n")
	buf.WriteString("empty_key=\n")
	buf.Write(bytes.Repeat([]byte{0xff}, 64))

	got := ParseBlob(buf.Bytes())
	want := map[string]string{
		"odm":                 "Skyworth",
		"device_model":        "JIDU6701",
		"WiFi-SSID":           "AirFiber-Sky99",
		"WiFi-Password":       "SkyworthKey123",
		"uboot_user_name":     "ubootadmin",
		"uboot_user_password": "UbootSecret!",
		"mac":                 "aa:bb:cc:11:22:33",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Skyworth ParseBlob mismatch:\n got: %+v\nwant: %+v", got, want)
	}

	// Arbitrary KEY=VALUE without WiFi-SSID or device_model must NOT match Skyworth.
	notSky := ParseBlob([]byte("foo=bar\nbaz=qux\n"))
	if notSky["odm"] == "Skyworth" {
		t.Fatalf("unexpected Skyworth match without anchor key: %+v", notSky)
	}
}

func buildSercommBlob(entries []string, wide bool) []byte {
	scale := 1
	if wide {
		scale = 2
	}
	stride := sercommSlotLen * scale
	var out bytes.Buffer
	if wide {
		out.Write([]byte{0xff, 0xfe})
		out.Write(encodeUTF16LE("mfg.data"))
	} else {
		out.WriteString("mfg.data")
	}
	var cnt [4]byte
	binary.LittleEndian.PutUint32(cnt[:], uint32(len(entries)))
	out.Write(cnt[:])

	base := 0
	if wide {
		base = 2
	}
	tableStart := base + sercommTblOff*scale
	if pad := tableStart - out.Len(); pad > 0 {
		out.Write(make([]byte, pad))
	}

	for _, entry := range entries {
		slot := make([]byte, stride)
		if entry == "" {
			for i := range slot {
				slot[i] = 0xff
			}
		} else if wide {
			copy(slot, encodeUTF16LE(entry))
		} else {
			copy(slot, entry)
		}
		out.Write(slot)
	}
	return out.Bytes()
}

func TestParseBlobSercommASCIIAndWide(t *testing.T) {
	rows := []string{
		"010",
		"RSABCDEF0123456",
		"I.DVS00A0000",
		"GxTEbl6DK6XiNsYr",
		"AirFiber-Test01",
		"2ue2n5p2P8npCpeC",
		"*q7:zn]E]X?]D4Y0",
		"",
		"JIDU6401",
	}

	for _, wide := range []bool{false, true} {
		blob := buildSercommBlob(rows, wide)
		got := ParseBlob(blob)
		if got["odm"] != "Sercomm" {
			t.Fatalf("wide=%t: odm=%q, want Sercomm", wide, got["odm"])
		}
		if got["WiFi-SSID"] != "AirFiber-Test01" {
			t.Fatalf("wide=%t: WiFi-SSID=%q", wide, got["WiFi-SSID"])
		}
		if got["WiFi-Password"] != "2ue2n5p2P8npCpeC" {
			t.Fatalf("wide=%t: WiFi-Password=%q", wide, got["WiFi-Password"])
		}
		if got["sn"] != "RSABCDEF0123456" {
			t.Fatalf("wide=%t: sn=%q", wide, got["sn"])
		}
		if got["device_model"] != "JIDU6401" {
			t.Fatalf("wide=%t: device_model=%q", wide, got["device_model"])
		}
		if _, exists := got["mfg_slot_5"]; exists {
			t.Fatalf("wide=%t: mfg_slot_5 should have been consumed as WiFi-Password", wide)
		}
		if got["mfg_slot_0"] != "010" || got["mfg_slot_6"] != "*q7:zn]E]X?]D4Y0" {
			t.Fatalf("wide=%t: unexpected unmapped slots: %+v", wide, got)
		}
	}

	// Huge count (erased flash 0xffffffff) and truncated blob must not panic.
	trunc := append([]byte("mfg.data"), []byte{0xff, 0xff, 0xff, 0xff}...)
	if got := ParseBlob(trunc); got["odm"] != "Sercomm" {
		t.Fatalf("truncated Sercomm failed: %+v", got)
	}
}

func TestParseBlobTelpa(t *testing.T) {
	blob := bytes.Join([][]byte{
		[]byte("G01234567"),
		[]byte("RS1234567890123"),
		[]byte("AirFiber-Telpa1"),
		[]byte("TelpaPass1234567"),
		[]byte("\x00\x00JIDU6801\x00\x00"),
	}, nil)

	got := ParseBlob(blob)
	want := map[string]string{
		"odm":           "Telpa",
		"sn":            "RS1234567890123",
		"WiFi-SSID":     "AirFiber-Telpa1",
		"WiFi-Password": "TelpaPass1234567",
		"device_model":  "JIDU6801",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Telpa ParseBlob mismatch:\n got: %+v\nwant: %+v", got, want)
	}

	// RT serial prefix with short/missing key (<8 chars) omits WiFi-Password cleanly.
	shortKey := []byte("RT1234567890123JioRouter-00001short")
	gotShort := ParseBlob(shortKey)
	if gotShort["odm"] != "Telpa" || gotShort["sn"] != "RT1234567890123" || gotShort["WiFi-SSID"] != "JioRouter-00001" {
		t.Fatalf("unexpected short-key Telpa parse: %+v", gotShort)
	}
	if _, hasPW := gotShort["WiFi-Password"]; hasPW {
		t.Fatalf("short key (<8) should not be stored as WiFi-Password: %+v", gotShort)
	}
}

func TestParseBlobFallbackModelScan(t *testing.T) {
	// Wide UTF-16LE model embedded in unreadable dump starting with BOM.
	var wideJunk bytes.Buffer
	wideJunk.Write([]byte{0xff, 0xfe})
	wideJunk.Write(bytes.Repeat([]byte("junk"), 8))
	wideJunk.Write(make([]byte, 64))
	wideJunk.Write(encodeUTF16LE("JIDU6101"))
	wideJunk.Write(make([]byte, 32))

	gotWide := ParseBlob(wideJunk.Bytes())
	if gotWide["device_model"] != "JIDU6101" || gotWide["odm"] != "" {
		t.Fatalf("wide fallback mismatch: %+v", gotWide)
	}

	// ASCII model embedded in unreadable dump.
	gotASCII := ParseBlob([]byte("\xde\xad\xbe\xefJIDU6201\xff\xff"))
	if gotASCII["device_model"] != "JIDU6201" || gotASCII["odm"] != "" {
		t.Fatalf("ASCII fallback mismatch: %+v", gotASCII)
	}

	// Empty / all-0xff yields empty map.
	if gotEmpty := ParseBlob(bytes.Repeat([]byte{0xff}, 128)); len(gotEmpty) != 0 {
		t.Fatalf("expected empty map for erased blob, got %+v", gotEmpty)
	}
}

func TestParseBlobFallbackMACExtractors(t *testing.T) {
	// 1. JIDU6401 Sercomm binary MAC fallback at 0x20..0x26.
	sercommBlob := buildSercommBlob([]string{
		"010",
		"RSABCDEF0123456",
		"AirFiber-Test01",
		"2ue2n5p2P8npCpeC",
		"JIDU6401",
	}, false)
	copy(sercommBlob[0x20:0x26], []byte{0xd4, 0x5d, 0x64, 0x11, 0x22, 0x33})
	got6401 := ParseBlob(sercommBlob)
	if got6401["mac"] != "d4:5d:64:11:22:33" {
		t.Fatalf("JIDU6401 fallback mac = %q, want d4:5d:64:11:22:33", got6401["mac"])
	}

	// Non-clobbering: Alpha with JIDU6401 keeps its 0x00..0x06 MAC rather than reading 0x20.
	alpha6401 := make([]byte, 0x100)
	copy(alpha6401[0:6], []byte{0x10, 0x20, 0x30, 0x40, 0x50, 0x60})
	copy(alpha6401[6:11], "Alpha")
	copy(alpha6401[0x1F:], "AirFiber-Alpha\x00")
	copy(alpha6401[0x85:], "JIDU6401\x00")
	gotAlpha6401 := ParseBlob(alpha6401)
	if gotAlpha6401["mac"] != "10:20:30:40:50:60" {
		t.Fatalf("existing mac clobbered on Alpha JIDU6401: %q", gotAlpha6401["mac"])
	}

	// 2. JIDU6601 ASCII MAC fallback scanning 32 bytes from 0x1d0.
	cases6601 := []struct {
		name    string
		payload string
		wantMAC string
	}{
		{"colon_upper", "\x00\x00AA:BB:CC:DD:EE:FF\x00", "aa:bb:cc:dd:ee:ff"},
		{"hyphen_mixed", "mac=12-34-56-AB-CD-EF", "12:34:56:ab:cd:ef"},
		{"dot_lower", "00.11.22.aa.bb.cc", "00:11:22:aa:bb:cc"},
		{"hex12", "  A0B1C2D3E4F5  ", "a0:b1:c2:d3:e4:f5"},
		{"all_zero_ignored", "00:00:00:00:00:00", ""},
		{"too_long_hex_ignored", "00112233445566778899AABBCCDDE", ""},
	}
	for _, tc := range cases6601 {
		t.Run(tc.name, func(t *testing.T) {
			blob := make([]byte, 0x1d0+32)
			copy(blob[0x10:], "JIDU6601")
			copy(blob[0x1d0:], tc.payload)
			got := ParseBlob(blob)
			if got["mac"] != tc.wantMAC {
				t.Fatalf("JIDU6601 (%s): mac=%q, want %q", tc.name, got["mac"], tc.wantMAC)
			}
		})
	}

	// Exact minimum boundary len(blob) == 0x1d0+17 succeeds, and 0x1d0+16 skips cleanly.
	minBlob := make([]byte, 0x1d0+17)
	copy(minBlob[0x10:], "JIDU6601")
	copy(minBlob[0x1d0:], "AA:BB:CC:11:22:33")
	if got := ParseBlob(minBlob); got["mac"] != "aa:bb:cc:11:22:33" {
		t.Fatalf("JIDU6601 min boundary mac=%q", got["mac"])
	}
	shortBlob := make([]byte, 0x1d0+16)
	copy(shortBlob[0x10:], "JIDU6601")
	copy(shortBlob[0x1d0:], "aabbcc112233")
	if got := ParseBlob(shortBlob); got["mac"] != "" {
		t.Fatalf("JIDU6601 below 0x1d0+17 should not extract mac, got %q", got["mac"])
	}

	// Non-clobbering: Skyworth JIDU6601 keeps its explicit mac= key.
	sky6601 := make([]byte, 0x1d0+32)
	copy(sky6601, "device_model=JIDU6601\nmac=02:03:04:05:06:07\n")
	copy(sky6601[0x1d0:], "AA:BB:CC:DD:EE:FF")
	if got := ParseBlob(sky6601); got["mac"] != "02:03:04:05:06:07" {
		t.Fatalf("existing mac clobbered on Skyworth JIDU6601: %q", got["mac"])
	}
}
