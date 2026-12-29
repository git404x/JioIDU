package wcgi

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"jioidu/internal/logx"
	"jioidu/internal/sources"
)

func TestInjectorBudgetAndEncoding(t *testing.T) {
	inj := NewInjector("Aa1", "/a")
	dl, err := inj.Download("192.168.31.51")
	if err != nil {
		t.Fatalf("Download failed: %v", err)
	}
	if len(dl) > PasswordMax || strings.Contains(dl, " ") || strings.Contains(dl, "|") {
		t.Fatalf("invalid download payload: %q", dl)
	}
	ex, err := inj.Execute()
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}
	if ex != "Aa1$(sh${IFS}/a)" {
		t.Fatalf("unexpected execute payload: %q", ex)
	}
	if _, err := NewInjector("Aa", "/a").Encode("echo hi | cat"); err == nil {
		t.Fatal("expected pipe character rejection")
	}
	if _, err := NewInjector("Aa1", "/a").Encode("curl 192.168.100.200/too-long-path"); err == nil {
		t.Fatal("expected length overflow rejection")
	}
}

func TestCheckAgainstMockWCGI(t *testing.T) {
	cfg, _, err := sources.Load(filepath.Join("..", "..", "sources.json"))
	if err != nil {
		t.Fatal(err)
	}
	makeSrv := func(fw string, dosOK bool) *httptest.Server {
		return httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var req struct {
				Method string `json:"method"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			w.Header().Set("Content-Type", "application/json")
			switch req.Method {
			case "getFirmwareDetails":
				_ = json.NewEncoder(w).Encode(map[string]any{"status": "OK", "results": map[string]any{"firmwareVersion": fw}})
			case "getDosPreventions":
				if dosOK {
					_ = json.NewEncoder(w).Encode(map[string]any{"status": "OK"})
				} else {
					_ = json.NewEncoder(w).Encode(map[string]any{"status": "ERR", "code": "ERR_NOT_FOUND"})
				}
			}
		}))
	}

	s1 := makeSrv("JIO_JIDU6J01_R3.2.0", true)
	defer s1.Close()
	api1, _ := NewApi(s1.URL, cfg, logx.Nop())
	api1.Device = &Device{Model: "JIDU6201", Family: "mediatek"}
	v1 := Check(context.Background(), cfg, api1)
	if !v1.Unlockable() || v1.MethodClosed || !v1.DosAvailable {
		t.Fatalf("expected fully unlockable verdict: %+v", v1)
	}

	s2 := makeSrv("JIO_JIDU6J01_R3.2.3", true)
	defer s2.Close()
	api2, _ := NewApi(s2.URL, cfg, logx.Nop())
	api2.Device = &Device{Model: "JIDU6201", Family: "mediatek"}
	v2 := Check(context.Background(), cfg, api2)
	if !v2.MethodClosed || !v2.DosAvailable || !v2.Unlockable() {
		t.Fatalf("expected DoS-only unlockable verdict: %+v", v2)
	}
}

func TestBreezeRoundTrip(t *testing.T) {
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("openssl unavailable")
	}
	cfg, _, err := sources.Load(filepath.Join("..", "..", "sources.json"))
	if err != nil {
		t.Fatal(err)
	}

	work := t.TempDir()
	tree := filepath.Join(work, "tree")
	_ = os.MkdirAll(filepath.Join(tree, "etc", "config"), 0o755)
	_ = os.WriteFile(filepath.Join(tree, "etc", "shadow"), []byte("root:*:0:0:99999:7:::\n"), 0o600)
	_ = os.WriteFile(filepath.Join(tree, "etc", "rc.local"), []byte("#!/bin/sh\nexit 0\n"), 0o755)
	_ = os.WriteFile(filepath.Join(tree, "etc", "config", "firewall"), []byte("config include\n\toption path '/etc/firewall.user'\n"), 0o644)

	rawGz := filepath.Join(work, "raw.tar.gz")
	if err := packTarGzRoot(tree, rawGz); err != nil {
		t.Fatal(err)
	}
	encSrc := filepath.Join(work, "enc.tar.gz")
	if err := opensslCrypt(context.Background(), logx.Nop(), false, cfg.Defaults.StockBackupKey, rawGz, encSrc); err != nil {
		t.Fatal(err)
	}

	encOut := filepath.Join(work, "mod.tar.gz")
	_, err = Breeze(context.Background(), cfg, BreezeOptions{
		Source:       encSrc,
		Out:          encOut,
		RootPassword: "TestPassword99",
		Salt:         "AbCdEf12",
	}, logx.Nop())
	if err != nil {
		t.Fatalf("Breeze failed: %v", err)
	}

	verifyGz := filepath.Join(work, "dec.tar.gz")
	if err := opensslCrypt(context.Background(), logx.Nop(), true, cfg.Defaults.StockBackupKey, encOut, verifyGz); err != nil {
		t.Fatal(err)
	}
	f, _ := os.Open(verifyGz)
	defer f.Close()
	gr, _ := gzip.NewReader(f)
	defer gr.Close()
	tr := tar.NewReader(gr)
	var shadowOK bool
	for {
		hdr, err := tr.Next()
		if err != nil {
			break
		}
		if hdr.Uid != 0 || hdr.Gid != 0 {
			t.Fatalf("non-root entry in breeze archive: %s (%d:%d)", hdr.Name, hdr.Uid, hdr.Gid)
		}
		if strings.HasSuffix(hdr.Name, "etc/shadow") {
			var b strings.Builder
			buf := make([]byte, 512)
			for {
				n, rerr := tr.Read(buf)
				b.Write(buf[:n])
				if rerr != nil {
					break
				}
			}
			shadowOK = strings.HasPrefix(b.String(), "root:$1$AbCdEf12$")
		}
	}
	if !shadowOK {
		t.Fatal("missing updated MD5 root password hash in etc/shadow")
	}
}

func TestCallbackTargetSafeHookDestAndUnlockValidation(t *testing.T) {
	if got := callbackTarget("192.168.31.10", 80); got != "192.168.31.10" {
		t.Fatalf("port 80 callbackTarget = %q", got)
	}
	if got := callbackTarget("192.168.31.10", 8080); got != "192.168.31.10:8080" {
		t.Fatalf("port 8080 callbackTarget = %q", got)
	}

	root := t.TempDir()
	evilTarget := t.TempDir()
	if err := os.Symlink(evilTarget, filepath.Join(root, "etc")); err != nil {
		t.Fatal(err)
	}
	if _, err := safeHookDest(root, "etc/dropbear/authorized_keys"); err == nil {
		t.Fatal("expected safeHookDest to block intermediate symlink directory")
	}

	cfg, _, err := sources.Load(filepath.Join("..", "..", "sources.json"))
	if err != nil {
		t.Fatal(err)
	}
	api, _ := NewApi("https://192.168.31.1", cfg, logx.Nop())
	if err := Unlock(context.Background(), cfg, api, UnlockOptions{Port: 70000, DryRun: true}, logx.Nop()); err == nil {
		t.Fatal("expected invalid port error")
	}
	if err := Unlock(context.Background(), cfg, api, UnlockOptions{Port: 80, KeyPath: "/nonexistent/key", DryRun: true}, logx.Nop()); err == nil {
		t.Fatal("expected missing key error even on dry-run")
	}
}
