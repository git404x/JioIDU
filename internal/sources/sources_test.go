package sources

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"jioidu/internal/logx"
)

func TestLoadRepositorySourcesJSON(t *testing.T) {
	cfg, path, err := Load(filepath.Join("..", "..", "sources.json"))
	if err != nil {
		t.Fatalf("Load sources.json: %v", err)
	}
	if path == "" || len(cfg.Models) != 3 {
		t.Fatalf("expected 3 models in sources.json, got %d", len(cfg.Models))
	}
	k, spec, ok := cfg.FindByAlias("JIDU6201")
	if !ok || k != "6j01" || spec.ArchFamily != "mediatek" {
		t.Fatalf("alias resolution failed: ok=%t key=%q spec=%+v", ok, k, spec)
	}
}

func TestUpdateSourcesAgainstMockDiscovery(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/versions.json":
			_, _ = w.Write([]byte(`{"stable_version":"25.12.99"}`))
		case "/releases/25.12.99/targets/mediatek/filogic/profiles.json":
			_, _ = w.Write([]byte(`{"profiles":{"jiorouter_ax6000-jidu6j01":{"images":[{"filesystem":"initramfs","name":"init.bin","sha256":"` + "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" + `","size":1024,"type":"kernel"},{"filesystem":"squashfs","name":"sys.bin","sha256":"` + "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" + `","size":2048,"type":"sysupgrade"}]}}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	tmp := filepath.Join(t.TempDir(), "sources.json")
	raw := map[string]any{
		"schema_version": 1,
		"discovery": map[string]any{
			"openwrt_versions_url":          srv.URL + "/versions.json",
			"openwrt_profiles_url_template": srv.URL + "/releases/{version}/targets/{target}/profiles.json",
			"openwrt_file_url_template":     srv.URL + "/releases/{version}/targets/{target}/{name}",
		},
		"defaults":      map[string]any{"stock_router_url": "https://192.168.31.1"},
		"compatibility": map[string]any{},
		"nand_geometry": map[string]any{},
		"models": map[string]any{
			"6j01": map[string]any{
				"title":       "Test",
				"arch_family": "mediatek",
				"aliases":     []string{"JIDU6201"},
				"openwrt": map[string]any{
					"target":  "mediatek/filogic",
					"profile": "jiorouter_ax6000-jidu6j01",
					"version": "25.12.7",
					"images":  map[string]any{},
				},
				"boot": map[string]any{"strategy": "fixed_ubi2"},
			},
		},
	}
	b, _ := json.Marshal(raw)
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		t.Fatal(err)
	}

	changed, err := Update(context.Background(), logx.Nop(), tmp, false)
	if err != nil {
		t.Fatalf("Update failed: %v", err)
	}
	if !changed {
		t.Fatal("expected changed=true")
	}
	updated, _, err := Load(tmp)
	if err != nil {
		t.Fatal(err)
	}
	if updated.Models["6j01"].OpenWrt.Version != "25.12.99" || updated.Models["6j01"].OpenWrt.Images["sysupgrade"].Size != 2048 {
		t.Fatalf("unexpected updated entry: %+v", updated.Models["6j01"].OpenWrt)
	}
}

func TestLoadValidationAndFallbackMirror(t *testing.T) {
	cfg, _, err := Load(filepath.Join("..", "..", "sources.json"))
	if err != nil {
		t.Fatal(err)
	}
	if g, ok := cfg.GeomForModel("JIDU6201"); !ok || g.PEBBytes != 131072 {
		t.Fatalf("GeomForModel(JIDU6201) = (%+v, %t)", g, ok)
	}
	if _, ok := cfg.GeomForModel("6j11"); ok {
		t.Fatal("expected no mediatek NAND geometry for 6j11")
	}

	// Bad schema version fails Load.
	badFile := filepath.Join(t.TempDir(), "bad.json")
	_ = os.WriteFile(badFile, []byte(`{"schema_version":99,"defaults":{"stock_router_url":"https://192.168.31.1"},"models":{"m":{"openwrt":{"target":"t"},"boot":{"strategy":"fixed_ubi2"}}}}`), 0o644)
	if _, _, err := Load(badFile); err == nil {
		t.Fatal("expected schema_version error")
	}

	// Unknown nand_geometry fails Load.
	_ = os.WriteFile(badFile, []byte(`{"schema_version":1,"defaults":{"stock_router_url":"https://192.168.31.1"},"nand_geometry":{},"models":{"m":{"nand_geometry":"missing","openwrt":{"target":"t"},"boot":{"strategy":"fixed_ubi2"}}}}`), 0o644)
	if _, _, err := Load(badFile); err == nil {
		t.Fatal("expected missing nand_geometry error")
	}

	// Test GitHub primary + fallback mirror update (including profile filtering).
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/repos/owner/primary/releases/latest":
			_, _ = w.Write([]byte(`{"tag_name":"v2.0.0","assets":[{"name":"openwrt-qualcommbe-ipq95xx-jiorouter_ax6000-jidu6j11-initramfs-factory.ubi","size":100,"digest":"sha256:1111111111111111111111111111111111111111111111111111111111111111","browser_download_url":"https://example.invalid/factory.ubi"}]}`))
		case "/repos/owner/mirror/releases/tags/fw-2026.10":
			_, _ = w.Write([]byte(`{"tag_name":"fw-2026.10","assets":[{"name":"openwrt-jidu6j01-initramfs-uImage.itb","size":999,"digest":"sha256:9999999999999999999999999999999999999999999999999999999999999999","browser_download_url":"https://example.invalid/wrong.itb"},{"name":"openwrt-qualcommbe-ipq95xx-jiorouter_ax6000-jidu6j11-initramfs-uImage.itb","size":200,"digest":"sha256:2222222222222222222222222222222222222222222222222222222222222222","browser_download_url":"https://example.invalid/init.itb"}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	fbFile := filepath.Join(t.TempDir(), "fb.json")
	_ = os.WriteFile(fbFile, []byte(`{
  "schema_version": 1,
  "discovery": {
    "github_latest_api_template": "`+srv.URL+`/repos/{repo}/releases/latest",
    "github_release_api_template": "`+srv.URL+`/repos/{repo}/releases/tags/{tag}"
  },
  "defaults": {"stock_router_url": "https://192.168.31.1"},
  "nand_geometry": {},
  "models": {
    "6j11": {
      "title": "6J11",
      "arch_family": "qualcomm",
      "openwrt": {
        "target": "qualcommbe/ipq95xx",
        "profile": "jiorouter_ax6000-jidu6j11",
        "version": "v1.0.0",
        "github_repo": "owner/primary",
        "release_tag": "v1.0.0",
        "fallback_mirror_repo": "owner/mirror",
        "fallback_tag": "fw-2026.10",
        "images": {}
      },
      "boot": {"strategy": "ab_cmdline_rootfs"}
    }
  }
}`), 0o644)

	changed, err := Update(context.Background(), logx.Nop(), fbFile, false)
	if err != nil || !changed {
		t.Fatalf("Update failed: changed=%t err=%v", changed, err)
	}
	reloaded, _, err := Load(fbFile)
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.Models["6j11"].OpenWrt.Images["initramfs"] == nil || reloaded.Models["6j11"].OpenWrt.Images["initramfs"].Size != 200 {
		t.Fatalf("expected 6j11 initramfs from fallback mirror, got %+v", reloaded.Models["6j11"].OpenWrt.Images)
	}
}
