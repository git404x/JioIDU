package sources

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/git404x/JioIDU/internal/logx"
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
