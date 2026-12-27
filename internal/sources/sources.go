// Package sources manages externalized hardware/firmware metadata in sources.json
// and provides a live upstream updater (OpenWrt versions/profiles JSON & GitHub Releases API).
package sources

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"jioidu/internal/logx"
	"jioidu/internal/sysx"
)

type Config struct {
	SchemaVersion int                     `json:"schema_version"`
	UpdatedAt     string                  `json:"updated_at"`
	Discovery     DiscoveryConfig         `json:"discovery"`
	Defaults      DefaultsConfig          `json:"defaults"`
	Compatibility map[string]CompatWindow `json:"compatibility"`
	NANDGeometry  map[string]NANDGeom     `json:"nand_geometry"`
	Models        map[string]*ModelSpec   `json:"models"`
}

type DiscoveryConfig struct {
	OpenWrtVersionsURL         string `json:"openwrt_versions_url"`
	OpenWrtProfilesURLTemplate string `json:"openwrt_profiles_url_template"`
	OpenWrtFileURLTemplate     string `json:"openwrt_file_url_template"`
	GitHubReleaseAPITemplate   string `json:"github_release_api_template"`
	GitHubLatestAPITemplate    string `json:"github_latest_api_template"`
}

type DefaultsConfig struct {
	StockRouterURL       string   `json:"stock_router_url"`
	StockHost            string   `json:"stock_host"`
	OpenWrtInitHost      string   `json:"openwrt_init_host"`
	OpenWrtLanHost       string   `json:"openwrt_lan_host"`
	FactoryAdminPassword string   `json:"factory_admin_password"`
	StockBackupKey       string   `json:"stock_backup_key"`
	StagingPath          string   `json:"staging_path"`
	BreezeOutput         string   `json:"breeze_output"`
	BreezeGuidePath      string   `json:"breeze_guide_path"`
	DohResolverURL       string   `json:"doh_resolver_url"`
	BootstrapDNS         []string `json:"bootstrap_dns"`
}

type CompatWindow struct {
	Floor     []int `json:"floor,omitempty"`
	Confirmed []int `json:"confirmed,omitempty"`
	Cutoff    []int `json:"cutoff"`
	Fixed     []int `json:"fixed,omitempty"`
	DosRoute  bool  `json:"dos_route"`
}

type NANDGeom struct {
	PEBBytes     int   `json:"peb_bytes"`
	MinIOBytes   int   `json:"min_io_bytes"`
	SubpageBytes int   `json:"subpage_bytes"`
	VIDOffset    int   `json:"vid_offset"`
	DataOffset   int   `json:"data_offset"`
	MTD6MaxBytes int64 `json:"mtd6_max_bytes"`
}

type ModelSpec struct {
	Title        string      `json:"title"`
	ArchFamily   string      `json:"arch_family"`
	NANDGeometry string      `json:"nand_geometry,omitempty"`
	Aliases      []string    `json:"aliases"`
	OpenWrt      OpenWrtSpec `json:"openwrt"`
	Boot         BootSpec    `json:"boot"`
}

type OpenWrtSpec struct {
	Target             string                 `json:"target"`
	Profile            string                 `json:"profile"`
	Version            string                 `json:"version"`
	FactoryBuilder     string                 `json:"factory_builder,omitempty"`
	GitHubRepo         string                 `json:"github_repo,omitempty"`
	ReleaseTag         string                 `json:"release_tag,omitempty"`
	FallbackMirrorRepo string                 `json:"fallback_mirror_repo,omitempty"`
	FallbackTag        string                 `json:"fallback_tag,omitempty"`
	Images             map[string]*ImageAsset `json:"images"`
}

type ImageAsset struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
	URL    string `json:"url"`
}

type BootSpec struct {
	Strategy        string            `json:"strategy"`
	TargetPartition string            `json:"target_partition,omitempty"`
	SlotA           string            `json:"slot_a,omitempty"`
	SlotB           string            `json:"slot_b,omitempty"`
	Env             map[string]string `json:"env,omitempty"`
	UnsetEnv        []string          `json:"unset_env,omitempty"`
}

func ResolvePath(override string) string {
	if override != "" {
		return override
	}
	if _, err := os.Stat("sources.json"); err == nil {
		return "sources.json"
	}
	if env := os.Getenv("JIOIDU_SOURCES"); env != "" {
		return env
	}
	return "sources.json"
}

func Load(override string) (*Config, string, error) {
	path := ResolvePath(override)
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, "", fmt.Errorf("read %s: %w", path, err)
	}
	var cfg Config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, "", fmt.Errorf("parse %s: %w", path, err)
	}
	if cfg.SchemaVersion != 1 {
		return nil, "", fmt.Errorf("%s unsupported schema_version %d (want 1)", path, cfg.SchemaVersion)
	}
	if strings.TrimSpace(cfg.Defaults.StockRouterURL) == "" {
		return nil, "", fmt.Errorf("%s missing defaults.stock_router_url", path)
	}
	if len(cfg.Models) == 0 {
		return nil, "", fmt.Errorf("%s has no models entries", path)
	}
	for k, m := range cfg.Models {
		if m == nil {
			return nil, "", fmt.Errorf("%s model %q is null", path, k)
		}
		if strings.TrimSpace(m.OpenWrt.Target) == "" || strings.TrimSpace(m.Boot.Strategy) == "" {
			return nil, "", fmt.Errorf("%s model %q missing openwrt.target or boot.strategy", path, k)
		}
		if m.NANDGeometry != "" {
			if _, ok := cfg.NANDGeometry[m.NANDGeometry]; !ok {
				return nil, "", fmt.Errorf("%s model %q references unknown nand_geometry %q", path, k, m.NANDGeometry)
			}
		}
	}
	return &cfg, path, nil
}

// GeomForModel resolves the NAND geometry definition configured for a model key or alias.
func (c *Config) GeomForModel(family string) (NANDGeom, bool) {
	spec, err := c.ResolveModel(family)
	if err != nil {
		var ok bool
		_, spec, ok = c.FindByAlias(family)
		if !ok {
			return NANDGeom{}, false
		}
	}
	geomKey := spec.NANDGeometry
	if geomKey == "" && spec.ArchFamily == "mediatek" {
		geomKey = "mediatek_ubi2"
	}
	if geomKey == "" {
		return NANDGeom{}, false
	}
	g, ok := c.NANDGeometry[geomKey]
	return g, ok
}

func (c *Config) ProfilesDir(override string) string {
	if override != "" {
		return override
	}
	if st, err := os.Stat("profiles"); err == nil && st.IsDir() {
		return "profiles"
	}
	if env := os.Getenv("JIOIDU_PROFILES_DIR"); env != "" {
		return env
	}
	return "profiles"
}

func (c *Config) ResolveModel(family string) (*ModelSpec, error) {
	spec, ok := c.Models[family]
	if !ok {
		return nil, fmt.Errorf("unknown model family %q", family)
	}
	return spec, nil
}

func (c *Config) FindByAlias(deviceModel string) (string, *ModelSpec, bool) {
	for k, spec := range c.Models {
		for _, alias := range spec.Aliases {
			if strings.EqualFold(alias, deviceModel) {
				return k, spec, true
			}
		}
	}
	return "", nil, false
}

func fetchJSON(ctx context.Context, client *http.Client, url string, dst any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "JioIDU-SourcesUpdater/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d for %s", resp.StatusCode, url)
	}
	return json.NewDecoder(resp.Body).Decode(dst)
}

type openwrtVersions struct {
	StableVersion string `json:"stable_version"`
}

type openwrtProfileResp struct {
	Profiles map[string]struct {
		Images []struct {
			Filesystem string `json:"filesystem"`
			Name       string `json:"name"`
			SHA256     string `json:"sha256"`
			Size       int64  `json:"size"`
			Type       string `json:"type"`
		} `json:"images"`
	} `json:"profiles"`
}

type githubReleaseResp struct {
	TagName string `json:"tag_name"`
	Assets  []struct {
		Name               string `json:"name"`
		Size               int64  `json:"size"`
		Digest             string `json:"digest"`
		BrowserDownloadURL string `json:"browser_download_url"`
	} `json:"assets"`
}

func classifyGitHubRole(assetName, profile string) string {
	if profile != "" && strings.Contains(assetName, "jidu") {
		short := strings.TrimPrefix(profile, "jiorouter_ax6000-")
		if !strings.Contains(assetName, profile) && (short == "" || !strings.Contains(assetName, short)) {
			return ""
		}
	}
	switch {
	case strings.Contains(assetName, "factory.ubi"):
		return "factory"
	case strings.Contains(assetName, "smallbuffers"):
		return "smallbuffers"
	case strings.Contains(assetName, "sysupgrade"):
		return "sysupgrade"
	case strings.Contains(assetName, "initramfs-uImage"):
		return "initramfs"
	default:
		return ""
	}
}

// Update refreshes upstream OpenWrt release hashes/URLs and GitHub releases inside sources.json.
func Update(ctx context.Context, log *logx.Logger, srcPath string, checkOnly bool) (bool, error) {
	cfg, resolved, err := Load(srcPath)
	if err != nil {
		return false, err
	}
	if !checkOnly {
		dirCheck, err := os.CreateTemp(filepath.Dir(resolved), ".sources-wcheck-*")
		if err != nil {
			return false, fmt.Errorf("sources target %s directory not writable: %w", resolved, err)
		}
		tmpProbe := dirCheck.Name()
		_ = dirCheck.Close()
		_ = os.Remove(tmpProbe)
	}
	client := &http.Client{Timeout: 30 * time.Second}

	var versions openwrtVersions
	if cfg.Discovery.OpenWrtVersionsURL != "" {
		log.Info("Checking OpenWrt stable version via %s", cfg.Discovery.OpenWrtVersionsURL)
		if err := fetchJSON(ctx, client, cfg.Discovery.OpenWrtVersionsURL, &versions); err != nil {
			return false, fmt.Errorf("fetch openwrt versions: %w", err)
		}
		log.OK("Upstream OpenWrt stable: %s", versions.StableVersion)
	}

	keys := make([]string, 0, len(cfg.Models))
	for k := range cfg.Models {
		keys = append(keys, k)
	}

	type modelChange struct {
		key     string
		changed bool
		summary string
	}
	results, err := sysx.Parallel(ctx, keys, func(cctx context.Context, key string) (modelChange, error) {
		m := cfg.Models[key]
		if m.OpenWrt.Images == nil {
			m.OpenWrt.Images = make(map[string]*ImageAsset)
		}
		if m.OpenWrt.GitHubRepo != "" {
			apiURL := strings.ReplaceAll(cfg.Discovery.GitHubLatestAPITemplate, "{repo}", m.OpenWrt.GitHubRepo)
			var rel githubReleaseResp
			if err := fetchJSON(cctx, client, apiURL, &rel); err != nil {
				return modelChange{}, fmt.Errorf("%s github update: %w", key, err)
			}
			changed := m.OpenWrt.ReleaseTag != rel.TagName
			m.OpenWrt.Version = rel.TagName
			m.OpenWrt.ReleaseTag = rel.TagName
			primaryRoles := make(map[string]bool)
			for _, a := range rel.Assets {
				sha := strings.TrimPrefix(a.Digest, "sha256:")
				role := classifyGitHubRole(a.Name, m.OpenWrt.Profile)
				if role == "" || sha == "" {
					continue
				}
				primaryRoles[role] = true
				prev := m.OpenWrt.Images[role]
				if prev == nil || prev.SHA256 != sha || prev.URL != a.BrowserDownloadURL || prev.Name != a.Name || prev.Size != a.Size {
					changed = true
					m.OpenWrt.Images[role] = &ImageAsset{
						Name: a.Name, SHA256: sha, Size: a.Size, URL: a.BrowserDownloadURL,
					}
				}
			}
			if m.OpenWrt.FallbackMirrorRepo != "" {
				var fbURL string
				if m.OpenWrt.FallbackTag != "" && cfg.Discovery.GitHubReleaseAPITemplate != "" {
					fbURL = strings.NewReplacer("{repo}", m.OpenWrt.FallbackMirrorRepo, "{tag}", m.OpenWrt.FallbackTag).Replace(cfg.Discovery.GitHubReleaseAPITemplate)
				} else if cfg.Discovery.GitHubLatestAPITemplate != "" {
					fbURL = strings.ReplaceAll(cfg.Discovery.GitHubLatestAPITemplate, "{repo}", m.OpenWrt.FallbackMirrorRepo)
				}
				if fbURL != "" {
					var fbRel githubReleaseResp
					if err := fetchJSON(cctx, client, fbURL, &fbRel); err != nil {
						return modelChange{}, fmt.Errorf("%s fallback mirror update: %w", key, err)
					}
					for _, a := range fbRel.Assets {
						sha := strings.TrimPrefix(a.Digest, "sha256:")
						role := classifyGitHubRole(a.Name, m.OpenWrt.Profile)
						if role == "" || sha == "" || primaryRoles[role] {
							continue
						}
						prev := m.OpenWrt.Images[role]
						if prev == nil || prev.SHA256 != sha || prev.URL != a.BrowserDownloadURL || prev.Name != a.Name || prev.Size != a.Size {
							changed = true
							m.OpenWrt.Images[role] = &ImageAsset{
								Name: a.Name, SHA256: sha, Size: a.Size, URL: a.BrowserDownloadURL,
							}
						}
					}
				}
			}
			return modelChange{key: key, changed: changed, summary: fmt.Sprintf("%s -> %s", key, rel.TagName)}, nil
		}

		ver := versions.StableVersion
		if ver == "" {
			ver = m.OpenWrt.Version
		}
		pURL := strings.NewReplacer("{version}", ver, "{target}", m.OpenWrt.Target).Replace(cfg.Discovery.OpenWrtProfilesURLTemplate)
		var prof openwrtProfileResp
		if err := fetchJSON(cctx, client, pURL, &prof); err != nil {
			return modelChange{}, fmt.Errorf("%s profiles update: %w", key, err)
		}
		entry, ok := prof.Profiles[m.OpenWrt.Profile]
		if !ok {
			return modelChange{}, fmt.Errorf("profile %s missing in %s", m.OpenWrt.Profile, pURL)
		}
		changed := m.OpenWrt.Version != ver
		m.OpenWrt.Version = ver
		for _, im := range entry.Images {
			role := ""
			if im.Filesystem == "initramfs" || im.Type == "kernel" {
				role = "initramfs"
			} else if im.Filesystem == "squashfs" || im.Type == "sysupgrade" {
				role = "sysupgrade"
			}
			if role == "" {
				continue
			}
			fURL := strings.NewReplacer("{version}", ver, "{target}", m.OpenWrt.Target, "{name}", im.Name).Replace(cfg.Discovery.OpenWrtFileURLTemplate)
			prev := m.OpenWrt.Images[role]
			if prev == nil || prev.SHA256 != im.SHA256 || prev.URL != fURL || prev.Name != im.Name || prev.Size != im.Size {
				changed = true
				m.OpenWrt.Images[role] = &ImageAsset{Name: im.Name, SHA256: im.SHA256, Size: im.Size, URL: fURL}
			}
		}
		return modelChange{key: key, changed: changed, summary: fmt.Sprintf("%s -> OpenWrt %s", key, ver)}, nil
	})
	if err != nil {
		return false, err
	}

	anyChanged := false
	for _, r := range results {
		log.Info("Checked %s (changed=%t)", r.summary, r.changed)
		if r.changed {
			anyChanged = true
		}
	}
	if !anyChanged || checkOnly {
		return anyChanged, nil
	}

	cfg.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	encoded, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return false, err
	}
	encoded = append(encoded, '\n')
	tmp, err := os.CreateTemp(filepath.Dir(resolved), ".sources-*.json")
	if err != nil {
		return false, err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(encoded); err != nil {
		tmp.Close()
		_ = os.Remove(tmpName)
		return false, err
	}
	_ = tmp.Chmod(0o644)
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return false, err
	}
	if err := os.Rename(tmpName, resolved); err != nil {
		_ = os.Remove(tmpName)
		return false, err
	}
	log.OK("Updated %s cleanly", resolved)
	return true, nil
}
