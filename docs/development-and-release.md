# Development, Testing, Building, and Releasing `jioidu`

This runbook documents local Nix environment setup, full unit/integration test execution, safe offline/router smoke verification, reproducible static builds, and release bundle publishing.

---

## 1. Local Nix Toolchain Setup

`flake.nix` provides a fast declarative `devShell` containing Go, `gopls`, `git`, `fish`, and every external runtime binary (`openssh`, `openssl`, `mtdutils`, `zstd`, `gnutar`, `ethtool`, `iproute2`, `iputils`, `networkmanager`, `iwd`, `curl`):

```sh
# Enter development shell cleanly (sets JIOIDU_SOURCES and JIOIDU_PROFILES_DIR)
nix develop

# Optional for Fish users:
nix develop -c fish
```

Inside `nix develop`, `go` builds directly without rebuilding the entire Nix derivation on each source edit.

---

## 2. Running the Automated Test Suite

Run static analysis, the race-enabled unit suite across all packages, and the full Nix sandbox packaging check:

```sh
# 1. Static vet + full Go test suite with race detector
nix develop -c sh -c 'go vet ./... && go test -count=1 -v -race ./...'

# 2. Pure Nix build + sandboxed unit test checkPhase (matches CI)
nix flake check
```

What the tests verify automatically:
- `cmd/jioidu`: per-leaf `FlagSet` strictness, leading/trailing flag reordering, `--help` (`0`) vs usage errors (`2`), overwrite guards (`--force`), dual-sink log creation, and strict placeholder rejection in `openwrt render`.
- `internal/logx`: unique `CreateTemp` log file permissions (`0600`) and longest-first `>= 2`-char secret redaction.
- `internal/sources`: `sources.json` schema/geometry validation, `GeomForModel` lookup, live/mock discovery updates, and `6j11` fallback-mirror asset filtering.
- `internal/ubi`: FIT magic verification, sysupgrade metadata validation, `PEB`/`MinIO` divisibility checks, `Stat`-before-read bounds, and live `ubinize` CRC-32 verification.
- `internal/openwrt`: Dual-WAN profile validation, `mwan3` `<= 24`-char section enforcement, wireless reconciliation, secret/MAC sanitization, and mock SSH dynamic SQM audit.
- `internal/wcgi`, `internal/backup`, `internal/flash`, `internal/qa`, `internal/mfg`, `internal/sysx`: `/WCGI` compatibility/Breeze round-trip encryption, path/symlink containment, MTK & Qualcomm backup sanity, parameterized Stage-1 script generation, and QA parsers/burn-in checks.

---

## 3. Safe Non-Destructive Smoke Testing

Before running any write command against real hardware, verify behavior cleanly with `--dry-run`, `--check-only`, or `--download-only`:

```sh
# Inspect upstream firmware discovery without modifying sources.json
nix run .# -- sources update --check-only

# Preview hardware QA (auto-detects wired/wireless NICs unless --iface is set)
nix run .# -- qa port lan1 --dry-run
nix run .# -- qa wifi --filter JIDU --dry-run

# Preview stock /WCGI unlock & offline breeze encryption
nix run .# -- stock check --url https://192.168.31.1
nix run .# -- stock unlock --url https://192.168.31.1 --key ~/.ssh/idu_rsa --dry-run

# Preview archival backup & validate/download OpenWrt images + factory.ubi
nix run .# -- backup --host 192.168.31.1 --dry-run
nix run .# -- flash 6j01 --dry-run
nix run .# -- flash 6j01 --download-only

# Read-only pre-flash audit of live stock router (verifies partition, bad_blocks=0, free /tmp RAM, UBI tools)
nix run .# -- flash 6j01 --check-only --host 192.168.31.1 --key ~/.ssh/idu_rsa

# OpenWrt profile validation & dry-run audit
nix run .# -- openwrt validate
nix run .# -- openwrt render --allow-placeholders | head -n 40
nix run .# -- openwrt audit --host 10.10.10.1 --dry-run
```

### Deploying Customized Profiles

Edit [profiles/openwrt-dualwan.json](../profiles/openwrt-dualwan.json) defaults (`LAN_WIFI_PSK`, `UPSTREAM_FIBER_SSID`, `UPSTREAM_FIBER_PSK`, `country`, `timezone`, etc.) locally before rendering (remember never to commit real PSKs or SSIDs):

```sh
nix run .# -- openwrt validate
nix run .# -- openwrt render --out /tmp/apply.uci
```

---

## 4. Building Local Binaries & Static Cross-Arch Releases

### Single Host Binary

```sh
# Pure Go static binary in current directory
nix develop -c env CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o jioidu ./cmd/jioidu

# Or Nix wrapped derivation (includes runtime tools in PATH)
nix build .#default
./result/bin/jioidu --help
```

### Reproducible Multi-Arch Release Tarballs (`linux/amd64` + `linux/arm64`)

`flake.nix` exposes `.#release`, which cross-compiles static `CGO_ENABLED=0` binaries for `amd64` and `arm64`, bundles `sources.json`, `profiles/`, `README.md`, `LICENSE`, and `CREDITS.md` deterministically (`--mtime=@0`, root ownership), and generates `SHA256SUMS`:

```sh
nix build .#release
ls -la result/
cat result/SHA256SUMS
(cd result && sha256sum -c SHA256SUMS)
```

---

## 5. GitHub Release Workflow

1. Ensure git tree is clean (`git status --short` empty) and no personal secrets are present in `profiles/` or `docs/`:
   ```sh
   nix flake check
   nix build .#release
   ```
2. Verify checksums match:
   ```sh
   (cd result && sha256sum -c SHA256SUMS)
   ```
3. Tag and push the release commit:
   ```sh
   git tag -a v0.2.0 -m "jioidu v0.2.0"
   git push origin main --tags
   ```
4. Upload `result/jioidu-0.2.0-linux-amd64.tar.gz`, `result/jioidu-0.2.0-linux-arm64.tar.gz`, and `result/SHA256SUMS` to GitHub Releases. Ensure release notes include attribution to `wpfyorg/idu-unlock` per the **PolyForm Noncommercial 1.0.0** license terms in [LICENSE](../LICENSE).
