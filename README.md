# JioIDU

`JioIDU` is a self-contained Go and Nix CLI toolkit (`jioidu`) for JIDU6xxx router hardware acceptance QA, stock `/WCGI` unlocking, offline encrypted backup patching (`breeze`), FIFO-verified SPI-NAND archival backups, MediaTek factory UBI generation, two-stage OpenWrt flashing, upstream firmware discovery, and declarative Dual-WAN CAKE provisioning.

Use this software only on hardware you own or are explicitly authorized to modify. Replacing router firmware can void warranties, violate carrier terms, or render a device unbootable if interrupted. Provided as-is without warranty.

## Architecture Overview

`jioidu` replaces legacy multi-language wrapper scripts with a single statically typed Go binary (`cmd/jioidu`) backed by declarative JSON specifications (`sources.json`, `profiles/openwrt-dualwan.json`) and a reproducible Nix runtime closure (`flake.nix`):

- **Hardware QA (`internal/qa`)**: Runs pre-flash host isolation checks, `ethtool` Gigabit link tests, `iwctl` RSSI scans, continuous timestamped ping burn-in analysis, and emits YAML acceptance reports (`GO_PAY_SELLER` or `HOLD_CONTACT_SELLER`).
- **Stock Unlock & Offline Patching (`internal/wcgi`)**: Implements `/WCGI` session handling (`sysauth` cookie path normalization, duplicate admin session takeover), `changeUserPassword` and `setDosPreventions` unlock vectors, persistent `S99idu-ssh` startup installation, and offline OpenSSL backup patching (`breeze`).
- **Archival Backup & MFG Decoding (`internal/backup`, `internal/mfg`)**: Streams raw `/dev/mtd*` partitions, `/dev/ubi0_*` volumes, and `/rom` + `/overlay` trees over SSH with live remote `mkfifo` + `tee` + `sha256sum` verification, decodes Alpha/Skyworth/Sercomm/Telpa MFG credentials, and produces a verified `.tar.zst` archive.
- **UBI & OpenWrt Provisioning (`internal/ubi`, `internal/flash`, `internal/openwrt`)**: Builds and CRC-32 verifies `ubinize` factory UBI images, stages SHA-256 verified OpenWrt installations with MFG hardware pinning across reboots, validates `<= 24`-char `mwan3` chain names, renders deterministic `uci batch` profiles, audits live routers, and exports redacted UCI snapshots.
- **Metadata & Tracing (`internal/sources`, `internal/logx`, `internal/sysx`)**: Resolves upstream OpenWrt releases and GitHub image digests in `sources.json`, executes concurrent SSH/HTTP operations, and records secret-scrubbed dual-sink logs in `./logs/`.

## Build and Nix Runtime

The repository ships a pure Nix flake (`flake.nix`) supporting `x86_64-linux` and `aarch64-linux`. The package wraps `jioidu` with all required host tools (`openssh`, `openssl`, `mtdutils`, `zstd`, `gnutar`, `ethtool`, `iproute2`, `iputils`, `networkmanager`, `iwd`, `curl`) and defaults `JIOIDU_SOURCES` and `JIOIDU_PROFILES_DIR` to the store paths unless local files or CLI overrides are provided.

```sh
# Enter development shell (sets JIOIDU_SOURCES=$PWD/sources.json, JIOIDU_PROFILES_DIR=$PWD/profiles)
nix develop

# Build and run directly via Nix flake
nix run .# -- --help

# Build reproducible cross-arch static release bundles (amd64 + arm64 + SHA256SUMS)
nix build .#release

# Run full Go unit suite with race detector and Nix packaging checks
nix flake check
```

When invoked inside a repository checkout, `jioidu` prefers `./sources.json` and `./profiles` in the working directory, falling back to `JIOIDU_SOURCES` and `JIOIDU_PROFILES_DIR` or explicit `--sources` / `--profiles-dir` flags.

## Supported Hardware

| Family Key | Hardware Models | SoC / Target | OpenWrt Source | Boot / Flash Strategy |
| :--- | :--- | :--- | :--- | :--- |
| `6j01` | JIDU6201, JIDU6401, JIDU6601, JIDU6701 (`JIDU6J01`) | MediaTek MT7986A (`mediatek/filogic`) | Official OpenWrt (`25.12.7` in `sources.json`) | Local `ubinize` `factory.ubi` to `ubi2` (`mtd6`), then official `squashfs-sysupgrade.bin` |
| `6101` | JIDU6101 | MediaTek MT7986A (`mediatek/filogic`) | Official OpenWrt (`25.12.7` in `sources.json`) | Local `ubinize` `jidu6101` `factory.ubi` to `ubi2` (`mtd6`), then official `jidu6101` `squashfs-sysupgrade.bin` |
| `6j11` | JIDU6111, JIDU6411, JIDU6611, JIDU6711, JIDU6811, JIDU6911 (`JIDU6J11`) | Qualcomm IPQ9574 (`qualcommbe/ipq95xx`) | Community (`themayankraut/Jio-AX6000-6J11-OpenWRT-SSH`, mirror `wpfyorg/idu-unlock`) | Dynamic A/B idle `rootfs`/`rootfs_1` slot flash (`initramfs-factory.ubi`), then `squashfs-sysupgrade.bin` |

Per-model hardware notes, MAC offsets, and UART pinout status live in [docs/models/README.md](docs/models/README.md).

## CLI Reference

Flags can be placed before or after positional subcommand arguments.

### Global Flags

- `--sources PATH`: Override path to `sources.json`
- `--profiles-dir PATH`: Override path to `profiles/`
- `--log-dir DIR`: Directory for structured run logs (default `./logs`)
- `-v`, `--verbose`: Stream debug commands (`DBG`) and subprocess stderr to terminal
- `--no-color`: Disable ANSI terminal colors (also honored via `NO_COLOR`)
- `--no-log-file`: Disable writing `./logs/jioidu-*.log`

### Subcommands

| Group | Usage | Key Options & Notes |
| :--- | :--- | :--- |
| `qa` | `jioidu qa <preflight\|port\|wifi\|burnin\|record\|report> [options]` | Leaf subcommand options: `--iface` (auto-detects wired/wireless NIC if omitted), `--profile` (`jidu-qa`), `--host` (`192.168.31.1`), `--state-dir` (`./state`), `--wait` (`25`), `--filter`, `--ping`, `--minutes` (`30.0`), `--log`, `--analyze`, `--force`, `--field`, `--value`, `--dry-run`. `port` takes `<lan1\|lan2\|lan3\|lan4\|wan>`. |
| `stock` | `jioidu stock <detect\|check\|unlock\|breeze> [options]` | `--url` (`https://192.168.31.1`), `--password` (or `JIDU_ADMIN_PASS`; defaults to `Jiocentrum` on `detect`/`check`), `--key`, `--address`, `--port` (`80`), `--patience` (`900`), `--json`, `--force`, `--dry-run`. `breeze <backup.tar.gz>` adds `--out` (`encrypted_backup_mod.tar.gz`), `--root-password`, `--salt`. `check` exits `2` when no injection vector exists. |
| `backup` | `jioidu backup [options]` | `--host` (`192.168.31.1`), `--key`, `--out` (`./backups`), `--full-chip` (default `true`; pass `--full-chip=false` to skip `mtd0`), `--dry-run`. |
| `ubi` | `jioidu ubi <build\|verify> [options]` | `build <initramfs-kernel.bin> --out <factory.ubi> [--model 6j01\|6101] [--force] [--dry-run]`; `verify <factory.ubi> [--fit <initramfs.bin>] [--model 6j01\|6101]`. |
| `flash` | `jioidu flash <6j01\|6101\|6j11\|alias> [options]` | `--host` (`192.168.31.1`), `--openwrt-host` (`192.168.1.1`), `--key`, `--cache` (`./downloads`), `--image`, `--smallbuffers` (`6j11` only), `--download-only`, `--check-only`, `--yes`, `--dry-run`. |
| `openwrt` | `jioidu openwrt <validate\|render\|audit\|export> [options]` | `--profile` (`profiles/openwrt-dualwan.json`), `--out`, `--host` (`10.10.10.1`), `--key`, `--force`, `--allow-placeholders` (`render` reads edited profile defaults strictly), `--no-redact` (`export` writes `./exported.uci` redacted by default), `--dry-run`. |
| `sources` | `jioidu sources <show\|update> [--check-only]` | `show` prints resolved `sources.json`; `update` refreshes OpenWrt stable + GitHub releases in `sources.json` (or reports drift with `--check-only`). |

## Logging and Upstream Discovery

Every command writes a structured log to `./logs/jioidu-<YYYYMMDD>-<HHMMSS>-<command>.log` (mode `0600`) alongside colored terminal output. Secrets registered during execution (router admin passwords, `breeze` root passwords, SSH askpass passwords, and `openwrt render` Wi-Fi PSKs) are automatically replaced with `[REDACTED]` across both terminal and file sinks.

Hardware compatibility windows, NAND geometry (`mediatek_ubi2`), U-Boot boot strategies, and pinned SHA-256 firmware manifests are stored in [sources.json](sources.json). Refresh upstream OpenWrt stable releases (`downloads.openwrt.org/.versions.json`, `profiles.json`) and `6j11` GitHub release metadata at any time:

```sh
# Check for upstream firmware updates without modifying sources.json
jioidu sources update --check-only

# Update sources.json atomically with new upstream versions, URLs, sizes, and SHA-256 hashes
jioidu sources update
```

## Documentation Runbooks

- [docs/architecture.md](docs/architecture.md): Go package structure, concurrent FIFO/download pipelines, `sources.json` schema, and dual-sink log scrubbing.
- [docs/hardware-qa.md](docs/hardware-qa.md): Electrical/PoE safety, NetworkManager isolation, `jioidu qa` acceptance testing, archival backups, 3.3V UART/TFTP recovery, and revert-to-stock precautions.
- [docs/stock-unlock.md](docs/stock-unlock.md): `/WCGI` session quirks, `changeUserPassword` and `setDosPreventions` injection internals, Dropbear RSA persistence, offline `breeze` patching, and MTD/MFG partition layouts.
- [docs/openwrt-dualwan.md](docs/openwrt-dualwan.md): OpenWrt `25.12.7` Dual-WAN (`JIDU` + `JIDU-5G`), AdGuard DoH (`127.0.0.1#5053`), Android Private DNS port `853` compatibility, per-WAN CAKE SQM, `mwan3` 24-character limit, `apk` packages, and live auditing/export.
- [docs/development-and-release.md](docs/development-and-release.md): Development setup, automated Go/Nix test execution, offline smoke checks, static cross-arch builds (`nix build .#release`), and release tagging.
- [docs/models/README.md](docs/models/README.md): Per-model guides for all 11 supported JIDU6xxx devices.

## License and Upstream Attribution

This project is licensed under **PolyForm Noncommercial 1.0.0** (see [LICENSE](LICENSE)). Commercial use is not granted.

`JioIDU` is a Go/Nix fork of **idu-unlock** (<https://github.com/wpfyorg/idu-unlock>). In accordance with the license attribution terms, any published demonstration, tutorial, review, or derivative work must credit **idu-unlock** and link to <https://github.com/wpfyorg/idu-unlock>. Full contributor and community acknowledgments are listed in [CREDITS.md](CREDITS.md).
