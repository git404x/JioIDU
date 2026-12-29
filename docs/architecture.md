# JioIDU Architecture

`JioIDU` compiles into a single Go binary (`cmd/jioidu`) packaged via [flake.nix](../flake.nix) with all external Linux networking, compression, and flash tools (`openssh`, `openssl`, `mtdutils`, `zstd`, `gnutar`, `ethtool`, `iproute2`, `iputils`, `networkmanager`, `iwd`, `curl`) pinned in `PATH`.

## Package Layout

| Package | Responsibility |
| :--- | :--- |
| `cmd/jioidu` | Entrypoint (`main.go`), `parseFlexible` flag reordering (allows flags before or after positional arguments), global option routing (`--sources`, `--profiles-dir`, `--log-dir`, `-v`/`--verbose`, `--no-color`, `--no-log-file`), `JIDU_ADMIN_PASS` / stdin password handling, and `SIGINT`/`SIGTERM` context cancellation. |
| `internal/sources` | Loads and resolves `sources.json` (`--sources` -> `./sources.json` -> `$JIOIDU_SOURCES` -> `sources.json`), locates `profiles/` (`--profiles-dir` -> `./profiles` -> `$JIOIDU_PROFILES_DIR` -> `profiles`), resolves model aliases (`FindByAlias`), and runs `sources.Update`. |
| `internal/sysx` | Process execution (`RunCmd`, `RunCmdEnv`, `RequireTools`), typed goroutine fan-out (`Parallel[T, R]` preserving input order), hardened `SSHClient` (key auth with `IdentitiesOnly=yes`, Dropbear `none` empty-password auth, ephemeral `SSH_ASKPASS` script, `RunAllowReboot` tolerating rc `255`/`246`, `StreamOut`, `scp -O`), and Linux interface/Tailscale checks (`RouteInterface`, `IsWireless`, `HasSubnetIP`, `TailscaleStatus`). |
| `internal/logx` | Thread-safe dual-sink logger (`Logger`) writing TTY-aware ANSI terminal output and `./logs/*.log` trace files (`0600`), secret scrubbing (`RegisterSecret`), and `Meter` byte-transfer progress indicators. |
| `internal/qa` | Concurrent preflight checks (`Preflight`), `ethtool`/`ping`/`iwctl` parsers, `TestPort` (`lan1`..`lan4` Gigabit + RTT, `wan` L1 link), `ScanWiFi` (`iwctl` centi-dBm RSSI), `RunBurnIn` (`ping -D`), `<stateDir>/qa_state.json` persistence, and YAML acceptance report generation (`RenderReport`). |
| `internal/wcgi` | Stock `/WCGI` JSON-RPC client (`Api`), malformed `sysauth` cookie path normalization, `ERR_LOGIN_DUPLICATE_ADMIN` takeover, firmware verdict checking (`Check`), `changeUserPassword` / `setDosPreventions` injectors, LAN HTTP callback server (`StartCallback`), `tryDirectUnlock` fallback, and offline `breeze` AES backup patcher. |
| `internal/mfg` | `/proc/mtd` parser (`ParseMTD`), multi-OEM `mtd7` MFG decoders (`Alpha`, `Skyworth`, `Sercomm` ASCII/UTF-16LE, `Telpa`, plus model/MAC offset scanners), and deterministic `KEY=VALUE` credential serialization. |
| `internal/backup` | Read-only 5-step archival backup (`Run`): concurrent system snapshots, FIFO-verified raw `/dev/mtd*` and `/dev/ubi0_*` streaming, `/rom` and `/overlay` `.tar.zst` archives, MFG decoding, `VerifyBackupSanity`, `manifest.json`, `CHECKSUMS.sha256`, and final `.tar.zst` archive integrity checks. |
| `internal/ubi` | FIT/FDT magic (`0xd00dfeed`) and `totalsize` validator (`VerifyFIT`), OpenWrt sysupgrade tar structure validator (`VerifySysupgrade` checking `sysupgrade-<boardID>/{CONTROL,kernel,root}`), `ubinize` wrapper (`BuildFactoryUBI`), and full PEB EC/VID CRC-32 (`^crc32.ChecksumIEEE`) and kernel LEB verifier (`VerifyUBI`). |
| `internal/flash` | Parallel SHA-256 firmware downloader (`PrepareImages`), dynamic Stage-1 `/bin/sh` generator (`RenderOnRouterScript`), pre-flash router health checks (`CheckRouter`), wireless uplink guard, and MFG SHA-256 hardware pinning across stock -> initramfs -> permanent overlayfs. |
| `internal/openwrt` | Strict JSON profile schema validation (`ValidateProfile` enforcing `MaxMWAN3SectionLen = 24`), deterministic `uci batch` rendering (`RenderUCI`), live router health auditing (`Audit` / `EvaluateAudit`), and secret/MAC-redacted UCI snapshot export (`ExportUCI` / `SanitizeUCIText`). |

## Concurrent Streaming and Verification

### FIFO SHA-256 Backup Streaming

When archiving raw MTD partitions (`/dev/mtd*`) and UBI volumes (`/dev/ubi0_*`), `internal/backup` performs three-way bit-for-bit verification without writing temporary dumps to router flash or RAM:

1. On the router, `streamFIFOVerified` creates `/tmp/.jb.p` via `mkfifo`, backgrounds `sha256sum </tmp/.jb.p >/tmp/.jb.s`, and streams `cat /dev/<part> | tee /tmp/.jb.p` over SSH stdout.
2. On the host, `io.MultiWriter` tees the incoming SSH stream into the local output file (`0600`), a streaming `crypto/sha256` hasher, and a `logx.Meter`.
3. After EOF, `jioidu` fetches `/tmp/.jb.s`, hashes the written host file from disk, and asserts `streamHash == remoteHash == diskHash` and `diskBytes == written`.
4. `VerifyBackupSanity` subsequently checks non-blank byte entropy (`> 2` unique bytes in the initial 8192 bytes) across `mtd1_BL2`, `mtd3_Factory`, `mtd4_FIP`, `mtd6_ubi2`, and `mtd7_MFG`, counts `UBI#` headers across `mtd5_ubi.bin`, and validates `0xd00dfeed` FIT magic on `ubi0_1_kernel.bin`.

### Parallel Telemetry and Image Downloads

- `qa.Preflight` fans out `tools` (`ethtool`, `ip`, `ping`), `nmcli` active profile inspection, `tailscale status --json`, and `ip -4 -j addr show dev <iface>` in parallel via `sysx.Parallel`.
- `backup.Run` captures four consolidated system reports (`hardware_and_kernel.txt`, `network_and_wireless.txt`, `bootloader_and_mfg.txt`, `webui_api_and_packages.txt`) concurrently before streaming block devices.
- `flash.PrepareImages` downloads stage-1 and stage-2 assets concurrently to `<cache>/<version>/<family>/`, writing to `.part` files and renaming atomically only after SHA-256 verification.

### Local UBI Construction and CRC-32 Validation

For MediaTek `6j01` and `6101` (`factory_builder: "ubinize"`), `jioidu` never downloads pre-built third-party factory UBI blobs:

1. Official `initramfs-kernel.bin` and `squashfs-sysupgrade.bin` are fetched from `downloads.openwrt.org` and SHA-256 verified.
2. `ubi.VerifyFIT` verifies big-endian `0xd00dfeed` magic and exact `totalsize`.
3. `ubi.BuildFactoryUBI` invokes `ubinize` with `sources.json` `nand_geometry.mediatek_ubi2` (`peb_bytes=131072`, `min_io_bytes=2048`, `subpage_bytes=2048`, `vid_offset=2048`, `data_offset=4096`, `mtd6_max_bytes=94371840`), wrapping the FIT as dynamic volume `vol_id=0` (`kernel`).
4. `ubi.VerifyUBI` parses every 128 KiB PEB, verifies `UBI#` EC and `UBI!` VID IEEE CRC-32 headers (`HeaderCRC`), confirms contiguous kernel LEBs `0..N-1`, and checks the extracted FIT SHA-256 against the input FIT bytes before writing `<factory.ubi>.sha256`.

## Externalized Metadata and Discovery Updater

### `sources.json` Schema

All hardware families, compatibility boundaries, NAND parameters, defaults, and pinned image metadata reside in [sources.json](../sources.json):

- `discovery`: URL templates for OpenWrt version/profile JSON and GitHub Releases APIs.
- `defaults`: Default router URLs (`https://192.168.31.1`, `192.168.1.1`, `10.10.10.1`), factory admin password (`Jiocentrum`), stock backup encryption key path (`/etc/server.key`), staging path (`/a`), `breeze` output name, and AdGuard DoH resolver/bootstrap defaults.
- `compatibility`: Firmware tuple rules (`floor`, `confirmed`, `cutoff`, `fixed`, `dos_route`) per `mediatek` and `qualcomm` family.
- `nand_geometry`: `mediatek_ubi2` parameters used by `ubinize`, `VerifyUBI`, and `VerifyBackupSanity`.
- `models`: Keyed by `6j01`, `6101`, `6j11`, defining `aliases`, `openwrt` (`target`, `profile`, `version`, `factory_builder` or `github_repo` / `fallback_mirror_repo`, `images`), and `boot` (`strategy`: `fixed_ubi2` or `ab_cmdline_rootfs`, plus `env`/`unset_env` or `slot_a`/`slot_b`).

### `jioidu sources update` Discovery Flow

`sources.Update` refreshes `sources.json` concurrently:

1. Queries `https://downloads.openwrt.org/.versions.json` for `stable_version`.
2. For models without `github_repo` (`6j01`, `6101`), fetches `https://downloads.openwrt.org/releases/{version}/targets/{target}/profiles.json`, locates `models.<key>.openwrt.profile`, and updates `initramfs` and `sysupgrade` `name`, `sha256`, `size`, and `url`.
3. For models with `github_repo` (`6j11`), queries `https://api.github.com/repos/{repo}/releases/latest`, extracts `tag_name`, parses `sha256:` asset digests, and maps filenames containing `factory.ubi`, `smallbuffers`, `sysupgrade`, and `initramfs-uImage`.
4. With `--check-only`, logs drift and returns without touching disk. Otherwise, serializes indented JSON with an updated `updated_at` RFC3339 timestamp to a temporary file and atomically renames over `sources.json`.

## Dual-Sink Logging and Secret Scrubbing

### Log File Lifecycle

Every invocation of `jioidu` initializes `logx.New` (unless `--no-log-file` is passed):

- Creates `--log-dir` (default `./logs`, mode `0750`) and opens `jioidu-<YYYYMMDD>-<HHMMSS>-<command_slug>-<rand>.log` (mode `0600`).
- Writes `STEP` (`==>`), `INFO` (`[*]`), `OK` (`[+]`), `WARN` (`[!]`), `ERR` (`[-]`), and `DBG` (`[~]`) records with millisecond ISO-8601 timestamps to disk.
- Prints all non-`DBG` levels to terminal (`ERR` to stderr, others to stdout); `DBG` records (external command timing, `WCGI` method statuses, `Transfer complete` rates) appear on terminal only with `-v` / `--verbose` while always persisting to the log file.

### Automatic Secret Redaction

Sensitive values of length `>= 2` registered longest-first via `Logger.RegisterSecret` are scrubbed to `[REDACTED]` before any terminal or disk emission:

- Stock router admin password in `wcgi.Api.Connect`.
- `breeze` OpenSSL backup key and modified root password in `wcgi.Breeze` (passed via environment `-pass env:...`, not process arguments).
- Ephemeral SSH passwords in `sysx.SSHClient.withAskpass`.
