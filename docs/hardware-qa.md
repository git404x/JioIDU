# Hardware QA, Stock Backup, and Recovery

This runbook covers pre-purchase / pre-flash hardware verification (`jioidu qa`), host network isolation, archival SPI-NAND backup (`jioidu backup`), 3.3V UART + TFTP recovery, and reverting to stock firmware.

## Safety and Electrical Rules

- **Wired Ethernet only for flashing**: Stage-1 and Stage-2 rewrites trigger router reboots mid-operation. `jioidu flash` checks `/sys/class/net/<iface>/wireless` and refuses to flash over Wi-Fi.
- **Stable power and PoE**: Use a reliable DC supply or PoE injector. Never interrupt power during `ubiformat` or `sysupgrade`.
- **3.3V TTL UART only**: Use a 3.3V USB-UART adapter (CH340, PL2303, or CP2102). Never apply 5V logic levels or connect the adapter VCC pin to the board. Wire `TX -> RX`, `RX -> TX`, and `GND -> GND` only.
- **Match image to model**: `6101` uses `jidu6101`; `6201/6401/6601/6701` share `jidu6j01`; `6111/6411/6611/6711/6811/6911` share `jidu6j11`. Never force `-F` across mismatched boards.

## Host Network Isolation

Stock firmware operates at `192.168.31.1`, OpenWrt initramfs boots at `192.168.1.1`, and the Dual-WAN profile moves LAN to `10.10.10.1/24`. Overlapping subnets, default gateways on the test Ethernet port, or VPN exit nodes will break SSH probes, HTTP callbacks, or Stage-1 detection.

### NetworkManager Profile Setup

Create an isolated Ethernet connection profile (`jidu-qa` is the default `--profile` checked by `jioidu qa preflight`) that never takes over the host default route:

```sh
nmcli connection add type ethernet ifname <wired-nic> con-name jidu-qa \
  ipv4.method auto ipv4.never-default yes ipv6.method ignore
nmcli connection up jidu-qa
```

When using UART/TFTP recovery or verifying `192.168.1.1` without DHCP, assign `192.168.1.2/24` on the isolated profile or interface. Ensure no other device on your LAN answers at `192.168.1.1` during flashing; if uncertain, verify the target MAC (`cat /sys/class/net/eth0/address`) against `credentials.env` from your backup. `jioidu flash` automatically pins the SHA-256 of the router's `MFG` partition across stock, initramfs, and permanent overlayfs to abort if another host responds.

### Tailscale and Multi-Homing Checks

`qa.Preflight` runs `tailscale status --json`. If Tailscale is `Running`, disconnect exit nodes or bring the Tailscale interface down (`tailscale down`) while unlocking or flashing so `192.168.31.0/24` and `192.168.1.0/24` are not shadowed by VPN routes or MagicDNS.

### Port 80 Callback Reachability

`jioidu stock unlock` binds an ephemeral HTTP server on port `80` (configurable via `--port`, though stock injection payloads target default port `80` without a port suffix). On Linux:

- Either run with privileges able to bind port `80` or grant low-port binding for the current boot:
  ```sh
  sudo sysctl net.ipv4.ip_unprivileged_port_start=80
  ```
- Disable AP/client isolation and allow TCP port `80` inbound on the LAN interface in the host firewall.
- If multiple interfaces exist, pass `--address <host-LAN-IPv4>` explicitly (`changeUserPassword` enforces a <= 13-character IPv4 when using `/a`).

## Pre-Unlock QA Workflow

Use `jioidu qa` to qualify used or refurbished units before committing to purchase or firmware replacement. State persists incrementally in `<state-dir>/qa_state.json` (resolved via `--state-dir` -> `./state` -> `$XDG_STATE_HOME/jioidu` -> `./state`).

### Step 1: Preflight

Verifies `ethtool`, `ip`, and `ping` in `PATH`, auto-detects the active wired interface when `--iface` is omitted, checks that the `jidu-qa` NetworkManager profile is active, verifies Tailscale state, and inspects interface operstate and IPv4 addresses:

```sh
jioidu qa preflight --profile jidu-qa
```

### Step 2: Ethernet Port Verification

Plug the test cable sequentially into `lan1`, `lan2`, `lan3`, `lan4`, and `wan`:

```sh
for p in lan1 lan2 lan3 lan4 wan; do
  jioidu qa port "$p" --host 192.168.31.1 --wait 25
done
```

Pass criteria enforced by `qa.TestPort` (explicitly rejecting wireless NICs):

- `lan1`..`lan4`: `ethtool` detects link within `--wait` seconds (`25s` default), negotiates `1000Mb/s` `Full` duplex, holds an IPv4 address on `--iface`, and passes 20 ICMP pings (`-i 0.2 -W 2`) with `0%` loss and average RTT `< 2.0 ms`.
- `wan`: connects to an active upstream port or loopback switch and validates L1 `Link detected: yes` via `ethtool`.

### Step 3: Wi-Fi Radio Scan

Auto-detects the active wireless NIC (unless `--iface` is given), runs `iwctl station <iface> scan`, and parses centi-dBm RSSI from `iwctl station <iface> get-networks rssi-dbms`:

```sh
jioidu qa wifi --filter AirFiber --ping --host 192.168.31.1
```

`--ping` runs 10 ICMP probes over `--iface` (`0%` loss required) when associated with the router SSID.

### Step 4: Ping Burn-In

Runs continuous timestamped ICMP probes (`ping -D -i 0.5 -W 2`) for `--minutes` (default `30.0`, i.e., 3600 probes), writing raw output to `<state-dir>/burnin.log` (pass `--force` to overwrite an existing capture) and failing on any missing `icmp_seq`, `> 0%` loss, missing timestamps, or gap `> 5.0 s`:

```sh
jioidu qa burnin --host 192.168.31.1 --minutes 30
# Re-evaluate an existing burn-in capture offline:
jioidu qa burnin --analyze --log ./state/burnin.log
```

### Step 5: Device Metadata and YAML Verdict

Record serial, model, and seller metadata, then print the deterministic YAML acceptance report:

```sh
jioidu qa record --field model --value JIDU6201
jioidu qa record --field serial --value RS00000000000
jioidu qa report
```

`jioidu qa report` outputs `verdict: GO_PAY_SELLER` only when `lan1`..`lan4`, `wan`, `wifi`, and `burn_in` are all recorded and passing; otherwise it prints `verdict: HOLD_CONTACT_SELLER` with exact failure `reasons:`.

## Archival Stock Backup

Always capture a complete stock backup before writing OpenWrt.

```sh
# Passwordless root SSH after stock unlock:
jioidu backup --host 192.168.31.1

# RSA key authentication (recommended):
jioidu backup --host 192.168.31.1 --key ~/.ssh/idu_rsa

# Skip full-chip mtd0 dump (saves ~256 MB while keeping all individual partitions):
jioidu backup --host 192.168.31.1 --key ~/.ssh/idu_rsa --full-chip=false
```

### Backup Layout and Verification

`jioidu backup` creates `./backups/<MODEL>_FULL_<TIMESTAMP>/` and `./backups/<MODEL>_FULL_<TIMESTAMP>.tar.zst` (plus `.sha256`) containing:

- `system/`: `hardware_and_kernel.txt`, `network_and_wireless.txt` (`0600`), `bootloader_and_mfg.txt` (`0600`), and `webui_api_and_packages.txt`.
- `partitions/`: FIFO SHA-256 verified dumps (`mtd1_BL2.bin`, `mtd2_u-boot-env.bin`, `mtd3_Factory.bin`, `mtd4_FIP.bin`, `mtd5_ubi.bin`, `mtd6_ubi2.bin`, `mtd7_MFG.bin`, `mtd8_Jio-Reserved.bin`, plus `mtd0_*.bin` when `--full-chip=true`, or Qualcomm A/B partitions on `6j11`).
- `ubi_volumes/`: Live UBI volume images (`ubi0_0_ubootenv.bin`, `ubi0_1_kernel.bin`, `ubi0_2_rootfs.squashfs`, `ubi0_3_rootfs_data.ubifs`, etc.).
- `stock_os_files/`: `stock_rom.tar.zst` and `stock_overlay.tar.zst` validated via `zstd -t`.
- `credentials.env` and `uboot_credentials.env` (`0600`): Decoded MFG fields (`UBOOT_USERNAME`, `UBOOT_PASSWORD`, Wi-Fi keys, serial, MAC).
- `manifest.json` and `CHECKSUMS.sha256`: Complete provenance, sizes, hashes, and `VerifyBackupSanity` results.

### Chip Scope and Privacy

- `--full-chip` defaults to `true` in `jioidu backup`, archiving `mtd0` alongside individual partitions. Expect several hundred MiB per backup (`mtd5` ~140 MB, `mtd6` ~90 MB, `mtd0` ~256 MB on `6j01`).
- Treat backups and `.tar.zst` archives as secrets: they contain unique Wi-Fi PSKs, factory web/ACS credentials, U-Boot logins, MACs, and calibration data (`Factory`). Never commit or upload them.

## Pre-Flash Audit and Two-Stage Flashing

Before running `jioidu flash`, inspect router readiness read-only (`flash --check-only`, which also runs automatically during full flashing):

```sh
jioidu flash 6j01 --check-only --host 192.168.31.1 --key ~/.ssh/idu_rsa
```

`--check-only` verifies `/tmp` free RAM, target partition (`ubi2` / inactive `rootfs` slot) size and `bad_blocks=0`, `/etc/fw_env.config`, and required stock utilities (`ubidetach`, `ubiformat`, `ubinfo`, `fw_setenv`, `fw_printenv`, `sha256sum`).

Then run the automated two-stage install (which checks wired link, verifies `MFG` SHA-256 across stock -> initramfs -> overlay, writes Stage-1 to the idle slot, waits for `192.168.1.1`, and executes `sysupgrade -n`):

```sh
# Download and SHA-256 / FIT / UBI verify without writing router flash:
jioidu flash 6j01 --download-only

# Execute two-stage flash:
jioidu flash 6j01 --key ~/.ssh/idu_rsa      # 6201 / 6401 / 6601 / 6701
jioidu flash 6101 --key ~/.ssh/idu_rsa      # JIDU6101
jioidu flash 6j11 --key ~/.ssh/idu_rsa      # 6111 / 6411 / 6611 / 6711 / 6811 / 6911
```

Pass `--smallbuffers` on `6j11` if selecting the reduced-buffer sysupgrade variant, or `--image <path>` to use a local verified sysupgrade image. On completion, OpenWrt boots at `http://192.168.1.1` with an empty root password; set one immediately via `passwd` or LuCI.

## UART and TFTP Recovery

### Serial Parameters and Pinout Availability

- **Serial settings**: `115200` baud, `8N1`, `3.3V` TTL, flow control off.
- **Pinout status**: Only **JIDU6401** has a published UART pin photo ([JIDU6401.jpg](https://github.com/the-diy-daddy/6j01_6j11/blob/main/uart_pins/JIDU6401.jpg)). No verified pinout photo is published for `JIDU6101`, `JIDU6201`, `JIDU6601`, `JIDU6701`, or `6j11` models; identify `GND`, `TX`, and `RX` with a multimeter before soldering or connecting pins.
- **U-Boot login behavior**:
  - **JIDU6101**: Drops directly to the U-Boot prompt (or accepts `uboot_credentials.env` if prompted on specific revisions).
  - **JIDU6201 / JIDU6401 / JIDU6601 / JIDU6701** (and `6j11`): Prompt for `UBOOT_USERNAME` and `UBOOT_PASSWORD` stored in `uboot_credentials.env` from your backup (`mtd7` MFG).

### MediaTek `6j01` UART and TFTP Fallback

Use when SSH is unavailable or Stage-1 boot fails. Requires OpenWrt `25.12.6` or newer (`25.12.7` in `sources.json`) to include the SPI-NAND pinctrl fix ([OpenWrt PR 25122](https://github.com/openwrt/openwrt/pull/25122)):

1. Place the matching `initramfs-kernel.bin` (renamed `initramfs.bin`) in a TFTP server root on host IP `192.168.1.2`, connected via Ethernet to a router LAN port.
2. Open the UART console (`115200 8N1`), power on, select **Failsafe Mode** in the boot menu, press `Ctrl-C`, and log in with `uboot_credentials.env` if prompted.
3. Boot OpenWrt initramfs in RAM (does not modify flash):
   ```text
   setenv ipaddr 192.168.1.1
   setenv serverip 192.168.1.2
   tftpboot 0x46000000 initramfs.bin
   fdt addr $(fdtcontroladdr)
   fdt rm /signature
   bootm
   ```
   Type `$(fdtcontroladdr)` literally and keep `fdt rm /signature` — stock U-Boot rejects unsigned OpenWrt FIT images with `Bad FIT` or a signature error if the `/signature` device-tree node is not removed.
4. Once `192.168.1.1` answers over SSH (`~60s`), copy the matching `squashfs-sysupgrade.bin` and flash permanently:
   ```sh
   scp -O sysupgrade.bin root@192.168.1.1:/tmp/
   ssh root@192.168.1.1 "sysupgrade -n /tmp/sysupgrade.bin"
   ```

### Qualcomm `6j11` UART Recovery

1. **Before powering off stock** (if SSH/shell is still reachable and recovery procedure requires resetting vendor flags): capture `jioMfgData get all`, `cat /proc/cmdline`, and `cat /proc/mtd`; upstream recovery flows note `jioMfgData init` wipes vendor MFG data, making your `jioidu backup` archive the sole remaining copy.
2. **If SSH Stage-1 fails with `No Kernel Found`**: inspect your backup `partitions.txt` / `/proc/mtd` to determine the exact slot offset/size, and set in U-Boot (preserving single quotes around `( )`):
   ```text
   setenv mtdids nand0=nand0
   setenv mtdparts 'mtdparts=nand0:0xE100000@0x1700000(rootfs)'
   ```
   Never copy `mtdN`, offset, or size values blindly from another unit if `mtdparts` differs in your unit's `partitions.txt`.
3. **Full UART TFTP recovery**: serve `openwrt-qualcommbe-ipq95xx-jiorouter_ax6000-jidu6j11-initramfs-uImage.itb` via TFTP from `192.168.1.2`, log into U-Boot (`uboot_credentials.env`), and boot in RAM:
   ```text
   setenv ipaddr 192.168.1.1
   setenv serverip 192.168.1.2
   tftpboot openwrt-qualcommbe-ipq95xx-jiorouter_ax6000-jidu6j11-initramfs-uImage.itb
   bootm
   ```
   Once `192.168.1.1` boots initramfs, upload `squashfs-sysupgrade.bin` and run `sysupgrade -v -n /tmp/<sysupgrade.bin>`. Stage-2 merges both A/B slots into a single `~225 MB` `ubi` partition (`~171 MB` usable overlay).

## Revert-to-Stock Precautions

### Bootloader Partition Hazard

Do **not** write `mtd1_BL2.bin` (BL2 preloader) or `mtd4_FIP.bin` unless you have verified an exact hardware/checksum match and are specifically repairing damaged bootloader stages. Writing an incompatible or corrupt image to `mtd1 BL2` hard-bricks the SoC boot ROM, preventing UART/U-Boot recovery without desoldering or attaching an external SPI-NAND programmer.

### Reverting MediaTek `6j01` and `6101`

- **Before `sysupgrade` (still in Stage-1 initramfs, only `mtd6` modified)**:
  1. Restore `mtd6_ubi2.bin` from initramfs:
     ```sh
     scp -O partitions/mtd6_ubi2.bin root@192.168.1.1:/tmp/
     ssh root@192.168.1.1 "ubidetach -m 6; ubiformat /dev/mtd6 -y -f /tmp/mtd6_ubi2.bin"
     ```
  2. Restore original `bootcmd` and `ipaddr` from `system/bootloader_and_mfg.txt` (`fw_printenv`) and clear `dual_boot.current_slot`, `dual_boot.slot_0_invalid`, and `dual_boot.slot_1_invalid` with `fw_setenv`.
  3. Reboot.
- **After `sysupgrade` (UBI layout changed)**: restore every non-bootloader stock partition (`mtd5_ubi.bin`, `mtd6_ubi2.bin`, `mtd7_MFG.bin`, `mtd8_Jio-Reserved.bin`, and `mtd3_Factory.bin` only if altered) from backup over UART/TFTP initramfs and restore `bootcmd`/`ipaddr` via `fw_setenv`.

### Reverting Qualcomm `6j11`

Using your unit's saved A/B slot dumps (`mtd23_rootfs.bin` / `mtd24_rootfs_1.bin` — verify exact `mtdN` indices from your backup's `system/hardware_and_kernel.txt` before flashing):

```sh
mtd -e /dev/mtd23 write /tmp/mtd23_rootfs.bin /dev/mtd23
mtd -e /dev/mtd24 write /tmp/mtd24_rootfs_1.bin /dev/mtd24
```

Then in the U-Boot serial console, restore the stock boot command (and `bootargs` if UART Linux console access is missing):

```text
setenv bootcmd 'bootipq'
setenv bootargs 'console=ttyMSM0,115200n8 cnss2.bdf_pci1=0xb7 cnss2.bdf_integrated=0x30'
saveenv
```
