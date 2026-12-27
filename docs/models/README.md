# JIDU Model Guides

Each supported JIDU6xxx model has a dedicated reference listing its exact OpenWrt target, firmware image set, OEM MFG layout quirks, UART pinout status, and recovery commands.

- MediaTek `6j01` / `6101` pages use automated two-stage flashing (`jioidu flash 6101` or `jioidu flash 6j01`), building a local `ubinize` factory UBI from official OpenWrt (`25.12.7` in [sources.json](../../sources.json); `25.12.6` or newer required for [OpenWrt PR 25122](https://github.com/openwrt/openwrt/pull/25122) SPI-NAND pinctrl fix), then flashing the matching official `squashfs-sysupgrade.bin` without `-F`.
- Qualcomm `6j11` pages use automated dynamic A/B slot flashing (`jioidu flash 6j11`) based on the community Mayank SSH method; UART is recovery-only.
- Shared operational runbooks live in [Hardware QA, Backup, and Recovery](../hardware-qa.md), [Stock Unlock and Internals](../stock-unlock.md), and [OpenWrt Dual-WAN Profile](../openwrt-dualwan.md).

| Model | Family | Official OpenWrt | Route | UART Pins | Notes |
| :--- | :--- | :--- | :--- | :--- | :--- |
| [JIDU6101](JIDU6101.md) | MediaTek `6101` (`6j01` SoC) | Yes (`jidu6101`) | Automated SSH, UART + TFTP fallback | None published | Arcadyan; drops directly to U-Boot prompt |
| [JIDU6201](JIDU6201.md) | MediaTek `6j01` | Yes (`jidu6j01`) | Automated SSH, UART + TFTP fallback | None published | Binary MAC at MFG offset `0x00` |
| [JIDU6401](JIDU6401.md) | MediaTek `6j01` | Yes (`jidu6j01`) | Automated SSH, UART + TFTP fallback | External photo linked | Sercomm (`SRCMJIO_`); binary MAC at MFG `0x20` |
| [JIDU6601](JIDU6601.md) | MediaTek `6j01` | Yes (`jidu6j01`) | Automated SSH, UART + TFTP fallback | None published | ASCII MAC at MFG offset `0x1d0` |
| [JIDU6701](JIDU6701.md) | MediaTek `6j01` | Yes (`jidu6j01`) | Automated SSH, UART + TFTP fallback | None published | Skyworth (`SKYWJIO_`); `R3.2.3` password fix observed here |
| [JIDU6111](JIDU6111.md) | Qualcomm `6j11` | No (community) | Automated SSH (Mayank), UART recovery | None hosted | Shared `6j11` community image set |
| [JIDU6411](JIDU6411.md) | Qualcomm `6j11` | No (community) | Automated SSH (Mayank), UART recovery | None hosted | Shared `6j11` community image set |
| [JIDU6611](JIDU6611.md) | Qualcomm `6j11` | No (community) | Automated SSH (Mayank), UART recovery | None hosted | Sercomm (`SRCMJIO_`); duplicate session takeover target |
| [JIDU6711](JIDU6711.md) | Qualcomm `6j11` | No (community) | Automated SSH (Mayank), UART recovery | None hosted | Unlock, backup, and OpenWrt verified on hardware |
| [JIDU6811](JIDU6811.md) | Qualcomm `6j11` | No (community) | Automated SSH (Mayank), UART recovery | None hosted | Shared `6j11` community image set |
| [JIDU6911](JIDU6911.md) | Qualcomm `6j11` | No (community) | Automated SSH (Mayank), UART recovery | None hosted | Shared `6j11` community image set |

## Before Flashing Any Model

1. Identify the unit and check API unlock routes read-only:
   ```sh
   jioidu stock detect
   jioidu stock check
   ```
2. Unlock root SSH (or use the offline [breeze backup route](../stock-unlock.md#offline-breeze-backup-route) if `check` returns `NO` and the stock Web UI offers Backup/Restore Settings):
   ```sh
   jioidu stock unlock --key ~/.ssh/idu_rsa
   ```
3. Run a verified [archival stock backup](../hardware-qa.md#archival-stock-backup) before touching flash partitions (stores `partitions/`, `credentials.env`, `uboot_credentials.env`, and `.tar.zst`):
   ```sh
   jioidu backup --host 192.168.31.1 --key ~/.ssh/idu_rsa
   ```
4. Connect via wired Ethernet (never Wi-Fi) and proceed with the model guide below.
