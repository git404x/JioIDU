# Credits & Upstream Provenance

`JioIDU` is a POSIX/Nix Go fork of **[wpfyorg/idu-unlock](https://github.com/wpfyorg/idu-unlock)** (`PolyForm Noncommercial 1.0.0`).

## Upstream Research & Contributors

- **wpfyorg ([idu-unlock](https://github.com/wpfyorg/idu-unlock) & [jio-airfiber-whitepaper](https://github.com/wpfyorg/jio-airfiber-whitepaper))**: Core `/WCGI` session handling, `changeUserPassword` / `setDosPreventions` diagnostics and unlock vectors, Sercomm/Skyworth/Telpa MFG decoders, `breeze` integration, and two-stage flash safety checks.
- **AK Sharma**: Discovered `/WCGI` `sysauth` invalid cookie `path=` handling and duplicate admin session takeover on `JIDU6611`.
- **abhigyan17 ([Airfiber_Unlock](https://github.com/abhigyan17/Airfiber_Unlock))**: Originated the `breeze.sh` offline OpenSSL backup modification route.
- **Cyborg**, **GeekyTwins / WikiForce Discord**, **Sandip**, and **DIY Daddy ([6j01_6j11](https://github.com/the-diy-daddy/6j01_6j11))**: Community OpenWrt flashing procedures and MediaTek/Qualcomm U-Boot boot command documentation.
- **Mayank Raut ([Jio-AX6000-6J11-OpenWRT-SSH](https://github.com/themayankraut/Jio-AX6000-6J11-OpenWRT-SSH))**: Community Qualcomm IPQ9574 (`6j11`) OpenWrt images and dual-slot boot workflow.
- **OpenWrt Project**: Official upstream `mediatek/filogic` (`25.12.7`, Linux `6.12`) support for `jiorouter,ax6000-jidu6j01` and `jiorouter,ax6000-jidu6101`.
