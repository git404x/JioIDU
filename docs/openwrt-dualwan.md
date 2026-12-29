# OpenWrt 25.12.7 Dual-WAN Profile

`JioIDU` manages a declarative OpenWrt `25.12.7` Dual-WAN profile in [profiles/openwrt-dualwan.json](../profiles/openwrt-dualwan.json) and [profiles/openwrt-dualwan.uci](../profiles/openwrt-dualwan.uci), featuring dual SSID/subnet segmentation (`JIDU` + `JIDU-5G`), forced AdGuard DNS-over-HTTPS (`https-dns-proxy`), per-WAN `layer_cake` CAKE SQM, and `mwan3` policy failover.

## Topology and Subnets

### LAN Bridges and Wireless Radios

| UCI Network | Bridge / Ports | IPv4 CIDR | IPv6 | SSID (`radio0` 2.4G `HE20` ch `1` & `radio1` 5G `HE80` ch `44`, country `00` default) | Firewall Zone & Routing |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `lan` | `br-lan` (`lan1`..`lan4`) | `10.10.10.1/24` | `ip6assign '60'`, DHCPv6 + RA server | `JIDU` (`psk2`) | `lan -> wan` (`ACCEPT`), primary management & fiber-first default (`fiber_first`) |
| `lan5` | `br-5g` (`bridge_empty '1'`) | `10.10.20.1/24` | Disabled (DHCPv4 only) | `JIDU-5G` (`psk2`) | `lan5 -> wan` (`forward=REJECT` intra-zone, isolated guest/5G subnet), steered to 5G tether first (`fiveg_first`) |

System defaults set `timezone 'UTC'`, `zonename 'UTC'` (adjust country, timezone, SSIDs, and PSKs directly in `profiles/openwrt-dualwan.json`), Dropbear bound exclusively to `lan` port `22`, and hardware status LEDs (`red:status` off, `green:status` `default-on`, `blue:status` `phy1assoc`).

### WAN Uplinks and DNS Isolation

All WAN interfaces configure `option peerdns '0'` so upstream DHCP/DHCPv6 DNS servers never bypass AdGuard DoH:

- `wan` (`wan` Ethernet port, `proto 'dhcp'`, `metric '10'`) and `wan6` (`proto 'dhcpv6'`).
- `wwan` (`radio1` STA uplink `phy1-sta0` to `<UPSTREAM_FIBER_SSID>`, `proto 'dhcp'`, `metric '15'`).
- `wwan5g` (`usb0` smartphone USB tether, `proto 'dhcp'`, `metric '25'`).

## AdGuard DoH and `dnsmasq` Hygiene

### `https-dns-proxy` and Canary Blocking

- `https-dns-proxy` listens exclusively on `127.0.0.1:5053` pointing to `https://dns.adguard-dns.com/dns-query` with bootstrap DNS `94.140.14.14,94.140.15.15`, `force_ip_family 'ipv4'`, and `procd_trigger_wan6 '0'`.
- Transparent DNS interception (`force_dns '1'`, `notrack_dns '1'`) intercepts plain UDP/TCP port `53` only originating on `lan` and `lan5` into `dnsmasq` -> `127.0.0.1#5053`. Port `853` (DNS-over-TLS) is **not** forced/blocked so Android Private DNS and DoT clients remain functional.
- Canary domains are blocked in both `https-dns-proxy` (`canary_domains_icloud '1'`, `canary_domains_mozilla '1'`) and `dnsmasq` (`list server '/mask.icloud.com/'`, `/mask-h2.icloud.com/`, `/use-application-dns.net/`) to prevent browsers and Apple Private Relay from bypassing router DoH.
- `dnsmasq` sets `option noresolv '1'` and routes queries to `127.0.0.1#5053` (`doh_server` and `server`) with AdGuard plain DNS (`94.140.14.14`, `94.140.15.15`) configured strictly as `doh_backup_server`.

### Avoiding Port `5054` and Duplicate Servers

Re-installing or toggling `https-dns-proxy` packages with partial UCI state can append duplicate `127.0.0.1#5053` entries or stale `127.0.0.1#5054` second-instance ports into `dhcp.@dnsmasq[0]`. Keeping `option dnsmasq_config_update '*'` and applying the single `5053` section in `profiles/openwrt-dualwan.uci` avoids stale listeners. `jioidu openwrt audit` explicitly fails if port `5054` or duplicate `127.0.0.1#...` entries exist in `dhcp.@dnsmasq[0]`.

## Per-WAN CAKE SQM Tuning

Two independent `sqm` queues shape traffic at the true uplink boundaries using `cake` / `layer_cake.qos` (`ingress_ecn 'ECN'`, `egress_ecn 'NOECN'`, `squash_dscp '1'`, `squash_ingress '1'`, `linklayer 'none'`):

| Queue | Interface | Download (kbps) | Upload (kbps) | Ingress Options (`iqdisc_opts`) | Egress Options (`eqdisc_opts`) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `wwan` | `phy1-sta0` | `26500` | `26500` | `nat ingress dual-dsthost diffserv4` | `nat dual-srchost ack-filter diffserv4` |
| `wwan5g` | `usb0` | `19500` | `6200` | `nat ingress dual-dsthost diffserv4` | `nat dual-srchost ack-filter diffserv4` |

Tune `download` and `upload` to ~85–90% of your measured link throughput in `profiles/openwrt-dualwan.json` before rendering.

## `mwan3` Policy Routing and Chain Length Limit

### Failover Policies and Rules

- **Tracking**: `wwan` and `wwan5g` (`family 'ipv4'`, `track_method 'ping'` to `8.8.8.8` and `94.140.14.14`, `interval '5'`, `failure_interval '3'`, `recovery_interval '5'`, `down '3'`, `up '2'`, `mmx_mask '0x3F00'`).
- **Policies**:
  - `fiber_first`: `fiber_m1` (metric `1`) -> `fiveg_m2` (metric `2`).
  - `fiveg_first`: `fiveg_m1` (metric `1`) -> `fiber_m2` (metric `2`).
- **Rules**:
  - `dns_fiber`: `94.140.14.0/23` -> `fiber_first` (pins AdGuard DoH/bootstrap traffic to fiber first).
  - `lan5_rule`: `10.10.20.0/24` (`lan5` / `JIDU-5G`) -> `fiveg_first`.
  - `default_fiber`: `0.0.0.0/0` -> `fiber_first`.

### 24-Character Section Name Guard

OpenWrt's `mwan3` translates UCI interface, member, policy, and rule names into `iptables-nft` mangle chain names (`mwan3_policy_<name>`, etc.), where kernel `xtables` limits chain identifiers to 28–31 characters. Longer section names silently fail or collide during `mwan3` rule compilation. `jioidu openwrt validate` enforces `MaxMWAN3SectionLen = 24` (`[A-Za-z0-9_]+`, `<= 24` chars) across both `profiles/openwrt-dualwan.json` and `profiles/openwrt-dualwan.uci`.

## Packages and USB Tethering

### Required `apk` Packages

OpenWrt `25.12.x` ships `apk` (replacing legacy `opkg`). Ensure these packages defined in `profiles/openwrt-dualwan.json` are installed on the router before committing the UCI batch:

```sh
apk update
apk add https-dns-proxy luci-app-https-dns-proxy sqm-scripts luci-app-sqm \
  mwan3 luci-app-mwan3 kmod-usb-net-rndis kmod-usb-net-cdc-ether
```

If tethering a newer smartphone that negotiates CDC-NCM instead of RNDIS/CDC-ECM, also install `kmod-usb-net-cdc-ncm`.

### Stock USB Mass-Storage Quirk vs OpenWrt `usb0`

Stock Jio firmware exposes the router USB port solely as a Samba/DLNA mass-storage interface in its Web UI and lacks kernel USB Ethernet tethering drivers, `CAKE`, and `mwan3`. Under OpenWrt `25.12.7` with `kmod-usb-net-rndis` / `kmod-usb-net-cdc-ether`, plugging in a 5G phone with USB Tethering enabled enumerates `usb0` directly for `wwan5g` and `sqm.wwan5g`.

## CLI Workflow: `validate`, `render`, `audit`, `export`

### Validating and Rendering UCI Batches

```sh
# Validate JSON schema, .uci syntax, and mwan3 <= 24 char limits
jioidu openwrt validate

# 1. Edit defaults in profiles/openwrt-dualwan.json (LAN_WIFI_PSK, UPSTREAM_FIBER_SSID,
#    UPSTREAM_FIBER_PSK, country, timezone, etc.) locally before rendering.
# 2. Render deterministic uci batch script (strictly rejects unedited placeholders unless --allow-placeholders):
jioidu openwrt render --out /tmp/apply.uci

# Apply to fresh OpenWrt router at 192.168.1.1 before LAN moves to 10.10.10.1
scp -O /tmp/apply.uci root@192.168.1.1:/tmp/apply.uci
ssh root@192.168.1.1 'uci batch < /tmp/apply.uci && reboot'
rm -f /tmp/apply.uci
```

Unprovided optional identity variables (`<GENERATED_DUID>` and `<GENERATED_ULA_PREFIX>`) are omitted automatically by `RenderUCI` so device-generated IDs on the router remain intact. Pass `--allow-placeholders` only when inspecting template output before configuring secrets.

### Live Router Audit

Verify a deployed router over SSH (`10.10.10.1` default):

```sh
jioidu openwrt audit --host 10.10.10.1 --key ~/.ssh/idu_rsa
```

`Audit` checks in one SSH round-trip:

1. `ubus call system board` model and OpenWrt version.
2. `overlayfs:/overlay` mounted writable root.
3. Running processes: `dropbear`, `https-dns-proxy`, `dnsmasq`, `mwan3track`.
4. `dhcp.@dnsmasq[0]` hygiene (`noresolv=1`, `127.0.0.1#5053` active, zero `5054` entries, zero duplicate `127.0.0.1#...` entries).
5. `tc -s qdisc` CAKE active on all configured `uci show sqm` WAN interfaces (USB interfaces warn when disconnected and fail if present without CAKE).
6. `iptables-nft -t mangle -L mwan3_rules` present and `mwan3 status` tracking `wwan`/`wwan5g`.
7. `iw dev` wireless interfaces and `apk`/`opkg` availability.

### Redacted Configuration Export

Capture live router changes back to a sanitized `.uci` snapshot safe for version control:

```sh
jioidu openwrt export --host 10.10.10.1 --key ~/.ssh/idu_rsa --out ./exported.uci
```

By default, `SanitizeUCIText` strips `authorized_keys`, `macaddr`, `bssid`, `dhcp_default_duid`, `ula_prefix`, and `rpcd.password`, while replacing `wireless` keys with `<LAN_WIFI_PSK>` / `<UPSTREAM_FIBER_PSK>` and STA SSIDs with `<UPSTREAM_FIBER_SSID>`. Pass `--no-redact` only for local private backups (written mode `0600`), and `--force` to overwrite an existing output file.

## Pre-Deploy Secret Injection Checklist

- [ ] Set router root password (`passwd`) and install SSH public key into `/etc/dropbear/authorized_keys` (`chmod 600`) after first OpenWrt boot.
- [ ] Populate local copies of `profiles/openwrt-dualwan.json` before `jioidu openwrt render`, and clean secrets back to placeholders before committing to git.
- [ ] Verify `jioidu openwrt validate` passes and `go test ./internal/openwrt/...` leak checks pass before committing any profile edits.
- [ ] After applying UCI and rebooting onto `10.10.10.1`, run `jioidu openwrt audit` and confirm zero failures.
