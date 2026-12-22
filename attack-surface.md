# Setup-mode attack surface, privileges, and secure boot

All from the device's own firmware (`iptables.rules`, `init.rc`, launch scripts, `cast_shell`).
Device-side defaults (the setup subnet `192.168.255.248/29`, the setup SSID suffix) are inherent
to the product and shown as-is; no host/home-network details are included.

## Listening ports

The firewall rules group ports as "FSI" (first-setup interface — the setup-mode surface) and
operational ("OTA"). A port scan of the setup AP found `8008`, `8009`, `8443`, `9000`, `10001`
open; `9222` (Chrome remote debugging) is in the ACCEPT rules but did **not** show open — almost
certainly localhost-bound.

| Port | Proto | Purpose | Notes |
|------|-------|---------|-------|
| 8008 | TCP | Cast setup (HTTP) | setup API |
| 8009 | TCP | Cast V2 (CASTV2 over TLS) | |
| 8443 | TCP | Cast setup (HTTPS) | the DoS endpoint lives here |
| 67 | UDP | DHCP (hotspot) | `dnsmasq` 2.78, **DHCP-only** (`port=0` disables DNS) |
| 1900 | UDP | SSDP | |
| 5353 | UDP | mDNS responder | Chromium network-stack responder |
| 9000 | TCP | "Remote ducking" | first-party binary control proto |
| 9222 | TCP | Chrome remote debugging | not reachable externally (localhost) |
| 10001 | TCP/UDP | Multizone control | first-party binary control proto |

Because DNS is disabled, `dnsmasq` 2.78's DNS CVEs are unreachable; only its DHCPv4 server
parses attacker input. `hostapd`/`wpa_supplicant` are 2.6-era, but the setup AP is open, so the
only surface there is 802.11 management-frame parsing (requires frame injection).

## Privilege model (`init.rc`)

- `cast_shell` runs via the `cast_receiver` service as **`user chrome`** (caps limited to
  `SYS_NICE SYS_RESOURCE`) — **not root**. A remote bug in `cast_shell` yields code execution as
  an unprivileged user; root would require a second, local privilege-escalation bug.
- `bluetoothtbd` runs as `user bluetooth`.
- Root-running services (the escalation targets): `sntpd`, `dhcpcd`, `panel_service`, `vumeter`,
  `net_mgr`, `watchdog`, `sysmond`; `servicemanager` runs as `system`.
- `ro.secure=1`, `ro.debuggable=0`, `ro.build.type=user` (no adb-root / debug shell).
- `ro.build.have_selinux=false` — **no SELinux/MAC** on this board.

## Secure boot & firmware integrity

- **Signed OTA.** The OTA zip is SignApk-signed (`META-INF/.../otacert`); recovery verifies it
  before applying. A modified zip fails the signature check.
- **dm-verity rootfs.** The system partition is mounted from a device-mapper verity device
  (`init.rc`: `mount squashfs /dev/mapper/system /system ro`). A modified SquashFS fails its
  verity hash and won't mount.
- **Chain of trust.** The updater flashes `bootloader`, `tz_en` (TrustZone), and `boot.img`;
  the Marvell SoC boot ROM verifies bootloader → TrustZone → kernel signatures in sequence.
- Net: modifying the firmware and reflashing it needs hardware NAND access. The one unsigned
  partition (a YAFFS2 `/cache`) is mounted `nosuid,nodev` and isn't in the boot/exec path.

## Fuzzing summary

Malformed input to every reachable parser, with crash detection via the setup API's uptime
counter (so a `cast_shell` crash is directly observable):

- **HTTP/HTTPS setup API** — raw malformed requests handled cleanly; the only crash found is the
  `set_eureka_info` oversized-`name` DoS.
- **9000 / 10001 (binary)** — accept connections, shrug off empty / huge-length-prefix / 1 MB /
  format-string / protobuf-junk / length-mismatch payloads. No crash.
- **SSDP 1900** — oversized/truncated/junk M-SEARCH & NOTIFY. No crash.
- **mDNS 5353 — queries** (bad labels, **compression-pointer loops**, huge qdcount, 9 KB name,
  many questions) and **records** (oversized TXT ~61 KB, bogus `rdlength` over-reads,
  char-string overruns, conflicting announcements, huge SRV/PTR targets, NSEC, 500 RRs). All
  handled cleanly — the responder bounds compression-pointer recursion and record parsing.
- **Cast V2 8009** — raw junk ignored; malformed TLS reset without crashing.

Result: **one DoS total (the `name` bug); no memory corruption anywhere.**
