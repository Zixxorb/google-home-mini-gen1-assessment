# Google Home Mini (1st gen) — Setup-Mode Security Assessment

A hands-on, software-only security assessment of a first-generation Google Home Mini
(board `joplin-b4`, product `mushroom`; Marvell Armada 1500 Mini Plus, ARMv7, Linux 3.8.13,
Chromium M92), focused on the attack surface the device exposes **before provisioning**, while
hosting its open "setup" Wi-Fi access point.

Performed on my own device, software-only (no hardware modification, no soldering). The firmware
analyzed was pulled from Google's **public signed-OTA CDN** and analyzed statically; it is not
redistributed here.

## TL;DR

- **Found:** an **unauthenticated, local-network, pre-provisioning denial-of-service**. A single
  HTTP request with an oversized `name` to the setup API (`/setup/set_eureka_info`) takes the
  device fully down (no setup AP, no BLE, unreachable) until a power-cycle. The oversized name
  also **persists** (truncated) as the device name and surfaces in the Wi-Fi setup SSID.
- **Did NOT achieve** code execution or root. A large part of this write-up is the *honest
  negative result*: a documented, evidence-backed explanation of **why** this device resists a
  software root.
- Along the way: mapped the full setup-mode attack surface, triaged 19 CVEs against the real
  target, and fuzzed every reachable network parser (HTTP, the binary control ports, SSDP, mDNS
  queries *and* records, Cast V2) with liveness-based crash detection — **one DoS, no memory
  corruption**.

## Scope & ethics

- My own hardware. Software-only. No MITM against any production/home network.
- The denial-of-service was **reported to Google before publication** (Bug Hunters issue
  `599544219`, 2026-12-21). Google reviewed and closed it as **Infeasible** — DoS is out of VRP
  scope (they focus on confidentiality/integrity); the attack is availability-only and recoverable
  by power-cycle. Published after that closure as responsible disclosure. See
  [`DISCLOSURE-google-vrp.md`](DISCLOSURE-google-vrp.md). The device is end-of-life.
- Everything here is analysis plus a DoS proof-of-concept — no weaponized exploit.

## Findings

| # | Finding | Severity |
|---|---------|----------|
| 1 | [`set_eureka_info` oversized-`name` DoS](FINDING-dos.md) (unauth, local, pre-provisioning; persists into the SSID) | Low (local DoS, recoverable) |
| 2 | [Setup-mode attack surface + privilege + secure-boot map](attack-surface.md) | Informational |
| 3 | Root-chain analysis — why each link holds (below) | Informational |

A minimal DoS reproducer for finding #1 is in [`poc.py`](poc.py) (single oversized-`name` POST; recoverable by power-cycle).

## Device / firmware facts

- Board `joplin-b4`, product `mushroom` (confirmed from the OTA updater-script asserts).
- SoC: Marvell Armada 1500 Mini Plus (88DE3006), ARMv7 Cortex-A7.
- Kernel: `Linux 3.8.13+`, a maintained build rebuilt in 2024.
- Userspace: Cast/Android (SDK15 base). Main binary `cast_shell` (Chromium **M92**, 92.0.4515.0).
- Bluetooth: Fluoride (userspace), `bluetoothtbd`.

## Methodology

1. **Firmware acquisition & unpack** — signed OTA from Google's public CDN → `system.img`
   (SquashFS) → rootfs; `boot.img` → kernel (XZ) + ramdisk (XZ cpio).
2. **Static RE** — Ghidra (headless) of the setup/`name` handlers and the Bluetooth device-name
   sink; confirmed the name path is `std::string`/`android::String16` (heap-backed, bounded) —
   no fixed-buffer overflow at the reachable sinks.
3. **Live fuzzing** — isolated lab link to the setup AP; malformed packets to each reachable
   parser with crash detection via the setup API's uptime counter. One DoS; nothing else.
4. **CVE triage & exploit-chain analysis** — 19 CVEs assessed against the actual device.

## Why there's no software root (the honest negative result)

A full root would need a chain; every link is blocked, unreachable, or patched:

1. **Get attacker JS into the renderer — BLOCKED.** `cast_shell`'s certificate verifier
   *refuses added trust anchors*, so the HTTPS Cast/receiver stream can't be MITM'd to inject
   content; in setup mode the device has no uplink to intercept, and there's no open
   "load arbitrary URL" surface.
2. **Renderer RCE — unreachable.** M92 has public renderer n-days, but with no way to deliver a
   crafted page, none can be triggered.
3. **Sandbox escape — unreachable.** Applicable primitives exist (e.g. CVE-2022-3075 affects
   M92; Chromium issue 580875966 is a Cast-specific sandbox-escape→file-read) — but all
   presuppose an already-compromised renderer.
4. **`chrome` → `root` — ~patched.** `cast_shell` runs as the unprivileged `chrome` user; the
   kernel (3.8.13 base) was rebuilt in 2024, so classic local privescs (Dirty COW, etc.) are
   almost certainly backported.

And **persistence** is independently walled off: a signed bootloader → TrustZone → kernel chain,
a **dm-verity** rootfs, and a **signed OTA** as the only sanctioned write path. Modifying the
firmware and reflashing it requires hardware NAND access — out of scope here.

## Related public research

- **Chromium issue 580875966** ("Sandbox Escape and Arbitrary File Read in Cast via Inverted
  `IsHandledURL`"): an AI-generated (Project Fortify) report of a Cast sandbox-escape to
  arbitrary file read as the browser UID. Notable here because it *presupposes* a compromised
  renderer — the exact foothold this device denies — and yields file read, not root.
