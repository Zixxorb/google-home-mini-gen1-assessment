# Finding: Unauthenticated pre-provisioning DoS via oversized `name` in `set_eureka_info`

## Summary
On a first-gen Google Home Mini in its unprovisioned **setup mode**, sending a single HTTP(S)
request with a very large `name` value to the setup API endpoint `/setup/set_eureka_info` takes
the device completely down — the setup Wi-Fi AP and BLE both disappear and the device is
unreachable until it is power-cycled. No authentication is required; the only precondition is
being joined to the device's own open setup hotspot.

The oversized name also **persists** (truncated) as the device's stored name — after the reboot
it surfaces in the setup Wi-Fi SSID.

## Affected
- Google Home Mini, 1st generation (board `joplin-b4` / product `mushroom`).
- Observed on Cast firmware 3.76.x (device under test). Static analysis performed on 3.78.x.
- End-of-life hardware.

## Severity
Low. Local-network, unauthenticated, pre-provisioning **denial of service**, recoverable by a
power-cycle. Not remote-over-internet, not code execution, not root.

## Reproduction
1. Join the Mini's open setup AP (broadcast while unprovisioned).
2. POST JSON to the setup API:
   - `POST https://<device>:8443/setup/set_eureka_info`
   - `Content-Type: application/json`
   - Body: `{"name": "<a very long string, ~200000 characters>"}`
3. The request returns `200`, and shortly after the device goes fully unreachable (setup AP and
   BLE gone) and does not self-recover. A power-cycle restores it.

Observed contrast: `name` as an integer, array, object, null, or boolean all return `200` and the
device stays up — only the oversized **string** value triggers the outage.

## Impact
- A device in setup mode can be knocked offline repeatedly by anyone in Wi-Fi range who joins its
  open setup AP — e.g. disrupting a user trying to complete setup.
- The attacker-supplied name is **stored** and reappears in the device name / setup SSID, i.e.
  pre-provisioning device-name injection (observed benign here, but the name reaches the Wi-Fi
  SSID, the BLE name, and mDNS).

## Root-cause analysis (static)
The `name` is handled through `std::string` and, in the Bluetooth path, `android::String16`
(`Bluetooth::SetName` → `std::string` member → `SetNameImpl` → `String16(char*, len)` → IPC to
the Bluetooth daemon) — all heap-backed and bounded; no fixed-size buffer copy was found at the
reachable sinks. The device returns `200` *before* going down, so the fault is asynchronous in a
downstream consumer of the stored name. The most probable mechanism is an oversized-message /
length `CHECK()`-style abort of the `cast_shell` process (which, since its service is a
`oneshot`, is not auto-restarted) — i.e. a robustness failure, **not** memory corruption. No
evidence of exploitability for code execution was found.

## Persistence
A clean power-cycle restores the device (no boot loop), but the name is **not** fully discarded:
the stored device name becomes the submitted string (truncated to the relevant limits), visible
afterward in the setup Wi-Fi SSID. So the write persists in truncated form rather than being
transient.

## Recovery
Power-cycle (unplug ~10 s, replug); the setup AP returns after ~1 minute. A factory reset
(hold the button ~15 s) also clears the stored name.

## Disclosure
Reported to Google before publication; device is end-of-life. See `DISCLOSURE-google-vrp.md`.
