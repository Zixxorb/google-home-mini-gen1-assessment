# Vulnerability report (draft for Google Bug Hunters / VRP)

> Submit at https://bughunters.google.com/ . This is a draft — fill in reporter details and
> adjust once Google triages. Device is end-of-life; reported as responsible disclosure.

**Title:** Google Home Mini (1st gen) — unauthenticated local-network denial-of-service in the
setup API (`/setup/set_eureka_info`) via oversized `name`

**Product / version:** Google Home Mini, 1st generation (board `joplin-b4`, product `mushroom`).
Observed on Cast firmware 3.76.x; setup-mode behavior.

**Vulnerability type:** Denial of service (unauthenticated, local network, pre-provisioning).
CWE-400 / CWE-20 (improper input handling leading to process/device crash).

## Summary
While the device is unprovisioned and hosting its open "setup" Wi-Fi access point, a single
unauthenticated HTTP request to the setup API with an oversized `name` value causes the device to
crash and become completely unreachable (setup AP and BLE both drop) until it is power-cycled.
The oversized name is also persisted (truncated) as the device name and subsequently appears in
the device's Wi-Fi setup SSID.

## Steps to reproduce
1. Power on an unprovisioned (or factory-reset) Mini; it broadcasts an open setup AP.
2. Join that AP (no credentials required).
3. Send:
   ```
   POST https://<device-ip>:8443/setup/set_eureka_info
   Content-Type: application/json

   {"name": "<~200000-character string>"}
   ```
4. The request returns HTTP 200; within seconds the device becomes fully unreachable (setup AP
   and BLE gone) and does not self-recover. A power-cycle restores it.

Control observations: `name` as an integer, array, object, null, or boolean each return 200 and
the device remains responsive; only the oversized **string** value triggers the crash.

## Impact
- Any device in Wi-Fi range of a Mini in setup mode can repeatedly knock it offline without
  authentication (e.g. preventing a user from completing setup).
- The attacker-controlled name is stored and surfaces in the device name / Wi-Fi SSID / BLE name
  / mDNS (unauthenticated pre-provisioning device-name injection).

## Analysis (non-exploitability)
Static review of the firmware shows the `name` is handled via `std::string` and, on the
Bluetooth path, `android::String16` — all heap-backed and bounded, with no fixed-size buffer copy
at the reachable sinks. The 200 response precedes the outage, indicating an asynchronous failure
in a downstream consumer of the stored name — most plausibly an oversized-message/length
`CHECK()`-style abort of the `cast_shell` process (whose service is `oneshot` and thus not
auto-restarted). No evidence of memory corruption or code execution was found; this is reported
as a robustness/DoS issue only.

## Suggested severity
Low: local-network, unauthenticated, pre-provisioning DoS, recoverable by power-cycle, on
end-of-life hardware.

## Reporter
<your name / handle / contact>

## Status
Submitted to Google via Bug Hunters on 2026-12-21 — tracking issue
**599544219** (issuetracker.google.com/issues/599544219). Flagged **out of scope** for the
VRP (consistent with the program's standard exclusions for denial-of-service and/or end-of-life
hardware). Logged as a good-faith vendor report; no reward expected.

## Timeline
- 2026-12-21 — Issue identified on own device during authorized self-testing.
- 2026-12-21 — Reported to Google (Bug Hunters issue 599544219); flagged out-of-scope per VRP rules.
- Planned coordinated public disclosure: on/after 2027-03-21 (~90 days), flexible — will defer if
  Google requests. Public write-up withheld until then.
