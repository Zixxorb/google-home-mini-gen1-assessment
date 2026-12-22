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

## Status — CLOSED (Infeasible)
Reported to Google via Bug Hunters on 2026-12-21 — tracking issue **599544219**
(issuetracker.google.com/issues/599544219). On 2026-12-21 the Google Bug Hunter Team reviewed it
and closed it as **Infeasible** (status New → Infeasible, comment #3):

> "the attack only affects the availability of the target device, resulting in a temporary denial
> of service that is resolved by a power cycle. As a general rule, our Vulnerability Reward
> Programs focus on vulnerabilities affecting confidentiality or integrity, and denial of service
> attacks fall outside our scope."

This matches the non-exploitability analysis above (availability-only, recoverable). No reward;
no fix planned. Vendor review complete, so this write-up is published as responsible disclosure.

## Timeline
- 2026-12-21 — Issue identified on own device during authorized self-testing.
- 2026-12-21 — Reported to Google (Bug Hunters issue 599544219).
- 2026-12-21 — Google closed as **Infeasible** (DoS out of VRP scope; confidentiality/integrity
  only).
- 2026-12-21 — Public write-up released (repository made public) following the vendor's closure.
