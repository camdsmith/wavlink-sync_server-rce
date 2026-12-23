# WAVLINK `sync_server` — Unauthenticated Remote Root Code Execution

Two vulnerabilities in the `sync_server` mesh-sync daemon shipped in WAVLINK WN535M1 / WN535M3 firmware. Both are exploitable over the network with no credentials, no pairing and no user interaction, and both give root.

| | |
|---|---|
| **Vendor** | Wavlink Technology Limited |
| **Product** | WN535M1 / WN535M3 (*Halo Base Pro*) |
| **Affected firmware** | `M35M1_V210223` (confirmed by vendor) |
| **Fixed firmware** | `M35M1_V250922` (per vendor; intermediate versions unverified) |
| **Component** | `/usr/bin/sync_server`, TCP 13136 |
| **CVE IDs** | [CVE-2026-89009](https://www.cve.org/CVERecord?id=CVE-2026-89009) (arbitrary file write) · [CVE-2026-89010](https://www.cve.org/CVERecord?id=CVE-2026-89010) (command injection) — assigned by VulnCheck |
| **Reported** | 3 August 2026 |
| **Vendor status** | Confirmed and independently reproduced. Advisories [WAVLINK-SA-2026-091301](https://docs.wavlink.xyz/Security_Advisory/WAVLINK-SA-2026-091301/) and [WAVLINK-SA-2026-091302](https://docs.wavlink.xyz/Security_Advisory/WAVLINK-SA-2026-091302/) published 13 September 2026 |

## The issue

`sync_server` listens on TCP 13136 whenever mesh mode is enabled — the out-of-box default on the WN535M1 — and accepts file-transfer messages with no authentication of any kind. The filename field in those messages is trusted completely, which yields two separate problems:

- **Arbitrary file write** — CVE-2026-89009 (CWE-36, CWE-306) — any absolute path can be created or overwritten with attacker-controlled content, as root.
- **OS command injection** — CVE-2026-89010 (CWE-78, CWE-306) — under one condition the filename reaches a shell, giving arbitrary command execution as root.

Either one alone is enough to fully compromise the device.

## Impact

Complete unauthenticated remote compromise of any affected unit with mesh mode enabled, requiring only network reachability to TCP 13136. A live root shell was confirmed against physical hardware. The vendor has independently reproduced this on their own hardware.

| Finding | CVE | CVSS 3.1 | CVSS 4.0 | Advisory |
|---|---|---|---|---|
| Command injection | CVE-2026-89010 | 9.8 Critical | 9.3 Critical | [VulnCheck](https://www.vulncheck.com/advisories/wavlink-wn535m1-wn535m3-unauthenticated-os-command-injection-via-sync-server) |
| Arbitrary file write | CVE-2026-89009 | 9.1 Critical | 8.8 High | [VulnCheck](https://www.vulncheck.com/advisories/wavlink-wn535m1-wn535m3-unauthenticated-arbitrary-file-write-via-sync-server) |

> **Note on patching.** The vendor states these models are discontinued and unmaintained, and that `sync_server` is not in their current product lineup. Devices on `M35M1_V210223` **cannot be upgraded directly** to the fixed firmware — it requires a two-step U-Boot Recovery procedure carrying brick risk. In practice, most units in the field will never be patched.

## If you own one of these

- **Set `MeshMode` to `0`.** This stops `sync_server` binding TCP 13136. You lose mesh functionality.
- **Block inbound TCP 13136** at the network boundary.
- **Upgrade to `M35M1_V250922`** if you're willing to attempt the U-Boot recovery procedure. Read the vendor's instructions first.

Don't assume a device is safe because it sits behind the router. These are range extenders and mesh nodes, usually reachable from anything on the LAN — including guest networks and compromised IoT.

## Proof of concept

[`sync_server_rce_poc.py`](./sync_server_rce_poc.py) implements the wire protocol with three primitives:

```
python3 sync_server_rce_poc.py <target> shell               # spawn telnetd, root shell
python3 sync_server_rce_poc.py <target> cmd "<command>"     # arbitrary command
python3 sync_server_rce_poc.py <target> write <path> <data> # arbitrary file write
```

Tested against physical WN535M1 hardware running `M35M1_V210223`. Clean up after yourself — `killall telnetd` — if you're testing a device you intend to keep using.

## Disclosure timeline

| Date | Event |
|---|---|
| **2026-08-03** | Reported to the vendor with full technical detail and PoC. 90-day coordinated disclosure proposed. |
| **2026-08-04** | Vendor acknowledged and opened an internal review. |
| **2026-08-05** | Vendor confirmed `M35M1_V210223` is affected, independently reproduced the PoC on their own hardware, confirmed the issue had not been reported before, and endorsed this CVE request. |
| **2026-08-11** | CVE IDs requested from the MITRE CNA-LR. Advisory and PoC published. |
| **2026-09-05** | The MITRE request had not been actioned, so the findings were submitted to VulnCheck, a CVE Numbering Authority. |
| **2026-09-10** | VulnCheck reserved CVE-2026-89009 and CVE-2026-89010. |
| **2026-09-11** | Both CVE records published. They carry the `unsupported-when-assigned` tag, because the vendor treats these models as end of life. |
| **2026-09-13** | Wavlink published its own advisories, WAVLINK-SA-2026-091301 and WAVLINK-SA-2026-091302. |

Credit where it's due: Wavlink acknowledged within one working day, reproduced the finding themselves rather than taking my word for it, actively supported the CVE request, and went on to publish their own advisories. That's a better response than plenty of larger companies manage.

Two things remain open:

- **The precise affected version range is unresolved.** The CVE records list `M35M1_V210223` and earlier as affected and `M35M1_V250922` as fixed. The vendor describes an SDK upgrade in 2021, but the vulnerable firmware is dated February 2021 and the nominated fix is dated September 2025. The status of everything in between is unconfirmed.
- **The affected model list is incomplete.** The `sync_server` binary appears in firmware for other Wavlink devices where the port doesn't listen by default. Those become vulnerable if the service is enabled. They haven't been enumerated.

If you have a Wavlink device with TCP 13136 listening, I'd like to hear about it.

## Credit

Found and reported by Cam Smith.

## Legal

This research was conducted against hardware I own, on an isolated network. It's published so owners of affected devices can identify and mitigate their exposure.

Don't use any of this against equipment you don't own or have written authorisation to test. Doing so is likely a criminal offence in your jurisdiction.
