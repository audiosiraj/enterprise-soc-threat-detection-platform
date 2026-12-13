# Lab setup log (Phase 13+, host laptop)

Automated from the host laptop with `VBoxManage`. Scripts are in [`scripts/`](scripts/).
**No passwords are stored in this repository.** Generated lab passwords live only in
`C:\SOC-Lab\secrets\` on the host laptop (folder readable by the user's account only).

Local folders (outside the repo): `C:\SOC-Lab\iso` (installers and ISOs), `C:\SOC-Lab\logs`
(script transcripts), `C:\SOC-Lab\secrets` (generated passwords).

## 13.1 Host: VirtualBox and the SOC-Lab network ✅ 2026-12-13

| Item | Result |
|---|---|
| VirtualBox | 7.0.18 → **7.2.22r175245** (silent install, exit code 0); the user's existing `win` VM untouched |
| Installer SHA-256 | `afd0ff1656cbe04ed88ce619594ae021419d97cce89fa9bdc443e9a963f1713f`, matches Oracle's `SHA256SUMS` |
| SOC-Lab adapter | New "VirtualBox Host-Only Ethernet Adapter #2" (Windows alias `Ethernet 4`), host IP **10.10.10.1/24**, **no DHCP server** (static lab IPs) |
| Isolation checks | Windows IP forwarding off on every interface; firewall on for Domain, Private and Public; the lab adapter is not ICS-shared |
| Note | The ICS address 192.168.137.1 exists on Windows' Mobile Hotspot adapter (Wi-Fi Direct, disconnected). It is unrelated to the lab; keep Mobile Hotspot off during lab sessions. |

Run: `scripts/13-1-host-setup.ps1`, **elevated** (one UAC prompt). It refuses to run while any VM is
running and is safe to re-run.

### Downloads

| File | Source | Verification |
|---|---|---|
| `VirtualBox-7.2.22-175245-Win.exe` | download.virtualbox.org | SHA-256 vs Oracle `SHA256SUMS` ✅ |
| `ubuntu-24.04.5-live-server-amd64.iso` | releases.ubuntu.com/24.04 | SHA-256 vs Ubuntu `SHA256SUMS` |
| Windows 11 Enterprise evaluation, **26H2** (build 26300.9457), en-US | Microsoft Evaluation Center direct link → software-static.download.prss.microsoft.com (HTTPS) | Microsoft publishes **no hash** on the download page. Size checked (8,225,329,152 bytes) and our own SHA-256 recorded below. |

The plan assumed Windows 11 25H2; the evaluation ISO offered on 2026-12-13 is 26H2.
