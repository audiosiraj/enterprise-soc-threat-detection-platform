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

Ubuntu ISO SHA-256 (matches Ubuntu `SHA256SUMS`, re-checked after the restart below):
`97f3d7ffb032c3eb3b23d2c8be9cc76e60c2c1f2c0146ba5ba9fe01cafae0fd8`.

### Incident: host restarted by Windows Update (2026-12-13 07:45)

- **What happened.** Windows Update restarted the host laptop (build 26200 → 26300) during setup.
  The Windows ISO download stopped at 2.69 of 8.2 GB, and `soc-server` was saved by VirtualBox
  about one minute into its unattended Ubuntu install.
- **Impact.** After restoring the saved state, the guest kernel printed RCU stall warnings (the
  guest clock jumped across the host restart). Nothing had been installed yet.
- **Recovery.** The download resumed with `curl -C -` (Microsoft's server supports byte ranges);
  the Ubuntu ISO checksum was re-verified (still OK). `soc-server` was powered off and its
  unattended install restarted from scratch, with 2 vCPUs during the install.
- **Prevention.** Windows updates paused for a week by the user. Before long lab sessions, check
  for pending update restarts and set Active Hours. Never restore a VM saved in the middle of an
  OS install: restart the install instead.

## 13.2 `soc-server`: unattended Ubuntu install ⏳

| Item | Value |
|---|---|
| VM | `soc-server`, Ubuntu 24.04 LTS (`Ubuntu24_LTS_64`), EFI, 60 GB dynamic VDI on SATA, audio/USB/clipboard/drag-and-drop off |
| Size | Installs at **2 vCPU / 3 GB** (the host had ~6 GB free); raised to **4 vCPU / 6 GB** before Wazuh |
| NIC 1 | **NAT** (internet for installs), SSH port-forward bound to **127.0.0.1:2222** only |
| NIC 2 | **Host-only `SOC-Lab`**, static **10.10.10.10/24**, no gateway |
| Deviation from plan 3.2 | NIC order swapped (NAT first): the installer needs internet on the first NIC. Isolation is unchanged; during simulations the NAT cable is NIC 1 (`setlinkstate1 off`). |
| Unattended install | `VBoxManage unattended install` (VirtualBox detects Ubuntu-Server 24.04.5, "supported = yes"). Before the first boot the generated autoinstall `user-data` gets: OpenSSH server, **key-only login** (`allow-pw: false`, host key `C:\SOC-Lab\secrets\lab_ed25519`), and the static lab IP, with the NICs matched by MAC. |
| Credentials | User `socadmin`; random 24-character password in `C:\SOC-Lab\secrets\soc-server-socadmin.txt` (console/sudo only, never in git) |
| Execution engine | **NEM** (`VBox.log`: "Attempting fall back to NEM: VT-x is not available"), i.e. VirtualBox runs on top of the Windows hypervisor because VBS is on. Install time is measured below. |
