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

Windows ISO (`Win11_Enterprise_Eval_26H2_x64_en-US.iso`): size **8,225,329,152 bytes** = the
server's `Content-Length`; our SHA-256 `bc3f24086ebadc94489066b5ad78089e2cf5c3491e90e790bb81a2b199c10e38`;
`VBoxManage unattended detect` reads it as *Windows 11 Enterprise Evaluation 10.0.26300.9457 /
x64 / en-US*, unattended install supported. **Limitation:** no vendor hash exists to compare
against, so authenticity rests on the HTTPS download from Microsoft's own server.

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

## 13.2 `soc-server`: unattended Ubuntu install ✅ 2026-12-13

| Item | Value |
|---|---|
| VM | `soc-server`, Ubuntu 24.04 LTS (`Ubuntu24_LTS_64`), EFI, 60 GB dynamic VDI on SATA, audio/USB/clipboard/drag-and-drop off |
| Size | Installs at **2 vCPU / 3 GB** (the host had ~6 GB free); raised to **4 vCPU / 6 GB** before Wazuh |
| NIC 1 | **NAT** (internet for installs), SSH port-forward bound to **127.0.0.1:2222** only |
| NIC 2 | **Host-only `SOC-Lab`**, static **10.10.10.10/24**, no gateway |
| Deviation from plan 3.2 | NIC order swapped (NAT first): the installer needs internet on the first NIC. Isolation is unchanged; during simulations the NAT cable is NIC 1 (`setlinkstate1 off`). |
| Unattended install | `VBoxManage unattended install` (VirtualBox detects Ubuntu-Server 24.04.5, "supported = yes"). Before the first boot the generated autoinstall `user-data` gets: OpenSSH server, **key-only login** (`allow-pw: false`, host key `C:\SOC-Lab\secrets\lab_ed25519`), and the static lab IP, with the NICs matched by MAC. |
| Credentials | User `socadmin`; random 24-character password in `C:\SOC-Lab\secrets\soc-server-socadmin.txt` (console/sudo only, never in git) |
| Execution engine | **NEM** (`VBox.log`: "Attempting fall back to NEM: VT-x is not available"), i.e. VirtualBox runs on top of the Windows hypervisor because VBS is on. |
| Install time | About 16 minutes for the successful attempt (after the IDE fix below) |
| Serial console | UART1 → `C:\SOC-Lab\logs\soc-server-serial.log`; the installer's boot line got `console=ttyS0,115200`. This is how the hang below was diagnosed. |
| Final size | **4 vCPU / 6 GB** after install (5.9 GB usable in the guest); installer DVD ejected |
| Snapshot | `13.2-clean-ubuntu` (powered off, before Wazuh) |

### Result (checked 2026-12-13)

| Check | Result |
|---|---|
| SSH | Key login works via `127.0.0.1:2222` (NAT forward) **and** directly over `SOC-Lab` to `10.10.10.10` |
| Host key | ED25519 `SHA256:EBuWLNPz4DzOdykrvEiMMC4bH/bHp9ZIWS8hhYwLSlA`, compared against the fingerprint cloud-init printed on the serial console before trusting it |
| Password login | Refused (`Permission denied (publickey)`); `sshd -T`: `passwordauthentication no`, `permitrootlogin without-password` |
| Network | `enp0s3` NAT 10.0.2.15 (default route); `enp0s8` **10.10.10.10/24**, no gateway; no bridged NIC |
| sudo | Still requires the password (no NOPASSWD rule); automation passes it on the SSH channel's stdin |
| Health | Ubuntu 24.04.5 LTS, kernel 6.8, 53 GB free on `/`, clock synchronised (UTC), no RCU stall / soft-lockup messages at 4 vCPU |

### Troubleshooting record

1. **Installer hung at `Begin: Loading essential drivers ...`** (about 5 s after boot, one vCPU at
   100 %, no further console output for 80 minutes). The disk on SATA was found, but the install
   DVD on the **IDE** controller that `unattended install` adds never appeared.
   - Tried: paravirtualisation provider `none` → same hang (reverted to `default`).
   - **Fix:** detach the `.viso` from IDE, remove the IDE controller, attach the `.viso` as a DVD on
     **SATA port 1**. The install then completed. Likely an IDE (PIIX) emulation problem under
     NEM; recorded as an observation, not a confirmed root cause.
2. **"Remote host identification has changed".** The live installer runs its own temporary
   SSH server with different host keys; a watcher using `accept-new` stored that key. The stale
   entry was removed and the installed system's key was trusted only after comparing it with the
   serial-console fingerprint.
3. **First connection to 10.10.10.10 timed out** while the host's ARP entry was still `Probe`.
   A packet capture on `enp0s8` showed a complete SSH handshake on the next attempt; three repeat
   connections succeeded.

## 13.3 `win11-ep01`: Windows 11 endpoint, agent and Sysmon ✅ 2026-12-14

| Item | Value |
|---|---|
| Media | Windows 11 Enterprise Evaluation 26H2 x64 en-US (10.0.26300), 90-day evaluation |
| Method | `VBoxManage unattended install`, user `labadmin`, hostname `win11-ep01.soc.lab`, Guest Additions installed by the post-install script |
| Password | Generated, stored only in `C:\SOC-Lab\secrets\win11-ep01-labadmin.txt` (outside git) |
| VM | 2 vCPU, 4 GB, EFI, 64 GB VDI on SATA 0, install media on SATA 1 |
| Graphics | VMSVGA, 16 MB (the Windows 11 template default VBoxSVGA 128 MB was changed while fixing the hang below) |
| Network | NIC1 NAT (internet for install/updates), NIC2 host-only `SOC-Lab` (planned static 10.10.10.20) |
| Serial | UART1 → `C:\SOC-Lab\logs\win11-ep01-serial.log` |

**Deviation: Secure Boot and the virtual TPM are off.** The answer file skips Windows 11's
TPM / Secure Boot / CPU / RAM checks (`HKLM\SYSTEM\Setup\LabConfig`). Both features were switched
off during troubleshooting and stay off, so the hang can't come back. The planned detections
(logons, PowerShell, Sysmon) do not depend on them. Limitation: the endpoint is less hardened than
a managed corporate PC.

### Troubleshooting record

1. **The laptop went to sleep (Modern Standby) during the first attempt**, which paused the VM for
   hours. The host is now set never to sleep while plugged in.
2. **UEFI firmware hang with 2 vCPU** (NEM mode). `VBox.log` stopped after
   `PciHostBridgeDxe.efi` and two `DXE_AP` debug points (the firmware starting the second CPU).
   The display was never set up (screenshot: "Unsupported resolution 0x0"). Tests, one change at a
   time:

   | Change | Result |
   |---|---|
   | Remove TPM 2.0 | Still hangs |
   | x2APIC on | Still hangs |
   | 1 vCPU | Boots, but Setup refuses: "The processor needs to have two or more cores" (`BypassCPUCheck` doesn't cover the core count) |
   | Paravirt provider `none` (was Hyper-V) | Still hangs |
   | Secure Boot off | Still hangs |
   | 4 vCPU | Boots |
   | 2 vCPU + VMSVGA 16 MB | Boots → **used** |

   It's not certain which change fixed it. The graphics change matched `soc-server` and was
   followed by a working boot, but the hang may also depend on timing. If it returns, use 4 vCPU.
   The final settings keep x2APIC on and the paravirt provider `none`.
3. **`VBoxService` didn't start after setup**, so `guestcontrol` reported "guest execution service
   not ready". It was started from an elevated PowerShell opened through the VM keyboard
   (`keyboardputscancode` / `keyboardputstring`).
4. **`guestcontrol` runs with a UAC-filtered token** (Administrators deny-only, Medium integrity),
   so it can't install software. Fix: OpenSSH Server in the VM
   ([scripts/13-3-bootstrap-ssh.ps1](scripts/13-3-bootstrap-ssh.ps1)). Key-only login, firewall
   allows TCP 22 only from 10.10.10.1 to 10.10.10.20, and the SSH session gets **High** integrity
   (full admin).
5. **The OpenSSH optional feature (`Add-WindowsCapability`) stalled at ~33 % for 35+ minutes**
   while Windows Update was busy. Ctrl+C couldn't interrupt it. Used Microsoft's signed
   Win32-OpenSSH MSI instead: `OpenSSH-Win64-v10.4.0.0.msi` (release 10.4.0.0p1), SHA-256
   `788d8643464a01eb63640a2fd746f9ed23d106b5a901a35f88dc8cd40e446ac9`, matching GitHub's
   published digest, with a valid Microsoft Corporation signature.
6. **The VM is very slow after install.** Defender (`MsMpEng`) and system servicing keep both vCPUs
   busy, and a single SSH command took 3.5 minutes.
7. **Host RAM.** With Chrome open, only ~3.5 GB was free. Decision (user, 2026-12-13): shrink
   both VMs, with `win11-ep01` to 3 GB at its next restart and `soc-server` to 4 GB.

### `soc-server` changes made during 13.3

- **4 GB RAM / 4 vCPU.** At 2 vCPU the kernel hung at `Begin: Loading essential drivers ...`, the
  same hang as the first install. Every hang seen so far (2 on Ubuntu, 1 on Windows firmware) was
  at 2 vCPU under NEM. This is an observation, not a proven root cause.
- **`wazuh-manager` failed with a start timeout** on the slow boot. Added systemd drop-ins
  `/etc/systemd/system/{wazuh-manager,wazuh-indexer}.service.d/soc-lab-timeout.conf` with
  `TimeoutStartSec=300`. After a restart, all four services are active, with 1.6 GB available
  inside the VM.

### Downloads (13.3)

| File | Source | Check |
|---|---|---|
| `OpenSSH-Win64-v10.4.0.0.msi` | github.com/PowerShell/Win32-OpenSSH release 10.4.0.0p1 | SHA-256 matches the published digest; Microsoft signature valid |
| `Sysmon.zip` (Sysmon 15.30.0.0) | download.sysinternals.com, fetched by the user on mobile data (Janet blocks it) | SHA-256 `87b176c29e4be8a943136d5eec5ff1a2bc0089778722597b6d67caf1317dd2e1` (our hash); `sysmon.exe` / `sysmon64.exe` / `sysmon64a.exe` signed "Microsoft Windows Publisher, O=Microsoft Corporation", chain Windows Production PCA 2023 → Microsoft Root CA 2010, valid |
| `wazuh-agent-4.14.11-1.msi` | packages.wazuh.com/4.x/windows/ | Signature valid ("Wazuh, Inc"); SHA-256 `6927d6579a87c8ad2de09dec99bfbfb233271260bc670fba6199555313ebbb4b` (our hash) |

### Where we stopped (2026-12-13, ~18:45)

- **Done:** Windows 11 installed, Guest Additions running, static IP 10.10.10.20, OpenSSH
  admin channel working, Wazuh healthy on `soc-server`.
- **In progress:** [scripts/13-3-endpoint-config.ps1](scripts/13-3-endpoint-config.ps1) (audit
  policy, PowerShell logging, Sysmon, Wazuh agent) was started over SSH. Its state at pause time is
  recorded below. The script is idempotent, so on resume just run it again.
- **Correction (2026-12-14):** the VMs were **not** saved. A `savestate` started (VBox.log
  shows `Saving`) but never completed before the session ended, so both VMs were found
  `aborted` (an unclean stop, like a power cut). Nothing was committed either.
- **`soc-server` recovered cleanly:** all four Wazuh services active, no file-system errors in the
  journal.
- **`win11-ep01` was lost (2026-12-14), my mistake.** It was booted with the unattended install
  `.viso` still attached. Because the VM had stopped uncleanly, the UEFI NVRAM entry for
  "Windows Boot Manager" (written by Setup) had never been saved. The firmware booted the DVD
  (`cdboot_noprompt.efi`, no "press any key"), and unattended Setup wiped and re-partitioned
  disk 0 within about 75 seconds, before the VM was powered off. Evidence: the GPT partitions
  have new unique GUIDs, and the firmware's `Boot0003` points at the old ESP GUID
  `CC1CC77B-…`, which no longer exists.
  - **Lesson:** after an unattended install, eject the install media (`storageattach … --medium
    emptydrive`) **before** any later boot, and take a snapshot as soon as the VM is
    configured.
  - **Recovery:** reinstall `win11-ep01` unattended, then repeat the steps above.
- **The current network blocks Sysinternals (2026-12-14).** `live.sysinternals.com` resolves to
  Jisc/Janet's block page (`landing.soc.ja.net`, certificate for that name), and
  `download.sysinternals.com` is reset during the TLS handshake. This happens on the host and in
  the VM. The block was not bypassed. **Decision (user):** download Sysmon later on a home
  (non-Janet) network, check its Microsoft signature, and stage it in `C:\SOC-Stage`. Until
  then, `13-3-endpoint-config.ps1 -SkipSysmon` installs everything else. Scenario 1 and the
  4104 rules don't need Sysmon; rules 100110–100112 (Sysmon event 1) wait for it.
- **Saving a running VM is not usable under NEM.** A live snapshot of `soc-server` (4 GB RAM)
  wrote 1.65 GB of memory and then crawled at about 10 KB/s. VBoxHeadless sat at 100 % of one
  core, the host disk was idle (2 %), and pausing the VM didn't help. This probably explains
  why last night's `savestate` never finished. **Rule:** to pause the lab, shut the guests
  down cleanly (ACPI / `shutdown`), then take *offline* snapshots of powered-off VMs. Don't use
  `savestate` or `--live` snapshots.
### Status after the reinstall (2026-12-14)

| Check | Result |
|---|---|
| `win11-ep01` | Reinstalled unattended (~60 min), 3 GB / 2 vCPU, install media **ejected** right after first login |
| Remote admin | `VBoxService` started by hand again; OpenSSH MSI bootstrap; SSH session at High integrity |
| Audit policy | Logon, Account Lockout, Process Creation, User Account Management, Other Object Access: Success and Failure; command line in 4688 = 1 |
| PowerShell | Script Block Logging = 1, module logging on |
| Wazuh agent | 4.14.11, agent `001 win11-ep01` **Active**; channels Application, Security, System, Sysmon/Operational, PowerShell/Operational |
| First alerts | Security 4688 (rule 67027) and 4634 (rule 67023) from `win11-ep01` in `alerts.json` |
| Sysmon | **Not installed** (network block, see above) |
| `soc-server` | Indexer start limit raised to `TimeoutStartSec=900` (5 min wasn't enough after the unclean stop) |

- **Snapshots (offline, after clean shutdowns):** `soc-server` → `13.3-wazuh-agent-ready`;
  `win11-ep01` → `13.3-endpoint-ready-no-sysmon`. The failed live snapshot left a 1.6 GB `.sav`,
  which was unreferenced and deleted. Its 2 MB differencing disk is still attached according to
  VirtualBox, so it was left alone.
- **Pausing the lab from now on:** run `Stop-Computer` (Windows) and `systemctl poweroff`
  (Ubuntu) over SSH, then take offline snapshots. Never use `savestate`.
- ~~Not done yet: Sysmon; PowerShell 4104 at the manager~~ (done, see below)

### Sysmon installed (2026-12-14) ✅

| Check | Result |
|---|---|
| Source | `Sysmon.zip` downloaded on mobile data (Janet blocks Sysinternals); 15.30.0.0, Microsoft signature checked on host and again in the VM |
| Install | First attempt: `wevtutil im` exit 4201 (WMI provider not ready), Sysmon rolled itself back. Retry `Sysmon64.exe -accepteula -i C:\SOC-Stage\sysmon-config.xml` → exit 0 |
| Running | `Sysmon64` service and `SysmonDrv` driver; config hash SHA256 `26C6E03A…5917A` |
| Events in VM | EID 1, 4, 5, 16; test `whoami.exe` → EID 1 with command line, parent, SHA-256 |
| Agent | Restart needed before it read the new channel: `(1951) Analyzing event log: 'Microsoft-Windows-Sysmon/Operational'` |
| Reaches Wazuh | Sysmon EID 1 → rules 92004, 92021, 92031, 92032, 92036, 92066 (level 3–4). PowerShell 4104 → 91811, 91816, 91819 |
| Built-in Sysmon | Windows 11 build 26300 also ships optional features `Sysmon` / `Sysmon-Service`. Left **Disabled**; the lab uses the Sysinternals build |

- **VM crash (bugcheck `0xA`, IRQL_NOT_LESS_OR_EQUAL) at 12:36 guest time**, about 20 minutes
  after Sysmon was installed. Minidump `C:\Windows\Minidump\121426-55109-01.dmp`. The cause is
  **unknown**: it could be the Sysmon driver, VirtualBox under NEM, or a driver Windows Update had
  just installed. Not analysed (no WinDbg). If it happens again, collect the minidump and
  compare. Windows, Sysmon and the agent all came back by themselves.
- **Windows Update restarts:** the endpoint script now sets `AUOptions=2` and
  `NoAutoRebootWithLoggedOnUsers=1` (lab VM only), so the VM doesn't restart itself mid-simulation.
- **Snapshots (offline, clean shutdown):** `win11-ep01` → `13.3-endpoint-ready-sysmon`;
  `soc-server` → `13.3-wazuh-sysmon-ingest-ok`. 78.7 GB free on C: afterwards.
- **Not done yet:** deploy the custom rules, then Scenarios 1–2.

## Scenario 1 lab changes (2026-12-14)

- `soc-server`: `smbclient` 4.19.5 installed from the Ubuntu repository (the attacker tool).
  Custom rules installed at `/var/ossec/etc/rules/soc_custom_rules.xml` (root `wazuh:wazuh`, 660).
- `win11-ep01`: local test account `scen1user` (not admin; password in
  `C:\SOC-Lab\secrets\win11-ep01-scen1user.txt`). Firewall rule `SOC-Lab-SMB-In`: TCP 445
  from 10.10.10.10 only.
- Host: `C:\SOC-Lab\secrets\ssh-soc-lab.sh` runs root commands on `soc-server` over SOC-Lab
  (10.10.10.10:22). It keeps working when the NAT cable, which carries port 2222, is unplugged.
- Wazuh: the vulnerability scanner logs "Vendor map can not be found in DB". Not related to the
  rules, and not investigated.
- Results: [scenarios/brute-force/README.md](../scenarios/brute-force/README.md).

## `soc-server` disk failure after host sleep (2026-12-15) ✅ recovered by snapshot restore

- **Cause:** the laptop slept overnight on battery (Modern Standby) with both VMs running. On
  wake at 08:33 the guest logged CPU stalls of up to 13334 s, then `I/O error, dev sda` and
  `EXT4-fs (sda2): Remounting filesystem read-only`. SSH logins then failed and the dashboard
  showed "Could not select any API entry"; the API itself still answered on 55000.
- **Done:** `win11-ep01` shut down cleanly over SSH. `soc-server` ignored ACPI shutdown (read-only
  root), so it was powered off; offline snapshot `pre-fsck-2026-12-15` taken before any repair.
- **Open:** every boot since then stalls in early boot (initramfs) with no disk activity and ~2%
  CPU, at a point that moves between boots. 2 vCPU and paravirt provider `none` did not help
  (settings restored to 4 vCPU, default). Suspected: the host's hypervisor did not resume
  cleanly from sleep. Next step: restart the host laptop, then boot `soc-server` and check
  `fsck`, `findmnt /` (rw) and the four Wazuh services.
- **After the host restart:** the broken disk still stalled at 3.6 s, every time. GRUB showed only
  one kernel (6.8.0-155, from 13 Dec), so no half-written kernel update. A linked clone of
  `13.3-wazuh-sysmon-ingest-ok` booted to the login prompt in 90 s, which put the fault in the
  current disk state, not in VirtualBox or the host. The clone was deleted afterwards.
- **Recovery (user's choice):** restored `13.3-wazuh-sysmon-ingest-ok` (14 Dec 20:57 UTC). The
  broken state is kept as snapshot `pre-fsck-2026-12-15`. That snapshot predates the Scenario 1
  tests, so the current rule file was installed again (SHA-256 `45279f42…`), `smbclient`
  reinstalled with NAT on, then NAT off, and Scenario 1 re-run on 15 Dec.
- **Second standby, same day:** with the charger flapping, the host entered Modern Standby from
  18:29 to 18:38 while `soc-server` ran (guest: `soft lockup - CPU#1 stuck for 510s`). This time
  the disk stayed read-write with no I/O errors. A `SetThreadExecutionState` keep-awake request
  did not stop Modern Standby on battery.
- **Rule from now on:** never leave VMs running on battery. Shut both down cleanly before
  leaving the laptop.

## VM stalls during Scenario 2 (2026-12-15), on AC power

- Both VMs froze 6–11 minutes after boot with no host sleep: `soc-server` logged
  `soft lockup - CPU#1 stuck for 340s` at 21:16; `win11-ep01` lost its Guest Additions heartbeat for
  661 s. The Windows clock fell up to 5 minutes behind, so test events were matched by process ID.
- At 22:54 a second stall (53 s, in the dashboard's Node process) made the dashboard show
  "API timeout of 20000ms exceeded" and "Index pattern wazuh-alerts-* found: no". Nothing was
  broken: indexer green, all `wazuh-alerts-*` indices present, API answering in 0.01 s. Refreshing
  after a minute fixed it.
- Cause: VirtualBox running on top of the Windows hypervisor (NEM mode). If it happens, wait about
  a minute and refresh; don't restart services.

## Remaining Phase 13 items (2026-12-15/16)

1. **Rule file updated on the manager.** Installed the committed `soc_custom_rules.xml`
   (SHA-256 `3ba3bdec91f26019…`, then `5b8e3a4bd845d169…` after item 2, with the `lab_validated` group for 100100–100102 and
   100110–100114). `wazuh-analysisd -t` exit 0, manager restarted, no rule errors in `ossec.log`
   (only the expected vulnerability-feed DNS errors, NAT is off). Previous file kept as
   `/root/soc_custom_rules.xml.45279f42`.
2. **Sysmon event 3 and rule 100140.** Running config confirmed (`Sysmon64 -c`: network connection
   enabled, PowerShell in the include list). Raw PowerShell socket connections to 10.10.10.10:1514
   and :1515 logged event 3 and fired 100140 live. An `Invoke-WebRequest` download from a
   temporary web server (port 8000, ufw rule for 10.10.10.20 only, both removed after) logged no
   event 3. Details: `scenarios/powershell/README.md` (Findings). Note: `soc-server` port 22 is
   not open to the endpoint, so use 1514/1515 for connection tests.
3. **Remaining Phase 15 events reach Wazuh** (safe actions on `win11-ep01`, each undone at once;
   times UTC, 2026-12-15):

   | Action | Endpoint event | Wazuh alert |
   |---|---|---|
   | Disabled scheduled task `SOC-LAB-S3-Task` running `cmd /c echo`, deleted after 10 s | 4698, 4699 | **100120** (level 10, task runs a shell) at 23:40:39; 4699 has no alerting rule |
   | Local user `s3testuser`, random password never shown, deleted after 5 s | 4720, 4726 | 60109 (level 8) and 60111 (level 8) |
   | HKCU Run value `SOCLabS3Test` → notepad.exe, deleted after 5 s | Sysmon 13, 12 | **100124** (level 10, Run key value set) at 23:40:58 |
   | DNS lookups of `soc-lab-s3-test.invalid` and `.example.com` from PowerShell | Sysmon 22 (×2) | **100143** (level 6) for each |
   | Text file in the Startup folder, deleted after 5 s | Sysmon 11 | **100128** (level 10) at 23:42:01 |
   | PowerShell socket connections (item 2) | Sysmon 3 | **100140** (level 6) |

   100120, 100124, 100128 and 100143 fired live here for the first time, but they stay **pending
   lab validation**: their scenarios (3 and 4), including benign negative tests, have not been
   run. Phase 15 is complete. `logall` is off, so events without an alerting rule (4699,
   Sysmon 12) are checked on the endpoint only.
4. **`win11-ep01` blue screen of 2026-12-14 analysed.** Only one crash so far (System log
   event 1001 at 20:38 UTC, event 41 at 20:36).
   - Bugcheck **0xA IRQL_NOT_LESS_OR_EQUAL**, parameters: address referenced
     `0xffff808755d6c000`, IRQL `0xFF` (HIGH_LEVEL), access flags `0xd6`, faulting instruction
     `0xfffff80584cb2218`.
   - Method: no debugger installed (no internet in the lab). The minidump
     `C:\Windows\Minidump\121426-55109-01.dmp` (SHA-256 `6038680a…cf60f6`, copy in
     `C:\SOC-Lab\evidence\crash-2026-12-14\`, outside the repo) was parsed with a small Python
     script: the dump header, its list of 161 loaded drivers (name, base, size) and the saved
     call stack.
   - **Driver involved: `ntoskrnl.exe` itself** (offset +0x6B2218). The saved call stack holds
     addresses from `ntoskrnl.exe` only. `SysmonDrv.sys`, `VBoxGuest.sys`, `VBoxSF.sys`,
     `VBoxMouse.sys` and Defender's `WdFilter.sys` / `WdNisDrv.sys` were loaded but are **not** on
     the faulting stack, so there is no evidence that Sysmon caused it.
   - Interpretation (unproven): a kernel fault at HIGH_LEVEL with no third-party driver on the
     stack fits a platform problem, such as the VirtualBox-on-Hyper-V (NEM) stalls seen
     throughout this lab, better than a driver bug. Naming the kernel function needs WinDbg with
     Microsoft symbols (internet), not done. If it happens again, compare the bugcheck and stack.

## Where we stopped (2026-12-16, ~01:15 UTC)

- **Phase 13 items 1–4 are done** (rule file `5b8e3a4b…` on the manager, 100140 validated,
  Phase 15 events confirmed, bugcheck analysed).
- **Not done: `win11-ep01` time zone.** It is still **Pacific Standard Time**; it should be
  **UTC** to match Wazuh. The fix script never ran: after boot the endpoint stalled (SSH timed out
  during the banner exchange, ACPI power button ignored for 5+ minutes, VM at 100% of one core),
  and the copy step had no time limit. Times inside events are already UTC (`SystemTime`,
  Sysmon `UtcTime`); only Event Viewer and `Get-WinEvent` display is affected.
- **Not done: delete the leftover test scripts in `C:\SOC-Stage`** (all `*.ps1` there are copies
  of repo files or temporary test scripts).
- To do next session, `[WINDOWS VM POWERSHELL (ADMIN)]` on `win11-ep01` (over SSH as labadmin):
  ```powershell
  Set-TimeZone -Id "UTC"
  Get-ChildItem C:\SOC-Stage -File -Filter *.ps1 | Remove-Item -Force
  ```
  Then make one PowerShell connection to 10.10.10.10:1514 and check that the event's displayed
  time, Sysmon `UtcTime` and the Wazuh 100140 alert time agree (within the endpoint's clock
  drift).
- **Shutdown lessons.** When SSH is dead but Guest Additions answer, shut Windows down with
  `VBoxManage guestcontrol win11-ep01 run --exe C:\Windows\System32\shutdown.exe -- /s /t 0`
  (plus `--username`/`--passwordfile`), run **from PowerShell**: Git Bash rewrites `/s` into a
  path, and `shutdown.exe` then only prints its help. Give every `scp`/`ssh` call a timeout.
- Snapshots: `end-2026-12-16` on both VMs (offline, after clean shutdowns). C: 32.5 GB free.
- **To resume, send:** "Resume Phase 13 from the 'where we stopped' note in
  installation/lab-setup.md".

### Resumed 2026-12-16 (~01:05–01:15 UTC): time zone fixed, scripts removed

- **`win11-ep01` time zone is now UTC** (`Set-TimeZone -Id UTC`; was Pacific Standard Time).
  Event Viewer and `Get-WinEvent` now show the same clock as Wazuh.
- **`C:\SOC-Stage` cleaned:** all 18 `*.ps1` files deleted (copies of repo files and test
  scripts). Kept: the Scenario 1/2 EVTX exports and run logs, `sysmon-config.xml`, `Sysmon.zip`,
  the OpenSSH and Wazuh agent installers, the public SSH key, the setup logs. Test user
  `s3testuser` and task `SOC-LAB-S3-Task` confirmed absent.
- **Timestamp re-check** (one PowerShell connection to 10.10.10.10:1514, pid 2928):

  | Source | Time (UTC) |
  |---|---|
  | Windows event `SystemTime` (endpoint clock) | 01:07:57.2 |
  | Sysmon `UtcTime` field | 01:08:43.9 |
  | Wazuh alert 100140 `timestamp` (manager clock) | 01:08:50.7 |

  The endpoint clock was about 50 s behind `soc-server` at that moment. Sysmon's `UtcTime` was
  close to the real time, but the event's `SystemTime` was not.
- **Finding: the endpoint clock runs slow.** Back-to-back readings showed it gaining only about
  1.1 s per 1.5 s of real time, falling up to ~50 s behind before VBoxService's time sync pulled it
  back (offsets seen: 50, 12, 6, 3, 7, 13 s). This is VirtualBox on the Windows hypervisor (NEM),
  like the stalls. Setting VBoxService `--timesync-set-threshold` 1000 ms and `--timesync-interval`
  5000 ms made no difference, so both properties were removed again.
- **Rule for investigations:** on this endpoint, match events by process ID, logon ID and
  sequence, not exact time. Trust the Wazuh alert time and Sysmon `UtcTime` more than the event's
  `SystemTime`; expect up to about a minute of skew. Time-window rules (e.g. 100102's 10 minutes)
  are not affected at that scale.

## Snapshot cleanup (2026-12-16) ✅

- Deleted, smallest first, with a free-space check before each merge (free space had to exceed
  the larger of the two disks being merged plus 5 GB): `win11-ep01` `13.3-endpoint-ready-sysmon`,
  `s1-rerun-ok-2026-12-15`; `soc-server` `13.3-wazuh-agent-ready`, `14-wazuh-4.14.11-healthy`,
  `13.3-wazuh-sysmon-ingest-ok`, `s1-rerun-ok-2026-12-15`. Also removed two unused leftovers: a
  1.1 GB saved-state file from 13 Dec and a 2 MB disk from the stuck snapshot of 14 Dec.
- Kept: `soc-server` `13.2-clean-ubuntu`; `win11-ep01` `13.3-endpoint-ready-no-sysmon` (first
  snapshot after the Windows install); on both, `s2-ok-2026-12-15`, `phase13-done-2026-12-16`,
  `end-2026-12-16`, `utc-2026-12-16`.
- C: free space **31.1 → 90.4 GB**.

## Where we stopped (2026-12-16, ~03:25 UTC)

- **VMs:** both shut down cleanly; offline snapshots `s4-s5-done-2026-12-16` on both (current).
  C: had 84.4 GB free.
- **Manager rule file:** `f8322f75…` (same as the repo).
- **Done this session (FULL PROJECT MODE list):** 0 snapshot cleanup; 1 Scenario 3
  (persistence); 2 Scenario 5 (accounts): 100150–100152 validated after fixing removals firing
  100150; 3 Scenario 4 (network): 100141, 100142, 100145 validated; 100145 and PY-NET-001
  fixed; 100144 not validated.
- **Paused: item 4, Scenario 6 (multi-stage + correlation).** Waiting for the user's decision
  on how to approach it; nothing was built or run for it.
- **Next after that:** items 5–9 (live Python feed, Ollama, lab re-test of software-track
  detections, Streamlit demo and docs, interview guide).
- **Pending from the user:** dashboard screenshots for Scenarios 3, 4 and 5 (boot `soc-server`
  only; time ranges and filters are in the session summary).
- **Lab lessons from this session:**
  - Run every endpoint test as its own SSH call (each call is a separate logon session).
  - The endpoint's SSH shell is Windows PowerShell 5.1, so use scripts rather than `&&`.
  - Keep a test process alive about 20 s after its last connection, or Sysmon may not log it.
  - `10.10.10.10:443` is taken by the Wazuh dashboard on all addresses.

To resume, send: "Resume from the 'where we stopped' note in installation/lab-setup.md".

## Where we stopped (2026-12-16, ~05:05 UTC)

- **VMs:** both shut down cleanly; offline snapshots `live-feed-2026-12-16` on both (current).
  C: had 83.1 GB free.
- **Scenario 6 (multi-stage + correlation): not run.** An automated safety check stopped the
  work twice on 2026-12-16, so it was not retried. Nothing was changed on the VMs for it.
  Waiting for the user's decision.
- **Done: item 5, live Python feed** (commit `9260b92`, notes in `detection-engine/README.md`).
  - `soc-server`: new read-only indexer user `soc-feed` (role `soc_feed_read`: read on
    `wazuh-alerts-*` only). Created with the indexer's admin client certificate; no other config
    changed. The indexer still listens on 127.0.0.1 only; the host reaches it through an SSH
    tunnel (`-L 127.0.0.1:19200:127.0.0.1:9200`, as `socadmin`).
  - Host laptop: credentials in `C:\SOC-Lab\secrets\soc-feed-indexer.txt`; the Wazuh root CA
    (public) in `C:\SOC-Lab\secrets\wazuh-root-ca.pem`.
  - Evidence: `C:\SOC-Lab\evidence\live-feed-2026-12-16\` (final state file, feed log of 58
    polls with no errors, `SHA256SUMS.txt`).
  - The live check ran 7 failed SMB logons for the non-existent account `livefeedtest` on
    `win11-ep01` (to its own `IPC$`). Nothing was created; the test scripts were deleted.
- **Next:** item 6 (Ollama local model on real lab incidents) needs a decision first: it means
  installing Ollama on the host laptop. Then items 7–9.
- **Pending from the user:** dashboard screenshots for Scenarios 3, 4 and 5, and the live
  dashboard.
- **Lab lessons from this session:**
  - Windows answers a repeated failed SMB login (same name and password) from a cache, without a
    new attempt or a new 4625. A test burst needs a different wrong password each time.
  - Windows 11 slows each failed SMB login by a few seconds (the SMB authentication rate
    limiter): 6 failures took about 30 s.
  - Python 3.13 rejects Wazuh's generated root CA in its default strict mode (no keyUsage
    extension). The feed clears only that flag; chain, dates and host name are still checked.

To resume, send: "Resume from the 'where we stopped' note in installation/lab-setup.md".

## Host laptop: Ollama for the AI assistant (item 6, 2026-12-16)

Approved by the user with conditions (official installer, checksum and signature, small model,
127.0.0.1 only, run only with both VMs off, AI output labelled and kept apart).

- Ollama 0.40.22, per-user install in `%LOCALAPPDATA%\Programs\Ollama` (3.4 GB). Installer and its
  `sha256sum.txt` in `C:\SOC-Lab\downloads\ollama-v0.40.22\` (installer SHA-256 `540e14f8…d988`,
  signed by Ollama Inc.).
- Model `llama3.2:3b` (ID `a80c4f17acd5`, 2.0 GB) in `%USERPROFILE%\.ollama\models`.
- User environment variable `OLLAMA_HOST=127.0.0.1:11434`. The listener was checked: 127.0.0.1 only.
- **No auto-start:** the installer's Startup shortcut was moved to
  `C:\SOC-Lab\downloads\ollama-v0.40.22\Startup-Ollama.lnk.disabled` (move it back to the Startup
  folder to undo). The tray app (and its auto-update) is not running. Start the server by hand
  only after `VBoxManage list runningvms` prints nothing; stop it afterwards.
- RAM while answering (drop in free RAM): about 3.6 GB with the 16,384-token window and 4.9 GB
  with 24,576; 7.8 GB free again once stopped.
- Run log, the one-off settings file and SHA-256 sums: `C:\SOC-Lab\evidence\ai-run-2026-12-16\`.
- To remove it: Settings → Apps → Ollama → Uninstall, then delete `%USERPROFILE%\.ollama` and the
  `OLLAMA_HOST` user variable.

## Where we stopped (2026-12-16, end of day)

- **VMs:** both still powered off since ~05:05 UTC, with offline snapshots
  `live-feed-2026-12-16` current on both. Nothing on the VMs changed after that. C: had 76.1 GB
  free.
- **Host:** the Ollama server is stopped (no auto-start, port 11434 closed). Streamlit is not
  running.
- **Done since the last note** (1164 tests pass):
  - item 6, the local AI run on four lab incidents (`041fff6`)
  - item 7, the lab detection comparison (`b4a6b02`)
  - item 8, the final README, as-built diagrams, demo video plan and Streamlit Cloud notes
    (`79adc0a`)
  - item 9, the interview prep guide (`6c6bfa0`)
- **Not done:**
  - Scenario 6 (multi-stage). It was stopped twice by an automated safety check and not retried.
  - (Done since: the public demo is deployed at <https://soc-detection-demo.streamlit.app/>, from
    `streamlit_app.py` at the repo root, which has no `server.address` setting.)
  - The mock interview (the last step of Phase 23).
- **Screenshots still wanted.** Boot `soc-server` only; the alerts are in its current snapshot.
  Times are UTC, which is UK time in December.

  | File | Wazuh Threat Hunting → Events: time range | Filter |
  |---|---|---|
  | `screenshots/scenario3-alerts.png` | 16 Dec 2026 02:04–02:13 | `rule.id:(100120 or 100121 or 100122 or 100123 or 100124 or 100127 or 100128 or 100129 or 100130)` |
  | `screenshots/scenario5-alerts.png` | 16 Dec 2026 02:16–02:28 | `rule.id:(100150 or 100151 or 100152)` |
  | `screenshots/scenario4-alerts.png` | 16 Dec 2026 02:37–03:10 | `rule.id:(100141 or 100142 or 100145)` |
  | `screenshots/live-feed-wazuh.png` | 16 Dec 2026 04:51–04:56 | `data.win.eventdata.targetUserName:livefeedtest` |


- **Update 16 Dec, evening.** `screenshots/live-feed-dashboard.png` is taken (headless Edge via
  Playwright, checked by eye) and committed. The four Wazuh screenshots in the table above are still
  wanted. Automated tries failed: during them `soc-server` hit a soft lockup with load average 26 on
  2 vCPU, so the dashboard answered inside the VM but timed out from the host. Take them by hand,
  or retry the script after a fresh boot with nothing else running.

To resume, send: "Resume from the 'where we stopped' note in installation/lab-setup.md".
