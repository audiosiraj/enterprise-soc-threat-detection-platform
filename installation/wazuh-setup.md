# Wazuh setup on `soc-server` (Phase 14)

**Status:** ✅ installed and healthy 2026-12-13. No passwords in this repository: the generated
credentials are in `C:\SOC-Lab\secrets\wazuh-passwords.txt` on the host laptop (user-only folder)
and in `/root/wazuh-install-files.tar` on `soc-server` (mode 600, root only).

## Install (automated over SSH from the host)

Official all-in-one installation assistant, as in Wazuh's quickstart for 4.14:

```bash
# [UBUNTU VM TERMINAL] soc-server, as root (run as a systemd unit so an SSH drop cannot kill it)
curl -sSfO https://packages.wazuh.com/4.14/wazuh-install.sh
systemd-run --unit=wazuh-install --working-directory=/root \
  --property=StandardOutput=file:/root/wazuh-install.log \
  --property=StandardError=file:/root/wazuh-install.log \
  bash /root/wazuh-install.sh -a
```

| Item | Value |
|---|---|
| Version | **Wazuh 4.14.11** (`wazuh-control info`: `v4.14.11`, revision `rc2`) |
| Installer | `wazuh-install.sh` SHA-256 `562387455e91b7bad06e7cb6fb21fc1cc3666c7e4dce7500c93c5286785ebf35` (recorded; Wazuh publishes no hash for it) |
| Duration | 19 minutes on 4 vCPU / 6 GB in NEM mode |
| Hardware | 6 GB RAM, below Wazuh's documented 8 GiB for 1–25 agents (plan section 3.2). The assistant set the indexer heap to **1 GB** (`-Xms1024m -Xmx1024m`); about 3.4 GB stayed available in the VM after install. |

## Health check (2026-12-13)

| Check | Result |
|---|---|
| Services | `wazuh-indexer`, `wazuh-manager`, `filebeat`, `wazuh-dashboard`: all `active` |
| Indexer cluster | `status: green`, 1 node, 0 unassigned shards |
| Filebeat → indexer | `filebeat test output`: talk to server OK (TLS 1.2) |
| Dashboard | `https://10.10.10.10/` → HTTP 200 from the host |
| API | `https://10.10.10.10:55000/` → 401 without credentials, **200** for `POST /security/user/authenticate` as `wazuh-wui` |
| Indexer exposure | 9200/9300 bound to `127.0.0.1` only; not reachable from the host |

## Hardening: host firewall (`ufw`), plan section 3.3

Default **deny** incoming, allow outgoing. Allowed inbound:

| Port | From | Why |
|---|---|---|
| 22/tcp on `enp0s3` | NAT side only (reachable solely through the host's `127.0.0.1:2222` forward) | Admin SSH while the lab IP is unavailable |
| 22, 443, 55000/tcp | `10.10.10.1` (host laptop) | SSH, dashboard, API: analyst host only |
| 1514/tcp | `10.10.10.0/24` | Agent event forwarding |
| 1515/tcp | `10.10.10.0/24` | Agent enrolment |

Checked after enabling: SSH over both paths, dashboard 200, API 401/200, indexer unreachable.

Snapshot: `14-wazuh-4.14.11-healthy` (powered off, before any agent).

## Planned (outside the fast lab scope)

Index retention policy, disabling unused modules to save memory, and changing the default
generated passwords are tracked for later; the generated passwords are already random and unique.
