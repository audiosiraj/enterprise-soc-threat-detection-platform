# Demo video plan (about 6 minutes)

The video shows only what passed its tests in the lab or on public data. Everything on screen
already exists: lab evidence from 2026-12-14 to 2026-12-16, committed reports, and the Wazuh
alerts kept in `soc-server`'s current snapshot. Nothing has to be attacked during the
recording.

## Before recording

- [ ] Charger plugged in. Sleep is already off on mains power.
- [ ] Close Chrome and other apps, then follow the RAM routine in
      [project plan section 7.3](project-plan.md#73-ram-check-and-session-routine-lab-track).
- [ ] Start `soc-server` only. `win11-ep01` is not needed: the Wazuh alerts are already in the
      indexer.
- [ ] Keep these off screen:
  - `C:\SOC-Lab\secrets` and any password file
  - the Wazuh login (pause the recording while you sign in)
  - your Windows user folder path, which contains your name (VirtualBox's VM settings show it)
  - your e-mail address, and browser tabs or bookmarks
- [ ] Terminal and editor zoom at about 125%, screen at 1920×1080.
- [ ] Recorder: one already on the laptop, for example the Snipping Tool's record mode. Do a
      10-second test with sound first.
- [ ] Talking points next to you, not a word-for-word script.

## Shot list

| # | Time | On screen | Key points to say |
|---|---|---|---|
| 1 | 0:00–0:30 | [README](../README.md) status, then the [lab network diagram](../architecture/README.md#1-lab-network) | A mini SOC: Wazuh, plus an independent Python engine that works from raw events. An isolated VirtualBox lab with no bridged adapters |
| 2 | 0:30–1:15 | Wazuh dashboard: agent `win11-ep01`, then Threat Hunting with `rule.id:(100100 or 100101 or 100102)` for 15 Dec 18:40–19:00 | Telemetry from Security, Sysmon and PowerShell 4104. Custom rules 100100–100199, 24 of 30 lab-validated. The brute force raised 100100, then 100102 on the success |
| 3 | 1:15–2:15 | Wazuh, 16 Dec 04:51–04:56 UTC, `data.win.eventdata.targetUserName:livefeedtest`. Then the live dashboard on the recorded state file (command below), incident INC-20261216-f767f79f | The live feed reads Wazuh alerts every 5 s through a read-only account and rebuilds the Windows events. The engine raised a P3 about 15 s after Wazuh's rule 100100. Say that this was recorded on 16 Dec |
| 4 | 2:15–3:30 | [INC-20261214-6d1a7c4a](../investigation-reports/lab-scenario1/INC-20261214-6d1a7c4a.md): summary, timeline, ATT&CK, response | L1 workflow: 6 failures, then a network logon (type 3) from the same source. Read SubStatus `0xc000006a` (wrong password). T1110.001 and T1078.003, each with its evidence. Severity and confidence are separate. Containment needs analyst approval, and playbooks run as a dry run. This report comes from the 14 Dec EVTX export. Wazuh's copy of those alerts was lost when `soc-server`'s disk failed, which is why evidence is exported and hashed |
| 5 | 3:30–4:15 | [Lab detection comparison](../test-results/lab-detection-comparison.md): Scenario 1 and the native-rule verdicts | Native Wazuh alone stayed at level 6 for the brute force. Three built-in level-12 rules fired on normal Windows processes. Detection engineering means tuning, not only adding rules |
| 6 | 4:15–5:00 | The local AI draft for INC-20261215-0b256e9a (`ai-investigation/output/`, git-ignored), then the [hand review](../ai-investigation/README.md#lab-run-item-6-2026-12-16) | A local model only, with pseudonymised prompts, and the label "AI-generated, unverified". It cited real events but did not decode the Base64. Decode it on screen: a harmless marker. The AI assists; the analyst decides |
| 7 | 5:00–5:30 | `..\.venv\Scripts\python.exe -m pytest -q` in `detection-engine` | The test suite covers the engine's behaviour, and the run shows the number. The lab claims link to their evidence and reports |
| 8 | 5:30–6:00 | README [Known limitations](../README.md#known-limitations) | Scenario 6 was not run in the lab. One endpoint. The SIEM host doubled as attacker. What comes next |

Live dashboard for shot 3:

**[WINDOWS POWERSHELL — HOST LAPTOP]** (from `detection-engine`)

```powershell
..\.venv\Scripts\python.exe -m soc_engine.dashboard --live=C:\SOC-Lab\evidence\live-feed-2026-12-16\live-state-final.json
```

A "not written for over 30 seconds" warning is expected for a saved state file. Mention it:
it is the dashboard's stale-feed check.

## Optional: a fresh live run instead of shot 3

Only if you want a live attack on camera. It follows the scenario safety rules:

1. Take offline snapshots of both VMs and unplug both NAT cables.
2. Start the SSH tunnel, the feed and the dashboard
   ([live feed notes](../detection-engine/README.md#item-5-live-feed-soc_enginelive)).
3. Make failed logons for an account that does not exist. Use a different wrong password each
   time, because Windows answers a repeated identical attempt from a cache. Six failures take
   about 30 s.

This adds risk: the VMs can stall under VirtualBox on Hyper-V. Record the replay version first.

## Don't say

- That Scenario 6 or the correlation of a full attack chain was tested in the lab.
- "Lab-validated" for any of the six rules still pending (see the README).
- That the AI found or decided anything. It drafted, and you checked.
- "Enterprise-scale": it is one endpoint in a small lab.

## After recording

- Watch it once for secrets, your name and other personal data before you upload it.
- Where it goes, and whether it is public, is your decision. The repository is private, so a
  public video shows content that isn't otherwise public.
