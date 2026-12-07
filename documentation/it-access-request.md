# IT access request — Hyper-V lab (Phase 11 prerequisite)

**Status:** draft, not yet sent.

**How to use this file:**

1. Fill in the blanks (asset tag, account, name, student ID).
2. Paste the text into the university IT ticket system.
3. Record the outcome at the bottom.

The lab track of the roadmap (Phases 11–19) cannot start until this is approved.

```text
Subject: Request: Hyper-V and temporary admin rights for an AI security-monitoring project

Hello,

I'm studying for an MSc in Artificial Intelligence with Industrial Practice. Alongside my
studies I'm building an AI-assisted security-monitoring project, to prepare for industry work in
security operations. The software part (Python code tested on public sample datasets) already
runs without admin rights. Only the virtual lab described below needs your help.

Device: Dell Pro 14 (asset tag: ______), Windows 11 Pro, account: ______

What I would run
- Microsoft Hyper-V (built into Windows 11 Pro), with two virtual machines and occasionally a
  third:
  - an Ubuntu 24.04 server running Wazuh (open-source security monitoring)
  - a Windows 11 Enterprise evaluation VM, used as a test workstation
  - optionally, a small Ubuntu VM
- Inside the VMs only:
  - Microsoft Sysmon
  - Wireshark
  - benign attack-simulation tests (Red Canary's open-source Atomic Red Team) that generate
    security events for detection practice

How it stays contained
- The VMs use a host-internal Hyper-V switch with no connection to the university network (no
  bridging).
- The VMs reach the internet through Hyper-V's built-in NAT, and only for software installs and
  updates. That connection is unplugged while any simulation runs.
- No security tools are installed on the laptop itself, and Defender and Memory Integrity stay
  enabled.

What I need (whichever suits IT best)
1. Temporary local admin rights for the one-time setup (about 2 hours), or
2. IT to do the one-time setup, and to help with one more admin step if enabling the Windows 11
   VM's virtual TPM needs it. The setup commands are:
     Enable-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V -All   (restart required)
     Add-LocalGroupMember -Group "Hyper-V Administrators" -Member "<my account>"
     New-VMSwitch -Name "SOC-Lab" -SwitchType Internal
     New-NetIPAddress -InterfaceAlias "vEthernet (SOC-Lab)" -IPAddress 10.10.10.1 -PrefixLength 24
   (If 10.10.10.0/24 is used on campus, any private range you prefer is fine.)

In both cases, please add my account to the local "Hyper-V Administrators" group, so I can run
the VMs day to day without full admin rights.

Rollback: turning off the Hyper-V feature and deleting C:\Labs removes everything.

If the university offers a preferred alternative, such as a lab machine or a virtual lab, I'm
happy to use that instead.

Thank you,
[Name] | [Student ID] | MSc Artificial Intelligence with Industrial Practice | [Supervisor, if supporting the request]
```

## Outcome (fill in when IT replies)

| Date sent | Ticket reference | Decision | Conditions / notes |
|---|---|---|---|
| | | | |
