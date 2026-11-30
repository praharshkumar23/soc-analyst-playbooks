# Suspicious Remote Access — Beginner-Ready Investigation Playbook

**In one sentence:** someone is connecting *into* your network remotely — by RDP, VPN, or a
remote-admin tool like AnyDesk/TeamViewer — in a way that looks abnormal, which can mean an
attacker using stolen access or a user installing risky tools.

- **ATT&CK:** T1021.001 (RDP), T1133 (External Remote Services), T1219 (Remote Access Software),
  T1078 (Valid Accounts)
- **Tools:** Windows Security log, Sysmon, VPN logs, Splunk (SPL), Sentinel (KQL)

---

## Part A — The words you must know

| Word | Plain meaning |
|------|---------------|
| **RDP (port 3389)** | Remote Desktop — logging into a Windows computer's screen remotely. |
| **VPN** | A secure tunnel into the corporate network from outside. |
| **RMM / remote-access tool** | Software like AnyDesk, TeamViewer, ScreenConnect, that lets someone control a machine remotely. Legit for IT — and abused by attackers. |
| **Logon type 10** | A Windows logon code meaning "RemoteInteractive" — i.e. RDP. |
| **External / public IP** | An address from the open internet (vs an internal `10.x`/`192.168.x` one). RDP open to the internet is dangerous. |
| **Jump host** | A controlled machine admins use to reach others — normal RDP targets. |

**The key idea:** remote access is *normal* for admins and remote workers. It's *suspicious* when
it's from an unexpected place, to an unusual machine, by an account that doesn't normally do it, at
an odd time, or using a remote-access tool nobody approved.

---

## Part B — How to read the queries

| Keyword | Meaning |
|---------|---------|
| `EventCode=4624` + `Logon_Type=10` | an RDP logon |
| `Source_Network_Address` | where the remote login came from |
| `DestinationPort=3389` | an RDP connection (Sysmon 3) |
| `Image` has `anydesk`/`teamviewer` | a remote-access tool running |

---

## Part C — 60-second triage

1. **What kind of remote access?** RDP, VPN, or an RMM tool?
2. **From where?** An internal IP, the corporate VPN, or an *external/public* IP (much worse)?
3. **Which account, to which machine?** Is this normal for that user?
4. **When?** Off-hours remote access is more suspicious.
5. **Was an unapproved remote tool installed?** (AnyDesk/TeamViewer appearing = red flag unless
   sanctioned.)

**Escalate immediately if:** RDP came from an external/public IP; **or** an unapproved remote-access
tool was installed/used; **or** the account/time/destination is abnormal and activity followed.

### A worked example

| Time | Event | Detail |
|------|-------|--------|
| 02:40 | 4624 type 10 on `SRV-FIN` | RDP from public IP `198.51.100.7` |
| 02:41 | Sysmon 1 | `net user` and `whoami` run — reconnaissance |
| 02:45 | Sysmon 11 | `anydesk.exe` installed |

RDP from a public IP at 2:40am to a finance server, followed by recon and an unapproved remote tool,
is a serious intrusion — not normal admin work.

### Key fields to collect

| Field | Why |
|-------|-----|
| Access type (RDP/VPN/RMM) | what channel |
| Source IP (internal vs external) | external = far more suspicious |
| Account + destination machine | is this normal for them? |
| Time | off-hours raises risk |
| Tools installed/run | unapproved RMM = red flag |
| Activity after connecting | recon, lateral movement, data access |

---

## Part D — What is happening, and why it matters

Attackers love remote access because it looks like legitimate work. Three common forms: **RDP**
(especially if exposed to the internet or reached with stolen credentials), **external remote
services** like a VPN with stolen credentials, and **remote-access software** (AnyDesk/TeamViewer)
that an attacker installs to keep hands-on control. Because these channels are also used by real
admins, the skill is separating normal remote work from abuse — by source, account, destination,
time, and tooling. Catching abusive remote access cuts off the attacker's hands-on control.

---

## Part E — Which logs tell you what

| Log | Shows |
|-----|-------|
| **4624 type 10** | RDP logons — who, from where, to which machine |
| **4625 type 10** | failed RDP attempts (RDP brute force) |
| **VPN logs** | remote logins into the network, source IP/country |
| **Sysmon 1 / 11** | remote-access tools installed/run (AnyDesk, TeamViewer) |
| **Sysmon 3** | connections on 3389 or RMM tool ports |
| **4672** | admin rights on the remote logon |

---

## Part F — How to investigate

1. **Identify the channel and source** — RDP/VPN/RMM, internal vs external IP.
2. **Check normality** — does this account normally remote into this machine, at this time?
3. **Check for RDP brute force** — a burst of 4625 type 10 before a 4624 type 10 (see the brute-force
   playbook).
4. **Look for unapproved tools** — AnyDesk/TeamViewer/ScreenConnect installed or running.
5. **Follow the session** — recon commands, lateral movement, data access after connecting.

### Query 1 — Splunk: RDP logons, especially from external IPs

```
index=wineventlog source="WinEventLog:Security" EventCode=4624 Logon_Type=10
| iplocation Source_Network_Address
| stats count, values(ComputerName) AS destinations, values(Country) AS countries,
        min(_time) AS first_seen by Account_Name, Source_Network_Address
| convert ctime(first_seen)
| sort - count
```
**Line by line:** find RDP logons (type 10); `iplocation` adds the country of the source IP; group
by account and source. **Read it:** a source IP that's external/public, or a country you don't
operate in, is the red flag. (Internal `10.x`/`192.168.x` sources are usually normal admin work.)

### Query 2 — Splunk: unapproved remote-access tools

```
index=sysmon (EventCode=1 OR EventCode=11)
    (Image="*anydesk*" OR Image="*teamviewer*" OR Image="*screenconnect*"
     OR TargetFilename="*anydesk*" OR TargetFilename="*teamviewer*")
| table _time, Computer, User, Image, TargetFilename, CommandLine
| sort - _time
```
**Plain meaning:** find remote-access tools being installed (Sysmon 11) or run (Sysmon 1). Unless
your organisation approved these, their appearance — especially on a server — is a strong sign of
attacker remote control.

### Query 3 — Sentinel (KQL): RDP + remote tools

```
DeviceLogonEvents
| where TimeGenerated > ago(24h)
| where LogonType == "RemoteInteractive"        // RDP
| summarize Count = count(), Destinations = make_set(DeviceName, 20) by AccountName, RemoteIP
| sort by Count desc
```
```
DeviceProcessEvents
| where TimeGenerated > ago(24h)
| where FileName has_any ("anydesk","teamviewer","screenconnect","remoteutilities")
| project TimeGenerated, DeviceName, AccountName, FileName, ProcessCommandLine
```
**Plain meaning:** the first finds RDP logons grouped by account and source IP; the second finds
remote-access tools running. Together they cover "someone RDP'd in" and "someone installed a remote
tool."

*(Tune to your approved tools and VPN ranges. `iplocation` requires the GeoIP database in Splunk.)*

---

## Part G — Verdict: benign or malicious?

| Clue | Leans benign | Leans malicious |
|------|--------------|-----------------|
| Source | internal IP, corporate VPN | external/public IP, foreign country |
| Account | IT admin to a jump host | normal user, or admin to an unusual machine |
| Time | business hours | off-hours / 2am |
| Tool | sanctioned IT RMM | AnyDesk/TeamViewer nobody approved |
| After connecting | normal work | recon (`whoami`, `net user`), lateral movement, data access |

---

## Part H — Common mistakes people make

- **Treating all RDP as normal because admins use it.** The source and destination matter. *Fix:*
  compare against the account's normal remote-access pattern.
- **Missing RDP brute force.** A burst of failed type-10 logons before a success is RDP guessing.
  *Fix:* check 4625 type 10 (link to the brute-force playbook).
- **Ignoring remote-access tools because "IT uses TeamViewer."** Attackers install their *own* copy.
  *Fix:* know exactly which RMM tools are approved; flag any others.
- **Not checking what happened after connecting.** The session's actions reveal the intent. *Fix:*
  follow recon/lateral/data activity.
- **Overlooking internet-exposed RDP.** RDP open to the public internet is a top attack vector.
  *Fix:* flag and close it.

---

## Part I — How to level up your detection logic

- **Flag external-source RDP specifically** — RDP (type 10) from a public IP is rarely legitimate
  and is a sharp, high-value alert.
- **Alert on unapproved RMM tools** — maintain an allow-list of sanctioned remote tools; any other
  one appearing is suspicious by default.
- **Correlate remote logon + recon** — an RDP/VPN session followed by discovery commands within
  minutes is high-confidence intrusion.
- **Baseline per account** — "this admin to these machines at these hours" is normal; deviations are
  the signal.

---

## Part J — Response checklist

**Contain**
- [ ] Disconnect the remote session; isolate the host.
- [ ] Disable the account used; revoke VPN/sessions.
- [ ] Block the external source IP; remove unapproved remote-access tools.

**Eradicate / investigate**
- [ ] Review what the session did (recon, lateral movement, data access).
- [ ] Check whether the same source reached other machines.

**Recover**
- [ ] Reset credentials; close internet-exposed RDP; rebuild if compromised.

**Preserve evidence**
- [ ] Save the logon events, source IPs, and tool-install events (chain of custody).

**Improve the detection**
- [ ] Deploy external-RDP and unapproved-RMM alerts, plus remote-logon + recon correlation;
      enforce RDP behind VPN/MFA.

---

## Part K — Quick reference

| Question | Splunk / Windows | Sentinel (KQL) |
|----------|------------------|----------------|
| Who RDP'd in, from where? | 4624 type 10 + `iplocation` | `DeviceLogonEvents` RemoteInteractive |
| RDP brute force? | 4625 type 10 | same |
| Unapproved remote tool? | Sysmon 1/11 anydesk/teamviewer | `DeviceProcessEvents` has_any(...) |
| External exposure? | source is public IP | `RemoteIP` public |
| ATT&CK | T1021.001, T1133, T1219 | same |

---

## Part L — Practise this in your lab

With two VMs, RDP from one to the other and watch the 4624 type 10 appear with the source IP. Then
install a free remote-access tool (e.g. a trial of a remote-desktop app) on a test VM and see it in
Sysmon. You'll learn exactly what legitimate vs suspicious remote access looks like in the logs.

---

## Credits & Acknowledgements

The writing here is my own, verified against public sources I gratefully acknowledge: **MITRE
ATT&CK** (T1021.001, T1133, T1219, T1078); **Microsoft Learn** (logon type 10 and events
4624/4625); and community guidance on RDP exposure and remote-access-tool abuse. An original work
for learning and portfolio use.

---

## Optional deeper reference

