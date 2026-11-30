# Lateral Movement — Beginner-Ready Investigation Playbook

**In one sentence:** an attacker who's already on one computer is now moving to *other* computers,
using stolen credentials or remote-access tools — the step that turns one compromised machine into
a company-wide incident.

- **ATT&CK:** T1021 (Remote Services) — .001 RDP, .002 SMB/Admin Shares, .006 WinRM; T1570 (Lateral
  Tool Transfer); T1550 (Use Alternate Authentication Material / pass-the-hash & pass-the-ticket)
- **Tools:** Windows Security log, Sysmon, Splunk (SPL), Sentinel (KQL)

---

## Part A — The words you must know

| Word | Plain meaning |
|------|---------------|
| **Lateral movement** | Hopping from one computer to another *inside* the network. |
| **SMB (port 445)** | Windows file sharing. Used to copy tools to other machines and run them (e.g. PsExec). |
| **RDP (port 3389)** | Remote Desktop — logging into another computer's screen. |
| **WinRM (port 5985/5986)** | Remote command execution on Windows. |
| **Admin share** | Hidden shares like `C$`, `ADMIN$` that admins (and attackers) use to reach a machine's whole disk. |
| **Pass-the-hash / ticket** | Logging into other machines with a stolen credential *proof* instead of a password (see the credential-dumping playbook). |
| **Logon type** | A number saying *how* someone logged in. For lateral movement, type **3** (network), **9** (new credentials), **10** (RDP) matter most. |

**The core idea:** lateral movement = **a logon to a new machine the user doesn't normally use**,
often right after a credential theft, often over SMB/RDP/WinRM. You detect it by watching *where
accounts log in* and *what moves between machines*.

---

## Part B — How to read the queries

| Keyword | Meaning |
|---------|---------|
| `EventCode=4624` + `Logon_Type=3/9/10` | network / new-cred / RDP logon |
| `EventCode=5140` | a network share was accessed |
| `EventCode=7045` | a new service was installed (how PsExec runs remotely) |
| `EventCode=4698` | a scheduled task was created (another remote-exec method) |
| `DestinationPort` (Sysmon 3) | the port connected to (445/3389/5985) |

---

## Part C — 60-second triage

1. **Which account, from which source, to which destination?** A user logging into a machine they
   never touch is the signal.
2. **What logon type?** 3 (network), 9 (new credentials — classic pass-the-hash), 10 (RDP).
3. **Is this account known-compromised?** (e.g. it just had credentials dumped — see that
   playbook.)
4. **How many destinations?** One account reaching *many* machines quickly = spreading.
5. **Did a tool or service get created on the destination?** (7045 service, 4698 task) = remote
   execution.

**Escalate immediately if:** a recently-compromised account is logging into new machines; **or**
one account is hitting many hosts; **or** new services/tasks appear on remote machines right after a
logon.

### A worked example

| Time | Event | Detail |
|------|-------|--------|
| 14:20 | credential dump on `WS-01` | account `svc-admin` exposed |
| 14:33 | 4624 type 3 on `SRV-02` | `svc-admin` logs into a server it never uses |
| 14:33 | 5140 on `SRV-02` | `ADMIN$` share accessed |
| 14:34 | 7045 on `SRV-02` | a new service installed (PsExec-style remote run) |

A stolen account, a logon to a *new* machine, admin-share access, then a new service = textbook
lateral movement with pass-the-hash.

### Key fields to collect

| Field | Why |
|-------|-----|
| Account | whose credentials are moving |
| Source + destination host | the hop |
| Logon type | 3/9/10 reveal the method |
| New service/task on destination | remote execution |
| Tools copied (Sysmon 11 on dest) | the lateral tool transfer |

---

## Part D — What is happening, and why it matters

After getting onto one machine and stealing credentials, attackers spread toward their goal
(servers, the domain controller, sensitive data). They reuse the stolen credentials to log into
other machines (often pass-the-hash, so no password needed), copy tools over SMB, and run them
remotely via services, scheduled tasks, or WinRM. This is the stage where a small foothold becomes
a full breach — catching it limits the blast radius.

---

## Part E — Which logs tell you what

| Event | Shows |
|-------|-------|
| **4624** (types 3/9/10) | logons to other machines — **the core signal** |
| **4648** | logon with explicit credentials (runas to another host) |
| **4672** | admin rights at logon |
| **5140 / 5145** | network share / file-share access |
| **7045** | new service installed (remote exec) |
| **4698** | scheduled task created (remote exec) |
| **Sysmon 3** | connections to 445/3389/5985 |
| **Sysmon 11** on destination | tools copied over |

---

## Part F — How to investigate

1. **Map the logons** — for the suspect account, where did it log in (4624 type 3/9/10), and is any
   destination unusual for it?
2. **Check for remote execution** on those destinations — new services (7045), tasks (4698).
3. **Check for tool transfer** — files written on the destination (Sysmon 11).
4. **Tie it to the origin** — did this start from a known compromise (credential dump, phishing)?

### Query 1 — Splunk: network/RDP logons by account

```
index=wineventlog source="WinEventLog:Security" EventCode=4624 (Logon_Type=3 OR Logon_Type=9 OR Logon_Type=10)
| stats dc(ComputerName) AS hosts_reached, values(ComputerName) AS destinations,
        values(Logon_Type) AS types, min(_time) AS first_seen by Account_Name, Source_Network_Address
| where hosts_reached > 3
| sort - hosts_reached
```
**Line by line:** find network/new-cred/RDP logons; for each account+source, count how many
*distinct* destination machines it reached (`dc`), list them, and flag accounts reaching more than
3. **Read it:** one account logging into many machines in a short time is the spreading pattern.

### Query 2 — Splunk: remote execution on destinations

```
index=wineventlog (source="WinEventLog:System" EventCode=7045)
    OR (source="WinEventLog:Security" EventCode=4698)
| table _time, ComputerName, Service_File_Name, Task_Name, Account_Name
| sort - _time
```
**Plain meaning:** new services (7045) and scheduled tasks (4698) are how tools like PsExec run on
a remote machine. A burst of these on machines an account just logged into = remote execution.

### Query 3 — Sentinel (KQL): lateral logons

```
DeviceLogonEvents
| where TimeGenerated > ago(24h)
| where LogonType in ("Network","RemoteInteractive","NewCredentials")
| summarize HostsReached = dcount(DeviceName), Hosts = make_set(DeviceName, 30),
            Types = make_set(LogonType, 5) by AccountName, RemoteIP
| where HostsReached > 3
| sort by HostsReached desc
```
**Plain meaning:** the KQL version — group logons by account, count distinct destination devices,
flag accounts reaching many machines. `RemoteIP` is where they came from.

*(Field names and which events you have depend on your logging. Tune the ">3 hosts" threshold to
your environment — some admin/service accounts legitimately reach many hosts.)*

---

## Part G — Verdict: benign or malicious?

| Clue | Leans benign | Leans malicious |
|------|--------------|-----------------|
| Account | an admin/service account doing its normal rounds | a normal user, or a recently-compromised account |
| Destinations | the machines it always manages | machines it never usually touches |
| Logon type 9 (NewCredentials) | rare/expected | present — classic pass-the-hash sign |
| Remote exec | scheduled patching tool | unexpected new services/tasks right after logon |
| Origin | normal operations | follows a known phishing/credential-dump event |

---

## Part H — Common mistakes people make

- **Treating every admin logon as normal.** Admins *do* move between machines — so you must compare
  against *that account's* baseline, not "is it an admin." *Fix:* baseline per account; flag
  deviations.
- **Looking at logons but missing the remote execution.** The logon is the move; the new
  service/task is the *action*. *Fix:* always check 7045/4698 on destinations.
- **Ignoring logon type 9.** NewCredentials logons are a quiet, strong pass-the-hash signal that's
  easy to overlook. *Fix:* watch type 9 specifically.
- **Not connecting it to the origin.** Lateral movement rarely stands alone — it follows an initial
  compromise. *Fix:* look backward for the credential theft or phishing that started it.

---

## Part I — How to level up your detection logic

- **Detect "new machine for this account," not raw logon volume.** A logon to a host the account
  has never used is far sharper than counting logons. (Requires a baseline of where each account
  normally goes.)
- **Correlate logon + remote-exec.** A type-3 logon *followed by* a 7045/4698 on the same
  destination within minutes is high-confidence lateral movement — much quieter than either alone.
- **Chain to the origin.** The strongest alert links a credential-access event to a subsequent
  logon on a new host by the same account — that's an attacker using what they stole.
- **Watch for the tool transfer** (Sysmon 11 of an executable to an admin share) as a corroborating
  signal.

---

## Part J — Response checklist

**Contain**
- [ ] Disable the moving account; revoke its sessions and tokens.
- [ ] Isolate both the source and the destination hosts.
- [ ] If the account is privileged/domain-level, escalate to a domain response.

**Eradicate / investigate**
- [ ] Remove services/tasks/tools the attacker created on destinations.
- [ ] Map *every* machine the account reached — the blast radius.

**Recover**
- [ ] Reset the account and any other credentials exposed along the way.
- [ ] Rebuild compromised hosts.

**Preserve evidence**
- [ ] Export the 4624/5140/7045/4698 events and the host-to-host map (chain of custody).

**Improve the detection**
- [ ] Deploy the "new-host-for-account" + logon-to-remote-exec correlation, tuned to your admin
      baselines.

---

## Part K — Quick reference

| Question | Splunk / Windows | Sentinel (KQL) |
|----------|------------------|----------------|
| Where did the account log in? | 4624 types 3/9/10 | `DeviceLogonEvents` |
| Remote execution? | 7045, 4698 | `DeviceEvents` / `DeviceProcessEvents` |
| Share access? | 5140, 5145 | `DeviceNetworkEvents`/file events |
| Pass-the-hash sign? | logon type 9 | `LogonType == "NewCredentials"` |
| Tool transfer? | Sysmon 11 on destination | `DeviceFileEvents` |
| ATT&CK | T1021, T1570, T1550 | same |

---

## Part L — Practise this in your lab

With two Windows VMs logging to your SIEM, log in from one to the other over the network with a
test account (e.g. access `\\OTHER-PC\C$`), then watch the 4624 type 3 and 5140 appear. Do it to a
machine the account "never uses" and see how it stands out. That's the exact signal of real lateral
movement.

---

## Credits & Acknowledgements

The writing here is my own, verified against public sources I gratefully acknowledge: **MITRE
ATT&CK** (T1021, T1570, T1550); **Microsoft Learn** (logon types and events 4624/5140/7045/4698);
and community detection write-ups on pass-the-hash and remote-execution patterns. An original work
for learning and portfolio use.

---

## Optional deeper reference

