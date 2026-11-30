# Credential Dumping (LSASS Access) — Beginner-Ready Investigation Playbook

**In one sentence:** a program on a Windows computer tried to read the memory of a system
process called **LSASS** — and that is exactly how attackers steal passwords to break into more
computers.

This guide takes you from "the alert just appeared" to "case closed," and it explains *every*
term and *every* query line as it goes. If you're in your first weeks of SOC work, you can follow
all of it. If you're experienced, the depth (access masks, identity-side hunting, lateral
movement) is all here too.

- **ATT&CK technique:** T1003.001 (OS Credential Dumping: LSASS Memory)
- **Tools used:** Windows Security log, Sysmon, Splunk (SPL), Microsoft Sentinel/Defender (KQL)
- **You need to know, lightly:** a Windows "process" is just a running program. Everything else
  is explained below.

---

## Part A — The words you must know first

Read these once. Every later section uses them.

| Word | Plain-English meaning |
|------|-----------------------|
| **Process** | A running program (e.g. `winword.exe` is the Word process). |
| **LSASS** | A Windows program (`lsass.exe`) that checks logins and keeps each logged-in user's **password proof** in memory. |
| **Credential** | Proof of who you are. Not always your actual password — often a stored *form* of it. |
| **Hash** | A scrambled form of a password that Windows stores. An attacker who steals the hash can often log in **without knowing your real password**. |
| **Ticket** | Like a hash, but for the Kerberos login system — another kind of reusable "proof." |
| **Pass-the-hash / pass-the-ticket** | Logging into *other* computers using a stolen hash or ticket instead of a password. This is the whole reason attackers dump LSASS. |
| **Dumping** | Copying a process's memory out to a file so the attacker can dig through it. "LSASS dump" = a copy of LSASS's memory, full of credentials. |
| **Parent process** | The program that *launched* this one. If Word launched a password-dumping tool, that's deeply wrong — Word has no reason to do that. |
| **Access mask** | A code (like `0x1010`) saying *what kind of access* one program asked for when it opened another. Some codes mean "I want to read the memory" — the dangerous kind. |
| **Signed** | A file carrying a verified maker's signature (e.g. "Microsoft"). Signed = genuine, but **not** automatically safe (attackers abuse signed tools). |
| **Living off the land** | Using normal, trusted Windows tools to attack, so it blends in and doesn't look suspicious. |
| **EDR** | "Endpoint Detection and Response" — security software on the computer that records detailed activity (Microsoft Defender for Endpoint is one). |
| **SIEM** | A system that collects logs from everywhere into one place you can search (Splunk, Microsoft Sentinel). |
| **Sysmon** | A free Microsoft tool that makes Windows log *much* more detail — the SOC analyst's best friend on endpoints. |

**Network words you'll see in the queries** (these are how computers talk to each other, and
attackers use them to spread):

| Word / Port | What it is |
|-------------|------------|
| **SMB — port 445** | Windows file sharing. Attackers use it to copy tools to other machines and run them. |
| **RDP — port 3389** | Remote Desktop (seeing another computer's screen). Used to log in remotely. |
| **WinRM — port 5985/5986** | Remote command execution on Windows. Used to run commands on other machines. |
| **RPC — port 135** | A Windows service-to-service channel, often used to start remote tasks. |
| **NTLM / Kerberos** | The two systems Windows uses to prove who you are when logging in. Stolen hashes abuse NTLM; stolen tickets abuse Kerberos. |

---

## Part B — How to read the queries in this guide

You'll see two query languages. Don't be scared of them — they're just structured ways of asking
"show me the logs where ___." Here are the only keywords you need:

**Splunk (SPL)** — reads left to right, each `|` ("pipe") passes results to the next step:

| Keyword | What it does | Everyday meaning |
|---------|--------------|------------------|
| `index=sysmon` | pick which data to search | "look in the Sysmon logs" |
| `EventCode=10` | filter to one event type | "only process-access events" |
| `TargetImage="*lsass.exe"` | filter by a field | "where the target was LSASS" (`*` = wildcard) |
| `NOT` | exclude | "but not these known-good ones" |
| `\| stats count by X` | group and count | "count them, grouped by X" |
| `\| sort - count` | order results | "highest count first" (`-` = descending) |

**Microsoft Sentinel / Defender (KQL)** — same idea, slightly different words:

| Keyword | What it does |
|---------|--------------|
| `DeviceProcessEvents` | pick the table (data source) to search |
| `\| where ...` | filter rows |
| `\| project ...` | choose which columns to show |
| `\| summarize count() by X` | group and count |
| `\| sort by X desc` | order results, biggest first |
| `has_any (...)` | "contains any of these words" |
| `join ... on SHA1` | combine two tables that share a value |

That's genuinely most of it. Now the investigation.

---

## Part C — 60-second triage (do this first, every time)

When the alert appears, answer six quick questions before anything else:

1. **Where and who?** The computer name, the user, the program that touched LSASS, the exact time.
2. **What launched it?** The **parent process**. A dump tool launched by Word, a browser, or
   PowerShell is a big red flag. Launched by your own antivirus is usually fine.
3. **What does the command say?** Read the command line for words like `lsass`, `-ma`,
   `MiniDump`, `comsvcs`, `sekurlsa`, and any save location like `%TEMP%` or `C:\Users\Public`.
4. **Did a dump file get saved?** Look for a new `.dmp` file (that's the stolen credentials on
   disk).
5. **Did anything happen next?** Did this computer start connecting to *other* computers (SMB,
   RDP) right after? That can mean the stolen passwords are already being used.
6. **Is there a ticket?** Is there an approved IT reason (a change or support ticket) for this?

**Escalate immediately if:** a shell or Office app launched the dump tool, **or** there's no
approved ticket, **or** the user's account starts logging into other machines right after.

### A worked example (what a real one looks like)

Alert on computer `WS-2847`, user `jdoe`. The timeline:

| Time | What happened | Why it's a red flag |
|------|---------------|---------------------|
| 10:24:10 | `winword.exe` is running | Word is open — normal so far |
| 10:24:18 | `winword.exe` launches `procdump.exe` | **Word should never launch a dump tool** |
| 10:24:21 | `procdump.exe` reads `lsass.exe` memory | The credential dump itself |

The eight-second gap and **Word as the parent** point to a malicious document (a macro that ran
when the user opened it), not an admin doing diagnostics. `procdump.exe` *is* a real Microsoft
tool — but an admin runs it from a console, not from inside a Word document. **The parent process
is the deciding clue.**

### Key fields to collect (write these down for every case)

| Field | Example | Why you need it |
|-------|---------|-----------------|
| Computer / device | `WS-2847` | what to isolate |
| User / account | `CORP\jdoe` | whose credentials are exposed |
| Accessing program + path | `...\Temp\procdump.exe` | a temp-folder path suggests a dropped tool |
| Command line | `procdump -ma lsass.exe` | shows intent and save location |
| Parent / grandparent | `winword.exe → explorer.exe` | the initial-access clue (how they got in) |
| SHA-256 + signer | `Microsoft Corporation` | reputation check + renamed-tool check |
| GrantedAccess mask | `0x1010` | confirms it asked to *read memory* |
| Dump file path | `C:\Temp\l.dmp` | the evidence / what was stolen |
| Accounts logged on to host | admins, service accounts | everyone whose credentials are exposed |
| Connections afterward | SMB, RDP, external IPs | spread or data theft |

---

## Part D — What is happening, and why it's serious

LSASS holds the "proof" (hashes and tickets) of everyone who has logged into this computer. If an
attacker copies LSASS's memory, they can pull out those proofs and log in **as those people on
other computers** — without ever cracking a password. That's pass-the-hash / pass-the-ticket.

This is why it's one of the most serious alerts in a SOC: it's usually the step **right before an
attacker spreads** from one machine to many, heading toward servers and the **domain controller**
(the computer that controls every account in the company). One dumped admin password can unlock
the whole network.

**Why it's sneaky:** attackers often use legitimate, trusted tools, so it looks like normal admin
work. The common ways you'll see it:

| Method | What it looks like | Note |
|--------|--------------------|------|
| **ProcDump** (real Microsoft tool) | `procdump.exe -accepteula -ma lsass.exe out.dmp` | `-ma lsass` means "dump all of LSASS's memory" |
| **comsvcs.dll** (built into Windows) | `rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump <PID> C:\temp\l.dmp full` | abuses a built-in file so no tool is "dropped" |
| **Mimikatz** (famous hacking tool) | command line mentioning `sekurlsa` / `logonpasswords` | the classic credential-stealer |
| **Task Manager** | right-click LSASS → "Create dump file" → `lsass.DMP` | the simplest method, no special tool |
| **Custom tool** | an unknown or renamed program reading LSASS | hardest to catch by name alone |

Because trusted tools are used, **you can't decide "safe" just because the tool is
Microsoft-signed.** A signed tool used by an attacker is still an attack.

**Related ATT&CK techniques** you might also tag: T1003 (the parent technique), T1218.011 (the
rundll32/comsvcs trick), T1550.002 and T1550.003 (using the stolen hashes/tickets), T1021.002
(spreading over file shares), T1078 (using the stolen accounts). If it started from a phishing
email, also T1566.001 and T1204.002.

---

## Part E — Which logs tell you what

| Log / Event | What it records | Why it matters here |
|-------------|-----------------|---------------------|
| **Sysmon Event ID 10** (ProcessAccess) | one process opened another's memory | **THE key event** — shows the LSASS access and the access mask |
| **Sysmon Event ID 1** (ProcessCreate) | a program started: command line, hash, parent | shows *who launched* the dump tool |
| **Sysmon Event ID 11** (FileCreate) | a file was written | catches the `.dmp` dump file |
| **Windows 4688** | a process started (built-in Windows version of Sysmon 1) | cross-check if Sysmon isn't everywhere |
| **Windows 4624 / 4648** on *other* hosts | logons afterward | shows the stolen credentials being *used* |
| **Windows 7045 / 4698 / 5140** | new service / scheduled task / file-share access | shows the attack *spreading* to other machines |

---

## Part F — The access mask (the one technical detail worth learning)

When a program opens LSASS, Sysmon Event 10 records a **GrantedAccess** code — the "access mask."
Some codes include permission to *read the memory*, which is what dumping needs. Security
researchers (MITRE, Splunk, Elastic) have identified these as the common dumping codes:

- **`0x1010`** and **`0x1410`** — the classic dumping access rights (read memory + query the
  process). **These two are the most useful to alert on** — they're rare in normal use.
- **`0x1438`, `0x143a`, `0x1418`** — seen with Mimikatz's dumping modules.

**One crucial real-world nuance** (from the Center for Threat-Informed Defense's testing): the
code **`0x1fffff`** means "full access," and it turns out *lots of legitimate* Windows activity
uses it — so alerting on `0x1fffff` creates tons of false alarms. The masks `0x1010` and `0x1410`
are far rarer and far more reliably malicious. **So focus on `0x1010`/`0x1410`, not `0x1fffff`.**
This single piece of knowledge is the difference between a noisy, ignored rule and a sharp one.

**A second strong clue — the CallTrace:** Sysmon 10 can also show which code was running when
LSASS was opened. If it mentions **`dbghelp.dll`** or **`dbgcore.dll`** (the Windows files that
contain the "write a memory dump" function), that's a sign a dump was being made. *Caveat:* modern
Mimikatz avoids these, so their *absence* doesn't prove innocence — but their *presence* is a good
sign something dumped memory.

---

## Part G — How to investigate, step by step

1. **Confirm the LSASS access.** Find the Sysmon 10 event targeting `lsass.exe`. Check its
   GrantedAccess code against Part F.
2. **Find who launched it** (Sysmon 1). This one fact decides most cases — look at the program
   *and its parent*. Your EDR from its proper folder is fine; PowerShell or a temp-folder program
   is not.
3. **Read the command line** for the dump words and the save location.
4. **Check for a dump file** (Sysmon 11) — a `.dmp`, especially in a user-writable folder.
5. **Check the file itself:** is it signed, from a normal folder, and does its real internal name
   match its filename? (A mismatch = a renamed tool hiding itself.)
6. **Look at what happened next:** did this computer log into others right after? That's the
   credentials being used — the most important follow-up.

### Query 1 — Splunk: find the LSASS access (behaviour-based, the reliable way)

```
index=sysmon source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=10
    TargetImage="*\\lsass.exe"
    (GrantedAccess="0x1010" OR GrantedAccess="0x1410" OR GrantedAccess="0x1438" OR GrantedAccess="0x143a")
    NOT SourceImage IN ("*\\MsMpEng.exe","*\\MsSense.exe","*\\csrss.exe","*\\wininit.exe")
| stats count min(_time) AS first_seen values(GrantedAccess) AS access values(CallTrace) AS calltrace
    by Computer, SourceImage, SourceUser
| convert ctime(first_seen)
| sort - count
```
**Line by line:**
- Line 1–2: search Sysmon logs, only process-access events (`EventCode=10`), only where the
  target was LSASS.
- Line 3: keep only the dangerous "read memory" access codes.
- Line 4: `NOT ... IN (...)` — exclude known-good system/antivirus programs (`MsMpEng.exe` is
  Microsoft Defender, `csrss.exe`/`wininit.exe` are core Windows). This is how you cut noise.
- `stats count ... by Computer, SourceImage, SourceUser` — group the results: for each
  computer/program/user, how many times, when first seen, which access codes, what CallTrace.
- `sort - count` — most frequent first.

**What you're looking for:** any `SourceImage` (the program that opened LSASS) that is *not* a
known tool — especially one running from a temp folder. A CallTrace mentioning
`dbghelp`/`dbgcore` strengthens the case.

### Query 2 — Splunk: what launched it, and what came after

```
index=sysmon EventCode=1 Computer="<HOST>"
    (CommandLine="*lsass*" OR CommandLine="*MiniDump*" OR CommandLine="*comsvcs*" OR CommandLine="*sekurlsa*")
| table _time, Image, CommandLine, ParentImage, ParentCommandLine, Hashes
| sort _time
```
**Plain meaning:** on the affected computer, show every program-start whose command line mentions
LSASS or a dumping keyword, with its parent. `ParentImage` is the key column — if it's
`winword.exe` or `powershell.exe`, that's your attack chain.

### Query 3 — Defender/Sentinel (KQL): hunt the dump behaviour attackers can't hide

```
DeviceProcessEvents
| where TimeGenerated > ago(7d)
| where ProcessCommandLine has_any ("comsvcs","MiniDump","-ma lsass","sekurlsa","procdump")
| project TimeGenerated, DeviceName, AccountName, FileName, ProcessCommandLine,
          InitiatingProcessFileName, InitiatingProcessParentFileName, SHA256
| sort by TimeGenerated desc
```
**Plain meaning:** `DeviceProcessEvents` is the table of every program that started.
`has_any (...)` keeps only those whose command line contains a dumping keyword. `project` shows
the useful columns — note `InitiatingProcessFileName` is the parent (who launched it). `ago(7d)`
= last 7 days.

### Query 4 — KQL: rebuild the whole story on one computer

```
let host = "<DeviceName>";
let alertTime = datetime(<YYYY-MM-DD HH:MM:SS>);
DeviceProcessEvents
| where DeviceName =~ host
| where TimeGenerated between ((alertTime - 30m) .. (alertTime + 2h))
| project TimeGenerated, AccountName, InitiatingProcessParentFileName,
          InitiatingProcessFileName, FileName, ProcessCommandLine, SHA256
| sort by TimeGenerated asc
```
**Plain meaning:** `let` just saves a value to reuse. This shows everything that ran on that
computer from 30 minutes before the alert to 2 hours after, in time order — so you can *see* the
chain: what launched Word, what Word launched, what ran next.

### Query 5 — KQL: is the tool signed, and how rare is it?

```
let hash = "<SHA256-of-the-tool>";
DeviceProcessEvents
| where SHA256 == hash
| distinct SHA1
| join kind=leftouter (
    DeviceFileCertificateInfo
    | project SHA1, IsSigned, IsTrusted, Signer, Issuer
  ) on SHA1
| join kind=leftouter (
    DeviceProcessEvents
    | where TimeGenerated > ago(30d) and SHA256 == hash
    | summarize Devices = dcount(DeviceName), Users = dcount(AccountName) by SHA1
  ) on SHA1
| project SHA1, IsSigned, IsTrusted, Signer, Issuer, Devices, Users
```
**Plain meaning:** Defender keeps signing info in a separate table (`DeviceFileCertificateInfo`),
so we `join` (combine) it to our tool by its SHA1 fingerprint. `IsSigned = false` or
`IsTrusted = false` raises risk. `Devices` = how many computers ran this exact file; a tool seen
on only 1–2 machines (`dcount` = distinct count) is rarer and more suspicious. (You can also add
`| invoke FileProfile(SHA1, 1)` for Microsoft's global prevalence.)

### Query 6 — KQL: was a dump file written? (the stolen credentials on disk)

```
DeviceFileEvents
| where TimeGenerated > ago(7d)
| where ActionType in ("FileCreated","FileModified")
| where FileName endswith ".dmp" or FileName has "lsass"
| where InitiatingProcessFileName !in~ ("WerFault.exe","WerFaultSecure.exe")
| project TimeGenerated, DeviceName, FolderPath, FileName, FileSize,
          InitiatingProcessFileName, InitiatingProcessCommandLine
| sort by TimeGenerated desc
```
**Plain meaning:** `DeviceFileEvents` = files created/changed. We keep `.dmp` files or anything
named `lsass`, and exclude `WerFault.exe` (that's Windows Error Reporting making *legitimate*
crash dumps — a common false positive). A big `.dmp` in a temp/public folder made by
`procdump`/`rundll32` is the credential dump itself.

### Query 7 — KQL: are the stolen credentials being used against the domain?

*(This is the identity-side view — it catches the attack **spreading**, and it's the part
beginners usually miss.)*
```
IdentityLogonEvents
| where TimeGenerated > ago(2d)
| where AccountName =~ "<AccountName>"
| summarize Attempts = count(), Failures = countif(ActionType == "LogonFailed"),
            Targets = make_set(DestinationDeviceName, 20)
    by DeviceName, IPAddress, Protocol, LogonType
| sort by Attempts desc
```
**Plain meaning:** `IdentityLogonEvents` records logins across the domain. `make_set(...)`
collects the distinct target computers this account tried to reach. **Red flag:** this account
logging in from an **unexpected device or IP**, or hitting **many different targets** — that's the
stolen credential being replayed (pass-the-hash / pass-the-ticket). Steady logins from the user's
own machine are normal.

### Query 8 — Splunk: did the attack spread? (lateral-movement pivot)

```
(index=wineventlog ((source="WinEventLog:System" EventCode=7045)
    OR (source="WinEventLog:Security" (EventCode=4698 OR EventCode=5140))))
    OR (index=sysmon EventCode=3 Computer="<HOST>"
        (DestinationPort=445 OR DestinationPort=3389 OR DestinationPort=5985 OR DestinationPort=135))
    earliest="<MM/DD/YYYY:HH:MM:SS>" latest=+24h
| stats count values(EventCode) AS events by Computer, source
| sort - count
```
**Plain meaning:** this looks for the *signs of spreading* after the dump — new services (`7045`),
new scheduled tasks (`4698`), file-share access (`5140`), or this host connecting to others on the
remote-admin ports (445 SMB, 3389 RDP, 5985 WinRM, 135 RPC). A burst of these right after the dump
means the attacker is moving laterally with the stolen credentials. The benign look-alike is
scheduled patching/management software — check if it matches expected automation.

*(Table and column names vary by product and version — confirm yours. `DeviceFileCertificateInfo`
and `IdentityLogonEvents` need Defender for Endpoint / Defender for Identity. The exact "benign"
access masks to exclude should be baselined in your own environment first.)*

---

## Part H — Threat intelligence (helpful, but it won't decide it for you)

- **Hash the tool** and check its reputation (VirusTotal, your EDR). A rare or flagged hash raises
  risk.
- **The big caveat:** a Microsoft-signed ProcDump is "clean" on every reputation service and is
  *still* the weapon when an attacker uses it. Reputation tells you what the file *is*, not whether
  its *use* was legitimate.
- **Check any IPs/domains** the host contacted afterward for known-bad reputation.
- **Search by hash; never upload** a possibly-sensitive dump file to a public service.

---

## Part I — Verdict: benign or malicious?

| Clue | Leans benign | Leans malicious |
|------|--------------|-----------------|
| **Parent process** | your EDR, a management agent, an admin console | Word, a browser, PowerShell, mshta, wscript |
| **File location** | `C:\Program Files\...`, approved tools folder | `%TEMP%`, `Downloads`, `C:\Users\Public` |
| **Signature** | valid, trusted publisher | unsigned, or filename ≠ real internal name (renamed) |
| **User** | a named admin, with a ticket | a normal user, or odd hours |
| **Access mask** | mostly `0x1fffff` from system tools | `0x1010` / `0x1410` / `0x1438` from an unusual program |
| **Command line** | documented diagnostic | `-ma lsass`, `comsvcs ... MiniDump`, `sekurlsa` |
| **What happened next** | nothing | new logons to other computers, file-share access |

**Beginner mistakes to avoid:**
- Closing it because the tool is Microsoft-signed — signed tools are the *favourite* dumping
  method.
- Searching only by tool name and missing a renamed copy — check the real internal name.
- Thinking "no Sysmon 10 event = nothing happened" — those events can be sampled/missed.
- Scoping only the alerting user — **every** account that logged into that computer is exposed.
- Deleting the dump file or tool before saving it as evidence.

**Common real false positives:** admins capturing an LSASS dump for a genuine Microsoft support
case; Windows Error Reporting (`WerFault.exe`) after LSASS crashes; your AV/EDR reading LSASS; an
authorised penetration test (confirm with whoever runs it).

---

## Part J — Response checklist

**Contain (stop it now)**
- [ ] Isolate the computer from the network.
- [ ] Treat **every account that logged into this computer as compromised** — not just the one in
      the alert. Prioritise admin and service accounts.
- [ ] If a domain-admin or domain-controller credential could be exposed, escalate to a
      domain-level response immediately (worst case).

**Eradicate (remove the attacker)**
- [ ] Remove the dump tool and any dump files (after saving evidence). Remove any persistence.
- [ ] Rebuild the computer rather than clean it if hands-on-keyboard tooling was present.

**Recover (get back to safe)**
- [ ] Reset all exposed credentials; re-enable accounts with new passwords and MFA.
- [ ] Harden so it can't happen again:
  - **LSA Protection (RunAsPPL)** — makes Windows protect LSASS so normal programs can't read it.
  - **Credential Guard** — uses hardware isolation to hide the credentials from memory-reading.
  - The **ASR rule** "Block credential stealing from LSASS" (Attack Surface Reduction — built-in
    Defender rules that block common attack behaviours).
  - **Turn off WDigest** — an old setting that keeps *cleartext* passwords in LSASS memory.

**Preserve evidence**
- [ ] Export the relevant Sysmon/Security events and record the tool's hash before cleanup.
- [ ] Keep a record of who did what and when (**chain of custody** — the trail that makes evidence
      trustworthy to a manager, auditor, or court).

**Improve the detection (close the loop)**
- [ ] Alert on **Sysmon 10 targeting `lsass.exe` with access `0x1010`/`0x1410` from any process
      outside your allow-listed AV/EDR tools.** Exclude your known-good tools precisely so the rule
      stays quiet and trustworthy. This is one of the highest-value detections a SOC can own.

---

## Part K — Quick reference

| Question | Splunk / Sysmon | Defender / Sentinel (KQL) |
|----------|-----------------|---------------------------|
| Who opened LSASS? | Sysmon `EventCode=10`, `TargetImage=*\lsass.exe` | LSASS-access event / Sysmon 10 |
| Which tool / command? | Sysmon 1, Windows 4688 | `DeviceProcessEvents` |
| Was a dump written? | Sysmon 11, `*.dmp` | `DeviceFileEvents` endswith `.dmp` |
| Signed / how rare? | Sysmon `Hashes` + threat intel | `DeviceFileCertificateInfo` + `FileProfile()` |
| Credentials reused? | Windows 4624 (types 3/9/10), 4648 | `DeviceLogonEvents`, `IdentityLogonEvents` |
| Did it spread? | Windows 7045, 4698, 5140; Sysmon 3 | `DeviceNetworkEvents` ports 445/3389/5985 |
| Dangerous access masks | `0x1010`, `0x1410`, `0x1438`, `0x143a` | same |
| Dump-in-progress clue | CallTrace has `dbghelp.dll`/`dbgcore.dll` | same |
| ATT&CK | T1003.001 | T1003.001 |

---

## Part L — Practise this in your own lab

With Sysmon and a SIEM running, you can safely create this alert yourself: as an admin, run a
benign LSASS dump with ProcDump, confirm it produces a Sysmon Event 10 with a `0x1010`/`0x1410`
mask, then write the detection from Part J and watch it fire. Doing it once teaches more than
reading it ten times — and it's a real, demonstrable thing to show in an interview.

---

## Credits & Acknowledgements

The *writing* in this guide is my own, created from my lab work and from reading primary sources
directly. The technical facts were verified against these public references, which I gratefully
acknowledge:

- **MITRE CAR** — analytic CAR-2019-04-004 (Credential Dumping via Mimikatz), for the GrantedAccess masks.
- **Splunk Threat Research** — "You Bet Your Lsass: Hunting LSASS Access," for the CallTrace detail.
- **Elastic Security** — the "Suspicious LSASS Process Access" detection rule and its tuning notes.
- **Center for Threat-Informed Defense** — Summiting the Pyramid, for the `0x1fffff` false-positive finding.
- **Microsoft Learn** — the Defender advanced-hunting schema (`DeviceProcessEvents`, `DeviceFileCertificateInfo`, `IdentityLogonEvents`, `DeviceFileEvents`).
- **CyberDefenders** — "Credential Theft: Detection & Hunting Strategies," for the Event-ID mapping.

This playbook is an original work for learning and portfolio use. It is not affiliated with or
endorsed by any of the above.

---

## Optional deeper reference

