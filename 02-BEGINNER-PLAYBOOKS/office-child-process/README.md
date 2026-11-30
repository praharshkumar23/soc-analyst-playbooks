# Suspicious Office Child Process — Beginner-Ready Investigation Playbook

**In one sentence:** a Microsoft Office app (Word, Excel, Outlook) launched a shell or script — and
Office apps have almost no legitimate reason to do that, so it's one of the clearest signs of a
phishing document running its payload.

- **ATT&CK:** T1566.001 (Spearphishing Attachment), T1204.002 (User Execution), T1059 (Command/
  Scripting), T1137 (Office Application Startup)
- **Tools:** Sysmon, Windows Security log, Splunk (SPL), Sentinel (KQL)

---

## Part A — The words you must know

| Word | Plain meaning |
|------|---------------|
| **Office app** | Word (`winword.exe`), Excel (`excel.exe`), PowerPoint (`powerpnt.exe`), Outlook (`outlook.exe`). |
| **Child process** | A program *launched by* another. If Word launches `cmd.exe`, `cmd.exe` is Word's child. |
| **Macro** | A small program embedded in an Office document. Attackers put malicious macros in documents so that opening the file runs their code. |
| **Shell / script host** | `cmd.exe`, `powershell.exe`, `wscript.exe`, `cscript.exe`, `mshta.exe` — programs that run commands. |
| **LOLBin** | "Living-off-the-land binary" — a trusted built-in Windows program (like `mshta.exe` or `regsvr32.exe`) that attackers abuse. |

**The whole idea:** Word's job is to edit documents. It has no reason to launch PowerShell. So when
`winword.exe` becomes the **parent** of `powershell.exe`, that parent-child pair is the phishing
attack caught in the act.

---

## Part B — How to read the queries

| Keyword | Meaning |
|---------|---------|
| `ParentImage` (Sysmon) / `InitiatingProcessFileName` (Defender) | the program that launched this one |
| `Image` / `FileName` | the program that ran (the child) |
| `in~` / `IN` | "is one of this list" |

---

## Part C — 60-second triage

1. **Which Office app is the parent?** Word, Excel, Outlook, PowerPoint?
2. **What did it launch?** A shell/script host (`cmd`, `powershell`, `wscript`, `mshta`) is the red
   flag.
3. **What's the child's command line?** Encoded commands, downloads, odd paths?
4. **Did a document arrive by email just before?** Check mail logs — that's the delivery.
5. **What happened next?** Network connections, files dropped, more processes.

**Escalate immediately if:** an Office app launched a script host that then downloaded something,
ran encoded commands, or connected to the internet.

### A worked example

| Time | Parent → Child | Meaning |
|------|----------------|---------|
| 11:07 | `outlook.exe` → `winword.exe` | user opened an emailed attachment |
| 11:07 | `winword.exe` → `powershell.exe -enc ...` | **the macro fired — this is the attack** |
| 11:08 | `powershell.exe` → network connection | downloading the next stage |

The `winword.exe → powershell.exe` pair is the smoking gun. The `outlook.exe → winword.exe` above
it tells you it came from email.

### Key fields to collect

| Field | Why |
|-------|-----|
| Parent (Office app) + child | the core evidence |
| Child command line | what the payload does |
| User + host | scope |
| Document name / email sender | the delivery vector |
| Network/file activity after | the payload's actions |

---

## Part D — What is happening, and why it matters

Phishing is the #1 way attackers get in, and malicious Office documents are a classic delivery.
The user opens an attachment, enables macros (or an exploit fires), and the Office app runs the
attacker's code — usually by launching a script host. Because the chain starts from a trusted app
and a user action, it often slips past simple defenses. Catching the Office→shell parent-child
relationship catches the attack at the moment of execution, before the payload does its damage.

---

## Part E — Which logs tell you what

| Log / Event | Shows |
|-------------|-------|
| **Sysmon 1 / Windows 4688** | process creation with parent — **the key data** |
| **Sysmon 3** | the child's network connections (download / C2) |
| **Sysmon 11** | files the child wrote (dropped payload) |
| **Mail logs / Defender for Office** | the email that delivered the document |

---

## Part F — How to investigate

1. **Confirm the parent-child** — Office app → script host (Sysmon 1).
2. **Read the child's command line** — encoded? downloading? (see the PowerShell playbook).
3. **Trace back** — did `outlook.exe` launch the Office app? Find the email and sender.
4. **Follow forward** — network connections, dropped files, more children.

### Query 1 — Splunk: Office apps launching shells

```
index=sysmon EventCode=1
    ParentImage IN ("*\\winword.exe","*\\excel.exe","*\\powerpnt.exe","*\\outlook.exe")
    Image IN ("*\\cmd.exe","*\\powershell.exe","*\\wscript.exe","*\\cscript.exe","*\\mshta.exe","*\\regsvr32.exe")
| table _time, Computer, User, ParentImage, Image, CommandLine
| sort - _time
```
**Line by line:** find process-creations where the **parent** is an Office app and the **child** is
a shell/script host. Show the command line. **Read it:** any result here is worth investigating —
Office apps shouldn't spawn these.

### Query 2 — Sentinel (KQL): same, in Defender

```
DeviceProcessEvents
| where TimeGenerated > ago(24h)
| where InitiatingProcessFileName in~ ("winword.exe","excel.exe","powerpnt.exe","outlook.exe")
| where FileName in~ ("cmd.exe","powershell.exe","wscript.exe","cscript.exe","mshta.exe","regsvr32.exe")
| project TimeGenerated, DeviceName, AccountName, InitiatingProcessFileName, FileName, ProcessCommandLine
| sort by TimeGenerated desc
```
**Plain meaning:** the same hunt — `InitiatingProcessFileName` is the Office parent, `FileName` is
the shell child. Every row is a candidate phishing-execution chain.

*(Add or remove child processes to match your environment. Some legitimate add-ins can spawn
helpers — baseline yours.)*

---

## Part G — Verdict: benign or malicious?

| Clue | Leans benign | Leans malicious |
|------|--------------|-----------------|
| Child process | a known Office add-in helper, signed | `cmd`, `powershell`, `mshta`, `wscript` |
| Child command | nothing network-related | encoded, download cradle, odd paths |
| Origin | a document the user created | an emailed attachment from outside |
| After | nothing | network connection, dropped file, more processes |

**Common real false positives:** some enterprise Office add-ins, document-automation tools, and
mail-merge helpers legitimately spawn processes. Baseline them and exclude precisely.

---

## Part H — Common mistakes people make

- **Dismissing it because "the user just opened a document."** That's exactly the attack — the
  document *is* the weapon. *Fix:* judge the child process, not the fact that Office ran.
- **Not tracing back to the email.** Missing the `outlook.exe` grandparent means missing how it got
  in (and other recipients). *Fix:* walk up the process tree and check mail logs.
- **Stopping at the parent-child.** The real damage is in what the child *did* next. *Fix:* follow
  network and file activity.
- **Over-excluding to kill noise.** Allow-listing all of `cmd.exe` under Office would blind you.
  *Fix:* exclude the *specific* known-good add-in, not the whole child process.

---

## Part I — How to level up your detection logic

- **The parent-child pair is a durable, behaviour-based detection** — it catches tomorrow's
  phishing document, not just today's hash. Make it a core rule.
- **Add the second hop for higher confidence:** Office → script host → *network connection* within
  seconds is near-certain malicious, and much quieter than the parent-child alone.
- **Include the LOLBins** (`mshta`, `regsvr32`, `rundll32`) as children, not just `cmd`/`powershell`
  — attackers rotate through them.
- **Correlate with mail** — if Defender for Office flagged the sender, that plus the parent-child is
  a complete, high-confidence story.

---

## Part J — Response checklist

**Contain**
- [ ] Isolate the host; the payload may be active.
- [ ] Quarantine the phishing email from *all* mailboxes that received it.

**Eradicate / investigate**
- [ ] Remove dropped files and persistence; investigate what the child downloaded.
- [ ] Check other recipients of the same email for the same chain.

**Recover**
- [ ] Rebuild if a payload executed; reset exposed credentials.

**Preserve evidence**
- [ ] Save the process tree, the document, and the email (chain of custody).

**Improve the detection**
- [ ] Deploy the Office→script-host rule, ideally with the network second-hop, and enable Office
      attack-surface-reduction (ASR) rules that block Office from creating child processes.

---

## Part K — Quick reference

| Question | Splunk / Sysmon | Sentinel (KQL) |
|----------|-----------------|----------------|
| Office spawning a shell? | Sysmon 1, `ParentImage` Office + `Image` shell | `DeviceProcessEvents` InitiatingProcess Office + FileName shell |
| What did the child do? | command line, Sysmon 3 | `ProcessCommandLine`, `DeviceNetworkEvents` |
| Where did it come from? | `outlook.exe` grandparent + mail logs | same + Defender for Office |
| ATT&CK | T1566.001 / T1204.002 | same |

---

## Part L — Practise this in your lab

Create a harmless Word macro that launches `calc.exe` (calculator), open the document, and watch
Sysmon 1 record `winword.exe → calc.exe`. That's the exact parent-child shape attackers use — only
their child is a shell, not a calculator. Seeing it once makes the detection obvious forever.

---

## Credits & Acknowledgements

The writing here is my own, verified against public sources I gratefully acknowledge: **MITRE
ATT&CK** (T1566.001, T1204.002, T1137); **Microsoft** attack-surface-reduction rule documentation
(Office child-process blocking); and community detection content on Office-macro execution chains.
An original work for learning and portfolio use.

---

## Optional deeper reference

