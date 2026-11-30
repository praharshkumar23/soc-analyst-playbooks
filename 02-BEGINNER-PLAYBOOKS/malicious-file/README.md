# Malicious File Detected — Beginner-Ready Investigation Playbook

**In one sentence:** your antivirus/EDR flagged a file as suspicious or malicious — and your job is
to confirm whether it's a real threat, how it got there, whether it ran, and what it did.

- **ATT&CK:** T1204.002 (User Execution: Malicious File), T1105 (Ingress Tool Transfer), T1027
  (Obfuscation), T1547/T1053 (persistence) depending on behaviour
- **Tools:** EDR/AV alert, Sysmon, Splunk (SPL), Sentinel (KQL), threat intelligence (VirusTotal)

---

## Part A — The words you must know

| Word | Plain meaning |
|------|---------------|
| **Hash (SHA-256)** | A unique fingerprint of a file. Two identical files have the same hash. Used to look a file up without sharing the file itself. |
| **Reputation** | What threat-intel services (like VirusTotal) know about a file: is it known-good, known-bad, or unknown? |
| **Quarantine** | When AV isolates a file so it can't run. |
| **Detonation / sandbox** | Running a suspicious file in an isolated system to watch what it does — safely. |
| **Dropper** | A file whose job is to download or unpack the *real* malware. |
| **Persistence** | A way malware ensures it runs again after reboot (a scheduled task, service, or startup entry). |
| **Prevalence** | How common a file is across your machines. Rare = more suspicious. |

**The key questions:** (1) is the file actually malicious? (2) how did it arrive? (3) did it
*run*? (4) what did it do? A flagged file that AV quarantined before it ran is very different from
one that executed and dropped more malware.

---

## Part B — How to read the queries

| Keyword | Meaning |
|---------|---------|
| `SHA256` | the file's fingerprint |
| `FolderPath` / `FileName` | where the file is and what it's called |
| `InitiatingProcessFileName` | what created/wrote the file |
| `DeviceFileEvents` / Sysmon 11 | file creation events |
| `DeviceProcessEvents` / Sysmon 1 | did the file run as a process |

---

## Part C — 60-second triage

1. **What's the verdict and the hash?** Note the file name, path, and SHA-256.
2. **Check reputation** — look the hash up (VirusTotal). Many detections = likely real.
3. **How did it arrive?** What process wrote it (email attachment, download, another process)?
4. **Did it run?** Is there a process-creation event for this file? Did it spawn children?
5. **Was it quarantined, or is it still active?**

**Escalate immediately if:** the file **ran** (not just quarantined), especially if it spawned
processes, made network connections, or set up persistence.

### A worked example

| Time | Event | Detail |
|------|-------|--------|
| 13:10 | file written | `invoice.exe` dropped in `%TEMP%` by `winword.exe` |
| 13:10 | AV alert | flagged as `Trojan:Win32/...` |
| 13:11 | process created | `invoice.exe` ran, spawned `powershell.exe` |
| 13:11 | network | `powershell.exe` connected to an unknown IP |

A Word-dropped executable that ran and reached out is a confirmed malware execution — far worse
than a quarantined file that never ran.

### Key fields to collect

| Field | Why |
|-------|-----|
| File name, path, SHA-256 | identity and reputation lookup |
| Verdict + whether quarantined | did AV stop it in time? |
| Writing process (parent) | how it arrived |
| Did it run? children? network? | the actual impact |
| Persistence created? | will it come back? |

---

## Part D — What is happening, and why it matters

A file flagged as malicious could be anything from a harmless false positive to the first stage of
a serious intrusion. The alert itself doesn't tell you — *your investigation does.* The crucial
distinction is **quarantined-before-execution** (low harm) vs **executed** (real compromise). If it
ran, you have to find everything it did: children spawned, files dropped, network connections,
persistence set. Confirming and scoping this quickly prevents a single file from becoming a
foothold.

---

## Part E — Which logs tell you what

| Log | Shows |
|-----|-------|
| **EDR/AV alert** | the verdict, hash, path, quarantine status |
| **Sysmon 11 / `DeviceFileEvents`** | the file being written, and by what |
| **Sysmon 1 / `DeviceProcessEvents`** | whether the file ran, and what it spawned |
| **Sysmon 3 / `DeviceNetworkEvents`** | the file's network connections |
| **Sysmon 13 / registry, 7045/4698** | persistence (run keys, services, tasks) |

---

## Part F — How to investigate

1. **Confirm the verdict** — hash reputation (VirusTotal), detection names, prevalence. A rare file
   with many detections is real.
2. **Find how it arrived** — what process wrote it (Sysmon 11)? An Office app or browser writing an
   `.exe` = likely phishing/download.
3. **Check if it ran** — a Sysmon 1 where this file is the image. If yes, this is now an execution
   incident.
4. **Follow the impact** — children (Sysmon 1), network (Sysmon 3), files dropped (Sysmon 11),
   persistence (registry/services/tasks).
5. **Scope** — the same hash on other machines.

### Query 1 — Splunk: find the file and how it was written

```
index=sysmon EventCode=11 (TargetFilename="*invoice.exe*" OR Hashes="*<SHA256>*")
| table _time, Computer, User, Image, TargetFilename
| sort - _time
```
**Plain meaning:** Sysmon 11 = file creation. `Image` is the process that *wrote* the file — the
delivery clue. If `Image` is `winword.exe` or a browser, the file came from a document or download.

### Query 2 — Splunk: did the file run, and what did it do?

```
index=sysmon EventCode=1 (Image="*invoice.exe*" OR ParentImage="*invoice.exe*")
| table _time, Computer, User, ParentImage, Image, CommandLine, Hashes
| sort _time
```
**Plain meaning:** look for the file *as a running process* (`Image`) and anything it launched
(`ParentImage` = the file means its children). If this returns results, **it executed** — a major
escalation.

### Query 3 — Sentinel (KQL): hunt the hash everywhere

```
let badhash = "<SHA256>";
union DeviceFileEvents, DeviceProcessEvents
| where TimeGenerated > ago(30d)
| where SHA256 == badhash
| project TimeGenerated, DeviceName, ActionType, FileName, FolderPath,
          InitiatingProcessFileName, SHA256
| sort by TimeGenerated desc
```
**Plain meaning:** search *both* file and process tables for this hash across all devices — tells
you every machine that has the file, and whether it ran anywhere. `union` combines two tables.

### Query 4 — KQL: signer + prevalence (is it rare and unsigned?)

```
DeviceProcessEvents
| where SHA256 == "<SHA256>"
| distinct SHA1
| join kind=leftouter (DeviceFileCertificateInfo | project SHA1, IsSigned, IsTrusted, Signer) on SHA1
| join kind=leftouter (
    DeviceProcessEvents | where TimeGenerated > ago(30d) and SHA256 == "<SHA256>"
    | summarize Devices = dcount(DeviceName) by SHA1
  ) on SHA1
| project SHA1, IsSigned, IsTrusted, Signer, Devices
```
**Plain meaning:** unsigned + seen on only 1–2 devices = higher risk. (Same technique as the
credential-dumping playbook.)

*(Table names assume Defender for Endpoint. Adjust file names/hashes to the actual alert. Never
upload a sensitive file to a public service — search by hash.)*

---

## Part G — Verdict: benign or malicious?

| Clue | Leans benign (false positive) | Leans malicious |
|------|-------------------------------|-----------------|
| Reputation | known-good, widely prevalent, signed | many detections, rare, unsigned |
| How it arrived | installed by a known updater | written by Word/browser into `%TEMP%` |
| Did it run? | quarantined before execution | executed, spawned children |
| Behaviour | none | network connection, dropped files, persistence |
| Location | `Program Files` | temp/user/download folders |

---

## Part H — Common mistakes people make

- **Closing it as "AV handled it" without checking if it ran.** AV sometimes alerts *after*
  execution. *Fix:* always check for a process-creation event for the file.
- **Trusting a "clean" reputation blindly.** A brand-new malware sample has *no* detections yet.
  *Fix:* weigh prevalence and behaviour, not just the detection count.
- **Only looking at the one file.** Droppers fetch more malware; the first file may be the small
  part. *Fix:* follow what it downloaded/spawned.
- **Not scoping the hash fleet-wide.** The same file is often on multiple machines. *Fix:* hunt the
  hash everywhere.
- **Uploading the file to VirusTotal.** It might contain sensitive data, and you tip off the
  attacker. *Fix:* search by hash.

---

## Part I — How to level up your detection logic

- **Alert on *delivery behaviour*, not just hashes.** "An Office app or browser writes an
  executable to a user-writable folder, which then runs" catches *new* malware whose hash is
  unknown. Behaviour beats signatures.
- **Correlate file-write → execute → network** into one high-confidence chain.
- **Use prevalence** — a never-before-seen executable that runs is worth more attention than a
  common one.
- **Block by hash** once confirmed, and feed the delivery pattern into a behavioural rule so the
  next variant is caught too.

---

## Part J — Response checklist

**Contain**
- [ ] If it ran: isolate the host.
- [ ] Block the hash across EDR; block any C2 IPs/domains it contacted.

**Eradicate / investigate**
- [ ] Remove the file, anything it dropped, and persistence (tasks/services/run keys).
- [ ] Rebuild the host if it executed and hands-on activity is suspected.

**Recover**
- [ ] Reset credentials exposed on the host; return to service after re-scan.

**Preserve evidence**
- [ ] Record the hash and preserve the file for analysis; export the file/process events (chain of
      custody).

**Improve the detection**
- [ ] Add the delivery-behaviour rule (Office/browser writes + runs an exe) and block the confirmed
      hash; enable relevant ASR rules.

---

## Part K — Quick reference

| Question | Splunk / Sysmon | Sentinel (KQL) |
|----------|-----------------|----------------|
| How was it written? | Sysmon 11, `Image` | `DeviceFileEvents` `InitiatingProcessFileName` |
| Did it run? | Sysmon 1, `Image`=file | `DeviceProcessEvents` |
| On other machines? | search hash | `union DeviceFileEvents, DeviceProcessEvents` by `SHA256` |
| Signed/rare? | hashes + TI | `DeviceFileCertificateInfo` + prevalence |
| Network/persistence? | Sysmon 3 / 13 / 7045 | `DeviceNetworkEvents` / registry |
| ATT&CK | T1204.002, T1105 | same |

---

## Part L — Practise this in your lab

Download the **EICAR test file** (a harmless industry-standard "fake virus" that every AV detects).
Watch your AV flag it, then trace it in Sysmon: the file-write (Event 11) and, if you run it, the
process event. It's 100% safe and shows you exactly what a real malicious-file alert looks like in
the logs.

---

## Credits & Acknowledgements

The writing here is my own, verified against public sources I gratefully acknowledge: **MITRE
ATT&CK** (T1204.002, T1105, T1027); **Microsoft Learn** (Defender advanced-hunting file/process
tables); and standard malware-triage practice (EICAR, hash-based reputation). An original work for
learning and portfolio use.

---

## Optional deeper reference

