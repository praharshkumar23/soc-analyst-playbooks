# Windows Telemetry — Beginner Quick Reference

This page is a memory aid. Confirm which audit policies and Sysmon configuration are enabled in the lab or organisation before relying on a missing or present event.

## Common Windows Security Event IDs

| Event ID | Plain-English meaning | Why an analyst may check it |
|---|---|---|
| **4624** | A logon session was created successfully. | Review account, logon type, source address, workstation, and time. A successful logon is not suspicious by itself. |
| **4625** | A logon attempt failed. | Check the account, failure reason, logon type, source address, and whether failures are repeated or followed by a success. |
| **4648** | A logon was attempted using explicit credentials. | Review which account supplied credentials, the target, process, and surrounding activity. |
| **4672** | Special privileges were assigned to a new logon. | Useful when reviewing privileged sessions; it may be normal for administrators or system accounts. |
| **4688** | A new process was created. | Review process name, command line (if auditing captures it), creator/parent process, account, and timestamp. |
| **4720** | A user account was created. | Check who created it, whether there was an approved request, and what group membership or activity followed. |
| **4728** | A member was added to a security-enabled global group. | Review the group, member, actor, and whether the change was authorised. |
| **1102** | The Security audit log was cleared. | Investigate who cleared it, when, and whether a maintenance or logging action explains it. |
| **7045** *(System log)* | A service was installed. | Review service name, binary path, account, creator process if available, and change records. |

Microsoft event descriptions: [4624](https://learn.microsoft.com/windows/security/threat-protection/auditing/event-4624) · [4625](https://learn.microsoft.com/windows/security/threat-protection/auditing/event-4625) · [4688](https://learn.microsoft.com/windows/security/threat-protection/auditing/event-4688).

## Common Sysmon Event IDs

| Sysmon ID | Event | Beginner explanation |
|---|---|---|
| **1** | Process Create | Records process creation and can include command line, parent process, hashes, and Process GUID. |
| **3** | Network Connect | Records a process network connection. It is disabled by default in Sysmon and must be enabled in configuration. |
| **7** | Image Loaded | Records a module/DLL loaded by a process; can be high volume and requires deliberate configuration. |
| **10** | Process Access | Records one process opening another process. Useful in LSASS investigations but can be noisy and is not proof of credential theft by itself. |
| **11** | File Create | Records file creation or overwrite activity. |
| **12–14** | Registry Events | Records selected registry object creation/deletion, value setting, and rename activity. |
| **22** | DNS Query | Records DNS queries initiated by processes. |

Official references: [Microsoft Sysmon event documentation](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) and [Sysmon event overview](https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/sysmon-events).

## Process tree basics

- The **parent** is the process that started another process.
- The **child** is the newly started process.
- Start with the process name, full command line, parent process, user, timestamp, host, and available process identifiers.
- Compare the behaviour to the user's role and the software normally installed on the host.
- A common executable name is not automatically safe; malware can use legitimate system tools. Equally, a script interpreter is not automatically malicious.

When available, use Sysmon Process GUIDs to correlate process events because numeric process IDs can be reused over time.
