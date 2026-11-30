# Core SOC Glossary — Plain English

| Term | Beginner-friendly meaning |
|---|---|
| **SOC** | Security Operations Center — the team that monitors security signals, investigates alerts, and coordinates response. |
| **L1 / Tier 1** | The first analyst tier. L1 commonly validates alerts, gathers evidence, documents findings, and escalates when needed. Exact duties vary by organisation. |
| **Alert** | A notification generated when a rule or service notices activity that may need review. |
| **Event / log record** | A record of one activity, such as a login, process start, DNS request, or firewall decision. |
| **Incident** | A security event or group of related events that requires coordinated investigation or response. |
| **SIEM** | Security Information and Event Management — a platform that collects, normalises, searches, and correlates logs. |
| **EDR** | Endpoint Detection and Response — technology that records endpoint activity and helps detect and investigate suspicious behaviour. |
| **XDR** | Extended Detection and Response — combines signals across multiple security layers, depending on the product. |
| **SOAR** | Security Orchestration, Automation and Response — automates selected investigation and response steps through workflows. |
| **IOC** | Indicator of Compromise — an observable clue such as a suspicious IP, domain, URL, file hash, or registry path. It needs context. |
| **IOA** | Indicator of Attack — a behaviour or sequence that may indicate an attack, rather than only a static artefact. |
| **TTP** | Tactics, Techniques and Procedures — an attacker's goals, methods, and actions. |
| **MITRE ATT&CK** | A knowledge base that organises common adversary tactics and techniques. A mapping describes observed behaviour; it is not proof by itself. |
| **False positive** | An alert that fired but the activity is determined to be benign. |
| **False negative** | Malicious activity that should have been detected but was missed by the detection. |
| **True positive** | An alert that correctly identified the suspicious behaviour it was intended to detect. |
| **Baseline** | A description of normal activity for a user, device, application, or network, used as a comparison. |
| **Triage** | The first structured review to understand the alert, its context, urgency, and next steps. |
| **Escalation** | Passing an alert or incident to a higher tier or responsible team with evidence and a clear reason. |
| **Containment** | Limiting the spread or impact of an incident, for example by isolating a device when authorised. |
| **Eradication** | Removing the cause of the compromise, such as malicious files, persistence, or unauthorised access. |
| **Recovery** | Returning systems and services to a trusted operational state and monitoring them for recurrence. |
| **DNS** | Domain Name System — helps devices find services by resolving domain names to records such as IP addresses. |
| **C2** | Command and Control — communication between a compromised system and attacker-controlled infrastructure. |
| **Beaconing** | Repeated check-in traffic, often at regular intervals. It can be suspicious but also occurs in legitimate software. |
| **Lateral movement** | An attacker moving from one system or account to another inside an environment. |
| **Credential dumping** | Attempting to extract passwords, hashes, or other authentication material from a system. |
| **LSASS** | Local Security Authority Subsystem Service — a Windows process involved in local security policy and authentication. Suspicious access to it needs careful validation. |
| **Process** | A running instance of a program. |
| **Parent process** | The process that started another process. |
| **Child process** | The process started by a parent process. The parent-child relationship helps reconstruct execution chains. |
| **Process tree** | A view of related parent and child processes, usually with timestamps, command lines, and process identifiers. |
| **Sysmon** | A Windows system service and driver that records detailed system activity to its event log, depending on configuration. |
| **Event ID** | A numeric identifier used by a logging provider to identify an event type. Meaning depends on the provider and log. |
| **SPL** | Splunk Search Processing Language — used to search and analyse data in Splunk. |
| **KQL** | Kusto Query Language — used to query data in Microsoft Sentinel, Defender advanced hunting, and other Microsoft services; available tables differ by service. |
| **Threat intelligence** | Information about threats, indicators, infrastructure, and adversary behaviour that helps add context to an investigation. |
| **Enrichment** | Adding context to an indicator or event, for example IP ownership, domain details, file reputation, or asset information. |
| **NAT** | Network Address Translation — multiple internal devices may appear behind one public IP address. |
| **VPN** | Virtual Private Network — creates an encrypted connection to a network; exit points can affect the apparent IP location. |
| **Geolocation** | An estimate of a location based on an IP address. It can be inaccurate and should not be treated as proof of a user's physical location. |
| **MFA** | Multi-Factor Authentication — requires more than one type of proof to sign in. |
| **Phishing** | A social-engineering attempt to trick a person into clicking a link, opening a file, or sharing information. |
| **BEC** | Business Email Compromise — email-based fraud involving impersonation or compromised mailboxes. |
| **Exfiltration** | Unauthorised transfer of data out of an environment. |
| **Hash** | A fixed-length value calculated from data; used to identify or compare files. A hash alone does not prove a file is malicious. |
| **SLA** | Service Level Agreement — a defined target for acknowledging or handling a ticket or alert. |

## A simple way to think about signals

An **IOC** answers: “What observable thing should I look for?” An **IOA** answers: “What behaviour or sequence may show an attack?” A strong investigation often combines both with asset, identity, network, and business context.
