# SOC Investigation Playbooks

> This is the **Beginner Track**. Start with the [main kit README](../README.md) and the [SOC L1 workflow](../01-FOUNDATIONS/SOC-L1-WORKFLOW.md).

Beginner-ready, hands-on investigation playbooks for the security alerts a SOC analyst sees every
day. Each one follows **Detect → Investigate → Respond**, explains every term and every query line
in plain English, and includes real Splunk (SPL) and Microsoft Sentinel (KQL) queries.

Written to be followed by someone in their first weeks of SOC work, at a depth an experienced
analyst still finds useful.

## What every playbook includes

- **The words you must know** — plain-English definitions first, so nothing is a mystery
- **How to read the queries** — the query keywords explained before you meet them
- **60-second triage** + a worked example of what a real one looks like
- **Which logs and Event IDs** to check, and why
- **Step-by-step investigation** with queries explained line by line
- **Benign vs malicious** decision table
- **Common mistakes people make** — and how to avoid them
- **How to level up your detection logic** — sharper, lower-noise detections
- **Full response checklist** — contain, eradicate, recover, preserve evidence, improve
- **Practise this in your lab** — a safe way to generate and investigate the alert yourself

## The playbooks

| Alert | What you investigate |
|-------|----------------------|
| [Credential Dumping (LSASS)](credential-dumping/) | A process reading LSASS memory to steal credentials |
| [Multiple Failed Logins](brute-force-logins/) | Brute force and password spray — and whether it succeeded |
| [Suspicious PowerShell](suspicious-powershell/) | Encoded, hidden, download-cradle PowerShell |
| [Suspicious Office Child Process](office-child-process/) | Word/Excel/Outlook launching shells (phishing execution) |
| [Lateral Movement](lateral-movement/) | An attacker moving from one host to others |
| [Phishing Link Clicked](phishing-link-clicked/) | A user clicking a malicious link, and what followed |
| [Impossible Travel](impossible-travel/) | Sign-ins from locations too far apart to be real |
| [Malicious File Detected](malicious-file/) | Confirming, scoping, and responding to a flagged file |
| [Suspicious Remote Access](suspicious-remote-access/) | Risky RDP, VPN, and remote-admin-tool sessions |
| [Unusual Data Transfer](data-exfiltration/) | Large or unusual outbound data (exfiltration) |

Plus: [**SOC Interview Questions**](interview-questions/) — real scenario and concept questions,
each with the trap answer, the strong answer, and a one-line version.

## How to use the queries

- Replace placeholders like `<HOST>`, `<AccountName>`, `<SHA256>` with values from your alert.
- Splunk `index=` / `sourcetype=` and Sentinel table/field names differ between environments —
  adjust them to yours.
- **Tune thresholds to your own baseline.** The numbers in these queries (">20 failures", ">1 GB")
  are starting points, not universal truths — measure your normal first.
- Validate every query in a test environment before relying on it.

## A note on accuracy

Every technical fact in these playbooks — Event IDs, Sysmon IDs, access masks, status codes, ATT&CK
techniques, query syntax — was verified against primary sources (Microsoft Learn, MITRE ATT&CK,
Elastic, Splunk, the Center for Threat-Informed Defense, CyberDefenders) while writing. Where a
detail is environment-specific (field names, "normal" thresholds, benign access masks), the
playbook says so and tells you to confirm it in your own environment.

## Credits & Acknowledgements

These playbooks are original work, written from lab practice and from reading primary sources
directly. They were inspired by the excellent free SOC-investigation resources the community
publishes, and each playbook credits the specific primary sources it drew on. This repository is
for learning and portfolio use, and is not affiliated with or endorsed by any referenced source.
