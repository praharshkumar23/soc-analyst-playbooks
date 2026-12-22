# SOC Analyst L1 Playbooks

A practical reference kit for learning how a Tier 1 Security Operations Center analyst investigates alerts, validates evidence, assesses impact, and documents or escalates findings.

The repository is organised around a simple principle: **understand the signal, verify the telemetry, correlate the context, and make a defensible decision.** A query or alert is a starting point for investigation, not a verdict.

> **Content and reuse notice:** [CREDITS.md](CREDITS.md) identifies some deep-dive and interview materials as third-party study content without a redistribution licence. Those files are not cleared for public redistribution. Review that notice before sharing or reusing this repository. No repository-wide licence file is currently included.

---

## Start here

Use this order to avoid jumping straight into queries without understanding the investigation.

| Step | Resource | What to learn |
|---|---|---|
| 1 | [Start Here](01-FOUNDATIONS/00-START-HERE.md) | How the kit is organised and how to approach a playbook |
| 2 | [SOC L1 Workflow](01-FOUNDATIONS/SOC-L1-WORKFLOW.md) | Alert review, context, correlation, assessment and escalation |
| 3 | [Core Concepts](01-FOUNDATIONS/CORE-CONCEPTS.md) and [Glossary](01-FOUNDATIONS/CORE-GLOSSARY.md) | Common SOC terms and investigation concepts |
| 4 | [Windows Telemetry Cheat Sheet](01-FOUNDATIONS/WINDOWS-TELEMETRY-CHEATSHEET.md) | Windows Event IDs and Sysmon telemetry |
| 5 | [SPL and KQL Starter](01-FOUNDATIONS/SPL-KQL-STARTER.md) | Query structure and common operators |
| 6 | [Beginner Playbooks](02-BEGINNER-PLAYBOOKS/README.md) | Guided investigation examples |
| 7 | [Interview Practice](04-INTERVIEW-PRACTICE/README.md) | Explain your investigation reasoning |
| 8 | [Templates](05-TEMPLATES/TRIAGE-NOTES-TEMPLATE.md) | Record evidence, decisions and handovers |

For hands-on practice, use the [Practice Resources guide](01-FOUNDATIONS/PRACTICE-RESOURCES.md) and the [Safe Lab Guide](01-FOUNDATIONS/SAFE-LAB-GUIDE.md).

## Beginner playbook library

Start with these guided playbooks. Each covers an alert type and explains the investigation concepts and example searches.

| Playbook | Investigation focus |
|---|---|
| [Credential Dumping / LSASS](02-BEGINNER-PLAYBOOKS/credential-dumping/README.md) | Suspicious process access to LSASS and possible credential theft |
| [Multiple Failed Logins](02-BEGINNER-PLAYBOOKS/brute-force-logins/README.md) | Brute force, password spraying and successful logons |
| [Suspicious PowerShell](02-BEGINNER-PLAYBOOKS/suspicious-powershell/README.md) | Encoded commands, unusual execution and download cradles |
| [Office Child Process](02-BEGINNER-PLAYBOOKS/office-child-process/README.md) | Office applications launching command interpreters or scripts |
| [Lateral Movement](02-BEGINNER-PLAYBOOKS/lateral-movement/README.md) | Remote execution and movement between hosts |
| [Phishing Link Clicked](02-BEGINNER-PLAYBOOKS/phishing-link-clicked/README.md) | User click activity and follow-on authentication or endpoint evidence |
| [Impossible Travel](02-BEGINNER-PLAYBOOKS/impossible-travel/README.md) | Unusual sign-in locations and session context |
| [Malicious File Detected](02-BEGINNER-PLAYBOOKS/malicious-file/README.md) | File verdict validation, scope and response considerations |
| [Suspicious Remote Access](02-BEGINNER-PLAYBOOKS/suspicious-remote-access/README.md) | RDP, VPN and remote-administration activity |
| [Unusual Data Transfer](02-BEGINNER-PLAYBOOKS/data-exfiltration/README.md) | Unusual outbound volume and possible data exfiltration |

## Interview practice

Use the [Interview Practice index](04-INTERVIEW-PRACTICE/README.md) for foundational questions and original scenario-based Q&A. Practise explaining:

1. What the alert actually says.
2. Which telemetry and fields you would validate.
3. What related activity you would correlate.
4. Which benign explanation could fit the same signal.
5. What evidence would change your assessment.
6. What action is appropriate for an L1 analyst and when to escalate.

The repository also contains a 30-question collection. Its reuse status is described in [CREDITS.md](CREDITS.md); do not redistribute that material unless permission is confirmed.

## Investigation workflow

Use this as a repeatable mental checklist:

1. **Understand the alert:** identify the rule, detection reason, time, account, host or cloud resource.
2. **Validate telemetry:** check the source, timezone, fields and whether the expected logs are actually arriving.
3. **Add context:** account role, asset importance, expected activity, approved changes, VPN, proxy and NAT context.
4. **Build a timeline:** correlate related events using stable identifiers where possible.
5. **Test both explanations:** look for evidence that supports suspicious activity and evidence that supports normal activity.
6. **Assess and communicate:** classify the result using the organisation's severity model, state uncertainty and explain potential business impact.
7. **Act within authority:** follow the approved playbook and escalate actions outside your permission.
8. **Document the handoff:** record evidence, timestamps, queries, reasoning, actions, owner and next steps.

Use the [Triage Notes Template](05-TEMPLATES/TRIAGE-NOTES-TEMPLATE.md), [Evidence Collection Template](05-TEMPLATES/EVIDENCE-COLLECTION-TEMPLATE.md), and [Shift Handover Template](05-TEMPLATES/SHIFT-HANDOVER-TEMPLATE.md) to keep investigations consistent.

## Using the query examples

- Replace placeholders such as `<HOST>`, `<AccountName>`, `<IP>`, `<index_name>` and `<sourcetype>` with values from your own environment.
- Splunk indexes, sourcetypes, field extractions, CIM mappings, Sentinel tables and Defender schemas vary. Inspect your data before using a query.
- Confirm timestamps and timezones before comparing events from multiple sources.
- Treat thresholds as starting points, not universal rules. Tune them against a known baseline.
- Validate every query using test data before relying on it.
- One IP, Event ID, command line or reputation result is not enough to prove compromise. Correlate evidence.

## Repository structure

| Directory or file | Purpose |
|---|---|
| `01-FOUNDATIONS/` | Workflow, core concepts, glossary, telemetry, query basics and study resources |
| `02-BEGINNER-PLAYBOOKS/` | Ten guided alert-investigation playbooks |
| `03-DEEP-DIVE-PLAYBOOKS/` | Extended investigation references; check the reuse restrictions in [CREDITS.md](CREDITS.md) |
| `04-INTERVIEW-PRACTICE/` | Foundational and scenario-based interview practice |
| `05-TEMPLATES/` | Triage, evidence and shift-handover templates |
| [CREDITS.md](CREDITS.md) | Original content, third-party study material and reuse boundaries |
| [SOURCES-AND-RESEARCH.md](SOURCES-AND-RESEARCH.md) | Technical references and research notes |

## Scope and safety

This is a learning resource, not a production SOC runbook. Some scenarios and findings are simulated or specific to a particular dataset and environment.

- Practise only in systems and accounts you own or are explicitly authorised to test.
- Follow your organisation's incident-response plan, approvals and escalation paths for real alerts.
- Do not isolate endpoints, disable accounts, block IPs or delete files unless your role and approved procedure authorise it.
- Do not commit company logs, personal data, credentials, API keys, tokens or sensitive URLs to a public repository.
- A missing event does not prove an action did not happen; telemetry may be disabled, filtered or not forwarded.
- Example queries and thresholds must be validated against your own schema and baseline.

## Sources and maintainer

Primary technical references are listed in [Sources and Research](SOURCES-AND-RESEARCH.md). Topic-specific references are also included in the relevant playbooks.

Maintained by [Praharsh Kumar](https://github.com/praharshkumar23) as part of a personal SOC Analyst L1 learning portfolio.

[GitHub](https://github.com/praharshkumar23) · [LinkedIn](https://www.linkedin.com/in/praharshkumar23)
