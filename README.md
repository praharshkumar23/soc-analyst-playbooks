# SOC Analyst L1 — Fresher Playbook Kit

A practical beginner-first collection for learning how to investigate common SOC alerts. It combines short guided playbooks, expanded investigation references, scenario-based interview practice, plain-English foundations, and reusable documentation templates.

> **Learning philosophy:** Understand the signal, validate it with context, correlate evidence, assess impact, and explain your decision. Tools and queries support judgement; they do not replace it.

## Start here

1. Read [00 — Start Here](01-FOUNDATIONS/00-START-HERE.md).
2. Learn the [SOC L1 workflow](01-FOUNDATIONS/SOC-L1-WORKFLOW.md) and [core glossary](01-FOUNDATIONS/CORE-GLOSSARY.md).
3. Keep the [Windows telemetry cheat sheet](01-FOUNDATIONS/WINDOWS-TELEMETRY-CHEATSHEET.md) and [SPL/KQL starter guide](01-FOUNDATIONS/SPL-KQL-STARTER.md) nearby.
4. Work through the beginner playbooks, then open the matching deep-dive for more depth.
5. Practise each playbook on a real platform — see 01-FOUNDATIONS/PRACTICE-RESOURCES.md.
5. Practise with interview scenarios and write your findings using the templates.

## Repository layout

| Folder | What it contains |
|---|---|
| [`01-FOUNDATIONS/`](01-FOUNDATIONS/00-START-HERE.md) | SOC workflow, glossary, Windows event reference, SPL/KQL basics, study plan, and safe lab guidance. |
| [`02-BEGINNER-PLAYBOOKS/`](02-BEGINNER-PLAYBOOKS/README.md) | First-read playbooks for common alerts, with terminology and query explanations. |
| [`03-DEEP-DIVE-PLAYBOOKS/`](03-DEEP-DIVE-PLAYBOOKS/README.md) | Longer investigation references with more tool-specific pivots (study material). |
| [`04-INTERVIEW-PRACTICE/`](04-INTERVIEW-PRACTICE/README.md) | Foundational questions, 30 scenario questions, and original scenario Q&A. |
| [`05-TEMPLATES/`](05-TEMPLATES/TRIAGE-NOTES-TEMPLATE.md) | Triage notes, evidence collection, and shift handover templates. |

## Alert topics covered

- Credential dumping / LSASS access
- Multiple failed logins, brute force, and password spraying
- Suspicious PowerShell execution
- Office applications launching child processes
- Lateral movement
- Phishing link clicked
- Impossible travel and suspicious sign-ins
- Malicious file detected
- Suspicious remote access
- Unusual data transfer / possible exfiltration

## How to use the query examples

- Replace placeholders such as `<HOST>`, `<AccountName>`, `<IP>`, `<index_name>`, and `<sourcetype>` with values from your environment.
- Splunk index names, sourcetypes, field extractions, CIM mappings, Sentinel tables, and Defender schemas vary. Check your own data first.
- Use the same timezone when comparing events from different systems.
- Tune thresholds against a known baseline; a number from a sample query is not a universal detection threshold.
- Validate every query against sample data before relying on it.
- A single IP, Event ID, command line, or reputation score is not proof of compromise. Correlate evidence.

## What this kit is — and is not

This is a learning and portfolio resource, not a production SOC runbook. Some scenarios and example findings are simulated or dataset-specific. Follow your organisation's policies, approvals, escalation paths, and incident-response plan when handling real alerts.

## Maintainer

Prepared for **Praharsh Kumar**'s SOC Analyst L1 learning and portfolio work.

[GitHub](https://github.com/praharshkumar23) · [LinkedIn](https://www.linkedin.com/in/praharshkumar23)

## Credits and reuse

See [CREDITS.md](CREDITS.md) and [SOURCES-AND-RESEARCH.md](SOURCES-AND-RESEARCH.md). No source ZIP included a license file. Confirm permission and licensing before publicly redistributing adapted third-party content.
