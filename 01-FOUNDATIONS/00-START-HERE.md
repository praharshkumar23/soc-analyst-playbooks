# Start Here — SOC Analyst L1 Fresher Kit

This kit is designed for someone learning how a Tier 1 (L1) Security Operations Center analyst investigates alerts. You do not need to memorise every tool or query before starting. Learn the investigation logic first, then practise the searches.

## What is inside

1. **Beginner playbooks** — the guided first read for each alert type.
2. **Deep-dive playbooks** — longer references with more Defender XDR, Sentinel, and Splunk pivots. Use after the beginner guide. (Study material — see the note in CREDITS before publishing.)
3. **Interview practice** — foundational questions, 30 scenario questions, and original scenario Q&A.
4. **Foundations** — SOC workflow, glossary, Windows telemetry, query basics, a study plan, and a list of free platforms to practise on.
5. **Templates** — reusable notes for triage, evidence, and shift handover.

## Recommended learning order

- First, read [the SOC L1 workflow](SOC-L1-WORKFLOW.md) and [core glossary](CORE-GLOSSARY.md).
- Then read [Core Concepts](CORE-CONCEPTS.md) — the ideas every analyst uses daily (TP/FP, IOC vs IOA, SIEM/EDR/XDR, ATT&CK, IR lifecycle).
- Next, read [Windows telemetry basics](WINDOWS-TELEMETRY-CHEATSHEET.md) and [SPL/KQL starter guide](SPL-KQL-STARTER.md).
- Choose one beginner playbook and follow the steps without skipping the validation stage.
- Finish by writing a short investigation summary using the templates.
- Read [Common Mistakes](COMMON-MISTAKES.md) early and revisit it often — the habits that separate juniors from seniors.
- See [How I Built This](HOW-I-BUILT-THIS.md) for the project story and how to build your own.
- Throughout, practise on real platforms — see [PRACTICE-RESOURCES.md](PRACTICE-RESOURCES.md) (TryHackMe SOC Level 1, LetsDefend, Blue Team Labs Online, CyberDefenders, KC7, and more).

## How to use a playbook

Read the alert explanation, learn the terms, review the 60-second triage, identify the required data sources, and only then run the queries. Replace placeholders with fields from your own environment. After each query, ask yourself what the result proves, what it does not prove, and what you need to check next.

## Important boundaries

- A detection alert is a lead for investigation, not automatic proof of compromise.
- Query fields, table names, indexes, and data availability vary by environment. Validate each query against your schema and a test dataset.
- Use only authorised lab systems and approved response procedures. Do not isolate devices, disable accounts, block IPs, or delete files unless your role and playbook authorise the action.
- Do not upload company logs, personal data, API keys, or sensitive URLs to public repositories or third-party scanning services.
- The examples and metrics in the source playbooks belong to their stated lab or dataset context. Do not present them as production results unless you have independently verified that claim.
