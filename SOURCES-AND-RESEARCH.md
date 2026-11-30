# Sources and Technical Research

This page lists primary references checked while preparing the fresher notes. The source playbooks also contain topic-specific official references; those have been retained where they were not promotional recommendations.

## Incident response

- [NIST SP 800-61 Rev. 3 — Incident Response Recommendations and Considerations for Cybersecurity Risk Management](https://csrc.nist.gov/pubs/sp/800/61/r3/final) — published April 2025; supersedes SP 800-61 Rev. 2. Use this as the current NIST incident-response reference.
- [NIST announcement: SP 800-61 Rev. 3 finalized](https://www.nist.gov/news-events/news/2025/04/nist-revises-sp-800-61-incident-response-recommendations-and-considerations) — explains the relationship with the Cybersecurity Framework 2.0.

## Windows logging and Sysmon

- [Microsoft Learn — Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) — event types and configuration behaviour.
- [Microsoft Learn — Sysmon events](https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/sysmon-events) — explains process creation, process access, network connections, DNS queries, and file creation events.
- [Microsoft Learn — Event 4624](https://learn.microsoft.com/windows/security/threat-protection/auditing/event-4624) — successful logon.
- [Microsoft Learn — Event 4625](https://learn.microsoft.com/windows/security/threat-protection/auditing/event-4625) — failed logon.
- [Microsoft Learn — Event 4688](https://learn.microsoft.com/windows/security/threat-protection/auditing/event-4688) — process creation.

## Detection frameworks and query languages

- [MITRE ATT&CK Enterprise Techniques](https://attack.mitre.org/techniques/) — technique definitions and identifiers; check the current technique page before mapping a detection.
- [MITRE ATT&CK — Spearphishing Link (T1566.002)](https://attack.mitre.org/techniques/T1566/002/) — phishing-link behaviour and context.
- [Microsoft Learn — KQL Quick Reference](https://learn.microsoft.com/azure/data-explorer/kql-quick-reference) — common KQL operators and syntax.
- [Microsoft Learn — KQL common operators tutorial](https://learn.microsoft.com/en-us/azure/data-explorer/write-queries) — filtering, selecting, sorting, and summarising results.
- [Microsoft Learn — First KQL query training](https://learn.microsoft.com/en-us/training/modules/write-first-query-kusto-query-language/) — beginner training for common query operators.

## Research notes applied to this edition

- **An event is not a verdict.** For example, Sysmon Event ID 10 records one process accessing another process; it can support an LSASS investigation, but needs process, user, host, timing, and other context.
- **Logging depends on configuration.** Sysmon events are filtered by configuration. Event ID 3 network connections are not enabled by default in Sysmon. A missing event is not automatic evidence that no activity occurred.
- **Identity location is approximate.** IP geolocation can be affected by VPNs, proxies, NAT, mobile carrier routing, and stale geolocation data. Confirm with sign-in risk, device, session, and user context.
- **Queries are environment-specific.** A query may need different indexes, sourcetypes, tables, or field names. Validate the schema before using it.
- **Response actions require authority.** Follow the organisation's approved process for account disablement, endpoint isolation, firewall blocks, or evidence handling.
