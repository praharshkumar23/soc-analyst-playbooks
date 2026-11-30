# 30-Day SOC Analyst L1 Learning Plan

A practical plan for a fresher. Aim for consistent hands-on practice rather than memorising a long list of tools. Use sample logs or an isolated lab.

> **Where to actually practise each day:** see [PRACTICE-RESOURCES.md](PRACTICE-RESOURCES.md) — it
> lists free platforms (TryHackMe SOC Level 1, LetsDefend, Blue Team Labs Online, CyberDefenders,
> KC7, Microsoft Learn) and maps them to the days below. Reading teaches the method; those
> platforms build the skill.

| Days | Focus | What to practise |
|---|---|---|
| 1–3 | SOC foundations | Learn event vs alert vs incident, L1 responsibilities, triage, escalation, false positives, and documentation. |
| 4–7 | Windows telemetry | Review Event IDs 4624, 4625, 4648, 4672, 4688 and Sysmon IDs 1, 3, 10, 11, 22. Build a simple process timeline. |
| 8–10 | Networking and DNS | Review IP, ports, TCP/UDP, DNS, HTTP/HTTPS, proxy, VPN, NAT, and firewall logs. Explain why IP geolocation is only an estimate. |
| 11–14 | SIEM searches | Practise basic filtering, field selection, aggregation, sorting, and time windows in Splunk SPL or Sentinel KQL. |
| 15–20 | Alert investigations | Work through failed logins, phishing clicks, suspicious PowerShell, office child processes, credential dumping, and remote access playbooks. |
| 21–24 | Correlation and judgement | Build timelines, correlate identity + endpoint + DNS/proxy signals, and record benign explanations. |
| 25–27 | Interview scenarios | Answer three scenario questions per day using evidence, validation, impact, response authority, and escalation. |
| 28–30 | Mini case study | Pick one scenario, collect evidence, write an incident summary, and explain your decision to another person. |

## Weekly self-checks

- Can I explain each term without reading the page?
- Can I explain what a query does line by line?
- Can I name at least one benign explanation for the alert?
- Can I say what the evidence proves and what it does not prove?
- Can I write a concise, factual escalation note?

Do not claim a lab result as production experience. Describe the environment, data source, steps you performed, and limitations honestly.
