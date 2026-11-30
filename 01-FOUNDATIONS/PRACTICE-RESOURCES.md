# Where to Practise — Hands-On SOC Platforms & Labs

Reading playbooks teaches you the *method*. You only build the *skill* by investigating real
alerts and logs. This page lists free and low-cost places to practise, what each is best for, and
how to fit them into the 30-day plan. **Always check current pricing and free-tier limits on each
site — they change.**

> A note on honesty for your portfolio: lab and training results are *practice*, not production
> experience. When you write about them (CV, LinkedIn, interviews), say so plainly — name the
> platform, what you did, and what you learned. "Completed TryHackMe's SOC Level 1 path" is
> honest and respected; "3 years SOC experience" from labs is not.

---

## The core platforms (start here)

### TryHackMe — best starting point for a complete beginner
- **What it is:** guided, browser-based rooms. No install needed — the lab runs in your browser.
- **The key thing:** the **SOC Level 1 learning path** (revamped in 2025 to match what real junior
  analysts do) covers blue-team fundamentals, SIEM, network and endpoint monitoring, threat intel,
  and incident response across many rooms.
- **Certification:** **SAL1** (a hands-on practical exam) if you want a credential.
- **Cost:** a free tier exists with limited rooms; the full SOC Level 1 path needs a paid
  subscription (around $10–14/month — verify the current price).
- **Use it for:** learning the concepts and workflow from zero, in order.
- **Link:** https://tryhackme.com (SOC Level 1 path: https://tryhackme.com/path/outline/soclevel1)

### LetsDefend — best for practising realistic alert triage
- **What it is:** a simulated SOC with a real-feeling alert queue — you investigate alerts, pull
  logs, and close or escalate them, like an actual L1 shift.
- **Note:** LetsDefend was **acquired by Hack The Box in September 2025**, so it's increasingly part
  of the HTB ecosystem — check the current sign-up path.
- **Cost:** a generous free tier with core investigation scenarios; paid tiers for more.
- **Use it for:** the actual day-job feeling of working alerts. Best *after* you've done some
  TryHackMe, as it's a steeper curve.
- **Link:** https://letsdefend.io

### Blue Team Labs Online (BTLO) — best for free weekly practice
- **What it is:** standalone blue-team challenges — log analysis, memory forensics, threat intel,
  network traffic — with scored investigations.
- **Cost:** free challenges available; paid for more. No structured path, so it needs self-
  direction.
- **Use it for:** supplementary weekly practice and building a portfolio of solved challenges.
- **Link:** https://blueteamlabs.online

### CyberDefenders — best for forensics & blue-team CTF challenges
- **What it is:** a cloud cyber-range with free challenges built from **real attack traces** (DFIR,
  threat hunting, malware analysis).
- **Cost:** substantial free content; paid tiers and a CCD certification track.
- **Use it for:** deeper investigation practice on realistic data once you have the basics.
- **Link:** https://cyberdefenders.org

---

## More free places to practise

| Platform | Best for | Cost | Link |
|----------|----------|------|------|
| **Microsoft Learn** | Free KQL, Sentinel, and Defender training modules | Free | https://learn.microsoft.com |
| **Splunk Free / Boss of the SOC (BOTS)** | SPL practice on a free Splunk instance; BOTS datasets are public | Free | https://www.splunk.com |
| **KC7** | A free, gamified threat-hunting game using KQL on a realistic dataset — excellent and genuinely fun | Free | https://kc7cyber.com |
| **malware-traffic-analysis.net** | Real packet captures from real infections — pure investigation practice | Free | https://malware-traffic-analysis.net |
| **DetectionLab / your own home lab** | Building the Wazuh+Sysmon+SIEM lab this kit's playbooks target | Free | (self-hosted) |
| **Any.Run** | Interactive malware sandbox — watch a file detonate safely | Free tier | https://any.run |
| **RangeForce** | Enterprise-style SOC simulations | Mostly paid/enterprise | https://rangeforce.com |

> **On HaxCamp, K7, and similar trainers:** these and other paid trainers/bootcamps can be useful,
> but verify what's actually included and whether the certificate is recognised before paying. For
> a fresher on a budget, the free tiers above (TryHackMe SOC Level 1, LetsDefend free, BTLO,
> CyberDefenders, KC7, Microsoft Learn) cover everything you need to become job-ready. Spend money
> on a recognised certification, not on content you can get free.

---

## Certifications worth knowing (that show up in job postings)

You don't need these to start, but they help a fresher stand out. Verify current cost and format.

| Cert | From | What it shows |
|------|------|---------------|
| **CompTIA Security+** | CompTIA | Broad security fundamentals — a common baseline requirement |
| **SAL1** (SOC Analyst Level 1) | TryHackMe | Hands-on, practical junior-SOC skills |
| **BTL1** (Blue Team Level 1) | Security Blue Team | Practical defensive capability, increasingly recognised |
| **CCD** (Certified CyberDefender) | CyberDefenders | Forensics/DFIR-focused practical skill |
| **Microsoft SC-200** | Microsoft | Security Operations Analyst on Microsoft tooling (Sentinel/Defender) |

---

## How to map practice to the 30-day plan

| Days | This kit's focus | Where to practise it |
|------|------------------|----------------------|
| 1–3 | SOC foundations | TryHackMe → Blue Team Intro + SOC Level 1 first module; Microsoft Learn (SOC basics) |
| 4–7 | Windows telemetry | TryHackMe (Windows/Sysmon rooms); build the home lab; generate real 4624/4625/Sysmon events |
| 8–10 | Networking & DNS | TryHackMe (network rooms); Wireshark on malware-traffic-analysis.net captures |
| 11–14 | SIEM searches | Splunk Free + BOTS dataset (SPL); KC7 (KQL); Microsoft Learn KQL modules |
| 15–20 | Alert investigations | **This kit's playbooks** + LetsDefend alert queue; match each playbook to a LetsDefend/BTLO challenge |
| 21–24 | Correlation & judgement | CyberDefenders challenges (real traces); BTLO investigations — build timelines |
| 25–27 | Interview scenarios | This kit's interview questions; explain your LetsDefend/CyberDefenders solves out loud |
| 28–30 | Mini case study | Pick one CyberDefenders or BTLO challenge, write it up with the kit's templates, push to GitHub |

---

## One habit that beats any platform

Keep a public **GitHub journal** of what you practise. After each room or challenge, write a short
note: what the alert was, how you investigated, what you concluded, and what you learned. Within a
month you have a portfolio that proves you can do the work — which matters more to a recruiter than
any single certificate. Name the repo something like `blue-team-journey` and push to it the same
day you solve something.

---

*Platform details (paths, pricing, acquisitions) verified at the time of writing against the
providers' sites and 2026 training guides. Always confirm current details on each platform before
subscribing — free tiers and prices change.*
