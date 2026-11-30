# Core Concepts Every SOC Analyst Must Understand

Before the playbooks make full sense, these are the ideas a SOC analyst uses every day. Each is
explained in plain English, with why it matters. Read this once, then the rest of the kit clicks
into place.

---

## Event vs Alert vs Incident

These three words are not the same, and mixing them up marks you as a beginner.

- **Event** — one thing that happened, recorded in a log. A login, a process starting, a file being
  written. Millions happen a day. Most are normal.
- **Alert** — an event (or pattern of events) that a rule decided is worth a human's attention. An
  alert is a **lead**, not a verdict.
- **Incident** — a confirmed security problem that needs a response. You reach this only *after*
  investigating an alert and finding it's real.

**Why it matters:** your job as L1 is to turn alerts into one of two things — "false alarm, closed"
or "real, escalate as an incident." An alert is where you *start*, not proof of compromise.

---

## True Positive, False Positive, Benign True Positive, False Negative

How you classify an alert when you close it:

- **True Positive (TP):** the alert fired and it's a real threat. Correct and bad.
- **False Positive (FP):** the alert fired but the activity isn't what the rule thought — a
  *detection error*. Correct to close, and a candidate for tuning.
- **Benign True Positive:** the behaviour *is* what the rule detected, but it's legitimate in context
  (an admin genuinely dumped LSASS for a support case). The rule was right; the activity was fine.
  You handle this by a *precise exclusion*, not by calling the rule broken.
- **False Negative (FN):** a real attack that *didn't* alert at all. The most dangerous kind,
  because you never saw it. Threat hunting exists to find these.

**Why it matters:** interviewers love this. The key insight is that a benign true positive is tuned,
not disabled — and a false negative is the one that should scare you.

---

## The CIA Triad

The three things security protects:

- **Confidentiality** — keeping data secret from those who shouldn't see it. (Breached by data theft.)
- **Integrity** — keeping data correct and untampered. (Breached by someone altering records.)
- **Availability** — keeping systems and data usable. (Breached by ransomware or a denial-of-service.)

**Why it matters:** when you assess an incident's impact, you're really asking "which of these did it
hurt?" Exfiltration hits confidentiality; ransomware hits availability and integrity.

---

## IOC vs IOA (Indicator of Compromise vs Attack)

- **IOC (Indicator of Compromise):** a *thing* that shows an attack happened — a bad IP, a malware
  hash, a known-bad domain. Static. Easy to change.
- **IOA (Indicator of Attack):** a *behaviour* that shows an attack in progress — Office spawning
  PowerShell, a process reading LSASS, beaconing to one host on a timer. Harder for the attacker to
  change.

**Why it matters:** IOCs are easy to block but attackers rotate them constantly (new IP, new hash).
IOAs catch the attack even when the specific indicators are new — which is why behaviour-based
detection beats signature-based.

---

## The Pyramid of Pain

A way to think about *how much it hurts the attacker* when you detect them by different things, from
easiest-for-them-to-change (bottom) to hardest (top):

1. **Hash values** — trivial for them to change (recompile, new hash).
2. **IP addresses** — easy (new server).
3. **Domain names** — slightly harder.
4. **Network/host artifacts** — annoying.
5. **Tools** — painful (they have to retool).
6. **TTPs (tactics, techniques, procedures)** — the most painful; it means changing how they
   *operate*.

**Why it matters:** detecting an attacker's *behaviour* (TTPs) hurts them far more than blocking one
IP or hash, because they can't easily change how they fundamentally work. Aim your detections high
on the pyramid.

---

## SIEM vs EDR vs XDR vs SOAR

The tools you'll hear about constantly:

- **SIEM** (Security Information and Event Management) — collects logs from everywhere into one place
  you can search and alert on (Splunk, Microsoft Sentinel). *Your main investigation tool.*
- **EDR** (Endpoint Detection and Response) — deep security software on individual computers,
  recording detailed process/file/network activity and able to respond (isolate, kill a process).
- **XDR** (Extended Detection and Response) — EDR extended across endpoints, identity, email, and
  cloud, correlated together (Microsoft Defender XDR).
- **SOAR** (Security Orchestration, Automation and Response) — automates repetitive response steps
  (enrich an alert, open a ticket, notify) with playbooks.

**Why it matters:** you investigate *in* the SIEM/XDR, see endpoint detail *in* the EDR, and let
SOAR handle the repetitive glue. Knowing which tool answers which question saves you time.

---

## MITRE ATT&CK (in plain words)

A giant, shared catalogue of attacker behaviour, used as a common language:

- **Tactics** = the attacker's *goal* at a stage (e.g. "Credential Access").
- **Techniques** = the *method* (e.g. T1003.001, "dump LSASS memory").

**Why it matters:** mapping a finding to a technique turns "something weird on host 12" into
"T1003.001 on host 12" — a precise claim another analyst can check. You don't memorise the whole
matrix; you learn the techniques you meet. Every playbook in this kit maps to ATT&CK.

---

## The Incident Response Lifecycle (NIST)

The stages of handling a confirmed incident (NIST SP 800-61 Rev. 3 frames it around the
Cybersecurity Framework functions). The classic flow:

1. **Preparation** — tools, logging, and plans in place before anything happens.
2. **Detection & Analysis** — spotting and confirming the incident (your L1 work lives here).
3. **Containment, Eradication & Recovery** — stop the spread, remove the attacker, restore normal.
4. **Post-Incident Activity** — the lessons-learned review; turn what you found into a better
   detection.

**Why it matters:** "what do you do next?" in any investigation maps to this. Containment before
eradication; eradication before recovery; and always close with a lesson that improves detection.

---

## Logon Types (the Windows detail that comes up constantly)

When Windows logs a logon (event 4624/4625), it records *how* someone logged in:

- **Type 2** — Interactive (at the keyboard).
- **Type 3** — Network (reaching a share, etc.).
- **Type 9** — NewCredentials (runas /netonly — a classic pass-the-hash sign).
- **Type 10** — RemoteInteractive (RDP).

**Why it matters:** the logon type tells you the *method*. Type 10 from an external IP = remote
access to investigate. Type 9 = possible credential reuse. It's one of the most useful fields on a
logon event.

---

## The golden rule under all of it

> **An event is a clue, not a verdict. Logging depends on configuration (a missing log isn't proof
> nothing happened). Identity location is approximate (VPNs, NAT, proxies). Queries are
> environment-specific. And no action — blocking, disabling, isolating — happens without authority.**

Hold these five truths and you'll reason like an analyst, not a button-presser.
