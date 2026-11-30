# SOC Analyst Interview Questions — With Answers You Can Defend

Real alert-scenario and concept questions a SOC interview asks, each with **the trap answer** (what
sinks candidates), **the strong answer** (what to actually say), and **a one-line version** to
memorise. Based on the alert types in this repo — if you can investigate these, you can answer
these.

Use these to *practise explaining in your own words*, not to recite. An interviewer can tell the
difference, and the follow-up questions expose anyone who memorised without understanding.

---

## Section 1 — Alert scenarios ("What would you do?")

### Q1. "You get an alert: 500 failed logins then a successful login. What do you do?"

- **Trap answer:** "Block the IP and close it — it's a brute force." (Misses whether the account was
  actually compromised, and whether the success even relates to the failures.)
- **Strong answer:** First I'd confirm the success is real and check **whether it came from the same
  source IP as the failures** — if it's a different IP, I can't assume the guessing worked; they're
  separate threads. If it's the same source, I treat the account as likely compromised: disable it,
  revoke sessions, and investigate everything that account did after the success — logon type,
  privileges gained, lateral movement. I'd also check if it was a spray (one IP, many accounts) and
  find other targets. Then block the source and tune a failed-then-success correlation rule.
- **One line:** "Check if the success came from the *same* IP as the failures, confirm compromise,
  investigate the session, don't assume the guessing worked."

### Q2. "Word spawned PowerShell. Walk me through it."

- **Trap answer:** "The user ran a macro, it's probably fine." (Dismisses the single clearest sign
  of phishing execution.)
- **Strong answer:** Word has no legitimate reason to launch PowerShell — that parent-child pair is
  a phishing document running its payload. I'd read the PowerShell command line and pull the script-
  block log (Event 4104) to see the *decoded* content even if it's encoded. I'd trace back — did
  Outlook launch Word? Find the email and other recipients. Then follow forward: network
  connections, dropped files. If it downloaded and ran code, it's a confirmed malicious chain:
  isolate the host, quarantine the email, scope the recipients.
- **One line:** "Office spawning a shell is phishing execution — decode the script via Event 4104,
  trace back to the email, follow forward to the payload."

### Q3. "An account shows impossible travel — two countries in 30 minutes. Compromised?"

- **Trap answer:** "Yes, lock the account immediately." (Skips the #1 innocent cause.)
- **Strong answer:** It's a strong signal but I rule out the common false positive first: a **VPN**.
  If either IP is the corporate or a personal VPN, that explains it. If no VPN fits and the foreign
  sign-in succeeded, I check what the session *did* — new mail-forwarding rules, OAuth grants, data
  access — which confirms compromise. If confirmed, I reset *and* **revoke sessions/tokens**, because
  AiTM phishing steals the session and a password reset alone won't kill it.
- **One line:** "Rule out VPN first; if none fits and the session acted maliciously, it's
  compromise — reset *and* revoke tokens."

### Q4. "A process accessed LSASS. Is it credential dumping?"

- **Trap answer:** "It's signed ProcDump, so it's fine." (Signed tools are the *preferred* dumping
  method.)
- **Strong answer:** LSASS access *can* be benign — AV/EDR do it — so I check three things: the
  accessing process and its parent, the GrantedAccess mask (`0x1010`/`0x1410` are the dumping ones;
  `0x1fffff` is mostly benign), and the context. A dump tool launched by Office or from a temp
  folder, with a read-memory mask, on a host already showing intrusion signs, is real. Signed
  doesn't mean safe — ProcDump and comsvcs are signed and still the weapon. If confirmed, I treat
  *every* credential used on that host as exposed.
- **One line:** "Check the accessing process, the access mask, and the context — signed tools dump
  LSASS too; rotate every credential on the host."

### Q5. "You see 2 GB uploaded to mega.nz from a workstation. Exfiltration?"

- **Trap answer:** "It's encrypted HTTPS, nothing I can inspect." (Encryption doesn't make it
  benign.)
- **Strong answer:** I compare the volume to the host's baseline — 2 GB from a host that normally
  sends 50 MB is a huge anomaly. I check the destination (mega.nz is a personal cloud, not a
  sanctioned service), the process that sent it, and whether data was **staged** first (a large
  `.zip` created just before). Encrypted or not, volume + unapproved destination + staging is
  exfiltration. Then the critical question: *what data could that host reach* — that drives the
  breach decision.
- **One line:** "Judge by volume-vs-baseline, destination, and staging — not encryption — then
  assess what data left."

---

## Section 2 — Concepts ("Explain this to me")

### Q6. "Why does FIDO2/WebAuthn stop AiTM phishing when a one-time code doesn't?"

- **Strong answer:** A one-time code is just a value the user types — a phishing proxy can relay it
  to the real site in real time. WebAuthn is different: the authenticator signs a challenge that's
  **bound to the real site's domain**, so a proxy on a lookalike domain can't produce a valid
  signature. The login simply fails on the fake site, and no session cookie is ever issued to steal.
- **One line:** "WebAuthn binds the login to the real domain cryptographically, so a proxy on a fake
  domain can't complete it."

### Q7. "What's the difference between brute force and password spraying?"

- **Strong answer:** Brute force = many passwords against **one** account (loud, trips lockout).
  Spray = **one** common password against **many** accounts (quiet — each account sees only 1–2
  failures, so lockout never fires and simple 'too many failures per account' rules miss it).
  Detecting spray needs grouping by *source IP* and counting *distinct accounts*.
- **One line:** "Brute force = many passwords/one account; spray = one password/many accounts, and
  it dodges lockout."

### Q8. "What is living off the land, and why does it matter for detection?"

- **Strong answer:** Attackers use trusted, built-in tools (PowerShell, rundll32, ProcDump, WMI)
  instead of custom malware, so their activity blends into normal admin work and signed-binary
  trust. It matters because you can't detect it by file reputation — you have to detect **behaviour**
  (e.g. Office spawning PowerShell, LSASS access by an odd process), which is why parent-child and
  command-line analysis beat signatures here.
- **One line:** "Using trusted built-in tools to blend in — which is why you detect behaviour, not
  file reputation."

### Q9. "Walk me through the difference between true positive, false positive, and benign true
positive."

- **Strong answer:** True positive = the alert fired and it's a real threat. False positive = the
  alert fired but the activity isn't what the rule thought it was (a detection error). Benign true
  positive = the behaviour *is* what the rule detected, but it's legitimate in context (e.g. an admin
  genuinely dumped LSASS for a support case). The last one matters because you handle it by *tuning*
  (a precise exclusion), not by calling the rule broken.
- **One line:** "FP = the rule was wrong; benign TP = the rule was right but the activity was
  legitimate — tune it, don't disable it."

---

## Section 3 — Hands-on ("Show me")

### Q10. "Write a query to find failed logins grouped by source IP."

- **Strong answer (Splunk):** `index=wineventlog EventCode=4625 | stats count AS failures,
  dc(Account_Name) AS accounts by Source_Network_Address | where failures > 20 | sort - failures` —
  and I'd explain that counting *distinct accounts* per IP is what reveals a password spray.
- **One line:** "Group 4625 by source IP, count failures *and distinct accounts* — the distinct
  count catches sprays."

### Q11. "How would you detect credential dumping in Sysmon?"

- **Strong answer:** Sysmon Event ID 10 (ProcessAccess) where the target is `lsass.exe` and the
  GrantedAccess mask is `0x1010` or `0x1410`, excluding known AV/EDR processes. I'd avoid alerting on
  `0x1fffff` because it's mostly benign, and I'd watch the CallTrace for `dbghelp.dll`/`dbgcore.dll`
  as a dump-in-progress clue.
- **One line:** "Sysmon 10 targeting lsass.exe with mask 0x1010/0x1410, excluding AV/EDR."

### Q12. "How do you decode and investigate an encoded PowerShell command safely?"

- **Strong answer:** I decode the Base64 **to text only — never execute it** — to read what it does.
  But better, I pull PowerShell script-block logging (Event 4104), which records the *decoded*
  content automatically at runtime, so I see the real command even if it was obfuscated. I look for
  download cradles and AMSI-bypass strings, and I check the parent process for the phishing origin.
- **One line:** "Decode to text only, but rely on Event 4104 which logs the decoded script
  automatically."

---

## Section 4 — Behavioural ("Tell me about a time")

### Q13. "Tell me about a time you investigated an alert."

- **How to answer:** Pick something real — even a lab or a CTF. Structure it: the alert, the first
  questions you asked, which logs you pulled, how you connected the events, your verdict *with
  confidence level*, and what you'd tune to catch it faster. The structure matters more than the
  scenario being dramatic.
- **One line:** "Alert → questions → logs → correlation → verdict with confidence → detection
  improvement."

### Q14. "Tell me about a mistake you made investigating."

- **How to answer:** Interviewers love this — it shows honesty and growth. A strong one: "I once
  assumed a brute force succeeded because a login followed it, but the login was from a different IP
  — I'd connected two unrelated things. Now I always compare source IPs and state clearly what's
  proven versus assumed." That shows the single most important analyst habit.
- **One line:** "Own a real mistake, show the lesson — ideally the 'don't assume links the evidence
  doesn't show' lesson."

---

## How to practise with these

1. Cover the answers and try each question out loud in your own words.
2. For each, be ready for the obvious follow-up (e.g. after Q6: "so why not just use any MFA?").
3. The alert-scenario questions (Section 1) map directly to the playbooks in this repo — investigate
   the playbook, and the answer becomes yours naturally.
4. Never memorise without understanding — the follow-ups expose it. Understand the *why* and the
   wording takes care of itself.

---

## Credits & Acknowledgements

These questions and answers are my own, written to reflect common SOC-interview themes and the
investigation techniques in this repo. Verified against public references (MITRE ATT&CK, Microsoft
Learn, and community SOC-interview material). An original work for learning and portfolio use; not
copied from any specific question set.
