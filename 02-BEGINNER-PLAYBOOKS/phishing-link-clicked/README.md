# Phishing Link Clicked — Beginner-Ready Investigation Playbook

**In one sentence:** a user clicked a link in an email that leads somewhere malicious — and your
job is to find out *what happened after the click*: did they just visit, or did they type their
password / download something?

- **ATT&CK:** T1566.002 (Spearphishing Link), T1204.001 (User Execution: Malicious Link), often
  leading to T1078 (Valid Accounts) or T1059 (execution)
- **Tools:** Email security (Defender for Office / mail gateway), proxy/DNS logs, Sentinel (KQL),
  Splunk (SPL)

---

## Part A — The words you must know

| Word | Plain meaning |
|------|---------------|
| **Phishing** | A fake email designed to trick a user into clicking, logging in, or opening something. |
| **Credential harvesting** | A fake login page that steals the password the user types into it. |
| **AiTM (adversary-in-the-middle)** | A phishing page that sits between the user and the *real* login, stealing the **session cookie** after MFA — so even MFA doesn't stop it. |
| **Proxy / DNS logs** | Records of which websites/domains a computer visited. Your main evidence for "did they click." |
| **Payload** | A malicious file the link downloads. |
| **Lookalike domain** | A fake domain that resembles a real one (`micros0ft-login.com`) to fool the user. |

**The key question:** clicking a link isn't automatically a disaster. What matters is **what came
next** — did the user *just load the page*, *enter credentials*, or *download and run a file*? That
decides the severity.

---

## Part B — How to read the queries

| Keyword | Meaning |
|---------|---------|
| `UrlClickEvents` (Defender) | records of users clicking links in email |
| `DeviceNetworkEvents` / proxy logs | the computer actually visiting the URL |
| `RemoteUrl` / `Url` | the website visited |
| `ActionType` | allowed vs blocked |

---

## Part C — 60-second triage

1. **What's the URL, and is it actually bad?** Check reputation, lookalike patterns, newly
   registered domains.
2. **Did the click actually happen, or was it blocked?** (Email security often blocks it.)
3. **After the click — did they enter credentials?** Any sign-in from an odd place/time right after?
4. **Did anything download?** A file after the click is a big escalation.
5. **Who else got the same email?** Phishing is sent in bulk.

**Escalate immediately if:** the click led to a credential-entry page and a sign-in followed; **or**
a file was downloaded and run; **or** many users received and clicked the same link.

### A worked example

| Time | Event | Detail |
|------|-------|--------|
| 10:01 | email delivered | "Your mailbox is full — verify here" |
| 10:04 | URL click (allowed) | user clicked `micros0ft-verify.tld` |
| 10:04 | proxy log | computer loaded the fake login page |
| 10:05 | Entra sign-in | successful sign-in from a new foreign IP |

The click led to a fake login, and a sign-in from a new IP followed within a minute — that's
credential theft (likely AiTM). This now becomes an account-compromise incident.

### Key fields to collect

| Field | Why |
|-------|-----|
| The URL + its reputation | is it malicious, lookalike, newly registered? |
| Click allowed or blocked | did it actually happen? |
| User + time | scope |
| Any sign-in after the click | did they get the password? |
| Any download after | was a payload delivered? |
| Other recipients | the blast radius |

---

## Part D — What is happening, and why it matters

Phishing links lead to two main outcomes: **credential theft** (a fake login page, increasingly
AiTM that defeats MFA by stealing the session cookie) or **malware delivery** (the link downloads a
file). Clicking alone is low-harm; the damage is in the follow-through. Your investigation decides
which happened and contains it — a stolen credential means account compromise; a downloaded payload
means endpoint compromise.

---

## Part E — Which logs tell you what

| Log | Shows |
|-----|-------|
| **Email security / Defender for Office `UrlClickEvents`** | who clicked, and allowed vs blocked |
| **Proxy / DNS / `DeviceNetworkEvents`** | the computer actually visiting the URL |
| **Entra ID `SigninLogs`** | a sign-in after the click (credential theft) |
| **`DeviceFileEvents` / Sysmon 11** | a file downloaded after the click (malware) |
| **Mail logs** | other recipients of the same email |

---

## Part F — How to investigate

1. **Assess the URL** — reputation, lookalike, age (newly registered domains are suspicious).
2. **Confirm the click** — allowed or blocked? Did the computer actually visit (proxy/DNS)?
3. **Check for credential entry** — a sign-in from a new IP/location right after the click.
4. **Check for download** — a file written after the click.
5. **Scope it** — who else received/clicked the same link.

### Query 1 — Sentinel (KQL): who clicked the link

```
UrlClickEvents
| where TimeGenerated > ago(24h)
| where Url has_any ("micros0ft","verify-account","login-")   // adjust to the campaign's URL
| project TimeGenerated, AccountUpn, Url, ActionType, IPAddress
| sort by TimeGenerated desc
```
**Plain meaning:** `UrlClickEvents` (Defender for Office) logs link clicks from email. `ActionType`
tells you if it was allowed or blocked. This gives you the list of users who clicked.

### Query 2 — Sentinel (KQL): did a sign-in follow the click?

```
let clickers = UrlClickEvents | where Url contains "<bad-domain>" | distinct AccountUpn;
SigninLogs
| where TimeGenerated > ago(24h)
| where UserPrincipalName in (clickers)
| where ResultType == 0              // successful sign-in
| project TimeGenerated, UserPrincipalName, IPAddress, Location, AppDisplayName
| sort by TimeGenerated desc
```
**Plain meaning:** take everyone who clicked (`clickers`), then find successful sign-ins by those
users — especially from new IPs/locations. A sign-in from an unexpected place right after the click
is credential theft. (Pair with the **impossible-travel** playbook.)

### Query 3 — Splunk: proxy visits to the bad domain

```
index=proxy url="*bad-domain*"
| stats count, values(url) AS urls, min(_time) AS first_seen by src_ip, user
| convert ctime(first_seen)
| sort - count
```
**Plain meaning:** proxy logs show which computers actually *visited* the malicious domain — proof
the click reached the page, and which users/hosts to investigate.

*(Table names like `UrlClickEvents` need Defender for Office; proxy index names vary. Adjust URL
patterns to the actual campaign.)*

---

## Part G — Verdict: benign or malicious?

| Clue | Leans benign / low-harm | Leans serious |
|------|-------------------------|---------------|
| URL | known-good, user expected it | lookalike, newly registered, known-bad |
| Click | blocked by email security | allowed; page actually loaded |
| After the click | nothing | a sign-in from a new IP, or a download |
| Scope | one curious user, no follow-through | many clicked; credentials/files involved |

---

## Part H — Common mistakes people make

- **Closing it at "they clicked but nothing obvious happened."** The dangerous part (credential
  entry, AiTM cookie theft) isn't obvious — you have to check the sign-in logs. *Fix:* always
  correlate clickers → sign-ins.
- **Forgetting MFA doesn't save you.** AiTM phishing steals the session *after* MFA. A successful
  sign-in after a click is suspect even with MFA on. *Fix:* check for new-IP sign-ins and revoke
  sessions, don't assume MFA protected them.
- **Only investigating the one alerted user.** Phishing is bulk. *Fix:* find every recipient and
  every clicker.
- **Judging the URL by reputation alone.** A brand-new phishing domain has *no* reputation yet.
  *Fix:* also check for lookalike patterns and domain age.

---

## Part I — How to level up your detection logic

- **Correlate click → sign-in → new location.** The high-value alert isn't "clicked a link"; it's
  "clicked, then signed in from a new IP within minutes." That catches real account takeover.
- **Flag lookalike and newly-registered domains** proactively, not just known-bad ones — phishing
  domains are often hours old.
- **Watch for the download second-hop** — a click followed by a file write is malware delivery.
- **Auto-scope by campaign** — when one malicious URL is confirmed, pull *all* recipients and
  clickers automatically.

---

## Part J — Response checklist

**Contain**
- [ ] If credentials were likely entered: reset the account, **revoke active sessions/tokens** (vital
      for AiTM — a password reset alone doesn't kill a stolen cookie), re-verify MFA.
- [ ] Block the malicious domain/URL at proxy, DNS, and mail.
- [ ] Quarantine the email from all mailboxes.
- [ ] If a file was downloaded, isolate the host.

**Eradicate / investigate**
- [ ] Review what a compromised account did (see impossible-travel / identity playbooks).
- [ ] Remove any downloaded payload.

**Recover**
- [ ] Restore accounts with new credentials + MFA; rebuild compromised endpoints.

**Preserve evidence**
- [ ] Save the email, the URL, click and sign-in logs (chain of custody).

**Improve the detection**
- [ ] Deploy the click→sign-in correlation and lookalike-domain flagging; user-awareness training
      closes the human gap.

---

## Part K — Quick reference

| Question | Where to look |
|----------|---------------|
| Who clicked? | `UrlClickEvents` (Defender for Office) |
| Did they visit? | proxy / DNS / `DeviceNetworkEvents` |
| Did they sign in after? | `SigninLogs` (new IP/location) |
| Did they download? | `DeviceFileEvents` / Sysmon 11 |
| Who else got it? | mail logs |
| ATT&CK | T1566.002, T1204.001 |

---

## Part L — Practise this in your lab

Set up a free email-security sandbox or use a test mailbox, send yourself a harmless link, and
trace it end to end: the delivery log, the click event, and the proxy/DNS visit. Seeing the full
chain — email → click → visit — teaches you exactly what evidence to gather on a real one.

---

## Credits & Acknowledgements

The writing here is my own, verified against public sources I gratefully acknowledge: **MITRE
ATT&CK** (T1566.002, T1204.001); **Microsoft Learn** (Defender for Office `UrlClickEvents`, Entra
sign-in logs); and community research on AiTM phishing and session-cookie theft. An original work
for learning and portfolio use.

---

## Optional deeper reference

