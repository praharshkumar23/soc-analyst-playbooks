# Multiple Failed Logins (Brute Force & Password Spray) — Beginner-Ready Investigation Playbook

**In one sentence:** someone tried many passwords against your Windows accounts — and the
question that decides everything is *did any attempt succeed?*

This guide explains every term and every query line, so a first-week analyst can follow it, while
keeping the depth (status codes, password-spray logic, the failed-then-success pivot) an
experienced analyst needs.

- **ATT&CK:** T1110 (Brute Force) — with T1110.001 (Password Guessing), T1110.003 (Password
  Spraying), T1110.004 (Credential Stuffing)
- **Tools:** Windows Security log, Splunk (SPL), Microsoft Sentinel/Defender (KQL), Entra ID
  sign-in logs

---

## Part A — The words you must know first

| Word | Plain-English meaning |
|------|-----------------------|
| **Brute force** | Trying many passwords against **one account** until one works. |
| **Password spray** | Trying **one common password** against **many accounts** — quieter, because each account only sees 1–2 failures, so it dodges lockout. |
| **Credential stuffing** | Trying username+password pairs stolen from *other* breaches, hoping people reused them. |
| **Account lockout** | A policy that disables an account after N failed logins — the thing sprays are designed to avoid. |
| **Logon type** | A number on a login event saying *how* they logged in (at the keyboard, over the network, via Remote Desktop…). |
| **Source IP** | The address the login came *from* — your most important pivot. |
| **Status / sub-status code** | A hex code on a failed login saying *why* it failed (wrong password, no such user, account disabled…). |
| **TGT (Kerberos)** | The first "ticket" Windows issues when you log in to a domain. Failed TGT requests (event 4768) reveal guessing too. |

**Why "did it succeed?" is the whole game:** a thousand failed logins is *noise* — the attacker
tried and failed. **One** failed-storm *followed by a success* is an *incident* — they may have
guessed a real password. Your job is to find the success, if there is one.

---

## Part B — How to read the queries

Same keywords as always. New ones for this topic:

| Keyword (SPL / KQL) | Meaning |
|---------------------|---------|
| `EventCode=4625` / `EventID == 4625` | failed logon |
| `EventCode=4624` / `EventID == 4624` | successful logon |
| `dc(user)` / `dcount(Account)` | **distinct count** — "how many *different* accounts/IPs" (key for spray detection) |
| `bin(_time, 15m)` / `bin(TimeGenerated, 15m)` | group events into 15-minute buckets, to spot bursts |
| `make_set(X)` | collect the distinct values of X into a list |
| `join` | combine the failed-login results with the successful-login results, to find failures-then-success |

---

## Part C — 60-second triage

1. **How many failures, over how long, against whom?** A handful is probably a user mistyping.
   Hundreds in minutes is an attack.
2. **One account or many?** Many failures on **one** account = brute force. One or two failures
   each across **many** accounts = password spray (more dangerous, often missed).
3. **From one source IP or many?** One IP hammering = classic brute force. Many IPs = distributed /
   credential stuffing.
4. **The critical question: was there a 4624 SUCCESS** for a targeted account from the same source,
   right after the failures?
5. **What kind of login?** Check the logon type — Network (3), RDP (10), NewCredentials (9) matter
   most.
6. **Privileged account?** A spray that hits an admin or service account is a bigger deal.

**Escalate immediately if:** failures were followed by a **success** on a targeted account; **or**
the target is a privileged account; **or** it's a spray across many accounts from one source.

### A worked example

| Time | Event | Account | Source IP | Meaning |
|------|-------|---------|-----------|---------|
| 02:14–02:19 | 80 × 4625 (failed) | `jsmith` | 203.0.113.9 | brute force in progress |
| 02:19:40 | **4624 (success)** | `jsmith` | 203.0.113.9 | **same IP just succeeded — likely compromised** |
| 02:21 | 4672 (admin rights) | `jsmith` | — | the logon got privileges |

80 failures then a success **from the same IP** is the pattern that turns "noise" into "incident."
The matching source IP is what links them — never assume the success belongs to the brute force
until the IPs (or other evidence) actually match. *(This is the honesty rule: a success from a
**different** IP than the failures is a separate thread, not proof the guessing worked.)*

### Key fields to collect

| Field | Why |
|-------|-----|
| Target account(s) | who was attacked; is any privileged? |
| Source IP(s) | the pivot; one vs many changes the verdict |
| Count of failures + time window | attack vs mistake |
| Any 4624 success + its source IP | the thing that decides severity |
| Logon type | 3/9/10 are the ones that matter |
| Status / sub-status code | *why* each attempt failed |
| What happened after a success | the real damage |

---

## Part D — What is happening, and why it matters

Attackers need valid credentials to get in. Guessing is the oldest way. Three flavours:

- **Brute force** — many passwords, one account. Loud, and trips lockout, so attackers often avoid
  it on real targets.
- **Password spray** — one password, many accounts. Quiet: each account sees only 1–2 failures, so
  lockout never triggers and simple "too many failures on one account" rules miss it entirely.
  **This is the one beginners overlook.**
- **Credential stuffing** — reusing leaked passwords from other breaches.

If any of these *succeeds*, the attacker now has a real account and looks like a normal user — the
investigation immediately becomes "what did they do with it."

---

## Part E — Which logs tell you what

| Event | Meaning | Use |
|-------|---------|-----|
| **4625** | Failed logon | the attack attempts themselves |
| **4624** | Successful logon | **the one that matters** — did they get in? |
| **4672** | Admin rights assigned at logon | did the success get privileges? |
| **4648** | Logon with explicit credentials | often lateral movement after a success |
| **4768 / 4771** | Kerberos TGT request / pre-auth failure | domain-level guessing |
| **4776** | NTLM credential validation | NTLM guessing, with its own error codes |
| **Entra ID SigninLogs** | Cloud sign-ins | cloud spray / stuffing (with result codes) |

---

## Part F — Status codes (the detail that saves you time)

A **4625** carries a sub-status code telling you *why* it failed. These are the ones worth knowing:

| Code | Meaning |
|------|---------|
| `0xC000006A` | **Wrong password** (the account exists — attacker is guessing a real user) |
| `0xC0000064` | **No such user** (username doesn't exist — often spray hitting guessed names) |
| `0xC0000072` | Account **disabled** |
| `0xC0000234` | Account **locked out** (lockout policy fired) |
| `0xC0000070` | Logon **not allowed from this workstation** |

**Why it helps:** a burst of `0xC0000064` (no such user) means they're guessing *usernames* —
reconnaissance. A burst of `0xC000006A` (wrong password) against *real* accounts is active guessing
and more urgent. For Kerberos (4768), error `0x6` = bad username, `0x18` = bad password on a real
account. **Tip:** some status codes (`0xC000015B`, `0xC0000133`, `0xC0000192`) usually mean *system
misconfiguration*, not attacks — excluding them cuts false alarms (Elastic documents these as
noisy).

---

## Part G — How to investigate, step by step

1. **Scope the failures** — how many, how long, which accounts, which source IPs.
2. **Decide the shape** — one account/one IP (brute force) vs many accounts/one IP (spray) vs many
   IPs (distributed).
3. **Hunt the success** — the single most important step: was there a 4624 for a targeted account
   from the attacking source?
4. **If a success exists, pivot to the session** — logon type, privileges (4672), and everything
   the account did afterward.
5. **Check the status codes** to understand whether they're guessing usernames or passwords.

### Query 1 — Splunk: failed logins grouped by source IP (find the attacker)

```
index=wineventlog source="WinEventLog:Security" EventCode=4625
| stats count AS failures, dc(Account_Name) AS accounts_targeted,
        values(Sub_Status) AS why by Source_Network_Address
| where failures > 20
| sort - failures
```
**Line by line:** search failed logons; group by the source IP; for each IP count the failures,
count how many *distinct* accounts it targeted (`dc` = distinct count), and list the failure reason
codes. Keep IPs with more than 20 failures. **Read it:** a high `accounts_targeted` from one IP =
**password spray**; a high `failures` with `accounts_targeted=1` = brute force on one account.

### Query 2 — Splunk: the failed-then-success pivot (the incident finder)

```
index=wineventlog source="WinEventLog:Security" (EventCode=4625 OR EventCode=4624)
| stats count(eval(EventCode=4625)) AS failures,
        count(eval(EventCode=4624)) AS successes,
        min(_time) AS first_seen, max(_time) AS last_seen
    by Account_Name, Source_Network_Address
| where failures > 10 AND successes > 0
| convert ctime(first_seen) ctime(last_seen)
| sort - failures
```
**Plain meaning:** for each account+source-IP pair, count failures and successes in one pass.
`count(eval(EventCode=4625))` counts only the failed ones; the 4624 version counts successes.
Keep pairs with many failures **and at least one success** — that's "they guessed and got in,"
from the *same* source. This is the query that turns noise into an incident.

### Query 3 — Splunk: bucket by time to see the burst

```
index=wineventlog source="WinEventLog:Security" EventCode=4625
| bin _time span=15m
| stats count AS failures, dc(Account_Name) AS accounts by _time, Source_Network_Address
| where accounts > 5
| sort - _time
```
**Plain meaning:** `bin ... span=15m` groups events into 15-minute windows. If one IP fails against
more than 5 *different* accounts in a 15-minute window, that's the spray fingerprint.

### Query 4 — Sentinel (KQL): password-spray detection

```
SecurityEvent
| where TimeGenerated > ago(24h)
| where EventID == 4625
| summarize FailedAttempts = count(), TargetedAccounts = dcount(TargetUserName),
            Accounts = make_set(TargetUserName, 50), Reasons = make_set(SubStatus, 10)
    by IpAddress, bin(TimeGenerated, 1h)
| where TargetedAccounts >= 5
| sort by TargetedAccounts desc
```
**Plain meaning:** the KQL version — group failed logons by source IP and hourly bucket, count
distinct targeted accounts (`dcount`), and flag any IP hitting 5+ accounts in an hour. `make_set`
gives you the list of accounts and reasons to eyeball.

### Query 5 — Sentinel (KQL): cloud sign-ins (Entra ID)

```
SigninLogs
| where TimeGenerated > ago(24h)
| where ResultType != 0          // 0 = success; non-zero = a failure
| summarize Failures = count(), Accounts = dcount(UserPrincipalName),
            Countries = make_set(Location, 10) by IPAddress, bin(TimeGenerated, 1h)
| where Accounts >= 5
| sort by Accounts desc
```
**Plain meaning:** `SigninLogs` is the cloud login table. `ResultType != 0` keeps failures. One IP
failing against many cloud accounts — especially from unexpected countries — is a cloud spray.
(Pair this with the **impossible-travel** playbook if a success follows.)

*(Field names like `Sub_Status` / `SubStatus`, `Account_Name` / `TargetUserName` vary by
log source and CIM mapping — confirm yours. Thresholds like ">20" and ">=5" should be tuned to
your environment's baseline.)*

---

## Part H — Threat intelligence

- **Check the source IP** against reputation (AbuseIPDB, your threat-intel feed). A known-bad or
  Tor/VPN IP raises suspicion; your office VPN's IP explains a lot of "failures" benignly.
- **Geolocate it** — a login attempt from a country you don't operate in is a flag.
- **For a success**, treat the account as suspect until you've checked the session.

---

## Part I — Verdict: benign or malicious?

| Clue | Leans benign | Leans malicious |
|------|--------------|-----------------|
| Volume | a few failures, then the user succeeds | dozens–hundreds in minutes |
| Spread | one account, one IP (a user mistake) | many accounts from one IP (spray) |
| Source | the user's own device / office VPN | unknown IP, foreign country, Tor/VPN |
| Status codes | consistent `0xC000006A` by a real user | `0xC0000064` username-guessing, mixed codes |
| Success after failures | none, or from the user's normal device | a success from the *attacking* IP |
| Target | a normal user | a privileged / service account |
| After a success | nothing unusual | discovery, lateral movement, new logons |

---

## Part J — Common mistakes people make (and how to avoid them)

This is where junior analysts most often slip. Learn these:

- **Only counting failures per account, so you miss the spray.** A spray gives each account 1–2
  failures — under any "too many failures" threshold. **Fix:** also group by *source IP* and count
  *distinct accounts* (`dc`/`dcount`). That's the only way sprays show up.
- **Forgetting to look for the success.** Closing a "brute force" as noise without checking for a
  4624. The success is the entire point. **Fix:** always run the failed-then-success pivot
  (Query 2).
- **Assuming the success belongs to the brute force.** If the success came from a *different* IP
  than the failures, you can't claim the guessing worked — they're separate threads until evidence
  links them. **Fix:** compare the source IPs; state what's proven vs assumed.
- **Treating all failures as attacks.** A mistyped new password, an expired service-account
  credential, or a misconfigured app can produce failure storms. **Fix:** check the status codes
  (the misconfiguration codes in Part F) and whether it's one account from its own device.
- **Ignoring cloud.** Brute force isn't just on-prem — Entra/Azure sprays show in `SigninLogs`.
  **Fix:** check both.
- **Not checking lockout state.** If the account locked out (`0xC0000234`), the guessing likely
  failed *this time* — but the attacker now knows the account exists.

---

## Part K — How to level up your detection logic

Simple "count failures" rules are noisy and miss sprays. Sharper logic:

- **Rate + spread, not raw volume.** Alert on "one source IP → N *distinct* accounts in a short
  window," not just "many failures." This catches sprays and ignores a single user fat-fingering.
- **The failed-then-success correlation** (Query 2) is higher-value than either event alone — it
  fires only when guessing actually worked. Make *that* your real alert, and keep raw-failure
  counts as context.
- **Compare against the account's baseline.** A success from a *new* country/IP/device right after
  failures is far stronger than a success alone. (Risk-based logic: several weak signals together.)
- **Exclude the known-noisy status codes** (`0xC000015B`, `0xC0000133`, `0xC0000192`) so
  misconfiguration doesn't drown the real attacks.
- **Tune thresholds to your baseline**, don't guess. Measure a normal day first, then set the
  threshold above it.
- **Watch service accounts specially** — they shouldn't fail logins repeatedly; when they do, it's
  either a broken app or an attack, and both deserve a look.

---

## Part L — Response checklist

**Contain**
- [ ] If a success occurred: disable/reset the compromised account and revoke its active sessions
      and tokens.
- [ ] Block the attacking source IP at the firewall/VPN.
- [ ] If a privileged account was hit, escalate immediately.

**Eradicate / investigate**
- [ ] For a confirmed success, investigate the whole session (logon type, privileges, actions).
- [ ] Check whether the same source IP hit other accounts or other systems.

**Recover**
- [ ] Reset affected credentials with strong passwords + MFA.
- [ ] Review and tighten lockout and (for cloud) conditional-access / sign-in risk policies.

**Preserve evidence**
- [ ] Export the 4625/4624 events and record the source IPs and timeline (chain of custody).

**Improve the detection**
- [ ] Deploy the rate+spread spray rule and the failed-then-success correlation above, tuned to
      your baseline, with the noisy status codes excluded.

---

## Part M — Quick reference

| Question | Splunk / Windows | Sentinel (KQL) |
|----------|------------------|----------------|
| Failed logins by IP | `EventCode=4625` + `stats dc(Account_Name) by Source_Network_Address` | `SecurityEvent EventID==4625 \| summarize dcount(TargetUserName) by IpAddress` |
| Did it succeed? | `EventCode=4624` from same IP | `EventID==4624` |
| Spray shape | many distinct accounts from one IP | `dcount(TargetUserName) >= 5` |
| Cloud version | — | `SigninLogs ResultType != 0` |
| Why it failed | `Sub_Status` code | `SubStatus` |
| Got privileges? | `EventCode=4672` | `EventID==4672` |
| ATT&CK | T1110 (.001/.003/.004) | T1110 |

---

## Part N — Practise this in your own lab

With a Windows machine logging to your SIEM, run a *controlled* failed-login burst against a test
account from another VM (e.g. a few dozen wrong RDP/SMB logins), confirm they appear as 4625s,
then run the spray rule and the failed-then-success pivot and watch them fire. Then log in
correctly once and see the pivot light up. Safe, and it teaches the pattern for life.

---

## Credits & Acknowledgements

The writing here is my own, built from lab work and verified against these public sources, which I
gratefully acknowledge:

- **MITRE ATT&CK** — T1110 Brute Force and its sub-techniques.
- **Elastic Security** — the "Multiple Logon Failure Followed by Logon Success" rule and its noisy-status-code list.
- **Microsoft Learn** — Windows auditing events 4624/4625 and the sign-in logs schema.
- **CISA** — Eviction Strategies countermeasure CM0063, for the logon-type guidance.
- **FalconForce** and community detection write-ups — for password-spray thresholds and logic.

An original work for learning and portfolio use; not affiliated with or endorsed by any source above.

---

## Optional deeper reference

