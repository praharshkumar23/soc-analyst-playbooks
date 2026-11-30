# Impossible Travel — Beginner-Ready Investigation Playbook

**In one sentence:** the same account signed in from two places too far apart to physically travel
between in the time elapsed — which usually means two different people are using it, i.e. the
account is compromised.

- **ATT&CK:** T1078 (Valid Accounts), often following T1566 (phishing) or T1110 (brute force/spray);
  related T1550 (stolen session/token)
- **Tools:** Entra ID / Azure AD sign-in logs, Sentinel (KQL), cloud identity logs

---

## Part A — The words you must know

| Word | Plain meaning |
|------|---------------|
| **Impossible travel** | Account signs in from City A, then from City B so soon that no plane could have covered the distance — so it can't be one person. |
| **Sign-in log** | A record of each login to a cloud account: who, when, from what IP, location, and device. |
| **Geolocation** | Turning an IP address into a rough physical location (country/city). |
| **VPN** | A tool that makes your traffic appear to come from somewhere else — the #1 *innocent* cause of impossible travel. |
| **Session token / cookie** | The "proof" issued after login. If stolen (AiTM phishing), an attacker reuses it from their own location — which looks like impossible travel. |
| **Risky sign-in** | Microsoft's own label for a login it finds suspicious. |

**The key nuance:** impossible travel is a *strong* signal but has a common innocent cause — **a
VPN**. A user on a corporate VPN, or who just toggled a personal VPN, can appear in two countries
at once. So your first job is to rule out VPN before calling it compromise.

---

## Part B — How to read the queries

| Keyword | Meaning |
|---------|---------|
| `SigninLogs` | the cloud sign-in table |
| `ResultType == 0` | a *successful* sign-in |
| `LocationDetails` / `Location` | the country/city of the sign-in |
| `IPAddress` | where it came from |
| `serialize` + `prev()` | look at the *previous* sign-in to compare locations |

---

## Part C — 60-second triage

1. **What are the two locations and the time gap?** Confirm they're genuinely impossible to travel
   between.
2. **Is a VPN involved?** Check if either IP belongs to a known VPN/the corporate VPN. This is the
   #1 false positive.
3. **Were both sign-ins successful?** A successful one from the "impossible" location is what
   matters.
4. **Is the far location somewhere the user has a reason to be?** (travel, family, a cloud region)
5. **What did the session do?** Unusual activity after the foreign sign-in confirms compromise.

**Escalate immediately if:** no VPN explains it, the foreign sign-in succeeded, and the session did
anything unusual (new OAuth grants, mail rules, data access, admin changes).

### A worked example

| Time | Sign-in | Location | IP type |
|------|---------|----------|---------|
| 09:00 | success | Mumbai, IN | corporate |
| 09:40 | success | Lagos, NG | hosting/VPN range |

40 minutes between Mumbai and Lagos is physically impossible. If the Lagos IP is *not* the user's
known VPN and the session then created a mail-forwarding rule, that's a compromised account —
likely from AiTM phishing where the attacker replayed a stolen session from their own location.

### Key fields to collect

| Field | Why |
|-------|-----|
| The two locations + time gap | confirm it's truly impossible |
| Both IPs + whether either is a VPN | rule out the #1 false positive |
| Success/failure of each | a successful foreign sign-in is the risk |
| Device used | a new/unknown device raises risk |
| Session activity after | the real damage |

---

## Part D — What is happening, and why it matters

An attacker who stole a password (phishing, spray, stuffing) or a session token logs into the
account from *their* location. The legitimate user is still logging in from theirs. The two
locations, close in time, are geographically impossible — which is how the theft reveals itself.
It matters because it's often the *only* visible sign of account compromise when the attacker has
valid credentials (no malware, no failed logins). Catching it limits what the attacker can do with
the account.

---

## Part E — Which logs tell you what

| Log | Shows |
|-----|-------|
| **Entra ID `SigninLogs`** | every sign-in: time, IP, location, device, success — **the core data** |
| **`AADNonInteractiveUserSignInLogs`** | token-based sign-ins (catches session replay) |
| **`AuditLogs`** | what the account *did* after (mail rules, OAuth grants, changes) |
| **Microsoft's risk detections** | its own "atypical travel" / risky sign-in flags |

---

## Part F — How to investigate

1. **Confirm the geography** — are the two locations genuinely impossible in the time gap?
2. **Rule out VPN** — is either IP a known VPN (corporate or commercial)? If yes, likely benign.
3. **Check success** — did the suspicious sign-in succeed?
4. **Check the device** — known device or brand-new?
5. **Check the session's actions** (AuditLogs) — mail forwarding rules, new OAuth app grants, data
   downloads, admin changes = compromise confirmed.

### Query 1 — Sentinel (KQL): detect impossible travel

```
SigninLogs
| where TimeGenerated > ago(24h)
| where ResultType == 0                      // successful sign-ins only
| project TimeGenerated, UserPrincipalName, IPAddress,
          City = tostring(LocationDetails.city), Country = tostring(LocationDetails.countryOrRegion)
| sort by UserPrincipalName asc, TimeGenerated asc
| serialize
| extend PrevCountry = prev(Country), PrevTime = prev(TimeGenerated), PrevUser = prev(UserPrincipalName)
| where UserPrincipalName == PrevUser and Country != PrevCountry
| extend MinutesApart = datetime_diff('minute', TimeGenerated, PrevTime)
| where MinutesApart < 120                   // two countries under 2 hours apart = suspicious
| project TimeGenerated, UserPrincipalName, PrevCountry, Country, MinutesApart, IPAddress
```
**Line by line:** take successful sign-ins; sort by user and time; `serialize` + `prev()` let us
compare each sign-in to the *previous* one for the same user; keep cases where the country changed
within 2 hours. **Read it:** these are candidate impossible-travel events — now rule out VPN for
each. (This is a simple version; Microsoft's built-in detection is more precise about actual
distance/speed.)

### Query 2 — Sentinel (KQL): what did the session do afterward?

```
let user = "<UserPrincipalName>";
AuditLogs
| where TimeGenerated > ago(24h)
| where tostring(InitiatedBy.user.userPrincipalName) =~ user
| where OperationName has_any ("Add app role", "Consent", "inbox rule", "Update user", "Add member")
| project TimeGenerated, OperationName, Result, TargetResources
| sort by TimeGenerated desc
```
**Plain meaning:** after a suspicious sign-in, check what the account *did* — new OAuth consents,
mail-forwarding/inbox rules, role changes. These actions turn "suspicious login" into "confirmed
compromise."

*(Field paths like `LocationDetails.city` depend on your schema version. Prefer Microsoft's
built-in "atypical travel" risk detection where available — it handles distance/speed properly.)*

---

## Part G — Verdict: benign or malicious?

| Clue | Leans benign | Leans malicious |
|------|--------------|-----------------|
| VPN | one IP is a known/corporate VPN | neither IP is a VPN the user uses |
| Location | somewhere the user plausibly is | a country with no connection to the user |
| Device | the user's known device | a new/unknown device |
| Success | failed foreign attempt | successful foreign sign-in |
| Session actions | none | new mail rules, OAuth grants, data access, admin changes |

---

## Part H — Common mistakes people make

- **Calling it compromise without ruling out VPN.** VPNs are the #1 cause of false impossible-travel
  alerts. *Fix:* always check whether either IP is a VPN first.
- **Stopping at the sign-in.** A suspicious login alone isn't proof of damage — the *session
  actions* confirm it. *Fix:* always check AuditLogs for what the account did.
- **Forgetting token theft looks like this.** AiTM phishing replays a stolen session from the
  attacker's location — so the "impossible travel" is the stolen token in use. *Fix:* if confirmed,
  **revoke sessions/tokens**, not just reset the password.
- **Ignoring the cloud-region trap.** Some automated/service sign-ins come from cloud data-center
  IPs that look "foreign" but are legitimate. *Fix:* identify service accounts and expected
  automation.

---

## Part I — How to level up your detection logic

- **Use real distance/speed, not just "different country."** Microsoft's built-in atypical-travel
  detection accounts for feasible travel time — more precise than a naive country-change rule.
- **VPN-aware logic.** Maintain a list of corporate/known VPN IP ranges and exclude them, so the
  rule flags *real* anomalies, not remote workers.
- **Correlate with risk.** Impossible travel *plus* a new device *plus* a risky session action is
  far stronger than impossible travel alone (risk-based scoring).
- **Chain to the cause.** Link it back to a preceding phishing click or spray — that completes the
  story and raises confidence.

---

## Part J — Response checklist

**Contain**
- [ ] Reset the account and **revoke all active sessions and tokens** (critical — a stolen session
      survives a password reset until revoked).
- [ ] Block the malicious IP; require MFA re-registration from a trusted device.

**Eradicate / investigate**
- [ ] Review and remove anything the session created: mail-forwarding rules, OAuth app grants, added
      members/roles.
- [ ] Check what data the account accessed while compromised.

**Recover**
- [ ] Restore the account with new credentials and verified MFA.
- [ ] If an OAuth app was granted, revoke it (it survives password resets otherwise).

**Preserve evidence**
- [ ] Save the sign-in logs, the two locations/IPs, and the audit trail of session actions (chain of
      custody).

**Improve the detection**
- [ ] Enable/tune Microsoft's atypical-travel risk detection with VPN-aware exclusions; add
      new-device and risky-action correlation.

---

## Part K — Quick reference

| Question | Where to look |
|----------|---------------|
| The two locations? | `SigninLogs` `LocationDetails` |
| VPN involved? | check IPs against known VPN ranges |
| Successful? | `ResultType == 0` |
| Session actions? | `AuditLogs` (OAuth, inbox rules, roles) |
| Token replay? | `AADNonInteractiveUserSignInLogs` |
| ATT&CK | T1078, T1550 |

---

## Part L — Practise this in your lab

In a free Entra/Azure test tenant, sign in normally, then sign in again through a VPN set to another
country, and look at `SigninLogs` — you'll see the two locations and understand exactly what an
analyst sees. Then practise ruling out the VPN. That's the core skill for this alert.

---

## Credits & Acknowledgements

The writing here is my own, verified against public sources I gratefully acknowledge: **MITRE
ATT&CK** (T1078, T1550); **Microsoft Learn** (Entra sign-in logs, atypical-travel risk detection,
audit logs); and community research on AiTM session-token theft. An original work for learning and
portfolio use.

---

## Optional deeper reference

