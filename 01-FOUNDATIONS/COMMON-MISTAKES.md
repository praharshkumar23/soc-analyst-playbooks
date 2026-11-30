# Common Mistakes Beginner Analysts Make (and How to Avoid Them)

Every playbook in this kit has its own "common mistakes" section. This page collects the *big ones*
that apply across all alerts — the habits that separate a junior who gets things wrong from one who
gets promoted. Read this early and come back to it often.

---

## 1. Assuming sequence means cause

**The mistake:** two events happen one after another, so you assume the first caused the second. A
brute force followed by a successful login → "the brute force worked." A host talking to two IPs →
"both are the attacker."

**Why it's wrong:** nearby-in-time is not the same as connected. A classic trap: the failed logins
come from one IP, but the *successful* login came from a *different* IP — so the guessing may not
have worked at all; they could be two separate things.

**The fix:** connect only what the evidence actually connects. Compare the details (source IPs,
accounts, timing). State plainly what's **proven** and what's **assumed**. This single habit is the
most valuable thing you can show an interviewer.

---

## 2. Skipping the outcome ("did it actually work?")

**The mistake:** counting failed logins, blocked attacks, or quarantined files and closing the
ticket — without checking whether anything *succeeded*.

**Why it's wrong:** a thousand failed logins is noise. *One* that succeeded is an incident. A
blocked exploit is a footnote; a served one is an emergency. The outcome decides the priority.

**The fix:** on every alert, ask "did it succeed or was it only attempted?" before anything else.
Look for the success (the 4624 after the 4625s, the 2xx after the attack requests, the process that
actually ran).

---

## 3. Trusting that "signed" means "safe"

**The mistake:** closing an alert because the tool is Microsoft-signed — "it's just ProcDump /
rundll32, those are legitimate."

**Why it's wrong:** attackers *prefer* signed, built-in tools precisely because they look
legitimate ("living off the land"). ProcDump and comsvcs.dll dump LSASS beautifully *and* are
signed.

**The fix:** judge the **behaviour and context**, not the signature. A signed tool launched by Word,
from a temp folder, on a host already showing intrusion signs, is still an attack.

---

## 4. Not checking the benign explanation

**The mistake:** escalating an alert as an attack without asking whether there's an innocent cause —
an admin working late, a backup job, your own EDR, a corporate VPN.

**Why it's wrong:** crying wolf burns the team's trust in your alerts. Half of "incidents" have a
boring explanation.

**The fix:** for every alert, name at least one benign explanation and rule it out with evidence
*before* escalating. (The #1 benign cause of impossible travel is a VPN — always check it first.)

---

## 5. Ignoring the parent process

**The mistake:** looking at what ran, but not what *launched* it. "PowerShell ran" — but was it
launched by an admin console or by Outlook?

**Why it's wrong:** the parent process is where intent lives. The same PowerShell command is routine
from an admin console and an attack from an email client.

**The fix:** always walk up the process tree. Office or an email client spawning a shell is the
phishing-execution fingerprint.

---

## 6. Giving up because something is encoded

**The mistake:** seeing an encoded PowerShell command (`-enc <base64>`), finding it unreadable, and
closing or guessing.

**Why it's wrong:** the raw command line hides the intent on purpose — but PowerShell script-block
logging (Event 4104) records the **decoded** content automatically. The encoding doesn't beat that
log.

**The fix:** pull the right log (4104). Decode Base64 to *text only* to read it — never run it.

---

## 7. Thinking "no file = nothing happened"

**The mistake:** relying only on file/antivirus events, so fileless attacks (in-memory PowerShell,
living-off-the-land) look like nothing.

**Why it's wrong:** modern attacks often never touch disk. If you only watch files, you're blind to
them.

**The fix:** trust process, PowerShell, network, and identity logs too — not just file/AV events.

---

## 8. Chasing noise instead of triaging it

**The mistake:** raising an incident for every internet scan or every low-value alert, until the
queue is so full you start ignoring it.

**Why it's wrong:** a public server is scanned constantly — "we were attacked" is background noise.
Treating noise as incidents trains you to miss the real one hiding in it.

**The fix:** triage by **outcome** and **context**, not by the presence of an attack pattern. Bulk-
review the noise; individually chase the ones that succeeded or that target something important.

---

## 9. Scoping too narrowly

**The mistake:** investigating only the one user, host, or IP in the alert.

**Why it's wrong:** an attacker rarely touches just one thing. Credential dumping exposes *every*
account on the host. Phishing is sent to *many* recipients. A spray hits *many* accounts.

**The fix:** always ask "what else?" — other accounts on the host, other recipients of the email,
other machines the account reached.

---

## 10. Not writing it down clearly

**The mistake:** investigating in your head and leaving a vague ticket, or reconstructing "what did I
check" afterward.

**Why it's wrong:** the next shift, your L2, and an auditor all need to act on your work. Vague notes
waste everyone's time and lose evidence.

**The fix:** take timestamped notes *as you go* (this is also chain of custody). Write the verdict
with its confidence level, and say what's proven vs assumed. Use the templates in `05-TEMPLATES/`.

---

## The one-line version of all ten

> **Don't assume links the evidence doesn't show. Check the outcome. Judge behaviour, not
> signatures. Rule out the benign cause. Scope wider than the alert. Write it down honestly.**

If you build these ten habits, you'll investigate better than most people with years more
experience — because most people never un-learn these mistakes.
