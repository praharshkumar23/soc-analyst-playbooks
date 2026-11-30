# How I Built This Kit (and How You Can Build Yours)

This page is the honest story of how this kit came together, written plainly. It's here for two
reasons: so you can explain *your own* learning project in an interview, and so you can build your
own version of something like this. A project you can explain beats a certificate you can't.

---

## The idea

I kept seeing SOC guides that tell you *what* a tool does ("this is Event 4624") but not *how an
analyst actually thinks* when an alert fires. So I set out to write, in my own words, a kit that
teaches the **investigation logic** first — the questions you ask, the logs you pull, how you
connect them — and only then the queries.

The rule I held the whole time: **write down what the evidence proves, and separately what it does
not.** That one habit is the difference between a report a team can act on and one that sends
people chasing a wrong conclusion.

---

## How I actually made it (step by step)

1. **Picked the alerts a real L1 sees.** Not exotic ones — the ten that actually fill a junior
   analyst's queue: failed logins, phishing clicks, suspicious PowerShell, Office spawning shells,
   credential dumping, lateral movement, impossible travel, malicious files, remote access, and
   data exfiltration.
2. **Gave every playbook the same shape.** Detect → Investigate → Respond, with the same eight
   questions each time (what's happening, why suspicious, which logs, how to investigate, what to
   correlate, what's benign, what confirms malicious, what to do next). Consistency is what makes
   it teachable.
3. **Verified every technical fact against primary sources.** Event IDs, Sysmon IDs, access masks,
   status codes, ATT&CK techniques, query syntax — I checked each against Microsoft Learn, MITRE,
   Elastic, Splunk, and the Center for Threat-Informed Defense while writing. I did *not* write
   from memory, because a wrong detail in a portfolio is worse than none.
4. **Wrote every query line-by-line for a beginner.** Each query has a plain-English breakdown of
   what each line does, so a fresher can read it, not just copy it.
5. **Added the parts most guides skip** — "common mistakes people make" and "how to level up your
   detection logic" in each playbook, because the mistakes are where juniors actually lose points.
6. **Built the foundations and practice map** — a glossary, a query starter, a 30-day plan, and a
   list of free platforms to practise on, so the kit is a complete learning path, not just
   reference.

---

## The mistakes I made while building it (and what they taught me)

Being honest about this is the point — an interviewer trusts someone who can name their mistakes.

- **I first claimed a playbook was "as deep as the reference" when it wasn't.** When I actually
  compared them side by side, mine was missing whole capabilities (signer/prevalence checks, the
  identity-side view). *Lesson: check your work against a real standard before claiming it's done.*
- **I wrote a query from memory that used a field name that doesn't exist** (`ProcessAccessedLsass`
  in KQL). Verifying against Microsoft's docs caught it. *Lesson: verify every query; memory is not
  a source.*
- **I almost published content that wasn't mine.** Part of the material came from another creator's
  work with no licence. Rewording it wouldn't have made it mine, and a recruiter who recognised it
  would have thought less of me, not more. *Lesson: build your own, credit the sources you learned
  from, and keep other people's work as private study material.*
- **I got the LSASS access-mask nuance wrong at first** — I nearly told people to alert on
  `0x1fffff`, which is mostly *benign* and would flood them with false alarms. The Center for
  Threat-Informed Defense's testing corrected me. *Lesson: the detail that makes a detection
  actually work is often buried in good research — find it.*

---

## How *you* can build your own project like this

You don't need permission or a big lab to start. A strong, honest learning project:

1. **Pick a narrow, real topic** — one alert type, or one attack technique. Narrow and finished
   beats broad and abandoned.
2. **Investigate it for real** on a free platform (TryHackMe, LetsDefend, CyberDefenders — see
   `PRACTICE-RESOURCES.md`).
3. **Write it up in your own words**, using the same structure every time, with the queries
   explained.
4. **Verify every fact** against a primary source and cite it.
5. **Be honest** about what's lab practice vs real experience, and about what you got wrong.
6. **Push it to GitHub** with a clear README, and keep a running journal of what you learn.

Within a month you have a portfolio that proves you can do the work — which is worth more to a
recruiter than any single course.

---

## The one thing that makes a project worth showing

You have to be able to **defend every line in an interview.** That's why writing it yourself,
verifying it yourself, and being honest about your mistakes matters more than how polished it looks.
A copied repo falls apart the moment someone asks "walk me through this." A repo you built, you can
walk through for an hour. Build that one.
