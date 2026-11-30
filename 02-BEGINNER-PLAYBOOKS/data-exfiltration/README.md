# Unusual Data Transfer (Exfiltration) — Beginner-Ready Investigation Playbook

**In one sentence:** a large or unusual amount of data is leaving your network — which can mean an
attacker is stealing data, the final and most damaging stage of many intrusions.

- **ATT&CK:** T1048 (Exfiltration Over Alternative Protocol), T1041 (Exfil Over C2), T1567 (Exfil to
  Cloud Storage), T1030 (Data Transfer Size Limits), T1071.004 (DNS)
- **Tools:** firewall/proxy/NetFlow, Sysmon, DNS logs, Sentinel (KQL), Splunk (SPL)

---

## Part A — The words you must know

| Word | Plain meaning |
|------|---------------|
| **Exfiltration** | Stealing data *out* of the network to an attacker-controlled place. |
| **Egress** | Traffic going *out* of your network (vs ingress, coming in). |
| **Bytes out / bytes in** | How much data was sent vs received. Exfiltration = lots of bytes *out*. |
| **Staging** | Collecting and compressing data (into a `.zip`/`.rar`) before sending it. |
| **DNS tunnelling** | Hiding stolen data inside DNS queries, because DNS is usually allowed out even when other traffic is blocked. |
| **Cloud exfil** | Uploading data to a personal cloud (Dropbox, Google Drive, mega.nz, pastebin). |
| **Baseline** | The normal amount of outbound data — you need it to spot "unusual." |

**The key idea:** some data always leaves the network (browsing, backups, cloud apps). Exfiltration
is **more data than normal, to an unusual destination, often after staging**. You detect it by
volume, destination, and the compress-then-send pattern.

---

## Part B — How to read the queries

| Keyword | Meaning |
|---------|---------|
| `bytes_out` / `SentBytes` | data sent outward (the key number) |
| `sum(...)` | add up the bytes |
| `DestinationIp` / `RemoteUrl` | where it went |
| `dc(...)` / `dcount(...)` | distinct count |
| `Sysmon 11` + `.zip`/`.rar` | staging (archiving before exfil) |

---

## Part C — 60-second triage

1. **How much data left, over how long, from which host/user?** Compare to normal.
2. **Where did it go?** A known cloud service, an unknown IP, a foreign host?
3. **Was data staged first?** A big `.zip`/`.rar` created just before the transfer?
4. **Is this host/user already suspect?** (e.g. prior compromise, insider risk)
5. **What protocol?** HTTPS upload, FTP, DNS tunnelling, cloud storage?

**Escalate immediately if:** a large outbound transfer went to an unknown/unapproved destination,
especially after staging, or from a host already under investigation.

### A worked example

| Time | Event | Detail |
|------|-------|--------|
| 03:10 | Sysmon 11 | `data.zip` (2 GB) created in `%TEMP%` by `powershell.exe` |
| 03:20 | proxy | 2 GB uploaded to `mega.nz` from the same host |
| 03:20 | — | host normally sends ~50 MB/day |

A 2 GB archive created then uploaded to a personal cloud, from a host that normally sends 50 MB, at
3am — that's staging + exfiltration. The volume *and* the destination *and* the staging together
make it clear.

### Key fields to collect

| Field | Why |
|-------|-----|
| Bytes out + time window | the volume anomaly |
| Source host/user | who/what is sending |
| Destination (IP/domain/service) | where the data went |
| Protocol (HTTPS/FTP/DNS/cloud) | the channel |
| Staging files (.zip/.rar) | the compress-before-send sign |
| What data the host could access | the impact |

---

## Part D — What is happening, and why it matters

Exfiltration is usually the *goal* — the attacker takes the data they came for (customer records,
source code, secrets). It often follows staging (collecting and compressing data) and uses whatever
channel is allowed out: HTTPS uploads, cloud storage, FTP, or DNS tunnelling when other paths are
blocked. It matters most of all because this is the stage that turns an intrusion into a **breach**
with legal and notification consequences. Catching it (or confirming it happened) drives the
most important decisions in incident response.

---

## Part E — Which logs tell you what

| Log | Shows |
|-----|-------|
| **Firewall / proxy / NetFlow** | bytes out per host/destination — **the core data** |
| **Sysmon 3 / `DeviceNetworkEvents`** | which process connected out, and where |
| **Sysmon 11 / `DeviceFileEvents`** | staging archives (.zip/.rar) being created |
| **DNS logs / Sysmon 22** | DNS tunnelling (long/high-volume queries) |
| **Cloud app logs / CASB** | uploads to personal cloud storage |

---

## Part F — How to investigate

1. **Quantify the volume** — how many bytes out, over what period, vs the host's baseline.
2. **Identify the destination** — known cloud service, unknown IP, foreign host? Check reputation.
3. **Find the process** — what sent it (Sysmon 3)? A script or unusual process is suspicious.
4. **Look for staging** — a large archive created just before (Sysmon 11).
5. **Check for DNS tunnelling** — abnormally long or high-volume DNS queries to one domain.
6. **Assess impact** — what data could that host/user reach?

### Query 1 — Splunk: top outbound data by host and destination

```
index=firewall action=allowed direction=outbound
| stats sum(bytes_out) AS total_out, dc(dest_ip) AS destinations, values(dest_ip) AS where_to
    by src_ip
| where total_out > 1000000000      // > 1 GB — tune to your baseline
| eval GB_out = round(total_out/1024/1024/1024, 2)
| sort - total_out
```
**Line by line:** add up outbound bytes per source host; keep hosts sending over ~1 GB; convert to
GB. **Read it:** a host sending far more than its normal amount, especially to few/unknown
destinations, is the exfil candidate. **Tune the 1 GB threshold to *your* baseline** — it differs
everywhere.

### Query 2 — Splunk: staging — large archives created

```
index=sysmon EventCode=11 (TargetFilename="*.zip" OR TargetFilename="*.rar" OR TargetFilename="*.7z")
| table _time, Computer, User, Image, TargetFilename
| sort - _time
```
**Plain meaning:** staging means compressing data before sending. A large `.zip`/`.rar` created by
a script or unusual process, shortly before a big outbound transfer, is the compress-then-exfil
pattern.

### Query 3 — Sentinel (KQL): outbound volume by device

```
DeviceNetworkEvents
| where TimeGenerated > ago(24h)
| where RemoteIPType == "Public"
| summarize TotalSent = sum(tolong(SentBytes)), Destinations = dcount(RemoteIP)
    by DeviceName, InitiatingProcessFileName
| where TotalSent > 1000000000
| extend GB = round(TotalSent / 1024.0 / 1024 / 1024, 2)
| sort by TotalSent desc
```
**Plain meaning:** sum bytes sent to public IPs per device and process. A non-browser process
sending gigabytes out is a strong exfil signal. (`SentBytes` availability depends on your sensor.)

### Query 4 — Sentinel (KQL): possible DNS tunnelling

```
DeviceNetworkEvents
| where TimeGenerated > ago(24h)
| where ActionType == "DnsQueryResponse" or RemotePort == 53
| extend qlen = strlen(RemoteUrl)
| summarize Queries = count(), MaxLen = max(qlen), AvgLen = avg(qlen) by DeviceName, tostring(split(RemoteUrl,".")[-2])
| where Queries > 500 or MaxLen > 100
| sort by Queries desc
```
**Plain meaning:** DNS tunnelling shows as a huge number of very long DNS names to one domain. We
count queries and look at name length per domain. **Read it:** 500+ queries or very long names to
one odd domain is the tunnelling fingerprint. (See the network playbook.)

*(Field names like `bytes_out`/`SentBytes` and availability vary widely by sensor — confirm yours.
Thresholds MUST be tuned to your environment's normal outbound volume.)*

---

## Part G — Verdict: benign or malicious?

| Clue | Leans benign | Leans malicious |
|------|--------------|-----------------|
| Volume | matches the host's normal pattern | far above baseline, sudden spike |
| Destination | approved cloud/backup service | unknown IP, personal cloud, foreign host |
| Process | browser, backup agent, sync tool | script host, unusual/unknown process |
| Staging | none | a large archive created just before |
| Timing | business hours, scheduled backup window | off-hours, one-off |
| Context | normal operations | host already under investigation |

---

## Part H — Common mistakes people make

- **No baseline, so everything or nothing looks "unusual."** Without knowing normal outbound volume,
  you can't judge. *Fix:* establish per-host/per-user baselines first.
- **Only watching big HTTP uploads.** Attackers use DNS tunnelling, cloud storage, FTP, and
  size-limited drips to stay quiet. *Fix:* check multiple channels, including DNS.
- **Missing the staging step.** The archive creation often happens *before* and separately from the
  transfer. *Fix:* correlate archive-creation (Sysmon 11) with the outbound transfer.
- **Assuming encrypted = safe.** HTTPS uploads to a personal cloud are encrypted *and* exfiltration.
  *Fix:* judge by destination and volume, not whether it's encrypted.
- **Forgetting the impact question.** The verdict isn't complete until you know *what data* could
  have left. *Fix:* assess the host/user's data access to drive breach decisions.

---

## Part I — How to level up your detection logic

- **Baseline-relative alerting.** "This host sent 20× its normal daily volume" is far sharper than a
  fixed byte threshold — it adapts per host.
- **Correlate staging → transfer.** A large archive created, then a large outbound transfer from the
  same host within a short window, is high-confidence exfil.
- **Watch unapped cloud destinations** — uploads to personal Dropbox/Drive/mega/pastebin that aren't
  sanctioned.
- **Add DNS-volume anomaly detection** for the tunnelling channel most tools miss.
- **Factor in data sensitivity** — exfil from a host holding sensitive data outranks the same volume
  from a low-value host (risk-based).

---

## Part J — Response checklist

**Contain**
- [ ] Isolate the host; block the destination IP/domain/cloud service at the firewall/proxy.
- [ ] If DNS tunnelling, force DNS through a controlled resolver.

**Eradicate / investigate**
- [ ] Determine **what data left** — this drives breach-notification decisions, so be precise.
- [ ] Remove the attacker's access and any staging tools.

**Recover**
- [ ] Rebuild the host; reset exposed credentials; review data-loss-prevention (DLP) controls.

**Preserve evidence**
- [ ] Save the flow/proxy records, staging-file events, and the data-left estimate (chain of
      custody) — this is critical for legal/breach reporting.

**Improve the detection**
- [ ] Deploy baseline-relative volume alerts, staging→transfer correlation, and DNS-anomaly
      detection; tighten egress and DLP.

---

## Part K — Quick reference

| Question | Splunk / Sysmon | Sentinel (KQL) |
|----------|-----------------|----------------|
| How much left, to where? | firewall `sum(bytes_out) by src_ip` | `DeviceNetworkEvents` `sum(SentBytes)` |
| Which process? | Sysmon 3 | `InitiatingProcessFileName` |
| Staging archive? | Sysmon 11 `.zip/.rar` | `DeviceFileEvents` |
| DNS tunnelling? | DNS logs / Sysmon 22 | long/high-volume DNS queries |
| Cloud upload? | proxy / CASB | cloud app logs |
| ATT&CK | T1048, T1041, T1567, T1071.004 | same |

---

## Part L — Practise this in your lab

Create a large test file, zip it, and upload it to a personal cloud from a test VM, then look at
your firewall/proxy and Sysmon logs: you'll see the archive creation (Sysmon 11) and the outbound
volume spike. Compare it to a normal day — that contrast *is* exfiltration detection, and it teaches
you why baselines matter.

---

## Credits & Acknowledgements

The writing here is my own, verified against public sources I gratefully acknowledge: **MITRE
ATT&CK** (T1048, T1041, T1567, T1030, T1071.004); **Microsoft Learn** (Defender network/file
tables); and community guidance on data-staging and DNS-tunnelling detection. An original work for
learning and portfolio use.

---

## Optional deeper reference

