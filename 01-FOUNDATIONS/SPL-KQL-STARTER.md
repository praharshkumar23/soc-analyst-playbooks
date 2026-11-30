# SPL and KQL — Beginner Starter Guide

Splunk SPL and Microsoft Sentinel KQL are query languages. They help you filter events, select fields, group results, and build a timeline. The examples below are starting patterns, not guaranteed drop-in detections: your indexes, tables, field names, and data sources may differ.

## 1. Understand the shape of a query

Most investigations follow this pattern:

1. Select the data source (Splunk index/sourcetype or a KQL table).
2. Filter to the right time, host, user, event type, or indicator.
3. Keep the fields that help explain what happened.
4. Group, count, sort, or correlate the results.
5. Inspect raw events before drawing a conclusion.

## 2. SPL example

```spl
index=<your_index> sourcetype=<your_sourcetype>
| stats count by host
| sort -count
```

What each line does:

- `index=<your_index> sourcetype=<your_sourcetype>` selects events from the index and sourcetype you replace with your environment's values.
- `|` is a pipe: it sends the previous results into the next command.
- `stats count by host` counts events for each host.
- `sort -count` sorts the result from highest count to lowest count.

## 3. KQL example for Microsoft Entra sign-in logs

```kql
SigninLogs
| where ResultType != 0
| summarize FailedAttempts = count() by UserPrincipalName, IPAddress, bin(TimeGenerated, 15m)
| sort by FailedAttempts desc
```

What each line does:

- `SigninLogs` is the table being queried.
- `where ResultType != "0"` keeps sign-in records whose result code is not 0 (0 means success). Validate the field and success value in your tenant before relying on it.
- `summarize ... by` groups records and counts the matching events.
- `bin(TimeGenerated, 15m)` groups timestamps into 15-minute windows.
- `sort by FailedAttempts desc` lists the highest counts first.

## 4. The keywords you'll use most (quick reference)

You don't need to memorise a whole language — about ten keywords cover most L1 investigations.
Here they are side by side so you can read any query in this kit:

| Idea | Splunk (SPL) | Sentinel/Defender (KQL) |
|------|--------------|-------------------------|
| Pick the data | `index=... sourcetype=...` | the table name, e.g. `SecurityEvent` |
| Filter rows | `search ...` or just `field=value` | `where field == value` |
| Choose columns | `table a, b, c` | `project a, b, c` |
| Count, grouped | `stats count by X` | `summarize count() by X` |
| Count *distinct* | `dc(field)` | `dcount(field)` |
| Collect a list | `values(field)` | `make_set(field)` |
| Time buckets | `bin _time span=15m` | `bin(TimeGenerated, 15m)` |
| Sort, biggest first | `sort -count` | `sort by count desc` |
| "contains any of" | `field IN (a, b)` | `field has_any (a, b)` |
| Combine two searches | `join` / `append` | `join ... on field` / `union` |
| Pipe (pass results on) | `\|` | `\|` |

**The two that matter most for detection:**
- **`dc` / `dcount` (distinct count)** — "how many *different* accounts did this IP target?" This
  is what reveals a password spray (one IP, many accounts) that a simple count would miss.
- **`bin` (time buckets)** — groups events into windows so you can see a *burst* (50 failures in
  one 15-minute window) instead of a count smeared across a day.

## 5. A worked reading of a real query

```spl
index=wineventlog EventCode=4625
| stats count AS failures, dc(Account_Name) AS accounts by Source_Network_Address
| where failures > 20
| sort - failures
```
Read it as a sentence: "In the Windows logs, take failed logons (4625); for each **source IP**,
count the failures **and** how many *different* accounts it hit; keep IPs with more than 20
failures; show the worst first." The `dc(Account_Name)` is the clever part — a high number there
means one IP attacked many accounts, which is a password spray.

## 6. Important differences

- Splunk commonly searches by `index` and `sourcetype`; other environments may use different data models or add-ons.
- Microsoft Sentinel uses KQL over Log Analytics tables. Defender advanced hunting uses KQL too, but its tables and columns are not identical to Sentinel tables.
- A query returning no results may mean no matching activity, the wrong time range, missing telemetry, incorrect fields, or a parser/ingestion problem. Check which explanation fits.
- High counts are leads for investigation, not final verdicts. Compare the result with a baseline and supporting logs.

Useful official references: [KQL Quick Reference](https://learn.microsoft.com/azure/data-explorer/kql-quick-reference) · [KQL common operators](https://learn.microsoft.com/en-us/azure/data-explorer/write-queries) · [Microsoft Learn: first KQL query](https://learn.microsoft.com/en-us/training/modules/write-first-query-kusto-query-language/).
