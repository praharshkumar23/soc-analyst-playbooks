# SOC Analyst L1 — Investigation Workflow

A useful L1 investigation is structured and evidence-led. The goal is not to prove every alert is an attack; it is to decide what the evidence supports, reduce uncertainty, and take the next action within your authority.

## The workflow

### 1. Read the alert carefully

Record the alert name, detection time, affected user, host or cloud resource, source, severity, and the reason the rule fired. Identify the detection rule and its exact condition if available.

### 2. Confirm the data is trustworthy

Check the time range and timezone, whether the relevant log source is reporting, and whether the fields are populated. A missing event may mean telemetry was not enabled or forwarded; it does not always mean the activity did not occur.

### 3. Add context

Look at asset criticality, account role, expected working pattern, device ownership, recent changes, approved maintenance, VPN use, proxy use, and known service accounts. Context changes the meaning of a signal.

### 4. Build a timeline

Place related events in time order. Correlate by stable identifiers where possible: device name, account, logon ID, process GUID, email message ID, URL, file hash, or source/destination pair. An IP address alone may be shared by NAT, VPN, a proxy, or a cloud gateway.

### 5. Test both suspicious and benign explanations

Ask what would support compromise and what would explain the same activity normally. Examples include a scheduled admin task, a software deployment, a user travelling with a VPN, a vulnerability scanner, or a legitimate script. Do not dismiss an alert only because one indicator looks familiar.

### 6. Decide what the evidence supports

Use the organisation's severity model. A practical working result can be: **likely true positive**, **likely benign/false positive**, or **undetermined / needs more evidence**. A true positive means the alert represents the suspicious activity the rule was designed to detect; it does not always mean a full incident has been confirmed.

### 7. Take an authorised action or escalate

Follow the approved playbook. L1 analysts commonly collect evidence, document findings, and escalate. Actions such as disabling an account, isolating an endpoint, or blocking network traffic may require approval or a higher response tier.

### 8. Document the case

Write what happened, what you checked, the evidence and timestamps, the explanation you considered, your conclusion and confidence, actions taken, and the next owner or action. A clear handoff is part of the investigation.

## Quick mental checklist

- What happened?
- Which user, device, or resource is affected?
- When did it happen, and is the timeline reliable?
- What is the normal baseline for this user or asset?
- What other logs confirm or challenge the alert?
- What evidence supports a benign explanation?
- What is the likely business impact?
- What action am I authorised to take, and what should be escalated?

## Incident-response reference

NIST SP 800-61 Rev. 3, published in April 2025, supersedes Rev. 2 and places incident response within wider cybersecurity risk management. The checklists in this kit are practical analyst aids; they are not a substitute for your organisation's incident-response plan. See [NIST SP 800-61 Rev. 3](https://csrc.nist.gov/pubs/sp/800/61/r3/final).
