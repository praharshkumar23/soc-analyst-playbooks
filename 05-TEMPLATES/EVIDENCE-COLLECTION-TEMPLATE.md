# Evidence Collection — Template

| Field | Value | Notes / source |
|---|---|---|
| Hostname / device ID | | |
| Username / account ID | | |
| Source IP | | Could be NAT, VPN, proxy, or shared gateway. |
| Destination IP / domain | | Confirm direction and timestamp. |
| Process name | | Include full path if available. |
| Parent process | | Which process launched it? |
| Command line | | Preserve exact value; redact secrets before sharing. |
| Process ID / Process GUID | | Prefer stable identifiers when available. |
| File path / SHA-256 | | Hash identifies file content; it does not itself prove maliciousness. |
| Event ID / source | | Include provider and log channel. |
| Timestamp / timezone | | Record timezone or UTC offset. |
| Query used | | Keep the query and time window. |
| Screenshot / raw event reference | | Do not expose sensitive data publicly. |

## Evidence handling notes

- Preserve raw events where policy permits.
- Do not modify original evidence.
- Record collection time, collector, source, and any transformations.
- Follow organisational retention and chain-of-custody requirements.
