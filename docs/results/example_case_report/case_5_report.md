# Incident Case Report: Case #5

**[P2-High] Correlated Incident on host ws-02 / src 192.0.2.40**

| Field | Value |
| --- | --- |
| Status | Triaged |
| Severity / priority | high (P2-High) |
| Assigned analyst | Unassigned |
| Created / updated (UTC) | 2026-12-10T19:34:17Z / 2026-12-10T19:34:17Z |
| Closed (UTC) | Open |
| Linked alerts | 2 |
| Report generated (UTC) | 2026-12-10T19:34:17Z |

## 1. Summary

2 correlated alert(s) (2026-11-24 11:22–11:30 UTC) within 15m window \| Peak: P2-High \| Kill-Chain: Execution (T1204) -> Credential Access (T1110)

## 2. MITRE ATT&CK kill chain

| # | Stage | Tactic | Techniques |
| --- | --- | --- | --- |
| 3 | Execution | TA0002 | T1204 |
| 4 | Credential Access | TA0006 | T1110, T1110.001 |

## 3. Timeline (UTC)

| Time | Kind | Stage | Source / actor | Summary |
| --- | --- | --- | --- | --- |
| 2026-11-24T11:22:54Z | alert | Credential Access | auth | Alert SYN-00290 (login_failed) on host=ws-02 src_ip=192.0.2.40 |
| 2026-11-24T11:30:00Z | alert | Telemetry | edr | Alert SYN-00573 (process_start) on host=ws-02 src_ip=- |
| 2026-12-10T19:34:17Z | detection | Execution | TRIAGE_T1204 | Rule TRIAGE_T1204 (score=78.8): P2-High (score 78.8/100): severity low (process_start default) +3.8/15; asset ws-02 medium +5/10; file hash 8dcd00aa87cd... on IOC list +30/30; no burst +0/30; MITRE T1204 User Execution (known-bad file executed: stage2_Dropper_sim.bin) +40/50. |
| 2026-12-10T19:34:17Z | detection | Credential Access | TRIAGE_T1110 | Rule TRIAGE_T1110 (score=42.5): P3-Medium (score 42.5/100): severity medium (login_failed default) +7.5/15; asset ws-02 medium +5/10; no IOC match +0/30; no burst +0/30; MITRE T1110 Brute Force (failed login) +30/50. |
| 2026-12-10T19:34:17Z | lifecycle | Case Governance | correlation_engine | create (status): - -> New |
| 2026-12-10T19:34:17Z | lifecycle | Case Governance | farah | status_change (status): New -> Triaged |
| 2026-12-10T19:34:17Z | note | Analyst Investigation | farah | Known-bad (fake) hash executed on ws-02; recommend isolating the host (recorded only). |

## 4. Linked alerts and triage rationale

| Alert | Time | Source:event | Host | User | Src IP | Score | Why it was raised |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `SYN-00290` | 2026-11-24T11:22:54Z | auth:login_failed | ws-02 | omar | 192.0.2.40 | 42.5 | P3-Medium (score 42.5/100): severity medium (login_failed default) +7.5/15; asset ws-02 medium +5/10; no IOC match +0/30; no burst +0/30; MITRE T1110 Brute Force (failed login) +30/50. |
| `SYN-00573` | 2026-11-24T11:30:00Z | edr:process_start | ws-02 | bob |  | 78.8 | P2-High (score 78.8/100): severity low (process_start default) +3.8/15; asset ws-02 medium +5/10; file hash 8dcd00aa87cd... on IOC list +30/30; no burst +0/30; MITRE T1204 User Execution (known-bad file executed: stage2_Dropper_sim.bin) +40/50. |

## 5. Analyst notes (1)

- 2026-12-10T19:34:17Z **farah**: Known-bad (fake) hash executed on ws-02; recommend isolating the host (recorded only).

## 6. Evidence (0)

_None._

## 7. Audit trail (append-only)

| # | Time (UTC) | Actor | Action | Field | Old -> new |
| --- | --- | --- | --- | --- | --- |
| 15 | 2026-12-10T19:34:17Z | correlation_engine | create | status |  -> New |
| 16 | 2026-12-10T19:34:17Z | correlation_engine | link | alert_id |  -> 37 |
| 17 | 2026-12-10T19:34:17Z | correlation_engine | link | alert_id |  -> 1 |
| 58 | 2026-12-10T19:34:17Z | farah | create | case_id |  -> 5 |
| 59 | 2026-12-10T19:34:17Z | farah | status_change | status | New -> Triaged |

## 8. Handling notice

Synthetic data only (RFC 5737 addresses, fake indicators). Containment is a recorded status, never an action taken by this tool.
