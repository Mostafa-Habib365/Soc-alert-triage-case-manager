"""Alert-to-case sliding-window correlation, MITRE kill-chain aggregation,
chronological incident timelines, and SOC escalation workflows.

Owner: Adham / Azoz (Student 3 — Phase 2)
"""

from __future__ import annotations

import sqlite3
from collections import defaultdict
from datetime import UTC, datetime, timedelta
from typing import Any

from soc_triage.cases.case_manager import (
    SEVERITY_TO_PRIORITY,
    CaseError,
    _audit,
    _fetch_case_row,
    _require_non_blank,
    _utc_now,
    change_status,
    create_case,
    get_case,
    link_alerts,
    normalise_severity,
    override_severity,
)

SEVERITY_RANK: dict[str, int] = {
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

# Ordered MITRE ATT&CK kill-chain progression: (order_index, stage_label, tactic_id)
TECHNIQUE_TO_KILL_CHAIN: dict[str, tuple[int, str, str]] = {
    "T1046": (1, "Discovery & Reconnaissance", "TA0007"),
    "T1078": (2, "Initial Access", "TA0001"),
    "T1204": (3, "Execution", "TA0002"),
    "T1204.002": (3, "Execution", "TA0002"),
    "T1059": (3, "Execution", "TA0002"),
    "T1110": (4, "Credential Access", "TA0006"),
    "T1110.001": (4, "Credential Access", "TA0006"),
    "T1071": (5, "Command & Control", "TA0011"),
    "T1041": (6, "Exfiltration", "TA0010"),
    "T1486": (7, "Impact", "TA0040"),
}


def _parse_iso_utc(ts_text: str) -> datetime:
    clean = ts_text.strip()
    if clean.endswith(("Z", "z")):
        clean = clean[:-1] + "+00:00"
    dt = datetime.fromisoformat(clean)
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


# Thresholds for the fallback inference below. They mirror config.yaml (detection.brute_force,
# detection.port_scan, triage.mitre.exfil_min_bytes) so correlation works without a config object.
_BRUTE_FORCE_MIN_FAILS = 5
_BRUTE_FORCE_WINDOW = timedelta(minutes=10)
_PORT_SCAN_MIN_PORTS = 20
_PORT_SCAN_WINDOW = timedelta(minutes=5)
_EXFIL_MIN_BYTES = 5_000_000
_ADMIN_USERS = frozenset({"admin", "root", "administrator"})


def _observable_context(alert_rows: list[dict[str, Any]]) -> dict[int, dict[str, bool]]:
    """Mark alerts that belong to a burst, using observable fields only (never `label`/`scenario`).

    - brute_force: one of >= 5 failed logins by the same user or src_ip within 10 minutes
    - port_scan: one of the connections from a src_ip that reached >= 20 distinct dst_ports within 5 minutes
    Every alert in a burst is marked, not just the one that crossed the threshold.
    """
    parsed: list[tuple[datetime, int, dict[str, Any]]] = []
    for a in alert_rows:
        try:
            parsed.append((_parse_iso_utc(a["timestamp"]), int(a["id"]), a))
        except (ValueError, TypeError, KeyError):
            continue
    parsed.sort(key=lambda x: (x[0], x[1]))

    fails_by_key: dict[tuple[str, str], list[tuple[datetime, int]]] = defaultdict(list)
    conns_by_ip: dict[str, list[tuple[datetime, int, Any]]] = defaultdict(list)
    brute: set[int] = set()
    scan: set[int] = set()
    for dt, aid, a in parsed:
        ev = (a.get("event_type") or "").lower()
        if ev == "login_failed":
            for key in (("user", (a.get("user") or "").lower()), ("ip", a.get("src_ip") or "")):
                if not key[1]:
                    continue
                fails_by_key[key].append((dt, aid))
                recent = [i for t, i in fails_by_key[key] if dt - t <= _BRUTE_FORCE_WINDOW]
                if len(recent) >= _BRUTE_FORCE_MIN_FAILS:
                    brute.update(recent)
        ip = a.get("src_ip")
        if ev == "connection" and ip and a.get("dst_port") is not None:
            conns_by_ip[ip].append((dt, aid, a["dst_port"]))
            recent_c = [(i, p) for t, i, p in conns_by_ip[ip] if dt - t <= _PORT_SCAN_WINDOW]
            if len({p for _, p in recent_c}) >= _PORT_SCAN_MIN_PORTS:
                scan.update(i for i, _ in recent_c)
    return {aid: {"brute_force": aid in brute, "port_scan": aid in scan} for _, aid, _ in parsed}


def _infer_alert_signal(
    alert_row: dict[str, Any],
    context: dict[str, bool] | None = None,
    ioc_hashes: frozenset[str] = frozenset(),
) -> tuple[str, str | None]:
    """Fallback severity & MITRE technique inference when `detections` is empty.

    Uses only fields an analyst would see in a real alert. The synthetic ground-truth columns
    `label` and `scenario` are never read, so evaluation results cannot leak into the cases.
    """
    ctx = context or {}
    ev = (alert_row.get("event_type") or "").lower()
    user = (alert_row.get("user") or "").lower()
    bytes_out = alert_row.get("bytes_out")
    file_hash = (alert_row.get("file_hash") or "").strip().lower()

    if file_hash and file_hash in ioc_hashes:
        return "critical", "T1204.002"
    if isinstance(bytes_out, int) and bytes_out >= _EXFIL_MIN_BYTES:
        return "high", "T1041"
    if ev == "login_failed":
        return ("high", "T1110.001") if ctx.get("brute_force") else ("low", "T1110.001")
    if ev == "connection" and ctx.get("port_scan"):
        return "medium", "T1046"
    if ev == "login_success" and user in _ADMIN_USERS:
        return "medium", "T1078"
    return "low", None


def _default_ioc_hashes() -> frozenset[str]:
    """Fake IOC hashes from the project's IOC file, plus the generator's built-in fake hash."""
    from soc_triage.ingest.generator import FAKE_IOC_SHA256

    hashes = {FAKE_IOC_SHA256.lower()}
    try:
        from soc_triage.config import load_config
        from soc_triage.triage.triage_engine import load_iocs

        hashes |= set(load_iocs(load_config())[0])
    except Exception:  # missing/invalid config: the built-in fake hash is enough
        pass
    return frozenset(hashes)


def aggregate_kill_chain(techniques: list[str]) -> list[dict[str, Any]]:
    """Aggregate MITRE techniques into ordered kill-chain stages."""
    by_stage: dict[tuple[int, str, str], set[str]] = defaultdict(set)
    for raw_tech in techniques:
        if not raw_tech:
            continue
        tech = raw_tech.strip().upper()
        base = tech.split(".")[0]
        meta = TECHNIQUE_TO_KILL_CHAIN.get(tech) or TECHNIQUE_TO_KILL_CHAIN.get(base)
        if meta is None:
            meta = (3, "Execution & Activity", "TA0002")
        by_stage[meta].add(tech)

    ordered: list[dict[str, Any]] = []
    for (order_idx, stage_name, tactic_id), techs in sorted(by_stage.items(), key=lambda x: x[0][0]):
        ordered.append(
            {
                "order": order_idx,
                "stage": stage_name,
                "tactic": tactic_id,
                "techniques": sorted(techs),
            }
        )
    return ordered


class _DisjointSet:
    def __init__(self, n: int) -> None:
        self.parent = list(range(n))

    def find(self, x: int) -> int:
        while self.parent[x] != x:
            self.parent[x] = self.parent[self.parent[x]]
            x = self.parent[x]
        return x

    def union(self, a: int, b: int) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            if ra < rb:
                self.parent[rb] = ra
            else:
                self.parent[ra] = rb


def correlate_alerts_to_cases(
    conn: sqlite3.Connection,
    *,
    window_minutes: float = 15.0,
    min_severity: str = "medium",
    only_suspicious: bool = True,
    run_id: str | None = None,
    actor: str = "correlation_engine",
    ioc_hashes: frozenset[str] | None = None,
    triaged_only: bool = False,
) -> list[int]:
    """Cluster alerts sharing `host` OR `src_ip` within `window_minutes` (default 15m)
    into unified Incident Cases.

    - Cases inherit peak severity/priority across all member alerts/detections.
    - Cases aggregate MITRE ATT&CK kill-chain stages in kill-chain order.
    - Idempotent: if any alert in a cluster already belongs to an open case, that
      case is updated rather than duplicated.
    - `triaged_only=True` uses only alerts that have a detection row, so cases come from the
      triage verdicts (`triage.save_verdicts`) and the fallback rules below are not used.
    """
    if window_minutes <= 0:
        raise CaseError(f"window_minutes must be > 0, got {window_minutes!r}")
    min_sev_norm = normalise_severity(min_severity)
    min_rank = SEVERITY_RANK[min_sev_norm]
    clean_actor = _require_non_blank(actor, "actor")

    conn.row_factory = sqlite3.Row
    where_run = "WHERE a.run_id = ?" if run_id is not None else ""
    params: tuple[Any, ...] = (run_id,) if run_id is not None else ()

    alert_rows = [
        dict(r)
        for r in conn.execute(
            f"SELECT a.* FROM alerts a {where_run} ORDER BY a.timestamp ASC, a.id ASC",
            params,
        ).fetchall()
    ]
    if not alert_rows:
        return []

    # Map detections + rule MITRE tags per alert_id when present
    det_rows = conn.execute(
        """
        SELECT d.alert_id, d.severity, d.score, d.rule_id, r.mitre_technique
        FROM detections d
        LEFT JOIN rules r ON r.rule_id = d.rule_id
        """
    ).fetchall()
    dets_by_alert: dict[int, list[dict[str, Any]]] = defaultdict(list)
    for dr in det_rows:
        dets_by_alert[int(dr["alert_id"])].append(dict(dr))

    iocs = frozenset(h.lower() for h in ioc_hashes) if ioc_hashes is not None else _default_ioc_hashes()
    context = _observable_context(alert_rows)

    candidates: list[dict[str, Any]] = []
    for a in alert_rows:
        aid = int(a["id"])
        dets = dets_by_alert.get(aid, [])
        if dets:
            peak_sev = max((d["severity"] for d in dets), key=lambda s: SEVERITY_RANK.get(s, 0))
            techs = [d["mitre_technique"] for d in dets if d.get("mitre_technique")]
            is_flagged = True
        elif triaged_only:
            continue
        else:
            peak_sev, inferred_tech = _infer_alert_signal(a, context.get(aid), iocs)
            techs = [inferred_tech] if inferred_tech else []
            is_flagged = SEVERITY_RANK[peak_sev] >= SEVERITY_RANK["medium"]

        if only_suspicious and not is_flagged:
            continue

        try:
            dt = _parse_iso_utc(a["timestamp"])
        except ValueError:
            continue

        candidates.append(
            {
                "alert": a,
                "id": aid,
                "dt": dt,
                "host": (a.get("host") or "").strip().lower() or None,
                "src_ip": (a.get("src_ip") or "").strip() or None,
                "severity": peak_sev,
                "techniques": techs,
            }
        )

    if not candidates:
        return []

    candidates.sort(key=lambda item: (item["dt"], item["id"]))
    n = len(candidates)
    dsu = _DisjointSet(n)
    window = timedelta(minutes=float(window_minutes))

    # Sliding-window union by matching `host` OR `src_ip` within `window_minutes`
    last_by_host: dict[str, int] = {}
    last_by_ip: dict[str, int] = {}
    for idx, item in enumerate(candidates):
        h = item["host"]
        if h is not None:
            prev = last_by_host.get(h)
            if prev is not None and (item["dt"] - candidates[prev]["dt"]) <= window:
                dsu.union(prev, idx)
            last_by_host[h] = idx

        ip = item["src_ip"]
        if ip is not None:
            prev_ip = last_by_ip.get(ip)
            if prev_ip is not None and (item["dt"] - candidates[prev_ip]["dt"]) <= window:
                dsu.union(prev_ip, idx)
            last_by_ip[ip] = idx

    clusters: dict[int, list[dict[str, Any]]] = defaultdict(list)
    for idx, item in enumerate(candidates):
        clusters[dsu.find(idx)].append(item)

    touched_cases: list[int] = []
    for group in clusters.values():
        group.sort(key=lambda x: (x["dt"], x["id"]))
        peak_sev = max((g["severity"] for g in group), key=lambda s: SEVERITY_RANK[s])
        if SEVERITY_RANK[peak_sev] < min_rank:
            continue

        all_techs = [t for g in group for t in g["techniques"] if t]
        stages = aggregate_kill_chain(all_techs)
        stage_text = (
            " -> ".join(f"{s['stage']} ({', '.join(s['techniques'])})" for s in stages)
            if stages
            else "Unclassified Suspicious Activity"
        )

        hosts = sorted({g["alert"]["host"] for g in group if g["alert"].get("host")})
        ips = sorted({g["alert"]["src_ip"] for g in group if g["alert"].get("src_ip")})
        entity_label = (
            (f"host {', '.join(hosts[:2])}" if hosts else "")
            + (" / " if hosts and ips else "")
            + (f"src {', '.join(ips[:2])}" if ips else "")
        ) or "unknown target"

        first_ts = group[0]["dt"].strftime("%Y-%m-%d %H:%M")
        last_ts = group[-1]["dt"].strftime("%H:%M UTC")
        peak_prio = SEVERITY_TO_PRIORITY[peak_sev]
        title = f"[{peak_prio}] Correlated Incident on {entity_label}"
        summary = (
            f"{len(group)} correlated alert(s) ({first_ts}–{last_ts}) within {int(window_minutes)}m window | "
            f"Peak: {peak_prio} | Kill-Chain: {stage_text}"
        )

        alert_pks = [g["id"] for g in group]
        existing_cid = _find_open_case_for_alerts(conn, alert_pks)

        if existing_cid is None:
            cid = create_case(
                conn,
                title=title,
                severity=peak_sev,
                actor=clean_actor,
                summary=summary,
                alert_ids=alert_pks,
            )
        else:
            cid = existing_cid
            link_alerts(conn, cid, alert_pks, clean_actor)
            row = _fetch_case_row(conn, cid)
            cur_sev = row["severity"]
            new_sev = peak_sev if SEVERITY_RANK[peak_sev] > SEVERITY_RANK[cur_sev] else cur_sev
            now = _utc_now()
            with conn:
                conn.execute(
                    "UPDATE cases SET severity = ?, summary = ?, updated_at = ? WHERE id = ?",
                    (new_sev, summary, now, cid),
                )
                if new_sev != cur_sev:
                    _audit(
                        conn,
                        entity_type="case",
                        entity_id=cid,
                        action="update",
                        actor=clean_actor,
                        field="severity",
                        old_value=cur_sev,
                        new_value=new_sev,
                        at=now,
                    )
        touched_cases.append(cid)

    return sorted(set(touched_cases))


def _find_open_case_for_alerts(conn: sqlite3.Connection, alert_pks: list[int]) -> int | None:
    if not alert_pks:
        return None
    placeholders = ",".join("?" for _ in alert_pks)
    row = conn.execute(
        f"""
        SELECT MIN(c.id) AS cid
        FROM case_alerts ca
        JOIN cases c ON c.id = ca.case_id
        WHERE ca.alert_id IN ({placeholders})
          AND c.status NOT IN ('Closed', 'False Positive')
        """,
        alert_pks,
    ).fetchone()
    return int(row["cid"]) if row and row["cid"] is not None else None


# ---------------------------------------------------------------------------
# Case Kill-Chain Summary & Chronological Incident Timeline
# ---------------------------------------------------------------------------


def get_case_kill_chain(conn: sqlite3.Connection, case_id: int) -> list[dict[str, Any]]:
    """Return ordered MITRE ATT&CK kill-chain stages present in `case_id`."""
    conn.row_factory = sqlite3.Row
    _fetch_case_row(conn, case_id)

    det_techs = [
        r["mitre_technique"]
        for r in conn.execute(
            """
            SELECT DISTINCT r.mitre_technique
            FROM case_alerts ca
            JOIN detections d ON d.alert_id = ca.alert_id
            JOIN rules r ON r.rule_id = d.rule_id
            WHERE ca.case_id = ? AND r.mitre_technique IS NOT NULL
            """,
            (case_id,),
        ).fetchall()
    ]
    alert_rows = [
        dict(r)
        for r in conn.execute(
            """
            SELECT a.*
            FROM alerts a
            JOIN case_alerts ca ON ca.alert_id = a.id
            WHERE ca.case_id = ?
            """,
            (case_id,),
        ).fetchall()
    ]
    context = _observable_context(alert_rows)
    iocs = _default_ioc_hashes()
    inferred_techs = [t for a in alert_rows for _, t in [_infer_alert_signal(a, context.get(int(a["id"])), iocs)] if t]
    return aggregate_kill_chain(det_techs + inferred_techs)


def get_case_timeline(conn: sqlite3.Connection, case_id: int) -> list[dict[str, Any]]:
    """Build a chronological (`timestamp ASC`) incident timeline per case combining
    linked alerts, rule detections, analyst notes, forensic evidence, and lifecycle changes.
    """
    conn.row_factory = sqlite3.Row
    _fetch_case_row(conn, case_id)
    timeline: list[dict[str, Any]] = []

    # 1. Linked telemetry alerts
    alerts = conn.execute(
        """
        SELECT a.*
        FROM alerts a
        JOIN case_alerts ca ON ca.alert_id = a.id
        WHERE ca.case_id = ?
        """,
        (case_id,),
    ).fetchall()
    alert_dicts = [dict(r) for r in alerts]
    context = _observable_context(alert_dicts)
    iocs = _default_ioc_hashes()
    for a in alert_dicts:
        sev, tech = _infer_alert_signal(a, context.get(int(a["id"])), iocs)
        stage_info = aggregate_kill_chain([tech] if tech else [])
        stage_name = stage_info[0]["stage"] if stage_info else "Telemetry"
        timeline.append(
            {
                "timestamp": a["timestamp"],
                "kind": "alert",
                "stage": stage_name,
                "mitre_technique": tech or "",
                "actor_or_source": a["source"],
                "severity": sev,
                "summary": (
                    f"Alert {a['alert_id']} ({a['event_type']}) on host={a.get('host') or '-'} "
                    f"src_ip={a.get('src_ip') or '-'}"
                ),
                "ref_id": a["alert_id"],
            }
        )

    # 2. Rule detections on linked alerts
    detections = conn.execute(
        """
        SELECT d.*, r.mitre_technique
        FROM detections d
        JOIN case_alerts ca ON ca.alert_id = d.alert_id
        LEFT JOIN rules r ON r.rule_id = d.rule_id
        WHERE ca.case_id = ?
        """,
        (case_id,),
    ).fetchall()
    for d_row in detections:
        d = dict(d_row)
        tech = d.get("mitre_technique") or ""
        stage_info = aggregate_kill_chain([tech] if tech else [])
        timeline.append(
            {
                "timestamp": d["detected_at"],
                "kind": "detection",
                "stage": stage_info[0]["stage"] if stage_info else "Detection",
                "mitre_technique": tech,
                "actor_or_source": d["rule_id"],
                "severity": d["severity"],
                "summary": f"Rule {d['rule_id']} (score={d['score']:.1f}): {d['explanation']}",
                "ref_id": f"det-{d['id']}",
            }
        )

    # 3. Analyst notes
    notes = conn.execute("SELECT * FROM notes WHERE case_id = ?", (case_id,)).fetchall()
    for n in notes:
        timeline.append(
            {
                "timestamp": n["created_at"],
                "kind": "note",
                "stage": "Analyst Investigation",
                "mitre_technique": "",
                "actor_or_source": n["author"],
                "severity": "info",
                "summary": n["body"],
                "ref_id": f"note-{n['id']}",
            }
        )

    # 4. Forensic evidence
    ev_rows = conn.execute("SELECT * FROM evidence WHERE case_id = ?", (case_id,)).fetchall()
    for ev in ev_rows:
        timeline.append(
            {
                "timestamp": ev["added_at"],
                "kind": "evidence",
                "stage": "Forensic Evidence",
                "mitre_technique": "",
                "actor_or_source": ev["added_by"],
                "severity": "info",
                "summary": f"[{ev['kind']}] {ev['description']}",
                "ref_id": f"ev-{ev['id']}",
            }
        )

    # 5. Case lifecycle & assignment events from audit_log
    audits = conn.execute(
        """
        SELECT * FROM audit_log
        WHERE entity_type = 'case' AND entity_id = ? AND action IN ('create', 'status_change', 'assign', 'update')
        """,
        (str(case_id),),
    ).fetchall()
    for au in audits:
        timeline.append(
            {
                "timestamp": au["at"],
                "kind": "lifecycle",
                "stage": "Case Governance",
                "mitre_technique": "",
                "actor_or_source": au["actor"],
                "severity": "info",
                "summary": (
                    f"{au['action']} ({au['field'] or 'case'}): "
                    f"{au['old_value'] or '-'} -> {au['new_value'] or '-'}"
                ),
                "ref_id": f"audit-{au['id']}",
            }
        )

    kind_order = {"alert": 0, "detection": 1, "lifecycle": 2, "evidence": 3, "note": 4}
    timeline.sort(key=lambda e: (e["timestamp"], kind_order.get(e["kind"], 9), e["ref_id"]))
    return timeline


# ---------------------------------------------------------------------------
# Dedicated SOC Escalation Helper
# ---------------------------------------------------------------------------


def escalate_case(
    conn: sqlite3.Connection,
    case_id: int,
    actor: str,
    escalation_note: str,
    *,
    target_tier: str = "Tier-2 IR",
    assigned_to: str | None = None,
    new_severity: str | None = None,
) -> dict[str, Any]:
    """Escalate an open case to `target_tier`, recording mandatory escalation notes
    and audit trail entries.
    """
    clean_actor = _require_non_blank(actor, "actor")
    clean_note = _require_non_blank(escalation_note, "escalation_note")
    clean_tier = _require_non_blank(target_tier, "target_tier")

    row = _fetch_case_row(conn, case_id)
    cur_status = row["status"]

    if new_severity is not None:
        override_severity(conn, case_id, new_severity, clean_actor, f"Escalated to {clean_tier}: {clean_note}")

    if cur_status == "New":
        change_status(conn, case_id, "Triaged", clean_actor)

    if get_case(conn, case_id)["status"] != "Contained":
        change_status(
            conn,
            case_id,
            "Escalated",
            clean_actor,
            justification=f"[ESCALATION -> {clean_tier}] {clean_note}",
        )
    else:
        now = _utc_now()
        with conn:
            conn.execute(
                "INSERT INTO notes (case_id, author, body, created_at) VALUES (?, ?, ?, ?)",
                (case_id, clean_actor, f"[ESCALATION -> {clean_tier}] {clean_note}", now),
            )

    if assigned_to is not None and assigned_to.strip():
        from soc_triage.cases.case_manager import assign_case

        assign_case(conn, case_id, assigned_to.strip(), clean_actor)

    return get_case(conn, case_id)
