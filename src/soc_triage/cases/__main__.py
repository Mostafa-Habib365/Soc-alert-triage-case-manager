"""CLI smoke demonstration: `python -m soc_triage.cases`."""

from __future__ import annotations

import tempfile
from pathlib import Path

from soc_triage.cases.case_manager import (
    add_note,
    assign_case,
    change_status,
    create_case,
    export_case,
    get_case,
    get_case_audit_log,
)
from soc_triage.config import load_config
from soc_triage.db.init_db import connect, init_db
from soc_triage.ingest import generate_synthetic_alerts, ingest_file, write_synthetic_dataset


def main() -> int:
    cfg = load_config("config/config.yaml")
    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        conn = connect(init_db(tmp_dir / "demo_soc.db"))
        try:
            csv_path = write_synthetic_dataset(
                generate_synthetic_alerts(seed=42, benign_count=40, include_attacks=True),
                tmp_dir / "dev_sample.csv",
            )
            res = ingest_file(conn, csv_path, cfg, run_id="demo-run-01")
            bf_ids = [
                r[0]
                for r in conn.execute(
                    "SELECT alert_id FROM alerts WHERE scenario = 'R001_brute_force' ORDER BY id"
                ).fetchall()
            ]
            cid = create_case(
                conn,
                "Brute-Force Login Burst on ws-01 (alice)",
                "P1-Critical",
                "azoz_analyst",
                summary="7 failed SSH/auth logins from 203.0.113.45 within 3 minutes.",
                alert_ids=bf_ids,
            )
            assign_case(conn, cid, "tier2_ir", "azoz_analyst")
            change_status(conn, cid, "Triaged", "tier2_ir")
            change_status(conn, cid, "Investigating", "tier2_ir")
            add_note(conn, cid, "tier2_ir", "Confirmed password-guessing burst from documentation test IP.")
            change_status(conn, cid, "Escalated", "tier2_ir", justification="Contained compromised session.")
            change_status(conn, cid, "Closed", "ir_lead", justification="Credentials rotated; session revoked.")

            report_path = export_case(conn, cid, "md", out_dir=tmp_dir / "exports", actor="ir_lead")
            final_case = get_case(conn, cid)
            audit = get_case_audit_log(conn, cid)
            print(f"[1] Ingested {res.accepted} synthetic alerts (quarantined={res.quarantined}).")
            print(
                f"[2] Case #{cid} ({final_case['priority']}) -> status={final_case['status']}, "
                f"linked_alerts={final_case['alert_count']}, closed_at={final_case['closed_at']}"
            )
            print(f"[3] Exported Markdown case report ({report_path.stat().st_size} bytes) & "
                  f"recorded {len(audit)} immutable audit_log events.")
        finally:
            conn.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
