"""Phase 2 ingest: batch upload, de-duplication, quarantine reporting, search helpers.

Owner: Zeyad. Case IDs IN-01..IN-18; each records ID, category, input,
expected, actual and a comment (see conftest.py).
"""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from soc_triage.config import load_config
from soc_triage.db.init_db import connect, init_db
from soc_triage.ingest import (
    filter_options,
    ingest_batch,
    list_quarantine,
    quarantine_counts,
    run_summaries,
    search_alerts,
)
from soc_triage.ingest.load import main as load_cli

REPO_ROOT = Path(__file__).resolve().parents[2]
HEADER = "alert_id,timestamp,source,event_type,user,host,src_ip,dst_ip,dst_port,file_hash,label"
IOC = "8dcd00aa" + "0" * 56


def row(aid, ts="2026-11-24T10:00:00Z", event="login_failed", user="alice", host="ws-01", src="192.0.2.10", **kw):
    vals = {"dst_ip": "", "dst_port": "", "file_hash": "", "label": "benign", **kw}
    return f"{aid},{ts},auth,{event},{user},{host},{src},{vals['dst_ip']},{vals['dst_port']},{vals['file_hash']},{vals['label']}"


def csv_bytes(*rows: str) -> bytes:
    return ("\n".join([HEADER, *rows]) + "\n").encode("utf-8")


class Upload:
    """Stands in for streamlit's UploadedFile: has .name and .getvalue()."""

    def __init__(self, name: str, data: bytes):
        self.name, self._data = name, data

    def getvalue(self) -> bytes:
        return self._data


@pytest.fixture
def cfg() -> dict:
    return copy.deepcopy(load_config(REPO_ROOT / "config" / "config.yaml"))


@pytest.fixture
def db(tmp_path: Path):
    conn = connect(init_db(tmp_path / "soc.db"))
    yield conn
    conn.close()


def ids(rows: list[dict]) -> list[str]:
    return sorted(r["alert_id"] for r in rows)


@pytest.fixture
def loaded(db, cfg):
    """Four alerts for the search tests."""
    ingest_batch(
        db,
        [
            (
                "seed.csv",
                csv_bytes(
                    row("S-1", user="alice", host="ws-01"),
                    row("S-2", ts="2026-11-24T11:00:00Z", user="bob", host="ws-02", src="198.51.100.7"),
                    row("S-3", ts="2026-11-24T12:00:00Z", event="login_success", user="alice", host="srv-web-01"),
                    row("S-4", ts="2026-11-24T13:00:00Z", user="carol", host="ws-01", label="malicious"),
                ),
            )
        ],
        cfg,
        run_id="seed",
    )
    return db


# ------------------------------------------------------------ normal


def test_in01_batch_of_csv_and_json(case, db, cfg):
    json_data = json.dumps(
        [{"alert_id": "J-1", "timestamp": "2026-11-24T10:05:00Z", "source": "edr", "event_type": "process_start"}]
    ).encode()
    res = ingest_batch(db, [("a.csv", csv_bytes(row("C-1"), row("C-2"))), ("b.json", json_data)], cfg, run_id="r1")
    run = run_summaries(db)[0]
    case(
        "IN-01",
        "normal",
        "batch: a.csv (2 rows) + b.json (1 row)",
        "3 accepted, 0 quarantined; run r1 'batch: a.csv, b.json' 3/0",
        f"{res.accepted} accepted, {res.quarantined} quarantined; run {run['run_id']} "
        f"'{run['dataset_file']}' {run['rows_accepted']}/{run['rows_quarantined']}",
        "One run for the whole upload; the manifest lists every file.",
    )


def test_in02_streamlit_upload_object(case, db, cfg):
    res = ingest_batch(db, [Upload("upload.csv", csv_bytes(row("U-1"), row("U-2")))], cfg)
    case(
        "IN-02",
        "normal",
        "object with .name/.getvalue() like st.file_uploader returns",
        "2 accepted, run id starts 'upload-'",
        f"{res.accepted} accepted, run id starts '{res.run_id[:7]}'",
        "Upload is read from memory; nothing is written to disk. A run id is made when none is given.",
    )


def test_in03_free_text_search(case, loaded):
    case(
        "IN-03",
        "normal",
        "search_alerts(text='ALICE')",
        ["S-1", "S-3"],
        ids(search_alerts(loaded, "ALICE")),
        "Case-insensitive substring over user, host, IPs, process, hash, etc.",
    )


def test_in04_exact_filters_and_time_range(case, loaded):
    found = search_alerts(
        loaded, filters={"host": "ws-01", "since": "2026-11-24T12:00:00Z", "until": "", "label": None}
    )
    case(
        "IN-04",
        "normal",
        "filters host=ws-01, since 12:00, empty until/label",
        ["S-4"],
        ids(found),
        "Filters are ANDed; empty dropdown values are ignored.",
    )


# ------------------------------------------------------------ suspicious


def test_in05_sql_injection_in_search_box(case, loaded):
    found = search_alerts(loaded, "' OR '1'='1")
    total = loaded.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
    case(
        "IN-05",
        "suspicious",
        "search_alerts(text=\"' OR '1'='1\")",
        "0 results, 4 alerts still in table",
        f"{len(found)} results, {total} alerts still in table",
        "Text is a bound parameter, so it is searched for literally, never run as SQL.",
    )


def test_in06_injected_column_name_rejected(case, loaded):
    with pytest.raises(ValueError) as err:
        filter_options(loaded, "host FROM alerts; DROP TABLE alerts; --")
    case(
        "IN-06",
        "suspicious",
        "filter_options(column='host FROM alerts; DROP TABLE alerts; --')",
        "ValueError, alerts table intact",
        f"{type(err.value).__name__}, alerts table {'intact' if filter_options(loaded, 'host') else 'gone'}",
        "Column names are checked against a fixed allow-list before any SQL is built.",
    )


def test_in07_attack_rows_pass_through_unchanged(case, db, cfg):
    burst = [row(f"B-{i}", ts=f"2026-11-24T10:0{i}:00Z", src="203.0.113.9", label="malicious") for i in range(6)]
    bad_hash = row("H-1", event="process_start", file_hash=IOC.upper(), label="malicious")
    res = ingest_batch(db, [("attack.csv", csv_bytes(*burst, bad_hash))], cfg)
    stored = db.execute("SELECT file_hash FROM alerts WHERE alert_id = 'H-1'").fetchone()[0]
    case(
        "IN-07",
        "suspicious",
        "6 failed logins from 203.0.113.9 + process with IOC hash in UPPER case",
        f"7 accepted, hash stored as {IOC}",
        f"{res.accepted} accepted, hash stored as {stored}",
        "Ingest keeps attack evidence intact for detection; only the hash case is normalised.",
    )


# ------------------------------------------------------------ malformed


def test_in08_unsupported_file_is_skipped_not_fatal(case, db, cfg):
    res = ingest_batch(db, [("notes.xml", b"<alerts/>"), ("good.csv", csv_bytes(row("G-1")))], cfg)
    case(
        "IN-08",
        "malformed",
        "batch: notes.xml + good.csv",
        "1 accepted; skipped: ['notes.xml']",
        f"{res.accepted} accepted; skipped: {list(res.errors)}",
        "A bad file is reported in errors; the rest of the batch still loads.",
    )


def test_in09_bad_rows_are_counted_by_reason(case, db, cfg):
    data = csv_bytes(
        row("M-1"),
        row("M-2", src="999.1.1.1"),
        row("M-3", ts="yesterday"),
        row("", user="nobody"),
    )
    res = ingest_batch(db, [("mixed.csv", data)], cfg, run_id="mixed")
    case(
        "IN-09",
        "malformed",
        "1 good row + bad IP + bad timestamp + empty alert_id",
        "1 accepted; {'BAD_IP': 1, 'BAD_TIMESTAMP': 1, 'MISSING_FIELD': 1}; table agrees",
        f"{res.accepted} accepted; {res.quarantine_reasons}; table "
        f"{'agrees' if quarantine_counts(db, 'mixed') == res.quarantine_reasons else 'differs'}",
        "Counts come back in the result and are queryable from the quarantine table for the dashboard.",
    )


def test_in10_non_utf8_file(case, db, cfg):
    res = ingest_batch(
        db, [("latin.csv", HEADER.encode() + b"\nX-1,\xff\xfe\n"), ("ok.csv", csv_bytes(row("O-1")))], cfg
    )
    case(
        "IN-10",
        "malformed",
        "latin.csv with invalid UTF-8 bytes + ok.csv",
        "1 accepted, 1 quarantined {'PARSE_ERROR': 1}",
        f"{res.accepted} accepted, {res.quarantined} quarantined {res.quarantine_reasons}",
        "Undecodable file becomes one PARSE_ERROR row; no crash.",
    )


def test_in11_missing_path_in_batch(case, db, cfg, tmp_path):
    good = tmp_path / "good.csv"
    good.write_bytes(csv_bytes(row("P-1")))
    res = ingest_batch(db, [tmp_path / "gone.csv", good], cfg)
    case(
        "IN-11",
        "malformed",
        "batch: [missing path, good.csv]",
        "1 accepted, 1 skipped",
        f"{res.accepted} accepted, {len(res.errors)} skipped",
        "A file that cannot be opened is reported, not raised.",
    )


# ------------------------------------------------------------ edge


def test_in12_duplicate_alert_ids_in_and_across_files(case, db, cfg):
    first = csv_bytes(row("D-1"), row("D-1"), row("D-2"))
    second = csv_bytes(row("D-2"), row("D-3"))
    res = ingest_batch(db, [("day1.csv", first), ("day2.csv", second)], cfg)
    stored = [r[0] for r in db.execute("SELECT alert_id FROM alerts ORDER BY alert_id")]
    case(
        "IN-12",
        "edge",
        "day1: D-1, D-1, D-2; day2: D-2, D-3",
        "stored ['D-1', 'D-2', 'D-3'], 2 duplicates quarantined",
        f"stored {stored}, {res.duplicates} duplicates quarantined",
        "First copy wins; repeats in the same file or a later file go to quarantine as DUPLICATE_ID.",
    )


def test_in13_excel_bom_csv(case, db, cfg):
    res = ingest_batch(db, [("excel.csv", b"\xef\xbb\xbf" + csv_bytes(row("E-1")))], cfg)
    case(
        "IN-13",
        "edge",
        "CSV saved by Excel as 'CSV UTF-8' (starts with a byte-order mark)",
        "1 accepted, 0 quarantined",
        f"{res.accepted} accepted, {res.quarantined} quarantined",
        "Before the fix the BOM made the first header '\\ufeffalert_id', so every row failed MISSING_FIELD.",
    )


def test_in14_empty_and_header_only_files(case, db, cfg):
    res = ingest_batch(db, [("empty.json", b""), ("header.csv", HEADER.encode())], cfg)
    case(
        "IN-14",
        "edge",
        "empty.json (0 bytes) + header.csv (header only)",
        "0 accepted, 0 quarantined, 0 skipped",
        f"{res.accepted} accepted, {res.quarantined} quarantined, {len(res.errors)} skipped",
        "Nothing to load is not an error.",
    )


def test_in15_like_wildcards_are_literal(case, loaded):
    case(
        "IN-15",
        "edge",
        "search_alerts(text='ws_0') and text='%'",
        "[] and []",
        f"{ids(search_alerts(loaded, 'ws_0'))} and {ids(search_alerts(loaded, '%'))}",
        "_ and % are escaped, so 'ws_0' does not match 'ws-01' and '%' does not match everything.",
    )


def test_in16_unknown_filter_key(case, loaded):
    with pytest.raises(ValueError) as err:
        search_alerts(loaded, filters={"hostname": "ws-01"})
    case(
        "IN-16",
        "edge",
        "filters={'hostname': 'ws-01'} (typo for host)",
        "ValueError mentioning 'hostname'",
        f"{type(err.value).__name__} mentioning {'hostname' if 'hostname' in str(err.value) else '?'!r}",
        "A typo fails loudly instead of returning every alert.",
    )


def test_in17_unsafe_config_stops_the_batch(case, db, cfg):
    cfg["safety"]["network_access"] = True
    with pytest.raises(ValueError) as err:
        ingest_batch(db, [("a.csv", csv_bytes(row("Z-1")))], cfg)
    total = db.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
    case(
        "IN-17",
        "edge",
        "safety.network_access = true",
        "refused, 0 alerts written",
        f"{'refused' if 'Refusing' in str(err.value) else 'other error'}, {total} alerts written",
        "The safety guard is the one error that stops the whole batch.",
    )


def test_in18_cli_loads_files(case, tmp_path, capsys):
    data = tmp_path / "cli.csv"
    data.write_bytes(csv_bytes(row("L-1"), row("L-1")))
    code = load_cli([str(data), "--run-id", "cli", "--db", str(tmp_path / "cli.db")])
    out = capsys.readouterr().out.strip()
    conn = connect(tmp_path / "cli.db")
    quarantined = list_quarantine(conn, run_id="cli", reason_code="DUPLICATE_ID")
    conn.close()
    case(
        "IN-18",
        "edge",
        "python -m soc_triage.ingest.load cli.csv --run-id cli (L-1 twice)",
        "exit 0; 'run cli: 1 file(s): 1 accepted, 1 quarantined (DUPLICATE_ID 1)'; 1 row listed",
        f"exit {code}; '{out}'; {len(quarantined)} row listed",
        "Command setup.sh uses to load the sample data.",
    )
