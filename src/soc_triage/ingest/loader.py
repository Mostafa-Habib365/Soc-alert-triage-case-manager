"""CSV and JSON alert file ingestion with quarantine persistence.

Owner: Adham (Phase 1)

Implements the Phase 1 contract defined in `docs/architecture.md` §4:
    ingest_file(conn, path, cfg, run_id) -> IngestResult
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import sqlite3
from collections import Counter
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from soc_triage.ingest.validator import QuarantineNotice, validate_record

RawItem = tuple[int, str, Any, QuarantineNotice | None]


@dataclass(frozen=True)
class IngestResult:
    """Summary returned by `ingest_file` (`.accepted` and `.quarantined` per §4 contract)."""

    accepted: int
    quarantined: int
    run_id: str = ""
    dataset_sha256: str = ""
    quarantine_reasons: dict[str, int] = field(default_factory=dict)


def _utc_now_str() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _check_safety_config(cfg: Mapping[str, Any]) -> None:
    safety = cfg.get("safety", {})
    if safety.get("network_access") is not False:
        raise ValueError("Refusing to ingest: cfg['safety']['network_access'] must be False")
    if safety.get("synthetic_data_only") is not True:
        raise ValueError("Refusing to ingest: cfg['safety']['synthetic_data_only'] must be True")


def _check_format_allowed(file_path: Path, cfg: Mapping[str, Any]) -> str:
    ext = file_path.suffix.lower().lstrip(".")
    norm_ext = "json" if ext == "jsonl" else ext
    allowed = {str(fmt).lower() for fmt in cfg["ingest"].get("accepted_formats", ["csv", "json"])}
    if norm_ext not in allowed:
        raise ValueError(f"Unsupported file format '.{ext}'; accepted_formats={sorted(allowed)}")
    return ext


def _iter_csv_records(text: str) -> Iterator[RawItem]:
    if not text.strip():
        return
    reader = csv.DictReader(io.StringIO(text), restkey="__extra_cols__")
    if reader.fieldnames is None:
        return
    raw_lines = text.splitlines()
    for idx, row in enumerate(reader, start=1):
        raw_line = raw_lines[idx] if idx < len(raw_lines) else json.dumps(row, ensure_ascii=False)
        if "__extra_cols__" in row:
            extra = row.pop("__extra_cols__")
            yield (
                idx,
                raw_line,
                None,
                QuarantineNotice("PARSE_ERROR", f"CSV row has unmapped extra column values: {extra!r}"),
            )
            continue
        if None in row.values():
            # Fewer columns than header: keep None so validator checks required vs optional
            pass
        yield idx, raw_line, row, None


def _iter_json_records(text: str, is_jsonl: bool) -> Iterator[RawItem]:
    stripped = text.strip()
    if not stripped:
        return

    # Support JSON Lines (.jsonl) or newline-delimited JSON objects
    if is_jsonl or not stripped.startswith("["):
        lines = text.splitlines()
        if not is_jsonl and stripped.startswith("{"):
            # Could be a single multi-line JSON object or JSONL
            try:
                single_obj = json.loads(stripped)
                yield 1, stripped, single_obj, None
                return
            except json.JSONDecodeError:
                pass

        row_num = 0
        for line in lines:
            if not line.strip():
                continue
            row_num += 1
            try:
                parsed = json.loads(line)
                yield row_num, line, parsed, None
            except json.JSONDecodeError as exc:
                yield row_num, line, None, QuarantineNotice("PARSE_ERROR", f"invalid JSON line: {exc.msg}")
        return

    # Standard JSON array `[ {...}, {...} ]`
    try:
        payload = json.loads(stripped)
    except json.JSONDecodeError as exc:
        yield 1, stripped[:4096], None, QuarantineNotice("PARSE_ERROR", f"invalid JSON array: {exc.msg}")
        return

    if not isinstance(payload, list):
        yield 1, stripped[:4096], payload, None
        return

    for idx, elem in enumerate(payload, start=1):
        raw_elem = json.dumps(elem, ensure_ascii=False) if not isinstance(elem, str) else elem
        yield idx, raw_elem, elem, None


def ingest_file(
    conn: sqlite3.Connection,
    path: str | Path,
    cfg: Mapping[str, Any],
    run_id: str,
) -> IngestResult:
    """Read a synthetic CSV/JSON alert file, validate every row, write valid rows
    to `alerts` and rejected rows to `quarantine`, and update the `runs` manifest.
    """
    file_path = Path(path)
    if not file_path.exists():
        raise FileNotFoundError(f"Alert input file not found: {file_path}")
    return ingest_bytes(conn, file_path.read_bytes(), file_path.name, cfg, run_id, dataset_file=str(file_path))


def ingest_bytes(
    conn: sqlite3.Connection,
    raw_bytes: bytes,
    filename: str,
    cfg: Mapping[str, Any],
    run_id: str,
    *,
    dataset_file: str | None = None,
) -> IngestResult:
    """Same as `ingest_file`, for content already in memory (a Streamlit upload).

    `filename` picks the parser by extension and is stored as
    `quarantine.source_file`; nothing is written to disk.
    """
    _check_safety_config(cfg)
    if not run_id or not str(run_id).strip():
        raise ValueError("run_id must be a non-empty string")

    file_path = Path(filename)
    ext = _check_format_allowed(file_path, cfg)
    dataset_sha256 = hashlib.sha256(raw_bytes).hexdigest()

    try:
        # utf-8-sig drops the byte-order mark Excel writes at the start of
        # "CSV UTF-8" files; otherwise the first header becomes "﻿alert_id".
        text = raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        text = ""
        decode_err = QuarantineNotice("PARSE_ERROR", f"file is not valid UTF-8: {exc}")
    else:
        decode_err = None

    items: Iterator[RawItem]
    if decode_err is not None:
        items = iter([(0, repr(raw_bytes[:256]), None, decode_err)])
    elif ext == "csv":
        items = _iter_csv_records(text)
    else:
        items = _iter_json_records(text, is_jsonl=(ext == "jsonl"))

    max_raw_bytes = int(cfg["ingest"]["max_raw_bytes"])
    existing_ids: set[str] = {
        row[0] for row in conn.execute("SELECT alert_id FROM alerts").fetchall()
    }
    seen_in_batch: set[str] = set()

    valid_rows: list[tuple[Any, ...]] = []
    quarantine_rows: list[tuple[Any, ...]] = []
    reasons: Counter[str] = Counter()

    for row_num, raw_row, parsed_obj, pre_err in items:
        safe_raw = raw_row if len(raw_row.encode("utf-8")) <= max_raw_bytes * 2 else raw_row[: max_raw_bytes * 2]

        if pre_err is not None:
            # Even if parse failed, check oversize first when line exceeds limit
            if len(raw_row.encode("utf-8")) > max_raw_bytes:
                pre_err = QuarantineNotice(
                    "OVERSIZE",
                    f"raw record is {len(raw_row.encode('utf-8'))} bytes (max_raw_bytes={max_raw_bytes})",
                )
            quarantine_rows.append(
                (file_path.name, row_num, safe_raw, pre_err.reason_code, pre_err.reason_detail, run_id)
            )
            reasons[pre_err.reason_code] += 1
            continue

        validated, err = validate_record(parsed_obj, raw_row, cfg)
        if err is not None or validated is None:
            notice = err or QuarantineNotice("PARSE_ERROR", "validation returned empty record")
            quarantine_rows.append(
                (file_path.name, row_num, safe_raw, notice.reason_code, notice.reason_detail, run_id)
            )
            reasons[notice.reason_code] += 1
            continue

        aid = validated["alert_id"]
        if aid in existing_ids or aid in seen_in_batch:
            dup_detail = f"duplicate alert_id {aid!r}"
            quarantine_rows.append(
                (file_path.name, row_num, safe_raw, "DUPLICATE_ID", dup_detail, run_id)
            )
            reasons["DUPLICATE_ID"] += 1
            continue

        seen_in_batch.add(aid)
        valid_rows.append(
            (
                validated["alert_id"],
                validated["timestamp"],
                validated["source"],
                validated["event_type"],
                validated["user"],
                validated["host"],
                validated["src_ip"],
                validated["dst_ip"],
                validated["dst_port"],
                validated["process"],
                validated["file_hash"],
                validated["bytes_out"],
                validated["geo_country"],
                validated["severity"],
                validated["mitre_technique"],
                validated["raw"],
                validated["label"],
                validated["scenario"],
                run_id,
            )
        )

    accepted = len(valid_rows)
    quarantined = len(quarantine_rows)
    finished_at = _utc_now_str()
    seed_val = cfg.get("project", {}).get("seed")

    with conn:
        # Ensure `runs` parent row exists before inserting FK-linked child rows
        conn.execute(
            """
            INSERT INTO runs (run_id, dataset_file, dataset_sha256, seed, rows_accepted, rows_quarantined)
            VALUES (?, ?, ?, ?, 0, 0)
            ON CONFLICT(run_id) DO UPDATE SET
                dataset_file   = COALESCE(runs.dataset_file, excluded.dataset_file),
                dataset_sha256 = COALESCE(runs.dataset_sha256, excluded.dataset_sha256),
                seed           = COALESCE(runs.seed, excluded.seed)
            """,
            (run_id, dataset_file or file_path.name, dataset_sha256, seed_val),
        )

        if valid_rows:
            conn.executemany(
                """
                INSERT INTO alerts (
                    alert_id, timestamp, source, event_type, user, host,
                    src_ip, dst_ip, dst_port, process, file_hash, bytes_out,
                    geo_country, severity, mitre_technique, raw, label, scenario, run_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                valid_rows,
            )

        if quarantine_rows:
            conn.executemany(
                """
                INSERT INTO quarantine (
                    source_file, row_number, raw_row, reason_code, reason_detail, run_id
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                quarantine_rows,
            )

        conn.execute(
            """
            UPDATE runs
            SET rows_accepted    = rows_accepted + ?,
                rows_quarantined = rows_quarantined + ?,
                finished_at      = ?
            WHERE run_id = ?
            """,
            (accepted, quarantined, finished_at, run_id),
        )

    return IngestResult(
        accepted=accepted,
        quarantined=quarantined,
        run_id=run_id,
        dataset_sha256=dataset_sha256,
        quarantine_reasons=dict(reasons),
    )
