"""Row-level validation and normalisation for synthetic security alerts.

Owner: Adham (Phase 1)

Every rejected record produces a QuarantineNotice whose `reason_code` matches
the `CHECK` constraint on `quarantine.reason_code` in `db/schema.sql`.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

REQUIRED_FIELDS: tuple[str, ...] = ("alert_id", "timestamp", "source", "event_type")
OPTIONAL_TEXT_FIELDS: tuple[str, ...] = ("user", "host", "process", "file_hash", "geo_country", "scenario")
VALID_SEVERITIES: frozenset[str] = frozenset({"info", "low", "medium", "high", "critical"})
VALID_LABELS: frozenset[str] = frozenset({"benign", "malicious"})
TECHNIQUE_ID = re.compile(r"T\d{4}(\.\d{3})?")

QUARANTINE_REASON_CODES: frozenset[str] = frozenset(
    {
        "MISSING_FIELD",
        "BAD_TYPE",
        "BAD_IP",
        "BAD_TIMESTAMP",
        "BAD_ENUM",
        "DUPLICATE_ID",
        "OVERSIZE",
        "PARSE_ERROR",
    }
)

_HEX_HASH_RE = re.compile(r"^[0-9a-fA-F]{32,128}$")
_COUNTRY_RE = re.compile(r"^[A-Z]{2}$")
_ISO_DATE_PREFIX_RE = re.compile(r"^\d{4}-\d{2}-\d{2}[T ]")


@dataclass(frozen=True)
class QuarantineNotice:
    """Structured rejection reason written to the `quarantine` table."""

    reason_code: str
    reason_detail: str


def _clean_optional_str(raw_val: Any, field_name: str) -> tuple[str | None, QuarantineNotice | None]:
    if raw_val is None:
        return None, None
    if isinstance(raw_val, (bool, list, dict)):
        return None, QuarantineNotice("BAD_TYPE", f"{field_name} must be a string, got {type(raw_val).__name__}")
    text = str(raw_val).strip()
    return (text if text else None), None


def _parse_utc_timestamp(raw_ts: Any) -> tuple[str | None, QuarantineNotice | None]:
    if isinstance(raw_ts, (bool, int, float, list, dict)):
        return None, QuarantineNotice("BAD_TIMESTAMP", f"timestamp must be an ISO-8601 string, got {raw_ts!r}")
    text = str(raw_ts).strip()
    if not _ISO_DATE_PREFIX_RE.match(text):
        return None, QuarantineNotice("BAD_TIMESTAMP", f"invalid ISO-8601 timestamp: {text!r}")

    candidate = text[:-1] + "+00:00" if text.endswith(("Z", "z")) else text
    try:
        dt = datetime.fromisoformat(candidate)
    except ValueError:
        return None, QuarantineNotice("BAD_TIMESTAMP", f"unparseable timestamp: {text!r}")

    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    else:
        dt = dt.astimezone(UTC)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ"), None


def _parse_optional_int(
    raw_val: Any,
    field_name: str,
    *,
    minimum: int = 0,
    maximum: int | None = None,
) -> tuple[int | None, QuarantineNotice | None]:
    if raw_val is None or (isinstance(raw_val, str) and not raw_val.strip()):
        return None, None
    if isinstance(raw_val, (bool, list, dict)):
        return None, QuarantineNotice("BAD_TYPE", f"{field_name} must be an integer, got {raw_val!r}")
    if isinstance(raw_val, float):
        if not raw_val.is_integer():
            return None, QuarantineNotice("BAD_TYPE", f"{field_name} must be an integer, got float {raw_val!r}")
        val = int(raw_val)
    elif isinstance(raw_val, int):
        val = raw_val
    else:
        text = str(raw_val).strip()
        try:
            val = int(text)
        except ValueError:
            return None, QuarantineNotice("BAD_TYPE", f"{field_name} is not a valid integer: {text!r}")

    if val < minimum or (maximum is not None and val > maximum):
        bound = f"{minimum}..{maximum}" if maximum is not None else f">= {minimum}"
        return None, QuarantineNotice("BAD_TYPE", f"{field_name}={val} out of range ({bound})")
    return val, None


def _validate_optional_ip(raw_val: Any, field_name: str) -> tuple[str | None, QuarantineNotice | None]:
    text, err = _clean_optional_str(raw_val, field_name)
    if err is not None or text is None:
        return None, err
    try:
        ip_obj = ipaddress.ip_address(text)
    except ValueError:
        return None, QuarantineNotice("BAD_IP", f"{field_name} is not a valid IP address: {text!r}")
    return str(ip_obj), None


def validate_record(
    record: Any,
    raw_row: str,
    cfg: Mapping[str, Any],
) -> tuple[dict[str, Any] | None, QuarantineNotice | None]:
    """Validate and normalise one parsed alert mapping against team config and schema rules."""
    max_raw_bytes = int(cfg["ingest"]["max_raw_bytes"])
    raw_len = len(raw_row.encode("utf-8"))
    if raw_len > max_raw_bytes:
        return None, QuarantineNotice(
            "OVERSIZE",
            f"raw record is {raw_len} bytes (max_raw_bytes={max_raw_bytes})",
        )

    if not isinstance(record, Mapping):
        return None, QuarantineNotice("PARSE_ERROR", f"expected mapping/object row, got {type(record).__name__}")

    # 1. Required non-empty scalar strings
    req_values: dict[str, str] = {}
    for req in REQUIRED_FIELDS:
        val = record.get(req)
        if val is None or isinstance(val, (bool, list, dict)) or not str(val).strip():
            return None, QuarantineNotice("MISSING_FIELD", f"missing or blank required field: {req}")
        req_values[req] = str(val).strip()

    # 2. Timestamp format & UTC normalisation
    norm_ts, err = _parse_utc_timestamp(req_values["timestamp"])
    if err is not None or norm_ts is None:
        return None, err

    # 3. Allowed source enum check (from config/config.yaml -> ingest.allowed_sources)
    source = req_values["source"].lower()
    allowed_sources = {str(s).lower() for s in cfg["ingest"].get("allowed_sources", [])}
    if allowed_sources and source not in allowed_sources:
        return None, QuarantineNotice(
            "BAD_ENUM",
            f"source {source!r} not in allowed_sources {sorted(allowed_sources)}",
        )

    # 4. Optional IP address fields
    src_ip, err = _validate_optional_ip(record.get("src_ip"), "src_ip")
    if err is not None:
        return None, err
    dst_ip, err = _validate_optional_ip(record.get("dst_ip"), "dst_ip")
    if err is not None:
        return None, err

    # 5. Optional integer fields with schema CHECK bounds
    dst_port, err = _parse_optional_int(record.get("dst_port"), "dst_port", minimum=0, maximum=65535)
    if err is not None:
        return None, err
    bytes_out, err = _parse_optional_int(record.get("bytes_out"), "bytes_out", minimum=0)
    if err is not None:
        return None, err

    # 6. Optional text & enum fields
    cleaned_text: dict[str, str | None] = {}
    for field_name in OPTIONAL_TEXT_FIELDS:
        text_val, err = _clean_optional_str(record.get(field_name), field_name)
        if err is not None:
            return None, err
        cleaned_text[field_name] = text_val

    if cleaned_text["file_hash"] is not None:
        if not _HEX_HASH_RE.match(cleaned_text["file_hash"]):
            return None, QuarantineNotice(
                "BAD_TYPE",
                f"file_hash must be 32..128 hex characters, got {cleaned_text['file_hash']!r}",
            )
        cleaned_text["file_hash"] = cleaned_text["file_hash"].lower()

    if cleaned_text["geo_country"] is not None:
        upper_cc = cleaned_text["geo_country"].upper()
        if not _COUNTRY_RE.match(upper_cc):
            return None, QuarantineNotice(
                "BAD_TYPE",
                f"geo_country must be a 2-letter ISO code, got {cleaned_text['geo_country']!r}",
            )
        cleaned_text["geo_country"] = upper_cc

    label_val, err = _clean_optional_str(record.get("label"), "label")
    if err is not None:
        return None, err
    if label_val is not None:
        label_val = label_val.lower()
        if label_val not in VALID_LABELS:
            return None, QuarantineNotice(
                "BAD_ENUM",
                f"label {label_val!r} must be one of {sorted(VALID_LABELS)}",
            )

    # Sensor severity is a hint, so an unknown word must not cost us the alert: store NULL and
    # triage falls back to the event-type default. The original value is still in `raw`.
    severity = str(record.get("severity") or "").strip().lower()

    # Same idea for the sensor's ATT&CK id: keep a valid one, otherwise let triage infer it.
    technique = str(record.get("mitre_technique") or "").strip().upper()

    validated = {
        "alert_id": req_values["alert_id"],
        "timestamp": norm_ts,
        "source": source,
        "event_type": req_values["event_type"],
        "user": cleaned_text["user"],
        "host": cleaned_text["host"],
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "dst_port": dst_port,
        "process": cleaned_text["process"],
        "file_hash": cleaned_text["file_hash"],
        "bytes_out": bytes_out,
        "geo_country": cleaned_text["geo_country"],
        "severity": severity if severity in VALID_SEVERITIES else None,
        "mitre_technique": technique if TECHNIQUE_ID.fullmatch(technique) else None,
        "raw": raw_row,
        "label": label_val,
        "scenario": cleaned_text["scenario"],
    }
    return validated, None
