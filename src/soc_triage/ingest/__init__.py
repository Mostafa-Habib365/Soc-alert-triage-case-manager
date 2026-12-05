"""Ingestion: synthetic data generator, parsers, validation, quarantine.

Owner: Adham (Phase 1)

Public contract (docs/architecture.md §4):
    ingest_file(conn, path, cfg, run_id) -> IngestResult
"""

from soc_triage.ingest.generator import (
    ALERT_FIELDNAMES,
    FAKE_IOC_SHA256,
    build_fault_samples,
    generate_synthetic_alerts,
    write_synthetic_dataset,
)
from soc_triage.ingest.loader import IngestResult, ingest_file
from soc_triage.ingest.validator import (
    QUARANTINE_REASON_CODES,
    REQUIRED_FIELDS,
    QuarantineNotice,
    validate_record,
)

__all__ = [
    "ALERT_FIELDNAMES",
    "FAKE_IOC_SHA256",
    "IngestResult",
    "QUARANTINE_REASON_CODES",
    "QuarantineNotice",
    "REQUIRED_FIELDS",
    "build_fault_samples",
    "generate_synthetic_alerts",
    "ingest_file",
    "validate_record",
    "write_synthetic_dataset",
]
