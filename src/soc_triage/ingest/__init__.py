"""Ingestion: synthetic data generator, parsers, validation, quarantine.

Owner: Adham (Phase 1)

Public contract (docs/architecture.md §4):
    ingest_file(conn, path, cfg, run_id) -> IngestResult

Phase 2 (Zeyad): batch upload and dashboard search helpers.
    ingest_bytes(conn, data, filename, cfg, run_id) -> IngestResult
    ingest_batch(conn, files, cfg, run_id=None) -> BatchResult
    search_alerts / filter_options / list_quarantine / quarantine_counts / run_summaries
"""

from soc_triage.ingest.generator import (
    ALERT_FIELDNAMES,
    FAKE_IOC_SHA256,
    build_fault_samples,
    generate_synthetic_alerts,
    write_synthetic_dataset,
)
from soc_triage.ingest.batch import BatchResult, FileOutcome, ingest_batch
from soc_triage.ingest.loader import IngestResult, ingest_bytes, ingest_file
from soc_triage.ingest.query import (
    filter_options,
    list_quarantine,
    quarantine_counts,
    run_summaries,
    search_alerts,
)
from soc_triage.ingest.validator import (
    QUARANTINE_REASON_CODES,
    REQUIRED_FIELDS,
    QuarantineNotice,
    validate_record,
)

__all__ = [
    "ALERT_FIELDNAMES",
    "FAKE_IOC_SHA256",
    "BatchResult",
    "FileOutcome",
    "IngestResult",
    "QUARANTINE_REASON_CODES",
    "QuarantineNotice",
    "REQUIRED_FIELDS",
    "build_fault_samples",
    "filter_options",
    "generate_synthetic_alerts",
    "ingest_batch",
    "ingest_bytes",
    "ingest_file",
    "list_quarantine",
    "quarantine_counts",
    "run_summaries",
    "search_alerts",
    "validate_record",
    "write_synthetic_dataset",
]
