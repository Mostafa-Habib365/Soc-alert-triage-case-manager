"""Batch ingestion of several CSV/JSON files in one run, e.g. a Streamlit upload.

Owner: Zeyad (Phase 2)

    ingest_batch(conn, files, cfg, run_id) -> BatchResult

`files` may hold Streamlit `UploadedFile` objects (anything with `.name` and
`.getvalue()`), `(name, bytes)` pairs, or paths. All files share one `run_id`.
A file that cannot be read at all (wrong extension, missing) is reported in
`BatchResult.errors` and the rest of the batch still runs; bad rows inside a
readable file go to `quarantine` as before. Repeated `alert_id` values, within
a file, across files of the batch, or against earlier runs, are kept once and
the repeats are quarantined as `DUPLICATE_ID`.

From the command line: `python -m soc_triage.ingest.load` (see load.py).
"""

from __future__ import annotations

import hashlib
import sqlite3
from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from soc_triage.ingest.loader import IngestResult, ingest_bytes


@dataclass(frozen=True)
class FileOutcome:
    """Result for one file of a batch; `error` is set when the file was skipped."""

    name: str
    accepted: int = 0
    quarantined: int = 0
    quarantine_reasons: dict[str, int] = field(default_factory=dict)
    error: str | None = None


@dataclass(frozen=True)
class BatchResult:
    run_id: str
    files: list[FileOutcome]

    @property
    def accepted(self) -> int:
        return sum(f.accepted for f in self.files)

    @property
    def quarantined(self) -> int:
        return sum(f.quarantined for f in self.files)

    @property
    def duplicates(self) -> int:
        return self.quarantine_reasons.get("DUPLICATE_ID", 0)

    @property
    def quarantine_reasons(self) -> dict[str, int]:
        total: Counter[str] = Counter()
        for f in self.files:
            total.update(f.quarantine_reasons)
        return dict(sorted(total.items()))

    @property
    def errors(self) -> dict[str, str]:
        return {f.name: f.error for f in self.files if f.error}

    def summary(self) -> str:
        """One line for the dashboard or the CLI."""
        text = f"{len(self.files)} file(s): {self.accepted} accepted, {self.quarantined} quarantined"
        if self.quarantine_reasons:
            text += " (" + ", ".join(f"{k} {v}" for k, v in self.quarantine_reasons.items()) + ")"
        if self.errors:
            text += f"; {len(self.errors)} file(s) skipped"
        return text


def _read(item: Any) -> tuple[str, bytes]:
    """Return (name, content) for an upload object, a (name, bytes) pair or a path."""
    if hasattr(item, "getvalue") and hasattr(item, "name"):
        return Path(str(item.name)).name, bytes(item.getvalue())
    if isinstance(item, tuple) and len(item) == 2:
        name, data = item
        return Path(str(name)).name, bytes(data)
    path = Path(item)
    return path.name, path.read_bytes()


def new_run_id() -> str:
    return "upload-" + datetime.now(UTC).strftime("%Y%m%dT%H%M%S%fZ")


def ingest_batch(
    conn: sqlite3.Connection,
    files: Iterable[Any],
    cfg: Mapping[str, Any],
    run_id: str | None = None,
) -> BatchResult:
    """Ingest every file into one run. Never raises for a bad file; only an
    unsafe config (network access on, non-synthetic data) stops the batch."""
    run_id = run_id or new_run_id()
    loaded: list[tuple[str, bytes]] = []
    outcomes: list[FileOutcome] = []
    for item in files:
        try:
            loaded.append(_read(item))
        except (OSError, TypeError, ValueError) as exc:
            outcomes.append(FileOutcome(name=str(getattr(item, "name", item)), error=f"cannot read file: {exc}"))

    if loaded:
        # Record the whole batch in the run manifest before ingest_bytes adds to it.
        names = ", ".join(name for name, _ in loaded)
        batch_hash = hashlib.sha256(b"".join(hashlib.sha256(data).digest() for _, data in loaded)).hexdigest()
        with conn:
            conn.execute(
                "INSERT OR IGNORE INTO runs (run_id, dataset_file, dataset_sha256, seed) VALUES (?, ?, ?, ?)",
                (run_id, f"batch: {names}", batch_hash, cfg.get("project", {}).get("seed")),
            )

    for name, data in loaded:
        try:
            res: IngestResult = ingest_bytes(conn, data, name, cfg, run_id)
        except ValueError as exc:
            if "Refusing to ingest" in str(exc):
                raise
            outcomes.append(FileOutcome(name=name, error=str(exc)))
            continue
        outcomes.append(FileOutcome(name, res.accepted, res.quarantined, dict(res.quarantine_reasons)))
    return BatchResult(run_id=run_id, files=outcomes)
