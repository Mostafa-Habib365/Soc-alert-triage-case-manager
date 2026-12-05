"""CLI entry point: `python -m soc_triage.ingest` generates seeded synthetic datasets."""

from soc_triage.ingest.generator import main

if __name__ == "__main__":
    raise SystemExit(main())
