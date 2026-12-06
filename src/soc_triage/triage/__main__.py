"""CLI entry point: `python -m soc_triage.triage <alerts file>` or `--db data/soc.db`."""

from soc_triage.triage.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
