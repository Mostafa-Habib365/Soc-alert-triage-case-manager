from pathlib import Path
import typer

from soc_triage.db import init_db

app = typer.Typer(help="SOC Alert Triage & Incident Case Manager CLI")
case_app = typer.Typer(help="Manage incident cases")
app.add_typer(case_app, name="case")


@app.command("init")
def cmd_init(
    db: str = typer.Option("soc_triage.db", "--db", help="Path to SQLite database file"),
) -> None:
    """Initialize the local SQLite database."""
    created_path = init_db(db)
    typer.echo(f"Initialized database at: {created_path}")


@app.command("ingest")
def cmd_ingest(
    file_path: Path = typer.Argument(..., help="Path to CSV or JSON alert file"),
    db: Path = typer.Option(Path("soc_triage.db"), "--db", help="Path to SQLite database file"),
) -> None:
    """Ingest alerts from a CSV or JSON file (Phase 1 skeleton)."""
    init_db(str(db))
    typer.echo(f"[STUB] Ingesting '{file_path}' into '{db}' (validation & quarantine coming next).")


@app.command("triage")
def cmd_triage(
    db: Path = typer.Option(Path("soc_triage.db"), "--db", help="Path to SQLite database file"),
) -> None:
    """Run detection rules and score alerts (Phase 1 skeleton)."""
    init_db(str(db))
    typer.echo(f"[STUB] Running rule scoring on '{db}'.")


@case_app.command("list")
def cmd_case_list(
    db: Path = typer.Option(Path("soc_triage.db"), "--db", help="Path to SQLite database file"),
) -> None:
    """List incident cases (Phase 1 skeleton)."""
    init_db(str(db))
    typer.echo(f"[STUB] Listing cases from '{db}'.")


@case_app.command("update")
def cmd_case_update(
    case_id: int = typer.Argument(..., help="Case ID"),
    state: str = typer.Option(
        ...,
        "--state",
        help="Target state: New, Triaged, Investigating, Contained, Closed, Closed as False Positive",
    ),
    db: Path = typer.Option(Path("soc_triage.db"), "--db", help="Path to SQLite database file"),
) -> None:
    """Update case workflow state (Phase 1 skeleton)."""
    init_db(str(db))
    typer.echo(f"[STUB] Updating case #{case_id} to state '{state}' in '{db}'.")


@app.command("search")
def cmd_search(
    query: str = typer.Argument(..., help="Search term across alerts, notes, and evidence"),
    db: Path = typer.Option(Path("soc_triage.db"), "--db", help="Path to SQLite database file"),
) -> None:
    """Search alerts, notes, and evidence (Phase 1 skeleton)."""
    init_db(str(db))
    typer.echo(f"[STUB] Searching '{query}' in '{db}'.")


@app.command("export")
def cmd_export(
    case_id: int = typer.Argument(..., help="Case ID to export"),
    fmt: str = typer.Option("markdown", "--format", help="Export format: csv, json, markdown, html"),
    out: Path = typer.Option(Path("report.md"), "--out", help="Output file path"),
    db: Path = typer.Option(Path("soc_triage.db"), "--db", help="Path to SQLite database file"),
) -> None:
    """Export an incident case report (Phase 1 skeleton)."""
    init_db(str(db))
    typer.echo(f"[STUB] Exporting case #{case_id} as {fmt} to '{out}' from '{db}'.")


if __name__ == "__main__":
    app()
