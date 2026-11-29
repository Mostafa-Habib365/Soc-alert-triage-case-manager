from pathlib import Path
from typer.testing import CliRunner

from soc_triage.cli import app
from soc_triage.db import init_db

runner = CliRunner()


def test_init_db_creates_file(tmp_path: Path) -> None:
    db_file = tmp_path / "test.db"
    created = init_db(str(db_file))
    assert created.exists()


def test_cli_init_command(tmp_path: Path) -> None:
    db_file = tmp_path / "cli_test.db"
    result = runner.invoke(app, ["init", "--db", str(db_file)])
    assert result.exit_code == 0
    assert db_file.exists()
