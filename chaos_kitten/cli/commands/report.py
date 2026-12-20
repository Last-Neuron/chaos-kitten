"""``chaos-kitten report``: re-render a stored scan or a JSON report in other formats."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer
from pydantic import ValidationError
from rich.table import Table
from rich.text import Text

from chaos_kitten.cli._text import clean
from chaos_kitten.cli.errors import handle_errors
from chaos_kitten.cli.options import (
    FailOn,
    MinConfidence,
    normalize_formats,
    prepare_output_dir,
)
from chaos_kitten.cli.runner import read_spec_text, write_result_reports
from chaos_kitten.cli.state import get_state
from chaos_kitten.exceptions import ReportError
from chaos_kitten.models.scan import ScanResult

#: JSON reports larger than this are refused (they would not fit in memory comfortably).
MAX_REPORT_BYTES = 512 * 1024 * 1024


def load_scan_source(source: str, data_dir: Path | None) -> ScanResult:
    """A scan from the history (by id) or from a JSON report / ``scan.json`` file.

    Raises:
        ReportError: the file is not a Chaos Kitten JSON report.
        ScanNotFoundError: no such scan id and no such file.
    """
    path = Path(source).expanduser()
    if path.is_dir() and (path / "scan.json").is_file():
        path = path / "scan.json"
    if path.is_file():
        try:
            size = path.stat().st_size
            if size > MAX_REPORT_BYTES:
                raise ReportError(f"{path} is too large ({size // (1024 * 1024)} MiB)")
            return ScanResult.model_validate_json(path.read_bytes())
        except ValidationError as exc:
            raise ReportError(
                f"{path} is not a Chaos Kitten JSON report",
                hint="Pass the .json report written by a scan, or a scan id from 'chaos-kitten scans list'.",
            ) from exc
        except OSError as exc:
            raise ReportError(f"cannot read {path}: {exc.strerror or exc}") from exc
    from chaos_kitten.engine import RunStore
    from chaos_kitten.engine.store import ScanNotFoundError

    store = RunStore(data_dir)
    try:
        return store.load_result(source)
    except ScanNotFoundError as exc:
        raise ScanNotFoundError(
            f"no scan with id {source!r} in {store.root}, and no such file",
            hint="List scans with 'chaos-kitten scans list' or pass a JSON report file.",
        ) from exc


@handle_errors
def report(
    ctx: typer.Context,
    source: Annotated[
        str,
        typer.Argument(
            metavar="SCAN", help="Scan id from the history, or a JSON report file."
        ),
    ],
    report_format: Annotated[
        list[str] | None,
        typer.Option(
            "--format",
            "-f",
            help="Format to write: html, json, sarif, junit, markdown, pdf (repeatable). Default: html.",
        ),
    ] = None,
    output: Annotated[
        Path,
        typer.Option(
            "--output", "-o", file_okay=False, help="Directory for the files."
        ),
    ] = Path("chaos-kitten-reports"),
    min_confidence: Annotated[
        MinConfidence | None,
        typer.Option(
            "--min-confidence",
            case_sensitive=False,
            help="Drop findings below this confidence.",
        ),
    ] = None,
    fail_on: Annotated[
        FailOn | None,
        typer.Option(
            "--fail-on",
            case_sensitive=False,
            help="JUnit only: findings at or above this severity become failures. Default: low.",
        ),
    ] = None,
    no_poc: Annotated[
        bool, typer.Option("--no-poc", help="Leave out curl reproductions.")
    ] = False,
    no_exchanges: Annotated[
        bool,
        typer.Option("--no-exchanges", help="Leave out request/response evidence."),
    ] = False,
    data_dir: Annotated[
        Path | None,
        typer.Option(
            "--data-dir", file_okay=False, help="Scan history directory (for scan ids)."
        ),
    ] = None,
) -> None:
    """Render a past scan again, in any report format, without rescanning."""
    state = get_state(ctx)
    formats = normalize_formats(report_format or ["html"])
    if "pdf" in formats:
        from chaos_kitten.reporting import pdf_available

        if not pdf_available():
            from chaos_kitten.exceptions import DependencyError

            raise DependencyError("PDF reports", "pdf")
    result = load_scan_source(source, data_dir)
    out_dir = prepare_output_dir(output)
    severity = fail_on.severity() if fail_on is not None else None
    paths = write_result_reports(
        result,
        out_dir,
        formats,
        include_poc=not no_poc,
        include_exchanges=not no_exchanges,
        min_confidence=min_confidence.value if min_confidence else None,
        junit_fail_on=severity,
        spec_text=read_spec_text(result.spec_source),
    )
    table = Table.grid(padding=(0, 2))
    table.add_column(style="dim")
    table.add_column()
    for fmt, path in paths.items():
        table.add_row(fmt, clean(str(path)))
    state.out.print(
        Text.assemble(
            "Rendered scan ",
            (clean(result.id, 80, single_line=True), "bold"),
            f" ({len(result.findings)} finding(s)):",
        )
    )
    state.out.print(table)


__all__ = ["MAX_REPORT_BYTES", "load_scan_source", "report"]
