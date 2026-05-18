"""
CLI Formatting Utilities
========================

All Rich-based pretty-printing lives here so CLI commands stay clean.
"""

from __future__ import annotations

import json

from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from promptshield.core.schemas import (
    BatchScanResult,
    OutputScanResult,
    ScanResult,
    Severity,
)

console = Console()

# Severity → Rich colour mapping
_SEVERITY_COLOUR: dict[Severity, str] = {
    Severity.CRITICAL: "bold red",
    Severity.HIGH: "red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.SAFE: "green",
}

_SEVERITY_ICON: dict[Severity, str] = {
    Severity.CRITICAL: "💀",
    Severity.HIGH: "🔴",
    Severity.MEDIUM: "🟡",
    Severity.LOW: "🔵",
    Severity.SAFE: "✅",
}


def _sev_text(severity: Severity) -> Text:
    icon = _SEVERITY_ICON[severity]
    colour = _SEVERITY_COLOUR[severity]
    return Text(f"{icon} {severity.value}", style=colour)


# ---------------------------------------------------------------------------
# Single scan result
# ---------------------------------------------------------------------------


def print_scan_result(result: ScanResult, *, json_output: bool = False) -> None:
    """Render a :class:`ScanResult` to the terminal."""
    if json_output:
        console.print_json(result.model_dump_json(indent=2))
        return

    colour = _SEVERITY_COLOUR[result.severity]
    icon = _SEVERITY_ICON[result.severity]

    # Header panel
    header = Text.assemble(
        (f"{icon} PromptShield Scan Result\n", f"bold {colour}"),
        ("Risk Score: ", "bold white"),
        (f"{result.risk_score:.3f}  ", colour),
        ("Severity: ", "bold white"),
        (result.severity.value, f"bold {colour}"),
    )
    console.print(Panel(header, border_style=colour, expand=False))

    # Prompt preview
    preview = result.prompt[:160] + ("…" if len(result.prompt) > 160 else "")
    console.print(f"[bold]Prompt:[/bold] [dim]{preview}[/dim]\n")

    # Categories
    if result.categories:
        cats = "  ".join(f"[{colour}]{c.value}[/{colour}]" for c in result.categories)
        console.print(f"[bold]Categories:[/bold] {cats}\n")

    # Detector breakdown table
    if result.detector_results:
        tbl = Table(
            "Detector",
            "Type",
            "Score",
            "Matches",
            box=box.ROUNDED,
            border_style="dim",
            show_header=True,
            header_style="bold magenta",
        )
        for dr in result.detector_results:
            score_str = f"{dr.raw_score:.3f}"
            score_col = "green" if dr.raw_score < 0.3 else ("yellow" if dr.raw_score < 0.65 else "red")
            tbl.add_row(
                dr.detector_name,
                dr.detector_type.value,
                Text(score_str, style=score_col),
                str(len(dr.matches)),
            )
        console.print(tbl)

    # Match details
    all_matches = [m for dr in result.detector_results for m in dr.matches]
    if all_matches:
        console.print("\n[bold]Matched Patterns:[/bold]")
        for m in all_matches:
            console.print(
                f"  [dim]•[/dim] [{colour}]{m.pattern_name}[/{colour}] "
                f"[dim]({m.category.value}, conf={m.confidence:.2f})[/dim]"
            )
            console.print(f"    [italic dim]{m.matched_text[:100]}[/italic dim]")

    console.print()


# ---------------------------------------------------------------------------
# Batch scan result
# ---------------------------------------------------------------------------


def print_batch_result(batch: BatchScanResult, *, json_output: bool = False) -> None:
    """Render a :class:`BatchScanResult` summary to the terminal."""
    if json_output:
        console.print_json(batch.model_dump_json(indent=2))
        return

    risk_rate_pct = batch.risk_rate * 100
    colour = "red" if risk_rate_pct > 50 else ("yellow" if risk_rate_pct > 20 else "green")

    console.print(
        Panel(
            f"[bold]Batch Scan:[/bold] {batch.source_file}\n"
            f"Total: [bold]{batch.total_prompts}[/bold]  "
            f"Risky: [bold {colour}]{batch.risky_prompts}[/bold {colour}]  "
            f"Risk Rate: [bold {colour}]{risk_rate_pct:.1f}%[/bold {colour}]",
            title="📂 PromptShield Batch Scan",
            border_style=colour,
        )
    )

    tbl = Table(
        "#",
        "Prompt (preview)",
        "Score",
        "Severity",
        "Categories",
        box=box.SIMPLE_HEAVY,
        header_style="bold cyan",
    )

    for i, r in enumerate(batch.results, start=1):
        sev_col = _SEVERITY_COLOUR[r.severity]
        tbl.add_row(
            str(i),
            r.prompt[:60] + ("…" if len(r.prompt) > 60 else ""),
            f"{r.risk_score:.3f}",
            Text(r.severity.value, style=sev_col),
            ", ".join(c.value for c in r.categories) or "—",
        )

    console.print(tbl)


# ---------------------------------------------------------------------------
# Output scan result
# ---------------------------------------------------------------------------


def print_output_scan_result(result: OutputScanResult, *, json_output: bool = False) -> None:
    """Render an :class:`OutputScanResult` to the terminal."""
    if json_output:
        console.print_json(result.model_dump_json(indent=2))
        return

    colour = _SEVERITY_COLOUR[result.severity]
    console.print(
        Panel(
            f"[bold]Output Scan[/bold]  "
            f"Severity: [bold {colour}]{result.severity.value}[/bold {colour}]  "
            f"Score: [bold]{result.risk_score:.3f}[/bold]  "
            f"Secrets Found: [bold {colour}]{len(result.secrets_found)}[/bold {colour}]",
            title="🔍 Output Scanner",
            border_style=colour,
        )
    )

    if result.secrets_found:
        tbl = Table("Type", "Redacted Value", "Confidence", box=box.ROUNDED, header_style="bold red")
        for s in result.secrets_found:
            tbl.add_row(s.secret_type, s.redacted_value, f"{s.confidence:.2f}")
        console.print(tbl)
    else:
        console.print("[green]No secrets detected in output.[/green]\n")


# ---------------------------------------------------------------------------
# Generic helpers
# ---------------------------------------------------------------------------


def print_error(message: str) -> None:
    console.print(f"[bold red]✖ Error:[/bold red] {message}")


def print_success(message: str) -> None:
    console.print(f"[bold green]✔[/bold green] {message}")


def print_info(message: str) -> None:
    console.print(f"[bold blue]ℹ[/bold blue] {message}")
