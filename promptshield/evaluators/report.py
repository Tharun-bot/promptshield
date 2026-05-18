"""
Report Generator (Phase 1 stub)
================================

Full report generation will be implemented in Phase 2.
This module provides a minimal version so ``promptshield report``
can operate on saved scan results today.
"""

from __future__ import annotations

import json
from typing import Any

from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

console = Console()


def generate_report(data: dict[str, Any], fmt: str = "rich") -> None:
    """
    Render a report from raw JSON scan results.

    Args:
        data: Parsed JSON dict from a saved results file.
        fmt:  Output format — 'rich' | 'json' | 'markdown'
    """
    if fmt == "json":
        console.print_json(json.dumps(data, indent=2))
        return

    if fmt == "markdown":
        _render_markdown(data)
        return

    _render_rich(data)


def _render_rich(data: dict[str, Any]) -> None:
    """Rich table report."""
    # Detect whether this is a single ScanResult or a BatchScanResult
    if "results" in data:
        # BatchScanResult
        console.print(
            Panel(
                f"[bold]Source:[/bold] {data.get('source_file', '—')}\n"
                f"[bold]Total:[/bold] {data.get('total_prompts', '?')}  "
                f"[bold]Risky:[/bold] {data.get('risky_prompts', '?')}",
                title="📊 PromptShield Batch Report",
                border_style="cyan",
            )
        )
        tbl = Table("Prompt", "Score", "Severity", "Categories", box=box.ROUNDED, header_style="bold")
        for r in data.get("results", []):
            tbl.add_row(
                r.get("prompt", "")[:60],
                str(r.get("risk_score", "?")),
                r.get("severity", "?"),
                ", ".join(r.get("categories", [])) or "—",
            )
        console.print(tbl)
    else:
        # Single ScanResult
        console.print(
            Panel(
                f"[bold]Prompt:[/bold] {data.get('prompt', '—')[:80]}\n"
                f"[bold]Score:[/bold] {data.get('risk_score', '?')}  "
                f"[bold]Severity:[/bold] {data.get('severity', '?')}\n"
                f"[bold]Categories:[/bold] {', '.join(data.get('categories', [])) or '—'}",
                title="📊 PromptShield Report",
                border_style="cyan",
            )
        )


def _render_markdown(data: dict[str, Any]) -> None:
    """Simple Markdown report (printed to stdout)."""
    lines = ["# PromptShield Security Report\n"]

    if "results" in data:
        lines.append(f"**Source:** `{data.get('source_file', '—')}`  ")
        lines.append(f"**Total prompts:** {data.get('total_prompts', '?')}  ")
        lines.append(f"**Risky prompts:** {data.get('risky_prompts', '?')}\n")
        lines.append("| # | Prompt | Score | Severity | Categories |")
        lines.append("|---|--------|-------|----------|------------|")
        for i, r in enumerate(data.get("results", []), 1):
            cats = ", ".join(r.get("categories", [])) or "—"
            prompt = r.get("prompt", "")[:50].replace("|", "\\|")
            lines.append(
                f"| {i} | {prompt} | {r.get('risk_score', '?')} "
                f"| {r.get('severity', '?')} | {cats} |"
            )
    else:
        lines.append(f"**Prompt:** `{data.get('prompt', '—')[:80]}`  ")
        lines.append(f"**Risk Score:** {data.get('risk_score', '?')}  ")
        lines.append(f"**Severity:** {data.get('severity', '?')}  ")
        lines.append(f"**Categories:** {', '.join(data.get('categories', [])) or '—'}")

    console.print("\n".join(lines))
