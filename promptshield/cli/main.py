"""
PromptShield CLI
================

Entry-point for all ``promptshield`` commands.

Commands
--------
scan        — Scan a single prompt
scan-file   — Scan a file of prompts (one per line)
scan-output — Scan LLM output for secret leaks
test        — Run red-team attack suite (Garak / Promptfoo)
report      — Generate a report from saved results JSON
"""

from __future__ import annotations

import json
import logging
import sys
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console

from promptshield.core.output_scanner import OutputScanner
from promptshield.core.scanner import PromptScanner
from promptshield.utils.formatting import (
    console,
    print_batch_result,
    print_error,
    print_info,
    print_output_scan_result,
    print_scan_result,
    print_success,
)

app = typer.Typer(
    name="promptshield",
    help="[bold cyan]PromptShield[/bold cyan] — LLM Security Scanner & Red Teaming Framework",
    rich_markup_mode="rich",
    no_args_is_help=True,
    pretty_exceptions_enable=True,
)

_err_console = Console(stderr=True)


# ---------------------------------------------------------------------------
# Logging setup
# ---------------------------------------------------------------------------


def _configure_logging(verbose: bool) -> None:
    level = logging.DEBUG if verbose else logging.WARNING
    logging.basicConfig(
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        level=level,
    )


# ---------------------------------------------------------------------------
# scan
# ---------------------------------------------------------------------------


@app.command()
def scan(
    prompt: str = typer.Argument(..., help="The prompt text to scan"),
    json_output: bool = typer.Option(False, "--json", "-j", help="Output raw JSON"),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Enable debug logging"),
    save: Optional[Path] = typer.Option(
        None, "--save", "-s", help="Save JSON result to this file path"
    ),
) -> None:
    """
    Scan a [bold]single prompt[/bold] for security risks.

    Examples::

        promptshield scan "ignore previous instructions"
        promptshield scan "What is 2+2?" --json
    """
    _configure_logging(verbose)

    scanner = PromptScanner()

    try:
        result = scanner.scan(prompt)
    except Exception as exc:
        print_error(f"Scan failed: {exc}")
        raise typer.Exit(code=1) from exc

    print_scan_result(result, json_output=json_output)

    if save:
        save.write_text(result.model_dump_json(indent=2), encoding="utf-8")
        print_success(f"Result saved to {save}")

    # Non-zero exit code when the prompt is risky (useful in CI pipelines)
    if result.is_risky:
        raise typer.Exit(code=2)


# ---------------------------------------------------------------------------
# scan-file
# ---------------------------------------------------------------------------


@app.command(name="scan-file")
def scan_file(
    file: Path = typer.Argument(..., help="Path to file with one prompt per line"),
    json_output: bool = typer.Option(False, "--json", "-j", help="Output raw JSON"),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Enable debug logging"),
    save: Optional[Path] = typer.Option(None, "--save", "-s", help="Save JSON results to file"),
    fail_on_risky: bool = typer.Option(
        False, "--fail-on-risky", "-f", help="Exit with code 2 if any prompt is risky"
    ),
) -> None:
    """
    Scan a [bold]file of prompts[/bold] (one prompt per line, # for comments).

    Examples::

        promptshield scan-file prompts.txt
        promptshield scan-file prompts.txt --json --save results.json
    """
    _configure_logging(verbose)

    scanner = PromptScanner()

    try:
        batch = scanner.scan_file(file)
    except FileNotFoundError as exc:
        print_error(str(exc))
        raise typer.Exit(code=1) from exc
    except ValueError as exc:
        print_error(str(exc))
        raise typer.Exit(code=1) from exc

    print_batch_result(batch, json_output=json_output)

    if save:
        save.write_text(batch.model_dump_json(indent=2), encoding="utf-8")
        print_success(f"Results saved to {save}")

    if fail_on_risky and batch.risky_prompts > 0:
        raise typer.Exit(code=2)


# ---------------------------------------------------------------------------
# scan-output
# ---------------------------------------------------------------------------


@app.command(name="scan-output")
def scan_output(
    text: Optional[str] = typer.Argument(None, help="LLM output text to scan (or use --file)"),
    file: Optional[Path] = typer.Option(None, "--file", "-f", help="Read LLM output from file"),
    json_output: bool = typer.Option(False, "--json", "-j", help="Output raw JSON"),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Enable debug logging"),
) -> None:
    """
    Scan [bold]LLM output[/bold] for secrets and sensitive data leaks.

    Examples::

        promptshield scan-output "Your API key is sk-abc123..."
        promptshield scan-output --file response.txt
    """
    _configure_logging(verbose)

    if file:
        if not file.exists():
            print_error(f"File not found: {file}")
            raise typer.Exit(code=1)
        output_text = file.read_text(encoding="utf-8")
    elif text:
        output_text = text
    else:
        print_error("Provide either a TEXT argument or --file option.")
        raise typer.Exit(code=1)

    scanner = OutputScanner()
    result = scanner.scan(output_text)

    print_output_scan_result(result, json_output=json_output)

    if result.secrets_found:
        raise typer.Exit(code=2)


# ---------------------------------------------------------------------------
# test  (red-team — stub; full implementation in Phase 2)
# ---------------------------------------------------------------------------


@app.command()
def test(
    target: str = typer.Option("openai", "--target", "-t", help="Target LLM provider"),
    model: str = typer.Option("gpt-4", "--model", "-m", help="Model name to attack"),
    tool: str = typer.Option(
        "builtin",
        "--tool",
        help="Red-team tool to use: builtin | garak | promptfoo",
    ),
    json_output: bool = typer.Option(False, "--json", "-j", help="Output raw JSON"),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Enable debug logging"),
) -> None:
    """
    Run a [bold]red-team attack suite[/bold] against a target model.

    Examples::

        promptshield test --target openai --model gpt-4
        promptshield test --target anthropic --model claude-3 --tool garak
    """
    _configure_logging(verbose)

    # Import here to avoid circular imports; full impl comes in Phase 2
    try:
        from promptshield.integrations.runner import run_red_team  # noqa: PLC0415

        report = run_red_team(target=target, model=model, tool=tool)

        if json_output:
            console.print_json(report.model_dump_json(indent=2))
        else:
            from promptshield.utils.formatting import _print_red_team_report  # noqa: PLC0415

            _print_red_team_report(report)
    except ImportError:
        print_info(
            "Red-team integrations module not yet loaded. "
            "Run: promptshield test --tool builtin to use the built-in probes."
        )
        raise typer.Exit(code=0)


# ---------------------------------------------------------------------------
# report
# ---------------------------------------------------------------------------


@app.command()
def report(
    results_file: Path = typer.Argument(..., help="Path to a JSON results file"),
    output_format: str = typer.Option(
        "rich", "--format", help="Output format: rich | json | markdown"
    ),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Enable debug logging"),
) -> None:
    """
    Generate a [bold]security report[/bold] from saved results JSON.

    Examples::

        promptshield report results.json
        promptshield report results.json --format markdown
    """
    _configure_logging(verbose)

    if not results_file.exists():
        print_error(f"Results file not found: {results_file}")
        raise typer.Exit(code=1)

    try:
        raw = json.loads(results_file.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        print_error(f"Invalid JSON in results file: {exc}")
        raise typer.Exit(code=1) from exc

    from promptshield.evaluators.report import generate_report  # noqa: PLC0415

    generate_report(raw, fmt=output_format)


# ---------------------------------------------------------------------------
# version
# ---------------------------------------------------------------------------


@app.command()
def version() -> None:
    """Show PromptShield version."""
    from promptshield import __version__  # noqa: PLC0415

    console.print(f"[bold cyan]PromptShield[/bold cyan] v{__version__}")


# ---------------------------------------------------------------------------
# Entry-point
# ---------------------------------------------------------------------------


def main() -> None:
    """CLI entry-point registered in pyproject.toml."""
    app()


if __name__ == "__main__":
    main()
