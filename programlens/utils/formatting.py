"""
Output Formatting
─────────────────
Terminal (rich), JSON, and Markdown report outputs.
"""

import json
from dataclasses import asdict
from typing import Any

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text


class Formatter:
    """Format analysis results for various outputs"""

    def __init__(self):
        self.console = Console()

    # ── Terminal output ────────────────────────────────────────

    def print_header(self, address: str):
        """Print the main header banner"""
        self.console.print()
        self.console.print(Panel(
            f"[bold cyan]PROGRAMLENS[/] — Solana Program Analysis\n"
            f"[dim]Target:[/] [bold white]{address}[/]",
            border_style="cyan",
            padding=(1, 2),
        ))

    def print_risk_score(self, score: int, classification: str):
        """Print risk score with visual bar"""
        filled = score // 10
        bar = "■" * filled + "░" * (10 - filled)

        color_map = {
            "LOW": "green",
            "MEDIUM": "yellow",
            "HIGH": "red",
            "CRITICAL": "bold red",
        }
        color = color_map.get(classification, "white")

        self.console.print(Panel(
            f"[bold]Risk Score:[/] [{color}]{score} / 100[/]  "
            f"[{color}][{bar}][/]  [{color}]{classification}[/]",
            border_style=color.replace("bold ", ""),
            padding=(0, 2),
        ))

    def print_findings(self, findings: list[dict]):
        """Print analysis findings as a table"""
        if not findings:
            self.console.print("[dim]  No findings.[/]")
            return

        table = Table(show_header=True, header_style="bold cyan", box=None, padding=(0, 2))
        table.add_column("", width=3)
        table.add_column("Finding", min_width=40)
        table.add_column("Severity", width=10)
        table.add_column("Score", width=8, justify="right")

        for f in findings:
            severity = f.get("severity", "INFO")
            icon = self._severity_icon(severity)
            color = self._severity_color(severity)

            table.add_row(
                icon,
                f.get("description", ""),
                f"[{color}]{severity}[/]",
                f"[{color}]{f.get('score', 0)}[/]",
            )

        self.console.print(table)

    def print_section(self, title: str):
        """Print a section divider"""
        self.console.print(f"\n[bold cyan]── {title} ──[/]")

    def print_info(self, key: str, value: str, highlight: bool = False):
        """Print a key-value info line"""
        if highlight:
            self.console.print(f"  [bold white]{key}:[/] [bold yellow]{value}[/]")
        else:
            self.console.print(f"  [dim]{key}:[/] {value}")

    def print_footer(self, elapsed: float):
        """Print analysis footer"""
        self.console.print(f"\n[dim]Analysis completed in {elapsed:.2f}s[/]")
        self.console.print("[dim]─" * 50 + "[/]\n")

    # ── JSON output ────────────────────────────────────────────

    def to_json(self, report: dict) -> str:
        """Convert report to JSON string"""
        return json.dumps(report, indent=2, default=str)

    # ── Markdown output ────────────────────────────────────────

    def to_markdown(self, report: dict) -> str:
        """Convert report to Markdown string"""
        lines = []
        lines.append(f"# ProgramLens Analysis Report")
        lines.append(f"")
        lines.append(f"**Target:** `{report.get('address', 'unknown')}`")
        lines.append(f"**Risk Score:** {report.get('risk_score', 0)} / 100 ({report.get('classification', 'UNKNOWN')})")
        lines.append(f"**Scan Type:** {'Deep' if report.get('deep_scan') else 'Standard'}")
        lines.append(f"")

        # Score breakdown
        breakdown = report.get("score_breakdown", {})
        if breakdown:
            lines.append("## Score Breakdown")
            lines.append("")
            lines.append("| Category | Score | Weight | Weighted |")
            lines.append("|----------|-------|--------|----------|")
            for cat, info in breakdown.items():
                lines.append(
                    f"| {cat.title()} | {info.get('raw', 0)} | "
                    f"{info.get('weight', 0):.0%} | {info.get('weighted', 0):.1f} |"
                )
            lines.append("")

        # Findings
        findings = report.get("findings", [])
        if findings:
            lines.append("## Findings")
            lines.append("")
            for f in findings:
                icon = "⚠" if f.get("severity") in ("HIGH", "CRITICAL") else "✓"
                lines.append(f"- {icon} **[{f.get('severity', 'INFO')}]** {f.get('description', '')}")
            lines.append("")

        # Metadata
        meta = report.get("metadata", {})
        if meta:
            lines.append("## Metadata")
            lines.append("")
            for k, v in meta.items():
                lines.append(f"- **{k}:** {v}")
            lines.append("")

        lines.append("---")
        lines.append(f"*Generated by ProgramLens v{report.get('version', '0.1.0')}*")

        return "\n".join(lines)

    # ── Helpers ─────────────────────────────────────────────────

    @staticmethod
    def _severity_icon(severity: str) -> str:
        icons = {
            "CRITICAL": "[bold red]✖[/]",
            "HIGH": "[red]⚠[/]",
            "MEDIUM": "[yellow]⚠[/]",
            "LOW": "[green]●[/]",
            "INFO": "[cyan]ℹ[/]",
        }
        return icons.get(severity, "[dim]·[/]")

    @staticmethod
    def _severity_color(severity: str) -> str:
        colors = {
            "CRITICAL": "bold red",
            "HIGH": "red",
            "MEDIUM": "yellow",
            "LOW": "green",
            "INFO": "cyan",
        }
        return colors.get(severity, "white")
