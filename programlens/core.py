"""
Core Orchestrator
─────────────────
Runs the full analysis pipeline and assembles the report.
"""

import asyncio
import time
from dataclasses import dataclass, field, asdict
from typing import Any, Optional

from programlens import __version__
from programlens.config import AnalysisConfig
from programlens.utils.rpc import SolanaRPC
from programlens.utils.formatting import Formatter
from programlens.analyzers.authority import AuthorityAnalyzer
from programlens.analyzers.patterns import PatternAnalyzer
from programlens.analyzers.behavior import BehaviorAnalyzer
from programlens.analyzers.dependencies import DependencyAnalyzer
from programlens.analyzers.scoring import ScoringEngine


@dataclass
class AnalysisReport:
    """Complete analysis report"""
    address: str = ""
    version: str = __version__
    risk_score: int = 0
    classification: str = "UNKNOWN"
    deep_scan: bool = False
    elapsed_seconds: float = 0.0
    score_breakdown: dict = field(default_factory=dict)
    findings: list[dict] = field(default_factory=list)
    metadata: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "address": self.address,
            "version": self.version,
            "risk_score": self.risk_score,
            "classification": self.classification,
            "deep_scan": self.deep_scan,
            "elapsed_seconds": self.elapsed_seconds,
            "score_breakdown": self.score_breakdown,
            "findings": self.findings,
            "metadata": self.metadata,
        }


class ProgramLens:
    """Main analysis engine"""

    def __init__(self, config: Optional[AnalysisConfig] = None):
        self.config = config or AnalysisConfig()
        self.rpc = SolanaRPC(
            rpc_url=self.config.rpc_url,
            timeout=self.config.timeout,
            max_retries=self.config.max_retries,
        )
        self.formatter = Formatter()

        # Initialize analyzers
        self.authority = AuthorityAnalyzer(self.rpc)
        self.patterns = PatternAnalyzer(self.rpc)
        self.behavior = BehaviorAnalyzer(self.rpc, self.config.behavior)
        self.dependencies = DependencyAnalyzer(self.rpc)
        self.scoring = ScoringEngine(self.config.scoring, self.config.thresholds)

    async def analyze(self, address: str) -> AnalysisReport:
        """Run full analysis pipeline"""
        report = AnalysisReport(address=address, deep_scan=self.config.deep_scan)
        start = time.time()

        try:
            # Validate address is a program
            is_program = await self.rpc.is_program(address)
            if not is_program:
                report.findings.append({
                    "description": "Address is not an executable Solana program",
                    "severity": "CRITICAL",
                    "score": 100,
                })
                report.risk_score = 100
                report.classification = "CRITICAL"
                report.elapsed_seconds = time.time() - start
                return report

            # Run analyzers (authority first, then parallel where possible)
            auth_result = await self.authority.analyze(address)
            report.findings.extend(auth_result.findings)

            # Run remaining analyzers
            pattern_result = await self.patterns.analyze(address, deep=self.config.deep_scan)
            report.findings.extend(pattern_result.findings)

            behavior_result = await self.behavior.analyze(address, deep=self.config.deep_scan)
            report.findings.extend(behavior_result.findings)

            dep_result = await self.dependencies.analyze(address, deep=self.config.deep_scan)
            report.findings.extend(dep_result.findings)

            # Calculate composite score
            composite = self.scoring.calculate(
                authority_score=auth_result.raw_score,
                pattern_score=pattern_result.raw_score,
                behavior_score=behavior_result.raw_score,
                dependency_score=dep_result.raw_score,
            )

            report.risk_score = composite.total
            report.classification = composite.classification
            report.score_breakdown = {
                k: {"raw": v.raw, "weight": v.weight, "weighted": v.weighted}
                for k, v in composite.breakdown.items()
            }
            report.findings.extend(composite.findings)

            # Add metadata
            report.metadata = {
                "rpc_endpoint": self.config.rpc_url,
                "scan_type": "deep" if self.config.deep_scan else "standard",
                "patterns_checked": pattern_result.patterns_checked,
                "tx_sample_size": behavior_result.tx_sample_size,
                "dependencies_found": dep_result.total_dependencies,
            }

            if pattern_result.program_structure:
                ps = pattern_result.program_structure
                report.metadata.update({
                    "program_size_bytes": ps.total_bytes,
                    "instruction_count": ps.total_instructions,
                    "function_count": ps.function_count,
                })

        except Exception as e:
            report.findings.append({
                "description": f"Analysis error: {str(e)}",
                "severity": "HIGH",
                "score": 0,
            })

        finally:
            report.elapsed_seconds = time.time() - start
            await self.rpc.close()

        return report

    def print_report(self, report: AnalysisReport):
        """Print report to terminal"""
        self.formatter.print_header(report.address)
        self.formatter.print_risk_score(report.risk_score, report.classification)

        # Group findings by severity
        critical = [f for f in report.findings if f.get("severity") == "CRITICAL"]
        high = [f for f in report.findings if f.get("severity") == "HIGH"]
        medium = [f for f in report.findings if f.get("severity") == "MEDIUM"]
        low = [f for f in report.findings if f.get("severity") == "LOW"]
        info = [f for f in report.findings if f.get("severity") == "INFO"]

        if critical or high:
            self.formatter.print_section("Critical & High Findings")
            self.formatter.print_findings(critical + high)

        if medium:
            self.formatter.print_section("Medium Findings")
            self.formatter.print_findings(medium)

        if low or info:
            self.formatter.print_section("Info")
            self.formatter.print_findings(low + info)

        # Score breakdown
        if report.score_breakdown:
            self.formatter.print_section("Score Breakdown")
            for cat, vals in report.score_breakdown.items():
                self.formatter.print_info(
                    cat.title(),
                    f"{vals['raw']}/100 (weight: {vals['weight']:.0%}, weighted: {vals['weighted']:.1f})"
                )

        self.formatter.print_footer(report.elapsed_seconds)

    def export(self, report: AnalysisReport) -> Optional[str]:
        """Export report in configured format"""
        if self.config.output_format == "json":
            output = self.formatter.to_json(report.to_dict())
        elif self.config.output_format == "md":
            output = self.formatter.to_markdown(report.to_dict())
        else:
            return None

        if self.config.output_path:
            with open(self.config.output_path, "w") as f:
                f.write(output)
            return self.config.output_path

        return output
